//! `vent cdc <folder>`: runs every feed under the folder on its schedule, as
//! basalt-cdc does (cdc/scheduler.zig), and answers /healthz, /readyz and
//! /metrics on `--listen`, in plain HTTP as a probe and an exporter take them: it
//! holds counts and feed names, never a row or a secret. It refuses to start on a
//! folder basalt refuses. SIGHUP, and `--watch` when a `.sql` file changes, load
//! the folder again and run it once basalt accepts every file; a folder it
//! refuses leaves the last good one running, and `cdc_commit_rejected` says so.
//! SIGHUP also reopens `--log-file`. SIGTERM or SIGINT cancels the runs in
//! flight, waits for them, and exits.
//!
//! One `vent cdc` runs a folder's feeds: a second one on the same feeds would run
//! each twice into its target (a rolling update included), so a deployment keeps
//! one replica and replaces it, stopped first (Kubernetes' `Recreate`).
//!
//! `vent cdc --repo owner/repo` runs the feeds of a GitHub repository instead
//! (cdc/github.zig): the newest commit of `--ref` basalt accepts, read every
//! `--sync`, from a thread of its own so a slow GitHub holds up neither the feeds
//! nor a stop. /readyz answers 503 until a commit is in use, and SIGHUP reads the
//! repository at once.
//!
//! `--admin-listen` (127.0.0.1:9101) serves the admin commands (cdc/admin.zig),
//! on loopback only. `vent cdc status`, `run <feed>`, `pause <feed>`, `resume
//! <feed>` and `reload` are their client: run on the same host, or in Kubernetes
//! with `kubectl exec <pod> -- vent cdc status`. A folder of feeds named like one
//! of them is given as `./status`.
//!
//! `vent check cdc <folder>` loads the folder as `cdc` would and lists each feed
//! with its schedule.

const std = @import("std");
const build_options = @import("build_options");
const args_mod = @import("args.zig");
const cli = @import("cli.zig");
const log = @import("../serve/log.zig");
const catalog = @import("../serve/catalog.zig");
const server = @import("../http/server.zig");
const exporter = @import("../otel/exporter.zig");
const feeds = @import("../cdc/feeds.zig");
const scheduler = @import("../cdc/scheduler.zig");
const github = @import("../cdc/github.zig");
const admin = @import("../cdc/admin.zig");

var stop_requested = std.atomic.Value(bool).init(false);
var reload_requested = std.atomic.Value(bool).init(false);
/// Set by `vent cdc reload`, through the admin listener.
var admin_reload = std.atomic.Value(bool).init(false);

fn onStop(_: i32) callconv(.c) void {
    stop_requested.store(true, .release);
}

fn onReload(_: i32) callconv(.c) void {
    reload_requested.store(true, .release);
}

/// The connections the --listen address holds: probes and a scraper or two.
const listen_connections = 64;
/// How often --repo is read until a commit is in use, when --sync is longer.
const startup_retry_ms = 10_000;
/// How long a stop waits for a sync in flight before leaving without it.
const sync_stop_wait_ms = 10_000;

/// The thread reading --repo.
const SyncThread = struct {
    sync: *github.Sync,
    every_ms: u64,
    stop: std.atomic.Value(bool) = .init(false),
    now: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),

    fn loop(self: *SyncThread) void {
        defer self.done.store(true, .release);
        while (!self.stop.load(.acquire)) {
            self.sync.round();
            self.sync.sweep(false);
            const wait = if (self.sync.current != null) self.every_ms else @min(self.every_ms, startup_retry_ms);
            var waited: u64 = 0;
            while (waited < wait and !self.stop.load(.acquire) and !self.now.swap(false, .acq_rel)) : (waited += 100) std.Thread.sleep(100 * std.time.ns_per_ms);
        }
    }
};

/// The admin listener, open once `start` ran.
const AdminSide = struct {
    admin: admin.Admin,
    listener: server.Listener,
    srv: server.Server(admin.Admin),

    fn open(gpa: std.mem.Allocator, addr: ?std.net.Address, sched: *scheduler.Scheduler, err: *std.Io.Writer) !?AdminSide {
        const a = addr orelse return null;
        const l = server.Listener.open(a) catch |e| {
            try err.print("error: cannot listen on {f} for the admin commands: {s}\n", .{ a, @errorName(e) });
            return error.Refused;
        };
        return .{
            .admin = .{ .gpa = gpa, .sched = sched, .reload = &admin_reload },
            .listener = l,
            .srv = .{ .gpa = gpa, .listener = l, .cfg = .{ .workers = 2, .max_connections = 16 }, .handler = undefined },
        };
    }

    fn start(self: *AdminSide) !void {
        self.srv.handler = &self.admin;
        try self.srv.start();
    }

    fn stop(self: *AdminSide) void {
        self.srv.stop();
        self.srv.wait();
        self.listener.close();
    }
};

/// `--admin-listen`'s address; null for `off`, or with `refused` set once `err`
/// says why it is refused.
fn adminAddr(text: []const u8, err: *std.Io.Writer, refused: *bool) !?std.net.Address {
    if (std.mem.eql(u8, text, "off")) return null;
    const addr = std.net.Address.parseIpAndPort(text) catch {
        try err.print("error: --admin-listen takes a loopback address and port, such as 127.0.0.1:9101, or off, not `{s}`\n", .{text});
        refused.* = true;
        return null;
    };
    if (!cli.loopback(addr)) {
        try err.print("error: --admin-listen {s}: the admin commands are served on loopback only (127.0.0.1, ::1), as whoever reaches them may stop a feed; reach them with `kubectl exec` or `kubectl port-forward`\n", .{text});
        refused.* = true;
        return null;
    }
    return addr;
}

pub fn run(gpa: std.mem.Allocator, rest: []const []const u8, out: *std.Io.Writer, err: *std.Io.Writer) !u8 {
    if (rest.len > 0) for (verbs) |v| if (std.mem.eql(u8, rest[0], v)) return client(gpa, v, rest[1..], out, err);
    var opts = args_mod.Cdc{};
    (try args_mod.parseCdc(rest, &opts, err)) orelse return 2;
    if ((opts.dir == null) == (opts.repo == null)) {
        try err.writeAll("error: `vent cdc` takes the folder of feeds to run, or --repo owner/repo; one of them; see `vent help`\n");
        return 2;
    }
    if (opts.repo) |r| {
        if (!repoName(r)) {
            try err.print("error: --repo takes owner/repo, such as acme/feeds, not `{s}`\n", .{r});
            return 2;
        }
        if (opts.watch_ms != null) {
            try err.writeAll("error: --watch looks at a folder; --repo is read every --sync instead\n");
            return 2;
        }
    } else {
        const github_flags = [_]struct { bool, []const u8 }{ .{ opts.ref != null, "--ref" }, .{ opts.github_token_file != null, "--github-token-file" }, .{ opts.github_api != null, "--github-api" }, .{ opts.sync_ms != null, "--sync" }, .{ opts.work_dir != null, "--work-dir" } };
        for (github_flags) |g| if (g[0]) {
            try err.print("error: {s} goes with --repo; give it too, or leave {s} out\n", .{ g[1], g[1] });
            return 2;
        };
    }
    if (opts.sync_ms) |s| if (s < std.time.ms_per_s) {
        try err.writeAll("error: --sync takes 1s or more\n");
        return 2;
    };
    var admin_refused = false;
    const admin_addr = try adminAddr(opts.admin_listen, err, &admin_refused);
    if (admin_refused) return 2;
    const addr = std.net.Address.parseIpAndPort(opts.listen) catch {
        try err.print("error: --listen takes an address and port, such as 127.0.0.1:9100 or 0.0.0.0:9100, not `{s}`\n", .{opts.listen});
        return 2;
    };
    if (opts.otlp_sample != null and opts.otlp_endpoint == null) {
        try err.writeAll("error: --otlp-sample samples the traces --otlp-endpoint sends; give it too\n");
        return 2;
    }
    if (opts.watch_ms) |w| if (w < std.time.ms_per_s) {
        try err.writeAll("error: --watch takes 1s or more\n");
        return 2;
    };
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const basalt = try cli.findBasalt(a, opts.basalt, err) orelse return 2;
    if (opts.secrets_dir) |d| {
        var sd = std.fs.cwd().openDir(d, .{ .iterate = true }) catch |e| {
            try err.print("error: --secrets-dir `{s}`: {s}\n", .{ d, @errorName(e) });
            return 2;
        };
        sd.close();
    }
    const otlp_ep: ?exporter.Endpoint = if (opts.otlp_endpoint) |u| try cli.otlpEndpoint(a, u, err) orelse return 2 else null;
    var lg = log.Log{ .min = opts.log_level };
    if (try cli.openLog(a, &lg, opts.log_file, opts.log_max_size, opts.log_keep, err)) |code| return code;
    defer lg.close();
    if (opts.repo != null) return runRepo(gpa, a, &opts, basalt, addr, admin_addr, otlp_ep, &lg, err);
    const dir = opts.dir.?;

    var set = feeds.load(gpa, dir, basalt) catch |e| {
        try err.print("error: cannot read the folder `{s}`: {s}\n", .{ dir, @errorName(e) });
        return 1;
    };
    defer set.deinit();
    cli.logProblems(gpa, &lg, set.problems);
    if (set.fatal()) {
        try err.writeAll("error: the folder has files basalt refuses (above); fix them, or move them under a `_` folder\n");
        return 1;
    }
    if (set.feeds.len == 0) {
        try err.print("error: no .sql feed to run under `{s}`\n", .{dir});
        return 1;
    }
    const folder = try a.dupe(u8, set.root);

    var instance_hex: [32]u8 = undefined;
    var otlp_report = cli.OtlpReport{ .gpa = gpa, .lg = &lg };
    var tracer = try tracerFor(gpa, otlp_ep, &instance_hex, &otlp_report);
    defer if (tracer) |*t| t.deinit();

    var sched = scheduler.Scheduler.init(gpa, schedConfig(&opts, basalt), &lg);
    defer sched.deinit();
    if (tracer) |*t| sched.tracer = t;
    sched.sample = opts.otlp_sample orelse 1;
    var vbuf: [16]u8 = undefined;
    try sched.apply(&set, versionText(&vbuf, set.version));
    var watched = if (opts.watch_ms != null) catalog.fingerprint(gpa, folder) catch 0 else 0;

    const listener = server.Listener.open(addr) catch |e| {
        try err.print("error: cannot listen on {s}: {s}\n", .{ opts.listen, @errorName(e) });
        return 1;
    };
    defer listener.close();
    var http = scheduler.Http{ .gpa = gpa, .sched = &sched };
    var srv = server.Server(scheduler.Http){ .gpa = gpa, .listener = listener, .cfg = .{ .workers = 2, .max_connections = listen_connections }, .handler = &http };
    var adm = AdminSide.open(gpa, admin_addr, &sched, err) catch return 1;

    signals();

    if (tracer) |*t| try t.start();
    errdefer if (tracer) |*t| t.stop();
    try srv.start();
    errdefer {
        srv.stop();
        srv.wait();
    }
    if (adm) |*s| try s.start();
    errdefer if (adm) |*s| s.stop();
    try sched.start();
    var started = lg.line(gpa, .info);
    var abuf: [64]u8 = undefined;
    _ = started.str("msg", "running feeds").str("folder", folder).int("feeds", set.feeds.len).str("version", versionText(&vbuf, set.version))
        .str("basalt", basalt).str("listen", std.fmt.bufPrint(&abuf, "{f}", .{listener.address}) catch opts.listen)
        .int("poll_slots", opts.poll_slots).int("heavy_slots", opts.heavy_slots).flag("secrets", opts.secrets_dir != null).str("admin_listen", opts.admin_listen);
    if (opts.watch_ms) |w| _ = started.int("watch_ms", w);
    if (opts.otlp_endpoint) |u| _ = started.str("otlp_endpoint", u).str("service_instance_id", &instance_hex);
    if (opts.log_file) |f| _ = started.str("log_file", f);
    started.done();

    var last_watch = std.time.milliTimestamp();
    while (!stop_requested.load(.acquire)) {
        std.Thread.sleep(100 * std.time.ns_per_ms);
        const now = std.time.milliTimestamp();
        const hup = reload_requested.swap(false, .acq_rel);
        if (hup) lg.reopen();
        if (hup or admin_reload.swap(false, .acq_rel)) {
            if (opts.watch_ms != null) watched = catalog.fingerprint(gpa, folder) catch watched;
            reloadFeeds(gpa, folder, basalt, &sched, &lg, if (hup) "SIGHUP" else "vent cdc reload");
        } else if (opts.watch_ms) |w| if (now - last_watch >= w) {
            last_watch = now;
            const seen = catalog.fingerprint(gpa, folder) catch watched;
            if (seen != watched) {
                watched = seen;
                reloadFeeds(gpa, folder, basalt, &sched, &lg, "--watch");
            }
        };
    }
    var stopping = lg.line(gpa, .info);
    _ = stopping.str("msg", "stopping: cancelling the runs in flight");
    stopping.done();
    sched.stop();
    if (adm) |*s| s.stop();
    srv.stop();
    srv.wait();
    if (tracer) |*t| t.stop();
    return 0;
}

/// `vent cdc --repo`: the scheduler starts with no feeds, and the sync thread
/// puts the newest commit basalt accepts in use.
fn runRepo(gpa: std.mem.Allocator, a: std.mem.Allocator, opts: *const args_mod.Cdc, basalt: []const u8, addr: std.net.Address, admin_addr: ?std.net.Address, otlp_ep: ?exporter.Endpoint, lg: *log.Log, err: *std.Io.Writer) !u8 {
    var instance_hex: [32]u8 = undefined;
    var otlp_report = cli.OtlpReport{ .gpa = gpa, .lg = lg };
    var tracer = try tracerFor(gpa, otlp_ep, &instance_hex, &otlp_report);
    defer if (tracer) |*t| t.deinit();
    var sched = scheduler.Scheduler.init(gpa, schedConfig(opts, basalt), lg);
    defer sched.deinit();
    if (tracer) |*t| sched.tracer = t;
    sched.sample = opts.otlp_sample orelse 1;

    const work_dir = try std.fs.path.join(a, &.{opts.work_dir orelse "/tmp/vent-cdc"});
    var src = github.Source.init(gpa, .{
        .api = std.mem.trimRight(u8, opts.github_api orelse "https://api.github.com", "/"),
        .repo = opts.repo.?,
        .ref = opts.ref orelse "main",
        .token_file = opts.github_token_file,
        .work_dir = work_dir,
    });
    var sync = github.Sync{ .gpa = gpa, .src = &src, .sched = &sched, .lg = lg, .basalt = basalt };
    var st = SyncThread{ .sync = &sync, .every_ms = opts.sync_ms orelse 60_000 };

    const listener = server.Listener.open(addr) catch |e| {
        try err.print("error: cannot listen on {s}: {s}\n", .{ opts.listen, @errorName(e) });
        return 1;
    };
    defer listener.close();
    var http = scheduler.Http{ .gpa = gpa, .sched = &sched };
    var srv = server.Server(scheduler.Http){ .gpa = gpa, .listener = listener, .cfg = .{ .workers = 2, .max_connections = listen_connections }, .handler = &http };
    var adm = AdminSide.open(gpa, admin_addr, &sched, err) catch return 1;
    signals();
    if (tracer) |*t| try t.start();
    errdefer if (tracer) |*t| t.stop();
    try srv.start();
    errdefer {
        srv.stop();
        srv.wait();
    }
    if (adm) |*s| try s.start();
    errdefer if (adm) |*s| s.stop();
    try sched.start();
    const thread = try std.Thread.spawn(.{}, SyncThread.loop, .{&st});
    var started = lg.line(gpa, .info);
    var abuf: [64]u8 = undefined;
    _ = started.str("msg", "running feeds").str("repo", src.cfg.repo).str("ref", src.cfg.ref).str("work_dir", work_dir).int("sync_ms", st.every_ms)
        .str("basalt", basalt).str("listen", std.fmt.bufPrint(&abuf, "{f}", .{listener.address}) catch opts.listen)
        .int("poll_slots", opts.poll_slots).int("heavy_slots", opts.heavy_slots).flag("secrets", opts.secrets_dir != null).flag("token", opts.github_token_file != null or std.posix.getenv("GITHUB_TOKEN") != null).str("admin_listen", opts.admin_listen);
    if (opts.otlp_endpoint) |u| _ = started.str("otlp_endpoint", u).str("service_instance_id", &instance_hex);
    if (opts.log_file) |f| _ = started.str("log_file", f);
    started.done();

    while (!stop_requested.load(.acquire)) {
        std.Thread.sleep(100 * std.time.ns_per_ms);
        if (reload_requested.swap(false, .acq_rel)) {
            lg.reopen();
            st.now.store(true, .release);
        }
        if (admin_reload.swap(false, .acq_rel)) st.now.store(true, .release);
    }
    var stopping = lg.line(gpa, .info);
    _ = stopping.str("msg", "stopping: cancelling the runs in flight");
    stopping.done();
    st.stop.store(true, .release);
    var waited: u64 = 0;
    while (!st.done.load(.acquire) and waited < sync_stop_wait_ms) : (waited += 100) std.Thread.sleep(100 * std.time.ns_per_ms);
    sched.stop();
    if (adm) |*s| s.stop();
    srv.stop();
    srv.wait();
    if (tracer) |*t| t.stop();
    if (!st.done.load(.acquire)) {
        var l = lg.line(gpa, .warn);
        _ = l.str("msg", "the github sync did not end in time; leaving without it");
        l.done();
        lg.close();
        std.process.exit(0);
    }
    thread.join();
    sync.sweep(true);
    sync.deinit();
    src.deinit();
    return 0;
}

fn schedConfig(opts: *const args_mod.Cdc, basalt: []const u8) scheduler.Config {
    return .{
        .basalt = basalt,
        .threads = opts.kernel_threads orelse 1,
        .poll_slots = opts.poll_slots,
        .heavy_slots = opts.heavy_slots,
        .secrets_dir = opts.secrets_dir,
    };
}

/// The trace exporter `--otlp-endpoint` asks for, its instance id in `instance_hex`.
fn tracerFor(gpa: std.mem.Allocator, otlp_ep: ?exporter.Endpoint, instance_hex: *[32]u8, report: *cli.OtlpReport) !?exporter.Exporter {
    var instance: [16]u8 = undefined;
    std.crypto.random.bytes(&instance);
    instance_hex.* = std.fmt.bytesToHex(instance, .lower);
    const ep = otlp_ep orelse return null;
    const uts = std.posix.uname();
    var t = try exporter.Exporter.init(gpa, ep, &.{
        .{ "service.name", .{ .str = "vent" } },
        .{ "service.version", .{ .str = build_options.version } },
        .{ "service.instance.id", .{ .str = instance_hex } },
        .{ "host.name", .{ .str = std.mem.sliceTo(&uts.nodename, 0) } },
        .{ "process.pid", .{ .int = std.os.linux.getpid() } },
        .{ "vent.mode", .{ .str = "cdc" } },
    }, "vent", build_options.version);
    t.report = .{ .ctx = report, .f = cli.OtlpReport.say };
    return t;
}

fn signals() void {
    const act = std.posix.Sigaction{ .handler = .{ .handler = onStop }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(std.posix.SIG.INT, &act, null);
    std.posix.sigaction(std.posix.SIG.TERM, &act, null);
    const hup = std.posix.Sigaction{ .handler = .{ .handler = onReload }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(std.posix.SIG.HUP, &hup, null);
}

/// `owner/repo`: letters, digits, `.`, `-` and `_` on each side of one slash.
fn repoName(r: []const u8) bool {
    const slash = std.mem.indexOfScalar(u8, r, '/') orelse return false;
    for ([_][]const u8{ r[0..slash], r[slash + 1 ..] }) |part| {
        if (part.len == 0) return false;
        for (part) |c| if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '-' or c == '_')) return false;
    }
    return true;
}

/// Loads the folder again and runs it once basalt accepts every file in it;
/// otherwise the log says why and the feeds loaded before run on.
pub fn reloadFeeds(gpa: std.mem.Allocator, dir: []const u8, basalt: []const u8, sched: *scheduler.Scheduler, lg: *log.Log, why: []const u8) void {
    var set = feeds.load(gpa, dir, basalt) catch |e| {
        sched.synced(true);
        var l = lg.line(gpa, .@"error");
        _ = l.str("msg", "feeds reload failed; the feeds loaded before run on").str("trigger", why).str("error", @errorName(e));
        l.done();
        return;
    };
    defer set.deinit();
    cli.logProblems(gpa, lg, set.problems);
    const refusal: ?[]const u8 = if (set.fatal()) "basalt refuses files in it (above)" else if (set.feeds.len == 0) "it holds no .sql feed" else null;
    if (refusal) |r| {
        sched.synced(true);
        var l = lg.line(gpa, .@"error");
        _ = l.str("msg", "feeds reload refused; the feeds loaded before run on").str("trigger", why).str("reason", r);
        l.done();
        return;
    }
    var vbuf: [16]u8 = undefined;
    const v = versionText(&vbuf, set.version);
    sched.apply(&set, v) catch |e| {
        var l = lg.line(gpa, .@"error");
        _ = l.str("msg", "feeds reload failed; the feeds loaded before run on").str("trigger", why).str("error", @errorName(e));
        l.done();
        return;
    };
    var l = lg.line(gpa, .info);
    _ = l.str("msg", "feeds reloaded").str("trigger", why).int("feeds", set.feeds.len).str("version", v);
    l.done();
}

fn versionText(buf: *[16]u8, version: u64) []const u8 {
    return std.fmt.bufPrint(buf, "{x:0>16}", .{version}) catch unreachable;
}

pub fn check(gpa: std.mem.Allocator, rest: []const []const u8, out: *std.Io.Writer, err: *std.Io.Writer) !u8 {
    var opts = args_mod.Cdc{};
    (try args_mod.parseCdc(rest, &opts, err)) orelse return 2;
    if (opts.repo != null) {
        try err.writeAll("error: `vent check cdc` checks a folder: check out the commit and give its folder\n");
        return 2;
    }
    const dir = opts.dir orelse {
        try err.writeAll("error: `vent check cdc` takes the folder of feeds to check; see `vent help`\n");
        return 2;
    };
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const basalt = try cli.findBasalt(arena.allocator(), opts.basalt, err) orelse return 2;
    var set = feeds.load(gpa, dir, basalt) catch |e| {
        try err.print("error: cannot read the folder `{s}`: {s}\n", .{ dir, @errorName(e) });
        return 1;
    };
    defer set.deinit();
    for (set.problems) |p| {
        try out.print("{s}: {s}", .{ if (p.fatal) "error" else "warning", p.file });
        if (p.line) |n| try out.print(":{d}", .{n});
        if (p.col) |n| try out.print(":{d}", .{n});
        try out.print(": {s}\n", .{p.msg});
    }
    for (set.feeds) |f| {
        var b: [3][24]u8 = undefined;
        try out.print("{s}  every={s} idle={s} timeout={s}{s}\n", .{ f.name, durationText(&b[0], f.settings.every_ms), durationText(&b[1], f.settings.idle_ms), durationText(&b[2], f.settings.timeout_ms), if (f.settings.paused) " paused" else "" });
    }
    return if (set.fatal()) 1 else 0;
}

/// `ms` in the largest whole unit a `-- @cdc` header takes.
fn durationText(buf: *[24]u8, ms: u64) []const u8 {
    const units = [_]struct { u64, []const u8 }{ .{ std.time.ms_per_hour, "h" }, .{ std.time.ms_per_min, "m" }, .{ std.time.ms_per_s, "s" } };
    for (units) |u| if (ms % u[0] == 0) return std.fmt.bufPrint(buf, "{d}{s}", .{ ms / u[0], u[1] }) catch unreachable;
    return std.fmt.bufPrint(buf, "{d}ms", .{ms}) catch unreachable;
}

test "cdc.durationText: the largest whole unit" {
    var b: [24]u8 = undefined;
    try std.testing.expectEqualStrings("5s", durationText(&b, 5_000));
    try std.testing.expectEqualStrings("280s", durationText(&b, 280_000));
    try std.testing.expectEqualStrings("2m", durationText(&b, 120_000));
    try std.testing.expectEqualStrings("24h", durationText(&b, 86_400_000));
    try std.testing.expectEqualStrings("250ms", durationText(&b, 250));
}

test "cdc.repoName: owner/repo" {
    try std.testing.expect(repoName("acme/feeds"));
    try std.testing.expect(repoName("a.b-c_d/x.y"));
    try std.testing.expect(!repoName("acme"));
    try std.testing.expect(!repoName("acme/"));
    try std.testing.expect(!repoName("/feeds"));
    try std.testing.expect(!repoName("a/b/c"));
    try std.testing.expect(!repoName("a b/c"));
}

const verbs = [_][]const u8{ "status", "run", "pause", "resume", "reload" };

/// `vent cdc <verb>`: asks the `vent cdc` whose --admin-listen is `--admin`
/// (127.0.0.1:9101) how its feeds stand, or acts on one.
fn client(gpa: std.mem.Allocator, verb: []const u8, args: []const []const u8, out: *std.Io.Writer, err: *std.Io.Writer) !u8 {
    var addr: []const u8 = "127.0.0.1:9101";
    var as_json = false;
    var feed: ?[]const u8 = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const x = args[i];
        if (std.mem.eql(u8, x, "--json")) {
            as_json = true;
        } else if (std.mem.startsWith(u8, x, "--admin=")) {
            addr = x["--admin=".len..];
        } else if (std.mem.eql(u8, x, "--admin")) {
            i += 1;
            if (i == args.len) {
                try err.writeAll("error: --admin takes the address and port of a vent cdc's --admin-listen, such as 127.0.0.1:9101\n");
                return 2;
            }
            addr = args[i];
        } else if (std.mem.startsWith(u8, x, "--")) {
            try err.print("error: unknown option `{s}`; `vent cdc {s}` takes --admin ADDR{s}\n", .{ x, verb, if (std.mem.eql(u8, verb, "status")) " and --json" else "" });
            return 2;
        } else if (feed != null) {
            try err.print("error: `vent cdc {s}` takes one feed\n", .{verb});
            return 2;
        } else feed = x;
    }
    const on_feed = !std.mem.eql(u8, verb, "status") and !std.mem.eql(u8, verb, "reload");
    if (on_feed and feed == null) {
        try err.print("error: `vent cdc {s}` takes the feed's name, as `vent cdc status` lists it\n", .{verb});
        return 2;
    }
    if (!on_feed and feed != null) {
        try err.print("error: `vent cdc {s}` takes no feed\n", .{verb});
        return 2;
    }
    if (as_json and !std.mem.eql(u8, verb, "status")) {
        try err.writeAll("error: --json goes with `vent cdc status`\n");
        return 2;
    }
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const path = if (std.mem.eql(u8, verb, "status")) "/v1/feeds" else if (std.mem.eql(u8, verb, "reload")) "/v1/reload" else try std.fmt.allocPrint(a, "/v1/feeds/{s}/{s}", .{ feed.?, verb });
    const url = try std.fmt.allocPrint(a, "http://{s}{s}", .{ addr, path });
    var http = std.http.Client{ .allocator = a };
    defer http.deinit();
    var aw = std.Io.Writer.Allocating.init(a);
    const get = std.mem.eql(u8, verb, "status");
    const res = http.fetch(.{ .location = .{ .url = url }, .method = if (get) .GET else .POST, .payload = if (get) null else "", .response_writer = &aw.writer, .keep_alive = false }) catch |e| {
        try err.print("error: no vent cdc answers on {s} (its --admin-listen): {s}; is it running on this host?\n", .{ addr, @errorName(e) });
        return 1;
    };
    const body = aw.written();
    if (res.status != .ok and res.status != .accepted) {
        const E = struct { @"error": []const u8 = "" };
        const msg = if (std.json.parseFromSliceLeaky(E, a, body, .{ .ignore_unknown_fields = true })) |e| e.@"error" else |_| body;
        try err.print("error: {s}\n", .{msg});
        return 1;
    }
    if (std.mem.eql(u8, verb, "status")) {
        if (as_json) {
            try out.print("{s}\n", .{body});
        } else try printStatus(a, body, std.time.milliTimestamp(), out);
    } else if (std.mem.eql(u8, verb, "run")) {
        try out.print("{s}: running now; `vent cdc status` shows how it went\n", .{feed.?});
    } else if (std.mem.eql(u8, verb, "pause")) {
        try out.print("{s}: paused until `vent cdc resume {s}`, or until vent restarts\n", .{ feed.?, feed.? });
    } else if (std.mem.eql(u8, verb, "resume")) {
        try out.print("{s}: resumed, due now\n", .{feed.?});
    } else try out.writeAll("reload asked; the log says how it went, and `vent cdc status` the version in use\n");
    return 0;
}

const Last = struct { result: []const u8 = "", ended_ms: i64 = 0, took_ms: u64 = 0, @"error": ?[]const u8 = null };
const Row = struct { name: []const u8 = "", state: []const u8 = "", first_load: bool = false, next_in_ms: ?i64 = null, last: ?Last = null, rows: u64 = 0, failures_in_a_row: u64 = 0 };
const Status = struct { version: ?[]const u8 = null, rejected_newest: bool = false, feeds: []const Row = &.{} };

/// The status `body` as a table, its times against `now_ms` (wall clock).
fn printStatus(a: std.mem.Allocator, body: []const u8, now_ms: i64, out: *std.Io.Writer) !void {
    const st = try std.json.parseFromSliceLeaky(Status, a, body, .{ .ignore_unknown_fields = true });
    try out.print("version {s}{s}\n", .{ st.version orelse "none yet", if (st.rejected_newest) " (the newest version was refused; this one runs on)" else "" });
    const head = [_][]const u8{ "FEED", "STATE", "LAST", "ENDED", "NEXT", "ROWS", "ERROR" };
    var cells: std.ArrayList([head.len][]const u8) = .empty;
    try cells.append(a, head);
    for (st.feeds) |f| {
        var row: [head.len][]const u8 = undefined;
        row[0] = f.name;
        row[1] = if (f.first_load and std.mem.eql(u8, f.state, "waiting")) "waiting (first load)" else f.state;
        row[2] = if (f.last) |l| (if (f.failures_in_a_row > 1 and std.mem.eql(u8, l.result, "failed")) try std.fmt.allocPrint(a, "failed x{d}", .{f.failures_in_a_row}) else l.result) else "-";
        row[3] = if (f.last) |l| try std.fmt.allocPrint(a, "{s} ago", .{try human(a, @intCast(@max(now_ms - l.ended_ms, 0)))}) else "-";
        row[4] = if (f.next_in_ms) |n| (if (n <= 0) "now" else try std.fmt.allocPrint(a, "in {s}", .{try human(a, @intCast(n))})) else "-";
        row[5] = try std.fmt.allocPrint(a, "{d}", .{f.rows});
        row[6] = if (f.last) |l| oneLine(a, l.@"error" orelse "", 80) catch "" else "";
        try cells.append(a, row);
    }
    var widths = [_]usize{0} ** head.len;
    for (cells.items) |row| for (row, &widths) |c, *w| {
        w.* = @max(w.*, c.len);
    };
    var line: std.ArrayList(u8) = .empty;
    for (cells.items) |row| {
        line.clearRetainingCapacity();
        for (row, 0..) |c, j| {
            try line.appendSlice(a, c);
            if (j + 1 < row.len) try line.appendNTimes(a, ' ', widths[j] - c.len + 2);
        }
        try out.print("{s}\n", .{std.mem.trimRight(u8, line.items, " ")});
    }
}

/// `ms` in the largest unit that keeps it short: 45s, 12m, 3h, 2d.
fn human(a: std.mem.Allocator, ms: u64) ![]const u8 {
    const s = ms / 1000;
    if (s < 90) return std.fmt.allocPrint(a, "{d}s", .{s});
    if (s < 90 * 60) return std.fmt.allocPrint(a, "{d}m", .{s / 60});
    if (s < 48 * 3600) return std.fmt.allocPrint(a, "{d}h", .{s / 3600});
    return std.fmt.allocPrint(a, "{d}d", .{s / 86400});
}

/// `text` on one line, at most `max` bytes, with `...` when cut.
fn oneLine(a: std.mem.Allocator, text: []const u8, max: usize) ![]const u8 {
    const t = try a.dupe(u8, text[0..@min(text.len, max)]);
    for (t) |*c| if (c.* == '\n' or c.* == '\r' or c.* == '\t') {
        c.* = ' ';
    };
    return if (text.len > max) std.mem.concat(a, u8, &.{ t, "..." }) else t;
}

test "cdc.printStatus: a table of the feeds, times against now" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const body =
        \\{"version":"abc123","rejected_newest":true,"feeds":[
        \\{"name":"orders","state":"waiting","first_load":false,"next_in_ms":4000,"last":{"result":"loaded","ended_ms":95000,"took_ms":120},"rows":42,"failures_in_a_row":0},
        \\{"name":"stock","state":"waiting","first_load":true,"next_in_ms":0,"last":{"result":"failed","ended_ms":40000,"took_ms":5,"error":"CAST: 'x' is not\nan INT"},"rows":0,"failures_in_a_row":3},
        \\{"name":"slow","state":"halted","first_load":false,"rows":0,"failures_in_a_row":0}]}
    ;
    var buf: [2048]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try printStatus(ar.allocator(), body, 100_000, &w);
    try std.testing.expectEqualStrings(
        \\version abc123 (the newest version was refused; this one runs on)
        \\FEED    STATE                 LAST       ENDED    NEXT   ROWS  ERROR
        \\orders  waiting               loaded     5s ago   in 4s  42
        \\stock   waiting (first load)  failed x3  60s ago  now    0     CAST: 'x' is not an INT
        \\slow    halted                -          -        -      0
        \\
    , w.buffered());
}
