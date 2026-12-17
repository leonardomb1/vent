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

var stop_requested = std.atomic.Value(bool).init(false);
var reload_requested = std.atomic.Value(bool).init(false);

fn onStop(_: i32) callconv(.c) void {
    stop_requested.store(true, .release);
}

fn onReload(_: i32) callconv(.c) void {
    reload_requested.store(true, .release);
}

/// The connections the --listen address holds: probes and a scraper or two.
const listen_connections = 64;

pub fn run(gpa: std.mem.Allocator, rest: []const []const u8, err: *std.Io.Writer) !u8 {
    var opts = args_mod.Cdc{};
    (try args_mod.parseCdc(rest, &opts, err)) orelse return 2;
    const dir = opts.dir orelse {
        try err.writeAll("error: `vent cdc` takes the folder of feeds to run; see `vent help`\n");
        return 2;
    };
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

    var instance: [16]u8 = undefined;
    std.crypto.random.bytes(&instance);
    const instance_hex = std.fmt.bytesToHex(instance, .lower);
    const uts = std.posix.uname();
    var otlp_report = cli.OtlpReport{ .gpa = gpa, .lg = &lg };
    var tracer: ?exporter.Exporter = null;
    if (otlp_ep) |ep| {
        tracer = try exporter.Exporter.init(gpa, ep, &.{
            .{ "service.name", .{ .str = "vent" } },
            .{ "service.version", .{ .str = build_options.version } },
            .{ "service.instance.id", .{ .str = &instance_hex } },
            .{ "host.name", .{ .str = std.mem.sliceTo(&uts.nodename, 0) } },
            .{ "process.pid", .{ .int = std.os.linux.getpid() } },
            .{ "vent.mode", .{ .str = "cdc" } },
        }, "vent", build_options.version);
        tracer.?.report = .{ .ctx = &otlp_report, .f = cli.OtlpReport.say };
    }
    defer if (tracer) |*t| t.deinit();

    var sched = scheduler.Scheduler.init(gpa, .{
        .basalt = basalt,
        .threads = opts.kernel_threads orelse 1,
        .poll_slots = opts.poll_slots,
        .heavy_slots = opts.heavy_slots,
        .secrets_dir = opts.secrets_dir,
    }, &lg);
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

    const act = std.posix.Sigaction{ .handler = .{ .handler = onStop }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(std.posix.SIG.INT, &act, null);
    std.posix.sigaction(std.posix.SIG.TERM, &act, null);
    const hup = std.posix.Sigaction{ .handler = .{ .handler = onReload }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(std.posix.SIG.HUP, &hup, null);

    if (tracer) |*t| try t.start();
    errdefer if (tracer) |*t| t.stop();
    try srv.start();
    errdefer {
        srv.stop();
        srv.wait();
    }
    try sched.start();
    var started = lg.line(gpa, .info);
    var abuf: [64]u8 = undefined;
    _ = started.str("msg", "running feeds").str("folder", folder).int("feeds", set.feeds.len).str("version", versionText(&vbuf, set.version))
        .str("basalt", basalt).str("listen", std.fmt.bufPrint(&abuf, "{f}", .{listener.address}) catch opts.listen)
        .int("poll_slots", opts.poll_slots).int("heavy_slots", opts.heavy_slots).flag("secrets", opts.secrets_dir != null);
    if (opts.watch_ms) |w| _ = started.int("watch_ms", w);
    if (opts.otlp_endpoint) |u| _ = started.str("otlp_endpoint", u).str("service_instance_id", &instance_hex);
    if (opts.log_file) |f| _ = started.str("log_file", f);
    started.done();

    var last_watch = std.time.milliTimestamp();
    while (!stop_requested.load(.acquire)) {
        std.Thread.sleep(100 * std.time.ns_per_ms);
        const now = std.time.milliTimestamp();
        if (reload_requested.swap(false, .acq_rel)) {
            lg.reopen();
            if (opts.watch_ms != null) watched = catalog.fingerprint(gpa, folder) catch watched;
            reloadFeeds(gpa, folder, basalt, &sched, &lg, "SIGHUP");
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
    srv.stop();
    srv.wait();
    if (tracer) |*t| t.stop();
    return 0;
}

/// Loads the folder again and runs it once basalt accepts every file in it;
/// otherwise the log says why and the feeds loaded before run on.
pub fn reloadFeeds(gpa: std.mem.Allocator, dir: []const u8, basalt: []const u8, sched: *scheduler.Scheduler, lg: *log.Log, why: []const u8) void {
    var set = feeds.load(gpa, dir, basalt) catch |e| {
        sched.rejected();
        var l = lg.line(gpa, .@"error");
        _ = l.str("msg", "feeds reload failed; the feeds loaded before run on").str("trigger", why).str("error", @errorName(e));
        l.done();
        return;
    };
    defer set.deinit();
    cli.logProblems(gpa, lg, set.problems);
    const refusal: ?[]const u8 = if (set.fatal()) "basalt refuses files in it (above)" else if (set.feeds.len == 0) "it holds no .sql feed" else null;
    if (refusal) |r| {
        sched.rejected();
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
