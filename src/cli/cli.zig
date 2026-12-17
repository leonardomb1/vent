//! The commands: `serve` answers HTTP for a folder of SQL files, `check` loads the
//! folder as `serve` would and lists what it would serve, `version` and `help`.
//!
//! `serve` refuses to start rather than serve a folder with a broken file in it,
//! and serves plain HTTP on loopback only (127.0.0.1, ::1): until vent speaks
//! TLS itself, another address must be reached through a TLS proxy on the host.

const std = @import("std");
const build_options = @import("build_options");
const args_mod = @import("args.zig");
const catalog = @import("../serve/catalog.zig");
const handler = @import("../serve/handler.zig");
const pool = @import("../serve/pool.zig");
const cache = @import("../serve/cache.zig");
const log = @import("../serve/log.zig");
const server = @import("../http/server.zig");
const kernel = @import("../kernel/kernel.zig");

const usage =
    \\vent: an HTTP JSON API over a folder of basalt SQL files
    \\
    \\  vent serve <folder> [options]   serve every .sql file under <folder>
    \\  vent check <folder> [--basalt PATH]
    \\                                  check the folder and list its endpoints
    \\  vent version
    \\  vent help
    \\
    \\`finance/revenue.sql` is served at /v1/q/finance/revenue: GET with its PARAMs
    \\in the query string, or POST {"params":{...}}. GET /v1/q lists the endpoints.
    \\A file or folder whose name starts with `_` is not served (keep modules there).
    \\
    \\serve options:
    \\
;

pub fn run(gpa: std.mem.Allocator) !u8 {
    const argv = try std.process.argsAlloc(gpa);
    defer std.process.argsFree(gpa, argv);
    var err_buf: [4096]u8 = undefined;
    var err_file = std.fs.File.stderr().writerStreaming(&err_buf);
    const err = &err_file.interface;
    defer err.flush() catch {};
    var out_buf: [4096]u8 = undefined;
    var out_file = std.fs.File.stdout().writerStreaming(&out_buf);
    const out = &out_file.interface;
    defer out.flush() catch {};

    if (argv.len < 2) {
        try help(err);
        return 2;
    }
    const cmd = argv[1];
    const rest: []const []const u8 = @ptrCast(argv[2..]);
    if (std.mem.eql(u8, cmd, "serve")) return serve(gpa, rest, err);
    if (std.mem.eql(u8, cmd, "check")) return check(gpa, rest, out, err);
    if (std.mem.eql(u8, cmd, "version") or std.mem.eql(u8, cmd, "--version")) {
        try out.print("vent {s}\n", .{build_options.version});
        return 0;
    }
    if (std.mem.eql(u8, cmd, "help") or std.mem.eql(u8, cmd, "--help") or std.mem.eql(u8, cmd, "-h")) {
        try help(out);
        return 0;
    }
    try err.print("error: unknown command `{s}`; see `vent help`\n", .{cmd});
    return 2;
}

fn help(w: *std.Io.Writer) !void {
    try w.writeAll(usage);
    for (args_mod.specs) |s| try w.print("  {s:<18} {s}\n", .{ s.flag, s.what });
}

var stop_requested = std.atomic.Value(bool).init(false);

fn onStop(_: i32) callconv(.c) void {
    stop_requested.store(true, .release);
}

fn serve(gpa: std.mem.Allocator, rest: []const []const u8, err: *std.Io.Writer) !u8 {
    var opts = args_mod.Serve{};
    (try args_mod.parseServe(rest, &opts, err)) orelse return 2;
    const dir = opts.dir orelse {
        try err.writeAll("error: `vent serve` takes the folder of SQL files to serve; see `vent help`\n");
        return 2;
    };
    const addr = std.net.Address.parseIpAndPort(opts.listen) catch {
        try err.print("error: --listen takes an address and port, such as 127.0.0.1:8080 or [::1]:8080, not `{s}`\n", .{opts.listen});
        return 2;
    };
    if (!loopback(addr)) {
        try err.print("error: --listen {s}: plain HTTP is served on loopback only (127.0.0.1, ::1); reach other addresses through a TLS proxy on this host\n", .{opts.listen});
        return 2;
    }
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const basalt = try findBasalt(arena.allocator(), opts.basalt, err) orelse return 2;

    if (opts.scan_cache) |b| {
        if (!try takesScanCache(gpa, basalt, b)) {
            try err.print("error: --scan-cache: `{s}` does not take it (a basalt newer than 0.17.1 does); upgrade basalt or drop --scan-cache\n", .{basalt});
            return 2;
        }
    }
    var lg = log.Log{ .min = opts.log_level };
    var cat = catalog.load(gpa, dir, basalt) catch |e| {
        try err.print("error: cannot read the folder `{s}`: {s}\n", .{ dir, @errorName(e) });
        return 1;
    };
    defer cat.deinit();
    for (cat.problems) |p| {
        var l = lg.line(gpa, if (p.fatal) .@"error" else .warn);
        _ = l.str("msg", if (p.fatal) "endpoint refused" else "endpoint warning").str("file", p.file);
        if (p.line) |n| _ = l.int("line", n);
        if (p.col) |n| _ = l.int("col", n);
        _ = l.str("problem", p.msg);
        l.done();
    }
    if (cat.fatal()) {
        try err.writeAll("error: the folder has files basalt refuses (above); fix them, or move them under a `_` folder\n");
        return 1;
    }
    if (cat.endpoints.len == 0) {
        try err.print("error: no .sql file to serve under `{s}`\n", .{dir});
        return 1;
    }

    const cpus = std.Thread.getCpuCount() catch 4;
    const max_total = opts.kernels orelse cpus;
    const dirs = try arena.allocator().alloc([]const u8, cat.endpoints.len);
    for (cat.endpoints, dirs) |ep, *d| d.* = ep.dir;
    var pools = try pool.Pools.init(gpa, .{
        .max_total = max_total,
        .per_endpoint = @min(opts.per_query orelse max_total, max_total),
        .idle_ms = opts.kernel_idle_ms,
        .isolation = opts.isolation,
        .basalt = basalt,
        .threads = opts.kernel_threads,
        .scan_cache = if (opts.scan_cache) |b| @as(u64, b) else null,
    }, dirs);
    defer pools.deinit();
    var resp_cache = cache.Cache.init(gpa, opts.cache_ttl_ms, opts.cache_size);
    defer resp_cache.deinit();

    var app = handler.App{
        .gpa = gpa,
        .cat = &cat,
        .pools = &pools,
        .cache = if (opts.cache_ttl_ms > 0) &resp_cache else null,
        .cfg = .{ .max_rows = opts.max_rows, .timeout_ms = opts.timeout_ms, .queue_timeout_ms = opts.queue_timeout_ms, .max_response = opts.max_response },
        .log = &lg,
    };
    const listener = server.Listener.open(addr) catch |e| {
        try err.print("error: cannot listen on {s}: {s}\n", .{ opts.listen, @errorName(e) });
        return 1;
    };
    defer listener.close();
    var srv = server.Server(handler.App){
        .gpa = gpa,
        .listener = listener,
        .cfg = .{ .workers = opts.connections, .max_body = opts.max_body },
        .handler = &app,
    };

    const act = std.posix.Sigaction{ .handler = .{ .handler = onStop }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(std.posix.SIG.INT, &act, null);
    std.posix.sigaction(std.posix.SIG.TERM, &act, null);

    try srv.start();
    var started = lg.line(gpa, .info);
    var abuf: [64]u8 = undefined;
    _ = started.str("msg", "listening").str("address", std.fmt.bufPrint(&abuf, "{f}", .{listener.address}) catch opts.listen)
        .str("folder", cat.root).int("endpoints", cat.endpoints.len).str("basalt", basalt)
        .int("max_kernels", max_total).str("isolation", @tagName(opts.isolation)).int("cache_ttl_ms", opts.cache_ttl_ms);
    started.done();

    var last_reap = std.time.milliTimestamp();
    while (!stop_requested.load(.acquire)) {
        std.Thread.sleep(100 * std.time.ns_per_ms);
        const now = std.time.milliTimestamp();
        if (now - last_reap >= 1000) {
            pools.reap(now);
            last_reap = now;
        }
    }
    var stopping = lg.line(gpa, .info);
    _ = stopping.str("msg", "stopping: finishing the requests in flight");
    stopping.done();
    srv.stop();
    srv.wait();
    return 0;
}

fn check(gpa: std.mem.Allocator, rest: []const []const u8, out: *std.Io.Writer, err: *std.Io.Writer) !u8 {
    var opts = args_mod.Serve{};
    (try args_mod.parseServe(rest, &opts, err)) orelse return 2;
    const dir = opts.dir orelse {
        try err.writeAll("error: `vent check` takes the folder of SQL files to check; see `vent help`\n");
        return 2;
    };
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const basalt = try findBasalt(arena.allocator(), opts.basalt, err) orelse return 2;
    var cat = catalog.load(gpa, dir, basalt) catch |e| {
        try err.print("error: cannot read the folder `{s}`: {s}\n", .{ dir, @errorName(e) });
        return 1;
    };
    defer cat.deinit();
    for (cat.problems) |p| {
        try out.print("{s}: {s}", .{ if (p.fatal) "error" else "warning", p.file });
        if (p.line) |n| try out.print(":{d}", .{n});
        if (p.col) |n| try out.print(":{d}", .{n});
        try out.print(": {s}\n", .{p.msg});
    }
    for (cat.endpoints) |ep| {
        try out.print("/v1/q/{s}", .{ep.name});
        for (ep.params, 0..) |p, i| {
            try out.writeAll(if (i == 0) "  " else ", ");
            try out.print("{s} {s}", .{ p.name, p.type_name });
            if (p.default) |d| try out.print(" = {s}", .{d});
        }
        try out.writeByte('\n');
    }
    return if (cat.fatal()) 1 else 0;
}

/// Whether `basalt kernel --scan-cache` starts and answers: an older basalt
/// refuses the flag and exits, and every kernel vent starts would do the same.
fn takesScanCache(gpa: std.mem.Allocator, basalt: []const u8, bytes: usize) !bool {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const k = kernel.Kernel.spawn(gpa, .{ .basalt = basalt, .cwd = ".", .scan_cache = bytes }) catch return false;
    defer k.close(2000);
    return (try k.ask(arena.allocator(), "check", "SELECT 1 AS one;", null, 10_000)) != null;
}

fn loopback(addr: std.net.Address) bool {
    return switch (addr.any.family) {
        std.posix.AF.INET => @as(*const [4]u8, @ptrCast(&addr.in.sa.addr))[0] == 127,
        std.posix.AF.INET6 => std.mem.eql(u8, &addr.in6.sa.addr, &(([_]u8{0} ** 15) ++ [_]u8{1})),
        else => false,
    };
}

/// The basalt binary: `--basalt`'s path when given, else `basalt` on the PATH.
fn findBasalt(a: std.mem.Allocator, given: ?[]const u8, err: *std.Io.Writer) !?[]const u8 {
    if (given) |p| {
        const abs = std.fs.cwd().realpathAlloc(a, p) catch {
            try err.print("error: --basalt `{s}`: no such file\n", .{p});
            return null;
        };
        std.posix.access(abs, std.posix.X_OK) catch {
            try err.print("error: --basalt `{s}` is not executable\n", .{p});
            return null;
        };
        return abs;
    }
    const path = std.posix.getenv("PATH") orelse "";
    var it = std.mem.tokenizeScalar(u8, path, ':');
    while (it.next()) |d| {
        const cand = try std.fs.path.join(a, &.{ d, "basalt" });
        std.posix.access(cand, std.posix.X_OK) catch continue;
        return try std.fs.cwd().realpathAlloc(a, cand);
    }
    try err.writeAll("error: basalt is not on the PATH; install it (github.com/leonardomb1/basalt/releases) or pass --basalt PATH\n");
    return null;
}

test "cli.loopback: 127/8 and ::1 only" {
    try std.testing.expect(loopback(try std.net.Address.parseIpAndPort("127.0.0.1:1")));
    try std.testing.expect(loopback(try std.net.Address.parseIpAndPort("127.1.2.3:1")));
    try std.testing.expect(loopback(try std.net.Address.parseIpAndPort("[::1]:1")));
    try std.testing.expect(!loopback(try std.net.Address.parseIpAndPort("0.0.0.0:1")));
    try std.testing.expect(!loopback(try std.net.Address.parseIpAndPort("10.0.0.1:1")));
    try std.testing.expect(!loopback(try std.net.Address.parseIpAndPort("[::]:1")));
}
