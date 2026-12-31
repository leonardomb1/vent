//! The commands: `http` answers HTTP for a folder of SQL files, `cdc` runs a
//! folder of feeds on their schedules (cdc.zig), `check http` and `check cdc` load
//! a folder as each would and list what it would serve or run, `key`, `version`
//! and `help`.
//!
//! `http` refuses to start rather than serve a folder with a broken file in it.
//! With `--tls-cert` and `--tls-key` it serves HTTPS (TLS 1.3, hybrid
//! post-quantum key exchange first) on any address; without them, plain HTTP on
//! loopback only (127.0.0.1, ::1), so no request or answer crosses a network in
//! the clear. A non-loopback address also needs callers to prove who they are
//! (`--keys`, with `--tls-client-ca` for certificates) unless `--public` says
//! every endpoint is meant for anyone. SIGHUP reloads the certificate, the key
//! and the keys file from the same paths: a renewed certificate or a new key is
//! served without a restart, and a file that no longer loads keeps the one in use
//! (the log says why). A keys file that changes (`vent key`, the admin API) is
//! reloaded within a second without a signal. With keys, what each caller uses is
//! counted for its budget (serve/ledger.zig), across the vents that share
//! `--usage-dir`. SIGHUP also reopens `--log-file`, and reloads the folder
//! (as `--watch` does when a file in it changes): the new files are served once
//! basalt accepts every one, the requests already in finish on the old, and a
//! folder basalt refuses leaves the last good one served (serve/live.zig).
//!
//! `--metrics-listen` serves Prometheus /metrics on its own address, in plain
//! HTTP as exporters do, on any address the operator gives: it holds counts and
//! endpoint names, never a param, a caller or a key, and is kept off the network
//! by the operator's firewall, like any exporter. `--otlp-endpoint` sends traces
//! to an OpenTelemetry collector over plain HTTP (otel/exporter.zig says why not
//! HTTPS); the spans still waiting are sent once more on the way out.

const std = @import("std");
const clock = @import("../base/clock.zig");
const trace = @import("../base/trace.zig");
const build_options = @import("build_options");
const args_mod = @import("args.zig");
const catalog = @import("../serve/catalog.zig");
const handler = @import("../serve/handler.zig");
const pool = @import("../serve/pool.zig");
const live = @import("../serve/live.zig");
const cache = @import("../serve/cache.zig");
const log = @import("../serve/log.zig");
const server = @import("../http/server.zig");
const kernel = @import("../kernel/kernel.zig");
const tls = @import("../tls/server.zig");
const identity = @import("../tls/identity.zig");
const peer = @import("../tls/peer.zig");
const auth = @import("../serve/auth.zig");
const ledger = @import("../serve/ledger.zig");
const admin = @import("../serve/admin.zig");
const copies = @import("../serve/copies.zig");
const shared = @import("../serve/shared.zig");
const sql = @import("../serve/sql.zig");
const key_cmd = @import("key.zig");
const cdc_cmd = @import("cdc.zig");
const metrics = @import("../serve/metrics.zig");
const exporter = @import("../otel/exporter.zig");

const usage =
    \\vent: a front end to basalt, for a folder of its SQL files
    \\
    \\  vent http <folder> [options]    serve every .sql file under <folder> as a
    \\                                  JSON HTTP API
    \\  vent mcp <folder> [options]     serve the same endpoints as MCP tools over
    \\                                  stdin and stdout, for a local AI assistant
    \\                                  (`vent http` serves them at POST /mcp too)
    \\  vent cdc <folder> [options]     run every .sql file under <folder> as a feed,
    \\                                  on the schedule its `-- @cdc` line gives
    \\  vent cdc status|run|pause|resume|reload [<feed>] [--admin ADDR] [--json]
    \\                                  ask a running `vent cdc` on this host (its
    \\                                  --admin-listen) how its feeds stand, or act
    \\  vent check http <folder> [--basalt PATH]
    \\                                  check the folder and list its endpoints
    \\  vent check cdc <folder> [--basalt PATH]
    \\                                  check the folder and list its feeds
    \\  vent key new <name> --keys FILE --grant GLOB [--grant GLOB ...] [--cert]
    \\                                  add a caller: prints a new API key once, or
    \\                                  with --cert lists a client certificate name
    \\  vent key revoke <name> --keys FILE
    \\  vent version
    \\  vent help
    \\
    \\`finance/revenue.sql` is served at /v1/q/finance/revenue: GET with its PARAMs
    \\in the query string, or POST {"params":{...}}. GET /v1/q lists the endpoints.
    \\A file or folder whose name starts with `_` is not served (keep modules there).
    \\
    \\http options:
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
    if (std.mem.eql(u8, cmd, "http")) return httpCmd(gpa, rest, err);
    if (std.mem.eql(u8, cmd, "mcp")) return mcpCmd(gpa, rest, err);
    if (std.mem.eql(u8, cmd, "cdc")) return cdc_cmd.run(gpa, rest, out, err);
    if (std.mem.eql(u8, cmd, "check")) return check(gpa, rest, out, err);
    if (std.mem.eql(u8, cmd, "key")) return key_cmd.run(gpa, rest, out, err);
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
    try w.writeAll("\ncdc options:\n\n");
    for (args_mod.cdc_specs) |s| try w.print("  {s:<18} {s}\n", .{ s.flag, s.what });
}

var stop_requested = std.atomic.Value(bool).init(false);
/// Set by the admin API after it changed the keys file.
var keys_changed = std.atomic.Value(bool).init(false);
var reload_requested = std.atomic.Value(bool).init(false);

fn onStop(_: i32) callconv(.c) void {
    stop_requested.store(true, .release);
}

fn onReload(_: i32) callconv(.c) void {
    reload_requested.store(true, .release);
}

/// A folder of vent's own for request bodies, `vent-bodies-<random>` under
/// `parent` ($TMPDIR, else /tmp), readable by this user alone; removed at exit.
fn bodyFolder(gpa: std.mem.Allocator, parent: ?[]const u8) ![]u8 {
    const base = try std.fs.cwd().realpathAlloc(gpa, parent orelse std.posix.getenv("TMPDIR") orelse "/tmp");
    defer gpa.free(base);
    var id: [8]u8 = undefined;
    std.crypto.random.bytes(&id);
    const path = try std.fmt.allocPrint(gpa, "{s}/vent-bodies-{s}", .{ base, std.fmt.bytesToHex(id, .lower) });
    errdefer gpa.free(path);
    try std.posix.mkdir(path, 0o700);
    return path;
}

/// `vent mcp <folder>`: the folder's endpoints as MCP tools, one JSON-RPC
/// message a line on stdin, each reply a line on stdout, until stdin closes.
/// The client that started vent is the only caller, so there are no keys, and
/// the options of a network server are refused; the log goes to stderr (or
/// --log-file), never to stdout, which carries the protocol alone.
fn mcpCmd(gpa: std.mem.Allocator, rest: []const []const u8, err: *std.Io.Writer) !u8 {
    var opts = args_mod.Http{};
    (try args_mod.parseHttp(rest, &opts, err)) orelse return 2;
    const dir = opts.dir orelse {
        try err.writeAll("error: `vent mcp` takes the folder of SQL files to serve; see `vent help`\n");
        return 2;
    };
    const network = [_]struct { bool, []const u8 }{
        .{ opts.keys != null, "--keys" },
        .{ opts.tls_cert != null or opts.tls_key != null, "--tls-cert/--tls-key" },
        .{ opts.metrics_listen != null, "--metrics-listen" },
        .{ opts.otlp_endpoint != null, "--otlp-endpoint" },
        .{ opts.public, "--public" },
        .{ opts.sql_prelude != null, "--sql-prelude" },
        .{ opts.sql_rules != null, "--sql-rules" },
        .{ opts.store != null, "--store" },
        .{ opts.cache_shared != null, "--cache-shared" },
        .{ !std.mem.eql(u8, opts.listen, (args_mod.Http{}).listen), "--listen" },
    };
    for (network) |n| if (n[0]) {
        try err.print("error: {s} is an option of `vent http`; `vent mcp` answers only the client that started it, on stdin and stdout\n", .{n[1]});
        return 2;
    };
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const basalt = try findBasalt(arena.allocator(), opts.basalt, err) orelse return 2;
    if (opts.scan_cache) |b| {
        if (!try takesScanCache(gpa, basalt, b)) {
            try err.print("error: --scan-cache: `{s}` does not take it (basalt 0.17.2 and newer do); upgrade basalt or drop --scan-cache\n", .{basalt});
            return 2;
        }
    }
    var lg = log.Log{ .min = opts.log_level };
    if (try openLog(arena.allocator(), &lg, opts.log_file, opts.log_max_size, opts.log_keep, err)) |code| return code;
    defer lg.close();
    var cat = catalog.load(gpa, dir, basalt) catch |e| {
        try err.print("error: cannot read the folder `{s}`: {s}\n", .{ dir, @errorName(e) });
        return 1;
    };
    var cat_ours = true;
    defer if (cat_ours) cat.deinit();
    logProblems(gpa, &lg, cat.problems);
    if (cat.fatal()) {
        try err.writeAll("error: the folder has files basalt refuses (above); fix them, or move them under a `_` folder\n");
        return 1;
    }
    const cpus = std.Thread.getCpuCount() catch 4;
    const max_total = opts.kernels orelse @min(cpus, 4);
    var pools = pool.Pools.init(gpa, .{
        .max_total = max_total,
        .per_endpoint = @min(opts.per_query orelse max_total, max_total),
        .idle_ms = opts.kernel_idle_ms,
        .isolation = opts.isolation,
        .basalt = basalt,
        .threads = opts.kernel_threads,
        .scan_cache = if (opts.scan_cache) |b| @as(u64, b) else null,
    });
    defer pools.deinit();
    var resp_cache = cache.Cache.init(gpa, opts.cache_ttl_ms, opts.cache_size);
    defer resp_cache.deinit();
    var params_key: [32]u8 = undefined;
    std.crypto.random.bytes(&params_key);
    defer std.crypto.secureZero(u8, &params_key);
    var mets = metrics.Metrics.init(gpa);
    defer mets.deinit();
    mets.pools = &pools;
    cat_ours = false;
    var lv = try live.Live.init(gpa, &pools, &mets, cat);
    defer lv.deinit();
    var app = handler.App{
        .gpa = gpa,
        .live = &lv,
        .pools = &pools,
        .cache = if (opts.cache_ttl_ms > 0) &resp_cache else null,
        .cfg = .{ .max_rows = opts.max_rows, .timeout_ms = opts.timeout_ms, .queue_timeout_ms = opts.queue_timeout_ms, .max_response = opts.max_response },
        .log = &lg,
        .params_key = &params_key,
        .metrics = &mets,
        .mcp_tools = opts.mcp_tools,
        .mcp_name = opts.mcp_name,
    };
    {
        var l = lg.line(gpa, .info);
        _ = l.str("msg", "serving MCP on stdin and stdout").str("folder", lv.cur.cat.root).int("endpoints", lv.cur.cat.endpoints.len).int("kernels", max_total);
        l.done();
    }
    var in_buf: [64 << 10]u8 = undefined;
    var in = std.fs.File.stdin().readerStreaming(&in_buf);
    var out_buf: [64 << 10]u8 = undefined;
    var out = std.fs.File.stdout().writerStreaming(&out_buf);
    try serveMcp(gpa, &app, &in.interface, &out.interface, &lg);
    return 0;
}

/// Answers each line of `in` as one MCP message until `in` ends, each reply a
/// line of `out`, flushed at once; a line too long for the buffer is answered
/// with a parse error and skipped.
pub fn serveMcp(gpa: std.mem.Allocator, app: *handler.App, in: *std.Io.Reader, out: *std.Io.Writer, lg: *log.Log) !void {
    while (true) {
        const line = in.takeDelimiterInclusive('\n') catch |e| switch (e) {
            error.EndOfStream => {
                const tail = in.buffered();
                if (tail.len == 0) return;
                in.toss(tail.len);
                try answerMcp(gpa, app, tail, out, lg);
                return;
            },
            error.StreamTooLong => {
                _ = in.discardDelimiterInclusive('\n') catch return;
                try out.writeAll("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"the message is longer than vent reads\"}}\n");
                try out.flush();
                continue;
            },
            else => return e,
        };
        try answerMcp(gpa, app, line, out, lg);
    }
}

fn answerMcp(gpa: std.mem.Allocator, app: *handler.App, raw: []const u8, out: *std.Io.Writer, lg: *log.Log) !void {
    const line = std.mem.trim(u8, raw, " \t\r\n");
    if (line.len == 0) return;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const t0 = clock.ms();
    const id = trace.new();
    const g = app.live.hold();
    defer app.live.drop(g);
    var acc = handler.Access{ .gen = g };
    const reply = try app.mcpMessage(arena.allocator(), line, null, &id, &acc);
    if (reply) |r| {
        try out.writeAll(r);
        try out.writeByte('\n');
        try out.flush();
    }
    if (acc.endpoint.len > 0) {
        var l = lg.line(gpa, .info);
        _ = l.str("msg", "mcp tool call").str("trace_id", &id).str("endpoint", acc.endpoint).int("rows", acc.rows).flag("cached", acc.cached).int("ms", @intCast(@max(clock.ms() - t0, 0)));
        l.done();
    }
}

fn httpCmd(gpa: std.mem.Allocator, rest: []const []const u8, err: *std.Io.Writer) !u8 {
    var opts = args_mod.Http{};
    (try args_mod.parseHttp(rest, &opts, err)) orelse return 2;
    const dir = opts.dir orelse {
        try err.writeAll("error: `vent http` takes the folder of SQL files to serve; see `vent help`\n");
        return 2;
    };
    const addr = std.net.Address.parseIpAndPort(opts.listen) catch {
        try err.print("error: --listen takes an address and port, such as 127.0.0.1:8080 or [::1]:8080, not `{s}`\n", .{opts.listen});
        return 2;
    };
    const metrics_addr: ?std.net.Address = if (opts.metrics_listen) |m| std.net.Address.parseIpAndPort(m) catch {
        try err.print("error: --metrics-listen takes an address and port, such as 127.0.0.1:9464, not `{s}`\n", .{m});
        return 2;
    } else null;
    const admin_addr: ?std.net.Address = if (opts.admin_listen) |m| std.net.Address.parseIpAndPort(m) catch {
        try err.print("error: --admin-listen takes an address and port, such as 127.0.0.1:9465, not `{s}`\n", .{m});
        return 2;
    } else null;
    if (admin_addr != null and opts.keys == null) {
        try err.writeAll("error: --admin-listen manages the callers of --keys: give it too\n");
        return 2;
    }
    if (opts.admin_token_file != null and admin_addr == null) {
        try err.writeAll("error: --admin-token-file guards --admin-listen: give it too\n");
        return 2;
    }
    if (admin_addr) |aa| if (!loopback(aa) and opts.admin_token_file == null) {
        try err.print("error: --admin-listen {s}: whoever reaches the admin API may make keys, so off loopback it takes --admin-token-file\n", .{opts.admin_listen.?});
        return 2;
    };
    var admin_token: ?[32]u8 = null;
    if (opts.admin_token_file) |f| {
        var tbuf: [1024]u8 = undefined;
        const raw = std.fs.cwd().readFile(f, &tbuf) catch |e| {
            try err.print("error: cannot read --admin-token-file `{s}`: {s}\n", .{ f, @errorName(e) });
            return 2;
        };
        const tok = std.mem.trim(u8, raw, " \t\r\n");
        if (tok.len < 16) {
            try err.print("error: --admin-token-file `{s}` holds a token of {d} characters; give one of 16 or more\n", .{ f, tok.len });
            return 2;
        }
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(tok, &h, .{});
        std.crypto.secureZero(u8, &tbuf);
        admin_token = h;
    }
    if (opts.otlp_sample != null and opts.otlp_endpoint == null) {
        try err.writeAll("error: --otlp-sample samples the traces --otlp-endpoint sends; give it too\n");
        return 2;
    }
    if ((opts.tls_cert == null) != (opts.tls_key == null)) {
        try err.writeAll("error: HTTPS takes both --tls-cert and --tls-key\n");
        return 2;
    }
    if (opts.tls_cert == null and opts.tls_pq_only) {
        try err.writeAll("error: --tls-pq-only needs HTTPS: give --tls-cert and --tls-key\n");
        return 2;
    }
    if (opts.tls_cert == null and !loopback(addr)) {
        try err.print("error: --listen {s}: plain HTTP is served on loopback only (127.0.0.1, ::1); give --tls-cert and --tls-key to serve HTTPS on other addresses\n", .{opts.listen});
        return 2;
    }
    if (opts.tls_client_ca != null and opts.tls_cert == null) {
        try err.writeAll("error: --tls-client-ca needs HTTPS: give --tls-cert and --tls-key\n");
        return 2;
    }
    if (opts.tls_client_ca != null and opts.keys == null) {
        try err.writeAll("error: --tls-client-ca needs --keys, which lists the certificate names that may call and what each may call\n");
        return 2;
    }
    if (opts.public and opts.keys != null) {
        try err.writeAll("error: --public serves every endpoint to anyone, and --keys limits who calls: give one or the other\n");
        return 2;
    }
    if (!loopback(addr) and opts.keys == null and !opts.public) {
        try err.print("error: --listen {s}: every endpoint would be open to anyone who reaches it; give --keys (see `vent key`), or --public to mean it\n", .{opts.listen});
        return 2;
    }
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const basalt = try findBasalt(arena.allocator(), opts.basalt, err) orelse return 2;

    var idents: std.ArrayList(Held) = .empty;
    defer {
        for (idents.items) |held| {
            held.id.deinit();
            gpa.destroy(held.id);
        }
        idents.deinit(gpa);
    }
    var tls_cfg: tls.Config = undefined;
    if (opts.tls_cert) |cert| {
        var why = identity.Refusal{};
        const id = loadIdentity(gpa, cert, opts.tls_key.?, &why) catch |e| {
            if (e == error.Refused) try err.print("error: {s}\n", .{why.msg}) else try err.print("error: cannot load the TLS identity: {s}\n", .{@errorName(e)});
            return 2;
        };
        try idents.append(gpa, .{ .id = id });
        tls_cfg = .init(id, opts.tls_pq_only);
    }
    const https = idents.items.len > 0;

    var client_ca: std.crypto.Certificate.Bundle = .{};
    defer client_ca.deinit(gpa);
    if (opts.tls_client_ca) |path| {
        client_ca.addCertsFromFilePath(gpa, std.fs.cwd(), path) catch |e| {
            try err.print("error: cannot read the client CA file `{s}`: {s}\n", .{ path, @errorName(e) });
            return 2;
        };
        if (client_ca.map.count() == 0) {
            try err.print("error: the client CA file `{s}` holds no certificate\n", .{path});
            return 2;
        }
        if (peer.badAnchor(&client_ca)) |bad| {
            try err.print("error: the client CA file `{s}` holds `{s}`, which {s}\n", .{ path, bad.name, bad.why });
            return 2;
        }
        tls_cfg.client_ca = &client_ca;
    }
    var keys: ?*auth.Keys = null;
    if (opts.keys) |path| {
        var why = auth.Refusal{};
        keys = loadKeys(gpa, path, &why) catch |e| {
            if (e == error.Refused) try err.print("error: {s}\n", .{why.msg}) else try err.print("error: cannot load the keys file: {s}\n", .{@errorName(e)});
            return 2;
        };
    }
    defer if (keys) |k| {
        k.deinit();
        gpa.destroy(k);
    };

    if (opts.scan_cache) |b| {
        if (!try takesScanCache(gpa, basalt, b)) {
            try err.print("error: --scan-cache: `{s}` does not take it (basalt 0.17.2 and newer do); upgrade basalt or drop --scan-cache\n", .{basalt});
            return 2;
        }
    }
    const store: ?[]const u8 = if (opts.store) |given| blk: {
        std.fs.cwd().makePath(given) catch |e| {
            try err.print("error: cannot make the store's folder `{s}`: {s}\n", .{ given, @errorName(e) });
            return 1;
        };
        const at = try std.fs.cwd().realpathAlloc(arena.allocator(), given);
        if (!try takesStore(gpa, basalt, at)) {
            try err.print("error: --store: `{s}` does not take it (a basalt with materialized views does); upgrade basalt or drop --store\n", .{basalt});
            return 2;
        }
        break :blk at;
    } else null;
    var lg = log.Log{ .min = opts.log_level };
    if (try openLog(arena.allocator(), &lg, opts.log_file, opts.log_max_size, opts.log_keep, err)) |code| return code;
    defer lg.close();
    if (opts.watch_ms) |w| if (w < std.time.ms_per_s) {
        try err.writeAll("error: --watch takes 1s or more\n");
        return 2;
    };
    var cat = catalog.load(gpa, dir, basalt) catch |e| {
        try err.print("error: cannot read the folder `{s}`: {s}\n", .{ dir, @errorName(e) });
        return 1;
    };
    var cat_ours = true;
    defer if (cat_ours) cat.deinit();
    logProblems(gpa, &lg, cat.problems);
    if (cat.fatal()) {
        try err.writeAll("error: the folder has files basalt refuses (above); fix them, or move them under a `_` folder\n");
        return 1;
    }
    if (cat.endpoints.len == 0) {
        try err.print("error: no .sql file to serve under `{s}`\n", .{dir});
        return 1;
    }

    const otlp_ep: ?exporter.Endpoint = if (opts.otlp_endpoint) |u| try otlpEndpoint(arena.allocator(), u, err) orelse return 2 else null;
    const cpus = std.Thread.getCpuCount() catch 4;
    const max_total = opts.kernels orelse cpus;
    const fds = raiseFdLimit();
    const others = fd_reserve + fds_per_kernel * max_total + @as(usize, if (opts.metrics_listen != null) metrics_connections else 0);
    const room = if (fds > others) fds - others else 0;
    if (opts.max_connections) |m| if (m > room) {
        try err.print("error: --max-connections {d} needs about {d} open files and this process may hold {d}; lower it, or raise the limit (ulimit -n)\n", .{ m, m + others, fds });
        return 2;
    };
    const max_conns = opts.max_connections orelse @min(default_max_connections, room);
    if (opts.max_connections == null and max_conns < 16) {
        try err.print("error: this process may hold {d} open files, too few to serve with {d} kernels; raise the limit (ulimit -n)\n", .{ fds, max_total });
        return 2;
    }
    var pools = pool.Pools.init(gpa, .{
        .max_total = max_total,
        .per_endpoint = @min(opts.per_query orelse max_total, max_total),
        .idle_ms = opts.kernel_idle_ms,
        .isolation = opts.isolation,
        .basalt = basalt,
        .threads = opts.kernel_threads,
        .scan_cache = if (opts.scan_cache) |b| @as(u64, b) else null,
        .store = store,
    });
    defer pools.deinit();
    var resp_cache = cache.Cache.init(gpa, opts.cache_ttl_ms, opts.cache_size);
    defer resp_cache.deinit();
    var password_buf: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &password_buf);
    var shared_cache: ?shared.Shared = null;
    defer if (shared_cache) |*c| c.deinit();
    if (opts.cache_shared) |u| {
        shared_cache = try sharedCache(gpa, u, &opts, &password_buf, err) orelse return 2;
        shared_cache.?.log = &lg;
        try shared_cache.?.start();
        resp_cache.shared = &shared_cache.?;
    } else if (opts.cache_password_file != null) {
        try err.writeAll("error: --cache-password-file is the password of --cache-shared, which is not given\n");
        return 2;
    }
    var params_key: [32]u8 = undefined;
    std.crypto.random.bytes(&params_key);
    defer std.crypto.secureZero(u8, &params_key);
    var mets = metrics.Metrics.init(gpa);
    if (shared_cache) |*c| mets.shared = c;
    defer mets.deinit();
    mets.pools = &pools;
    const folder = try arena.allocator().dupe(u8, cat.root);
    var watched = if (opts.watch_ms != null) catalog.fingerprint(gpa, folder) catch 0 else 0;
    cat_ours = false;
    var lv = try live.Live.init(gpa, &pools, &mets, cat);
    defer lv.deinit();
    mets.max_kernels = max_total;
    mets.slots = opts.connections;
    var instance: [16]u8 = undefined;
    std.crypto.random.bytes(&instance);
    const instance_hex = std.fmt.bytesToHex(instance, .lower);
    const uts = std.posix.uname();
    const host_name = std.mem.sliceTo(&uts.nodename, 0);
    var otlp_report = OtlpReport{ .gpa = gpa, .lg = &lg };
    var tracer: ?exporter.Exporter = null;
    if (otlp_ep) |ep| {
        tracer = try exporter.Exporter.init(gpa, ep, &.{
            .{ "service.name", .{ .str = "vent" } },
            .{ "service.version", .{ .str = build_options.version } },
            .{ "service.instance.id", .{ .str = &instance_hex } },
            .{ "host.name", .{ .str = host_name } },
            .{ "process.pid", .{ .int = std.os.linux.getpid() } },
        }, "vent", build_options.version);
        tracer.?.report = .{ .ctx = &otlp_report, .f = OtlpReport.say };
    }
    defer if (tracer) |*t| t.deinit();
    if (tracer) |*t| mets.exporter = t;

    const body_dir = bodyFolder(gpa, opts.body_dir) catch |e| {
        try err.print("error: cannot make a folder for request bodies under {s}: {s}\n", .{ opts.body_dir orelse std.posix.getenv("TMPDIR") orelse "/tmp", @errorName(e) });
        return 1;
    };
    defer {
        std.fs.deleteTreeAbsolute(body_dir) catch {};
        gpa.free(body_dir);
    }

    const weights = if (opts.credit_weights) |cw| ledger.Weights.parse(cw) orelse {
        try err.print("error: --credit-weights `{s}`: give cpu_s=, read_gib= and out_gib= with numbers from 0, such as cpu_s=1,read_gib=1,out_gib=1\n", .{cw});
        return 2;
    } else ledger.Weights{};
    var inst_buf: [64]u8 = undefined;
    const inst = opts.instance orelse instanceOf(opts.listen, &inst_buf);
    if (!ledger.validInstance(inst)) {
        try err.print("error: --instance `{s}` takes letters, digits, `.`, `_` and `-`\n", .{inst});
        return 2;
    }
    if (opts.usage_dir != null and keys == null) {
        try err.writeAll("error: --usage-dir keeps what callers used, and callers come from --keys: give it too\n");
        return 2;
    }
    if (opts.usage_dir) |d| std.fs.cwd().makePath(d) catch |e| {
        try err.print("error: cannot make the usage folder `{s}`: {s}\n", .{ d, @errorName(e) });
        return 1;
    };
    var book = ledger.Ledger.init(gpa, opts.usage_dir, inst, weights) catch |e| {
        try err.print("error: cannot read the usage folder `{s}`: {s}\n", .{ opts.usage_dir orelse "", @errorName(e) });
        return 1;
    };
    defer book.deinit();
    defer book.flush(ledger.dayOf(std.time.timestamp()));
    if (keys) |k| {
        book.setBudgets(k);
        mets.ledger = &book;
    }
    var keys_stamp = if (opts.keys) |path| stampOf(path) else null;

    if (opts.sql_rules != null and opts.sql_prelude == null) {
        try err.writeAll("error: --sql-rules rules the tables of --sql-prelude: give it too\n");
        return 2;
    }
    if (opts.store != null and opts.sql_prelude == null) {
        try err.writeAll("error: --store keeps copies of the materialized views of --sql-prelude: give it too\n");
        return 2;
    }
    var sql_served: ?sql.Served = null;
    if (opts.sql_prelude) |path| {
        var why = sql.Refusal{};
        sql_served = sql.Served.open(gpa, &pools, path, opts.sql_rules, body_dir, opts.timeout_ms, &lg, &why) catch |e| {
            if (e == error.Refused) try err.print("error: {s}\n", .{why.msg}) else try err.print("error: cannot open the SQL prelude: {s}\n", .{@errorName(e)});
            return 1;
        };
    }
    defer if (sql_served) |*s| s.deinit();
    var keeper: ?copies.Keeper = null;
    defer if (keeper) |*k| k.deinit();
    if (store) |st| {
        keeper = try copies.Keeper.init(gpa, sql_served.?.base.tables, .{ .basalt = basalt, .prelude = opts.sql_prelude.?, .store = st, .keep_free = opts.store_keep_free, .log = &lg });
        if (keeper) |*k| {
            mets.copies = k;
            try k.start();
        } else {
            try err.print("error: --store: `{s}` declares no materialized view to keep: write CREATE MATERIALIZED VIEW <name> REFRESH EVERY <n> MINUTE AS SELECT * FROM '<path>'\n", .{opts.sql_prelude.?});
            return 2;
        }
    }

    var app = handler.App{
        .gpa = gpa,
        .live = &lv,
        .pools = &pools,
        .cache = if (opts.cache_ttl_ms > 0) &resp_cache else null,
        .cfg = .{ .max_rows = opts.max_rows, .timeout_ms = opts.timeout_ms, .queue_timeout_ms = opts.queue_timeout_ms, .max_response = opts.max_response, .body_dir = body_dir },
        .log = &lg,
        .auth = keys != null,
        .keys = keys,
        .params_key = &params_key,
        .metrics = &mets,
        .tracer = if (tracer) |*t| t else null,
        .sample = opts.otlp_sample orelse 1,
        .trusted = opts.trusted_proxy.slice(),
        .ledger = if (keys != null) &book else null,
        .sql = if (sql_served) |*s| s else null,
        .sql_open = keys == null and !opts.public,
        .mcp_tools = opts.mcp_tools,
        .mcp_name = opts.mcp_name,
        .sql_stats = if (sql_served != null) try mets.counters("sql") else null,
    };
    const listener = server.Listener.open(addr) catch |e| {
        try err.print("error: cannot listen on {s}: {s}\n", .{ opts.listen, @errorName(e) });
        return 1;
    };
    defer listener.close();
    var srv = server.Server(handler.App){
        .gpa = gpa,
        .listener = listener,
        .cfg = .{
            .workers = opts.connections,
            .max_body = opts.max_body,
            .tls = if (https) &tls_cfg else null,
            .max_connections = max_conns,
            .per_ip = @intCast(@min(opts.per_ip, std.math.maxInt(u32))),
            .accept_rate = @intCast(@min(opts.per_ip_rate, max_per_ip_rate)),
            .per_ip_workers = if (opts.per_ip_workers) |w| @intCast(@min(w, std.math.maxInt(u32))) else 0,
            .max_pending = opts.max_pending,
        },
        .handler = &app,
    };
    mets.conns = &srv.stats;
    var mets_http = metrics.Http{ .gpa = gpa, .metrics = &mets };
    var mets_srv: ?server.Server(metrics.Http) = null;
    if (metrics_addr) |ma| {
        const ml = server.Listener.open(ma) catch |e| {
            try err.print("error: cannot listen on {s} for metrics: {s}\n", .{ opts.metrics_listen.?, @errorName(e) });
            return 1;
        };
        mets_srv = .{ .gpa = gpa, .listener = ml, .cfg = .{ .workers = 2, .max_connections = metrics_connections }, .handler = &mets_http };
    }
    defer if (mets_srv) |*ms| ms.listener.close();
    var admin_http = admin.Admin{ .gpa = gpa, .keys_path = opts.keys orelse "", .ledger = &book, .token = admin_token, .reload = &keys_changed };
    var admin_srv: ?server.Server(admin.Admin) = null;
    if (admin_addr) |aa| {
        const al = server.Listener.open(aa) catch |e| {
            try err.print("error: cannot listen on {s} for the admin API: {s}\n", .{ opts.admin_listen.?, @errorName(e) });
            return 1;
        };
        admin_srv = .{ .gpa = gpa, .listener = al, .cfg = .{ .workers = 2, .max_connections = metrics_connections, .max_body = 64 << 10 }, .handler = &admin_http };
    }
    defer if (admin_srv) |*s| s.listener.close();

    const act = std.posix.Sigaction{ .handler = .{ .handler = onStop }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(std.posix.SIG.INT, &act, null);
    std.posix.sigaction(std.posix.SIG.TERM, &act, null);
    const hup = std.posix.Sigaction{ .handler = .{ .handler = onReload }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(std.posix.SIG.HUP, &hup, null);

    if (tracer) |*t| try t.start();
    errdefer if (tracer) |*t| t.stop();
    if (mets_srv) |*ms| try ms.start();
    errdefer if (mets_srv) |*ms| {
        ms.stop();
        ms.wait();
    };
    if (admin_srv) |*s| try s.start();
    errdefer if (admin_srv) |*s| {
        s.stop();
        s.wait();
    };
    try srv.start();
    errdefer {
        srv.stop();
        srv.wait();
    }
    var started = lg.line(gpa, .info);
    var abuf: [64]u8 = undefined;
    _ = started.str("msg", "listening").str("address", std.fmt.bufPrint(&abuf, "{f}", .{listener.address}) catch opts.listen)
        .str("folder", folder).int("endpoints", lv.cur.cat.endpoints.len).str("basalt", basalt)
        .int("max_kernels", max_total).str("isolation", @tagName(opts.isolation)).int("cache_ttl_ms", opts.cache_ttl_ms)
        .str("scheme", if (https) "https" else "http")
        .str("auth", if (keys != null) "keys" else if (opts.public) "public" else "none on loopback");
    if (keys) |k| _ = started.int("callers", k.callers.len).flag("client_certificates", opts.tls_client_ca != null);
    _ = started.int("max_connections", max_conns).int("per_ip", opts.per_ip).int("per_ip_rate", opts.per_ip_rate);
    if (opts.trusted_proxy.n > 0) _ = started.int("trusted_proxies", opts.trusted_proxy.n);
    if (opts.max_connections == null and max_conns < default_max_connections) _ = started.str("note", "max_connections lowered to fit the open-file limit");
    if (opts.metrics_listen) |m| _ = started.str("metrics", m);
    if (opts.admin_listen) |m| _ = started.str("admin", m).flag("admin_token", admin_token != null);
    if (sql_served) |s| _ = started.str("sql_prelude", opts.sql_prelude.?).int("sql_tables", s.base.tables.len);
    if (opts.sql_rules) |r| _ = started.str("sql_rules", r);
    if (opts.usage_dir) |d| _ = started.str("usage_dir", d).str("instance", inst);
    if (opts.otlp_endpoint) |u| _ = started.str("otlp_endpoint", u).str("service_instance_id", &instance_hex);
    if (shared_cache) |c| _ = started.str("cache_shared", c.target.host).str("cache_prefix", c.prefix);
    if (opts.log_file) |f| _ = started.str("log_file", f);
    if (opts.watch_ms) |w| _ = started.int("watch_ms", w);
    if (https) _ = started.flag("tls_pq_only", opts.tls_pq_only).str("tls_signature", @tagName(idents.items[0].id.scheme)).int("tls_cert_not_after", idents.items[0].id.not_after);
    started.done();

    var last_reap = clock.ms();
    var last_watch = last_reap;
    while (!stop_requested.load(.acquire)) {
        std.Thread.sleep(100 * std.time.ns_per_ms);
        const now = clock.ms();
        if (reload_requested.swap(false, .acq_rel)) {
            lg.reopen();
            if (https) mets.reload(.tls, reload(gpa, &opts, &tls_cfg, &idents, &lg));
            if (opts.keys != null) {
                keys_stamp = stampOf(opts.keys.?);
                if (reloadKeys(gpa, opts.keys.?, &app, &lg)) |k| {
                    keys = k;
                    book.setBudgets(k);
                    mets.reload(.keys, true);
                } else mets.reload(.keys, false);
            }
            if (opts.watch_ms != null) watched = catalog.fingerprint(gpa, folder) catch watched;
            mets.reload(.folder, reloadFolder(gpa, folder, basalt, &lv, &lg, "SIGHUP"));
        } else if (opts.watch_ms) |w| if (now - last_watch >= w) {
            last_watch = now;
            const seen = catalog.fingerprint(gpa, folder) catch watched;
            if (seen != watched) {
                watched = seen;
                mets.reload(.folder, reloadFolder(gpa, folder, basalt, &lv, &lg, "--watch"));
            }
        };
        lv.collect();
        if (https) retire(gpa, &idents, &tls_cfg);
        if (now - last_reap >= 1000) {
            pools.reap(now);
            last_reap = now;
            if (opts.keys) |path| {
                const seen = stampOf(path);
                if (keys_changed.swap(false, .acq_rel) or !std.meta.eql(seen, keys_stamp)) {
                    keys_stamp = seen;
                    if (reloadKeys(gpa, path, &app, &lg)) |k| {
                        keys = k;
                        book.setBudgets(k);
                        mets.reload(.keys, true);
                    } else mets.reload(.keys, false);
                }
            }
        }
        if (keys != null) book.tick(now);
    }
    var stopping = lg.line(gpa, .info);
    _ = stopping.str("msg", "stopping: finishing the requests in flight");
    stopping.done();
    srv.stop();
    srv.wait();
    if (mets_srv) |*ms| {
        ms.stop();
        ms.wait();
    }
    if (admin_srv) |*s| {
        s.stop();
        s.wait();
    }
    if (tracer) |*t| t.stop();
    return 0;
}

/// Opens `--log-file` into `lg` after checking the rotation flags go with it;
/// the exit code when it cannot.
pub fn openLog(a: std.mem.Allocator, lg: *log.Log, file: ?[]const u8, max_size: ?usize, keep: ?usize, err: *std.Io.Writer) !?u8 {
    if (file == null and (max_size != null or keep != null)) {
        try err.writeAll("error: --log-max-size and --log-keep rotate the --log-file; give it too\n");
        return 2;
    }
    if ((keep orelse 0) > 1000) {
        try err.writeAll("error: --log-keep takes at most 1000 rotated files\n");
        return 2;
    }
    const given = file orelse return null;
    const path = std.fs.cwd().realpathAlloc(a, given) catch |e| switch (e) {
        error.FileNotFound => given,
        else => {
            try err.print("error: cannot resolve the log file `{s}`: {s}\n", .{ given, @errorName(e) });
            return 1;
        },
    };
    lg.openFile(path, max_size orelse args_mod.default_log_max_size, @intCast(keep orelse args_mod.default_log_keep)) catch |e| {
        try err.print("error: cannot open the log file `{s}`: {s}\n", .{ given, @errorName(e) });
        return 1;
    };
    return null;
}

/// The shared cache `u` names, its password read into `buf`; null once `err` says why
/// it cannot be.
fn sharedCache(gpa: std.mem.Allocator, u: []const u8, opts: *const args_mod.Http, buf: *[1024]u8, err: *std.Io.Writer) !?shared.Shared {
    const target = shared.parse(u) catch |e| {
        switch (e) {
            error.BadScheme => try err.print("error: --cache-shared takes a redis:// or valkey:// URL, not `{s}`: vent speaks to the cache in plain TCP, so keep it on this machine or a private network\n", .{u}),
            error.HasPassword => try err.writeAll("error: --cache-shared takes no password, which every user of the machine could read: write it in a file and give --cache-password-file\n"),
            error.BadUrl => try err.print("error: --cache-shared takes redis://[user@]host[:port][/db], such as redis://10.0.0.5:6379, not `{s}`\n", .{u}),
        }
        return null;
    };
    if (opts.cache_ttl_ms == 0) {
        try err.writeAll("error: --cache-shared keeps answers for --cache-ttl, which is not given\n");
        return null;
    }
    if (!validPrefix(opts.cache_prefix)) {
        try err.print("error: --cache-prefix `{s}` takes 1 to 40 letters, digits, `.`, `_` and `-`\n", .{opts.cache_prefix});
        return null;
    }
    var password: []const u8 = "";
    if (opts.cache_password_file) |f| {
        const raw = std.fs.cwd().readFile(f, buf) catch |e| {
            try err.print("error: cannot read --cache-password-file `{s}`: {s}\n", .{ f, @errorName(e) });
            return null;
        };
        password = std.mem.trim(u8, raw, " \t\r\n");
        if (password.len == 0 or password.len > 400) {
            try err.print("error: --cache-password-file `{s}` holds a password of {d} characters; it takes 1 to 400\n", .{ f, password.len });
            return null;
        }
    }
    if (target.user.len > 0 and password.len == 0) {
        try err.writeAll("error: --cache-shared names a user, whose password goes in --cache-password-file\n");
        return null;
    }
    return .{ .gpa = gpa, .target = target, .password = password, .prefix = opts.cache_prefix, .ttl_ms = opts.cache_ttl_ms };
}

fn validPrefix(p: []const u8) bool {
    if (p.len == 0 or p.len > 40) return false;
    for (p) |c| if (!std.ascii.isAlphanumeric(c) and std.mem.indexOfScalar(u8, "._-", c) == null) return false;
    return true;
}

/// `--otlp-endpoint`'s collector; null once `err` says why it is refused.
pub fn otlpEndpoint(a: std.mem.Allocator, u: []const u8, err: *std.Io.Writer) !?exporter.Endpoint {
    return exporter.parseEndpoint(a, u) catch |e| {
        switch (e) {
            error.NotHttp => try err.print("error: --otlp-endpoint takes an http:// URL, not `{s}`: vent sends traces in plain HTTP, to a collector agent beside it that forwards them over its own TLS\n", .{u}),
            error.BadUrl => try err.print("error: --otlp-endpoint takes http://host[:port][/path], such as http://127.0.0.1:4318, not `{s}`\n", .{u}),
            error.OutOfMemory => return e,
        }
        return null;
    };
}

/// Logs what basalt said of a folder's files.
pub const logProblems = catalog.logProblems;

/// Loads the folder again and serves it when basalt accepts every file in it;
/// otherwise the log says why and the folder served stays. `why` names what
/// asked for the reload.
pub fn reloadFolder(gpa: std.mem.Allocator, dir: []const u8, basalt: []const u8, lv: *live.Live, lg: *log.Log, why: []const u8) bool {
    var cat = catalog.load(gpa, dir, basalt) catch |e| {
        var l = lg.line(gpa, .@"error");
        _ = l.str("msg", "folder reload failed; still serving the folder loaded before").str("trigger", why).str("error", @errorName(e));
        l.done();
        return false;
    };
    logProblems(gpa, lg, cat.problems);
    const refusal: ?[]const u8 = if (cat.fatal()) "basalt refuses files in it (above)" else if (cat.endpoints.len == 0) "it holds no .sql file to serve" else null;
    if (refusal) |r| {
        cat.deinit();
        var l = lg.line(gpa, .@"error");
        _ = l.str("msg", "folder reload refused; still serving the folder loaded before").str("trigger", why).str("reason", r);
        l.done();
        return false;
    }
    const c = lv.swap(cat) catch |e| {
        var l = lg.line(gpa, .@"error");
        _ = l.str("msg", "folder reload failed; still serving the folder loaded before").str("trigger", why).str("error", @errorName(e));
        l.done();
        return false;
    };
    var l = lg.line(gpa, .info);
    _ = l.str("msg", "folder reloaded").str("trigger", why).int("endpoints", c.endpoints).int("added", c.added).int("changed", c.changed).int("removed", c.removed);
    l.done();
    return true;
}

/// Files vent holds besides connections and kernels (listeners, logs, epoll),
/// the pipes it holds of each kernel, and the connections it holds by default
/// when the file limit allows.
const fd_reserve = 64;
const fds_per_kernel = 4;
const default_max_connections = 4096;
/// The connections the /metrics listener holds: a scraper or two.
const metrics_connections = 64;
/// New connections a second past which --per-ip-rate is no limit.
const max_per_ip_rate = 1_000_000;

/// Raises the open-file limit to its hard limit; the limit now in force.
fn raiseFdLimit() usize {
    var lim = std.posix.getrlimit(.NOFILE) catch return 1024;
    if (lim.cur < lim.max) {
        lim.cur = lim.max;
        std.posix.setrlimit(.NOFILE, lim) catch {};
        lim = std.posix.getrlimit(.NOFILE) catch return 1024;
    }
    return @intCast(@min(lim.cur, std.math.maxInt(u32)));
}

/// Logs when sending traces starts failing and when it works again.
pub const OtlpReport = struct {
    gpa: std.mem.Allocator,
    lg: *log.Log,

    pub fn say(ctx: *anyopaque, ok: bool, why: []const u8) void {
        const self: *OtlpReport = @ptrCast(@alignCast(ctx));
        var l = self.lg.line(self.gpa, if (ok) .info else .warn);
        _ = l.str("msg", if (ok) "otlp export works again" else "otlp export failing; spans are dropped until it works");
        if (!ok) _ = l.str("error", why);
        l.done();
    }
};

/// An identity vent loaded, and whether a reload replaced it.
const Held = struct { id: *identity.Identity, replaced: bool = false };

/// Zeroes and frees each replaced identity no handshake holds any more.
fn retire(gpa: std.mem.Allocator, idents: *std.ArrayList(Held), cfg: *tls.Config) void {
    var i: usize = 0;
    while (i < idents.items.len) {
        const held = idents.items[i];
        if (held.replaced and cfg.idle(held.id)) {
            held.id.deinit();
            gpa.destroy(held.id);
            _ = idents.orderedRemove(i);
            continue;
        }
        i += 1;
    }
}

/// What tells a changed keys file apart: its inode, size and modification
/// time, through a symlink; null when it cannot be read.
fn stampOf(path: []const u8) ?[3]i128 {
    const st = std.fs.cwd().statFile(path) catch return null;
    return .{ @intCast(st.inode), @intCast(st.size), st.mtime };
}

/// The instance name a --listen address gives: its characters an instance name
/// may hold, the rest as `_`.
fn instanceOf(listen: []const u8, buf: *[64]u8) []const u8 {
    const n = @min(listen.len, buf.len);
    for (listen[0..n], buf[0..n]) |c, *o| o.* = if (std.ascii.isAlphanumeric(c) or c == '.' or c == '-') c else '_';
    return buf[0..n];
}

fn loadKeys(gpa: std.mem.Allocator, path: []const u8, why: *auth.Refusal) !*auth.Keys {
    const k = try gpa.create(auth.Keys);
    errdefer gpa.destroy(k);
    k.* = try auth.load(gpa, path, why);
    return k;
}

/// Loads the keys file again and serves it from the next request; returns the
/// keys now in use, which the caller owns, or null when the file no longer loads
/// and the ones in use stay.
fn reloadKeys(gpa: std.mem.Allocator, path: []const u8, app: *handler.App, lg: *log.Log) ?*auth.Keys {
    var why = auth.Refusal{};
    const k = loadKeys(gpa, path, &why) catch |e| {
        var l = lg.line(gpa, .@"error");
        _ = l.str("msg", "keys file not reloaded; the one in use stays").str("error", if (e == error.Refused) why.msg else @errorName(e));
        l.done();
        return null;
    };
    const old = app.swapKeys(k);
    old.deinit();
    gpa.destroy(old);
    var l = lg.line(gpa, .info);
    _ = l.str("msg", "keys file reloaded").int("callers", k.callers.len);
    l.done();
    return k;
}

fn loadIdentity(gpa: std.mem.Allocator, cert: []const u8, key: []const u8, why: *identity.Refusal) !*identity.Identity {
    const id = try gpa.create(identity.Identity);
    errdefer gpa.destroy(id);
    id.* = try identity.load(gpa, cert, key, why);
    return id;
}

/// Loads the certificate and key again and serves them from the next handshake;
/// the identity they replace stays alive for the handshakes still using it, until
/// `retire` frees it once none does.
fn reload(gpa: std.mem.Allocator, opts: *const args_mod.Http, cfg: *tls.Config, idents: *std.ArrayList(Held), lg: *log.Log) bool {
    var why = identity.Refusal{};
    const id = loadIdentity(gpa, opts.tls_cert.?, opts.tls_key.?, &why) catch |e| {
        var l = lg.line(gpa, .@"error");
        _ = l.str("msg", "tls identity not reloaded; the one in use stays").str("error", if (e == error.Refused) why.msg else @errorName(e));
        l.done();
        return false;
    };
    idents.append(gpa, .{ .id = id }) catch {
        id.deinit();
        gpa.destroy(id);
        return false;
    };
    const old = cfg.swap(id);
    for (idents.items) |*held| {
        if (held.id == old) held.replaced = true;
    }
    var l = lg.line(gpa, .info);
    _ = l.str("msg", "tls identity reloaded").str("tls_signature", @tagName(id.scheme)).int("tls_cert_not_after", id.not_after);
    l.done();
    return true;
}

fn check(gpa: std.mem.Allocator, rest: []const []const u8, out: *std.Io.Writer, err: *std.Io.Writer) !u8 {
    if (rest.len > 0 and std.mem.eql(u8, rest[0], "cdc")) return cdc_cmd.check(gpa, rest[1..], out, err);
    if (rest.len == 0 or !std.mem.eql(u8, rest[0], "http")) {
        try err.writeAll("error: `vent check` takes what to check: `vent check http <folder>` or `vent check cdc <folder>`; see `vent help`\n");
        return 2;
    }
    var opts = args_mod.Http{};
    (try args_mod.parseHttp(rest[1..], &opts, err)) orelse return 2;
    const dir = opts.dir orelse {
        try err.writeAll("error: `vent check http` takes the folder of SQL files to check; see `vent help`\n");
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

/// Whether `basalt kernel --store` starts and answers.
fn takesStore(gpa: std.mem.Allocator, basalt: []const u8, store: []const u8) !bool {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const k = kernel.Kernel.spawn(gpa, .{ .basalt = basalt, .cwd = ".", .store = store }) catch return false;
    defer k.close(2000);
    return (try k.ask(arena.allocator(), "check", "SELECT 1 AS one;", null, 10_000)) != null;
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

pub fn loopback(addr: std.net.Address) bool {
    return switch (addr.any.family) {
        std.posix.AF.INET => @as(*const [4]u8, @ptrCast(&addr.in.sa.addr))[0] == 127,
        std.posix.AF.INET6 => std.mem.eql(u8, &addr.in6.sa.addr, &(([_]u8{0} ** 15) ++ [_]u8{1})),
        else => false,
    };
}

/// The basalt binary: `--basalt`'s path when given, else `basalt` on the PATH.
pub fn findBasalt(a: std.mem.Allocator, given: ?[]const u8, err: *std.Io.Writer) !?[]const u8 {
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
