//! End to end: vent serving tests/e2e/queries over real `basalt kernel`
//! processes (the binary `VENT_BASALT` names, else `basalt` on the PATH), asked
//! by a plain HTTP client over loopback, or over HTTPS by Zig std's TLS client.
//! Each test starts its own server on a free port, with its log sent to /dev/null.

const std = @import("std");
const vent = @import("vent");

const posix = std.posix;
const queries = "tests/e2e/queries";

const Opts = struct {
    timeout_ms: u64 = 10_000,
    cache_ttl_ms: u64 = 0,
    per_endpoint: usize = 4,
    max_total: usize = 4,
    isolation: vent.pool.Isolation = .query,
    max_rows: u64 = 100_000,
    tls: bool = false,
    head_timeout_ms: u32 = 10_000,
    scan_cache: ?u64 = null,
    /// Where the log goes; /dev/null when null.
    log_fd: ?posix.fd_t = null,
    /// Callers and grants; null serves without auth.
    keys: ?*vent.auth.Keys = null,
    /// Where spans go; null traces nothing.
    tracer: ?*vent.otel_exporter.Exporter = null,
    workers: usize = 8,
    per_ip: u32 = 32,
    accept_rate: u32 = 20,
    exempt_loopback: bool = true,
    max_pending: usize = 64 << 20,
    /// Proxies whose X-Forwarded-For names the client.
    trusted: []const vent.ip.Cidr = &.{},
    /// The folder served; tests/e2e/queries when null.
    root: ?[]const u8 = null,
    /// Where request bodies of rows are written; none when empty.
    body_dir: []const u8 = "",
    /// What callers used and may still use; none counts nothing.
    ledger: ?*vent.ledger.Ledger = null,
    /// A prelude to serve /v1/sql with; none serves no SQL.
    sql_prelude: ?[]const u8 = null,
    /// The rules on its tables; they need `body_dir`.
    sql_rules: ?[]const u8 = null,
    mcp_tools: vent.agent.Tools = .few,
};

const Harness = struct {
    gpa: std.mem.Allocator,
    basalt: []const u8,
    live: vent.live.Live,
    pools: vent.pool.Pools,
    cache: vent.cache.Cache,
    log: vent.log.Log,
    metrics: vent.metrics.Metrics,
    app: vent.handler.App,
    srv: vent.server.Server(vent.handler.App),
    port: u16,
    ident: ?vent.tls_identity.Identity = null,
    tls_cfg: vent.tls_server.Config = undefined,
    sql: ?vent.sql.Served = null,

    fn start(gpa: std.mem.Allocator, opts: Opts) !*Harness {
        const h = try gpa.create(Harness);
        errdefer gpa.destroy(h);
        h.gpa = gpa;
        h.basalt = try findBasalt(gpa);
        var cat = try vent.catalog.load(gpa, opts.root orelse queries, h.basalt);
        if (cat.fatal()) {
            for (cat.problems) |p| std.debug.print("fixture problem: {s}: {s}\n", .{ p.file, p.msg });
            cat.deinit();
            return error.FixtureRefused;
        }
        h.pools = vent.pool.Pools.init(gpa, .{
            .max_total = opts.max_total,
            .per_endpoint = opts.per_endpoint,
            .idle_ms = 60_000,
            .isolation = opts.isolation,
            .basalt = h.basalt,
            .scan_cache = opts.scan_cache,
        });
        h.cache = vent.cache.Cache.init(gpa, opts.cache_ttl_ms, 8 << 20);
        h.metrics = vent.metrics.Metrics.init(gpa);
        h.metrics.pools = &h.pools;
        h.live = try vent.live.Live.init(gpa, &h.pools, &h.metrics, cat);
        h.metrics.max_kernels = opts.max_total;
        h.metrics.exporter = opts.tracer;
        h.log = .{ .fd = if (opts.log_fd) |fd| try posix.dup(fd) else try posix.open("/dev/null", .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0) };
        h.app = .{
            .gpa = gpa,
            .live = &h.live,
            .pools = &h.pools,
            .cache = if (opts.cache_ttl_ms > 0) &h.cache else null,
            .cfg = .{ .timeout_ms = opts.timeout_ms, .cancel_grace_ms = 3000, .max_rows = opts.max_rows, .body_dir = opts.body_dir },
            .log = &h.log,
            .auth = opts.keys != null,
            .keys = opts.keys,
            .params_key = &test_params_key,
            .metrics = &h.metrics,
            .tracer = opts.tracer,
            .trusted = opts.trusted,
            .ledger = opts.ledger,
            .sql_open = opts.keys == null,
            .mcp_tools = opts.mcp_tools,
        };
        h.metrics.ledger = opts.ledger;
        h.sql = null;
        if (opts.sql_prelude) |pre| {
            var why = vent.sql.Refusal{};
            h.sql = vent.sql.Served.open(gpa, &h.pools, pre, opts.sql_rules, opts.body_dir, 20_000, &h.log, &why) catch |e| {
                std.debug.print("sql prelude refused: {s}\n", .{why.msg});
                return e;
            };
            h.app.sql = &h.sql.?;
            h.app.sql_stats = try h.metrics.counters("sql");
        }
        h.ident = null;
        if (opts.tls) {
            var why = vent.tls_identity.Refusal{};
            h.ident = try vent.tls_identity.load(gpa, "tests/tls/p256.crt", "tests/tls/p256.key", &why);
            h.tls_cfg = .init(&h.ident.?, false);
        }
        const listener = try vent.server.Listener.open(try std.net.Address.parseIp("127.0.0.1", 0));
        h.port = listener.address.getPort();
        h.srv = .{ .gpa = gpa, .listener = listener, .cfg = .{
            .workers = opts.workers,
            .idle_timeout_ms = 2000,
            .head_timeout_ms = opts.head_timeout_ms,
            .tls = if (opts.tls) &h.tls_cfg else null,
            .max_connections = 256,
            .per_ip = opts.per_ip,
            .accept_rate = opts.accept_rate,
            .exempt_loopback = opts.exempt_loopback,
            .max_pending = opts.max_pending,
        }, .handler = &h.app };
        h.metrics.conns = &h.srv.stats;
        h.metrics.slots = opts.workers;
        try h.srv.start();
        return h;
    }

    fn stop(h: *Harness) void {
        h.srv.stop();
        h.srv.wait();
        h.srv.listener.close();
        h.live.deinit();
        if (h.sql) |*s| s.deinit();
        h.pools.deinit();
        h.cache.deinit();
        h.metrics.deinit();
        if (h.ident) |*id| id.deinit();
        posix.close(h.log.fd);
        h.gpa.free(h.basalt);
        h.gpa.destroy(h);
    }

    /// What the pool serving endpoint `name` holds now.
    fn snap(h: *Harness, name: []const u8) vent.pool.Pools.Snapshot {
        const g = h.live.cur;
        return h.pools.snapshot(g.pools[g.cat.find(name).?]);
    }

    /// Loads the served folder again and swaps it in, as SIGHUP does.
    fn reload(h: *Harness) !vent.live.Change {
        const cat = try vent.catalog.load(h.gpa, h.live.cur.cat.root, h.basalt);
        return h.live.swap(cat);
    }

    fn get(h: *Harness, a: std.mem.Allocator, target: []const u8) !Reply {
        return h.raw(a, try std.fmt.allocPrint(a, "GET {s} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{target}));
    }

    fn post(h: *Harness, a: std.mem.Allocator, target: []const u8, body: []const u8) !Reply {
        return h.raw(a, try std.fmt.allocPrint(a, "POST {s} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ target, body.len, body }));
    }

    /// A request of any method, with extra header lines (each ending in CRLF).
    fn call(h: *Harness, a: std.mem.Allocator, method: []const u8, target: []const u8, headers: []const u8, body: []const u8) !Reply {
        return h.raw(a, try std.fmt.allocPrint(a, "{s} {s} HTTP/1.1\r\nHost: t\r\n{s}Content-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ method, target, headers, body.len, body }));
    }

    /// Sends `bytes` and reads until the server closes.
    fn raw(h: *Harness, a: std.mem.Allocator, bytes: []const u8) !Reply {
        const all = try h.exchange(a, bytes);
        return Reply.parse(all);
    }

    fn exchange(h: *Harness, a: std.mem.Allocator, bytes: []const u8) ![]u8 {
        const s = try std.net.tcpConnectToAddress(try std.net.Address.parseIp("127.0.0.1", h.port));
        defer s.close();
        const tv = posix.timeval{ .sec = 30, .usec = 0 };
        try posix.setsockopt(s.handle, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv));
        try s.writeAll(bytes);
        var out: std.ArrayList(u8) = .empty;
        var buf: [16 << 10]u8 = undefined;
        while (true) {
            const n = try posix.read(s.handle, &buf);
            if (n == 0) break;
            try out.appendSlice(a, buf[0..n]);
        }
        return out.items;
    }
};

const Reply = struct {
    status: u16,
    head: []const u8,
    body: []const u8,

    fn parse(all: []const u8) !Reply {
        const end = std.mem.indexOf(u8, all, "\r\n\r\n") orelse return error.NoHead;
        if (all.len < 12) return error.NoHead;
        return .{ .status = try std.fmt.parseInt(u16, all[9..12], 10), .head = all[0..end], .body = all[end + 4 ..] };
    }

    fn rows(self: Reply) ![]const u8 {
        const start = std.mem.indexOf(u8, self.body, "\"rows\":[") orelse return error.NoRows;
        const stop = std.mem.indexOf(u8, self.body, "],\"stats\"") orelse return error.NoRows;
        return self.body[start + 8 .. stop];
    }

    /// Whether the head holds `line` as a whole header line.
    fn hasLine(self: Reply, line: []const u8) bool {
        var it = std.mem.splitSequence(u8, self.head, "\r\n");
        while (it.next()) |l| if (std.mem.eql(u8, l, line)) return true;
        return false;
    }

    fn code(self: Reply, a: std.mem.Allocator) ![]const u8 {
        const v = try std.json.parseFromSliceLeaky(struct { @"error": struct { code: []const u8, msg: []const u8, status: u16 }, trace_id: []const u8 }, a, self.body, .{});
        return v.@"error".code;
    }
};

fn findBasalt(gpa: std.mem.Allocator) ![]const u8 {
    if (posix.getenv("VENT_BASALT")) |p| return gpa.dupe(u8, p);
    var it = std.mem.tokenizeScalar(u8, posix.getenv("PATH") orelse "", ':');
    while (it.next()) |d| {
        const cand = try std.fs.path.join(gpa, &.{ d, "basalt" });
        posix.access(cand, posix.X_OK) catch {
            gpa.free(cand);
            continue;
        };
        return cand;
    }
    std.debug.print("e2e: no basalt binary: set VENT_BASALT or put basalt on the PATH\n", .{});
    return error.NoBasalt;
}

const revenue_1995 =
    "{\"l_shipmode\":\"AIR\",\"revenue\":\"290.00\",\"n\":2}," ++
    "{\"l_shipmode\":\"MAIL\",\"revenue\":\"25.00\",\"n\":1}," ++
    "{\"l_shipmode\":\"SHIP\",\"revenue\":\"38.00\",\"n\":1}," ++
    "{\"l_shipmode\":\"TRUCK\",\"revenue\":\"10.00\",\"n\":1}";

test "e2e: the revenue endpoint answers the hand-computed rows, GET and POST alike" {
    const h = try Harness.start(std.testing.allocator, .{});
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const g = try h.get(a, "/v1/q/finance/revenue?desde=1995-01-01");
    try std.testing.expectEqual(@as(u16, 200), g.status);
    try std.testing.expectEqualStrings(revenue_1995, try g.rows());
    const p = try h.post(a, "/v1/q/finance/revenue", "{\"params\":{\"desde\":\"1995-01-01\",\"ate\":\"1995-12-31\"}}");
    try std.testing.expectEqual(@as(u16, 200), p.status);
    try std.testing.expectEqualStrings(revenue_1995, try p.rows());
    const narrow = try h.get(a, "/v1/q/finance/revenue?desde=1995-06-01&ate=1995-06-30");
    try std.testing.expectEqualStrings("{\"l_shipmode\":\"AIR\",\"revenue\":\"200.00\",\"n\":1}", try narrow.rows());
    try std.testing.expect(std.mem.indexOf(u8, g.head, "Cache-Control: no-store") != null);
    try std.testing.expect(std.mem.indexOf(u8, g.body, "\"cost\":{\"cpu_ms\":") != null);
}

test "e2e: params are checked before a kernel sees them" {
    const h = try Harness.start(std.testing.allocator, .{});
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "/v1/q/finance/revenue", "bad_param" },
        .{ "/v1/q/finance/revenue?desde=1995-02-30", "bad_param" },
        .{ "/v1/q/finance/revenue?desde=1995-01-01&evil=1", "bad_param" },
        .{ "/v1/q/finance/revenue?desde=1995-01-01&desde=1996-01-01", "bad_param" },
        .{ "/v1/q/finance/revenue?desde=%zz", "bad_request" },
        .{ "/v1/q/typed?i=1.5", "bad_param" },
    };
    for (cases) |c| {
        const r = try h.get(a, c[0]);
        try std.testing.expectEqual(@as(u16, 400), r.status);
        try std.testing.expectEqualStrings(c[1], try r.code(a));
    }
    const typed = try h.post(a, "/v1/q/typed", "{\"params\":{\"i\":41,\"d\":1234567890123456.25,\"b\":true,\"s\":\"a \\\"q\\\" \\u2713\"}}");
    try std.testing.expectEqual(@as(u16, 200), typed.status);
    try std.testing.expectEqualStrings("{\"i\":42,\"f\":3,\"d\":\"1234567890123456.25\",\"b\":false,\"s\":\"a \\\"q\\\" ✓\"}", try typed.rows());
    const dup = try h.post(a, "/v1/q/typed", "{\"params\":{\"i\":1,\"i\":2}}");
    try std.testing.expectEqual(@as(u16, 400), dup.status);
    const extra = try h.post(a, "/v1/q/typed", "{\"params\":{\"i\":1},\"sql\":\"DROP\"}");
    try std.testing.expectEqual(@as(u16, 400), extra.status);
}

test "e2e: a warm kernel gives each request its own values, never the last one's" {
    const h = try Harness.start(std.testing.allocator, .{ .per_endpoint = 1 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    for ([_][]const u8{ "alice", "bob", "carol", "alice" }) |t| {
        const r = try h.get(a, try std.fmt.allocPrint(a, "/v1/q/tenant?tenant={s}", .{t}));
        try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "{{\"v\":\"{s}-data\"}}", .{t}), try r.rows());
    }
    const hello = try h.get(a, "/v1/q/hello");
    try std.testing.expectEqualStrings("{\"one\":1,\"name\":\"vent\",\"cents\":250}", try hello.rows());
}

test "e2e: failures are answered without the kernel's text, and the kernel serves on" {
    const h = try Harness.start(std.testing.allocator, .{ .per_endpoint = 1, .timeout_ms = 800 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const f = try h.get(a, "/v1/q/fails");
    try std.testing.expectEqual(@as(u16, 500), f.status);
    try std.testing.expectEqualStrings("query_failed", try f.code(a));
    try std.testing.expect(std.mem.indexOf(u8, f.body, "kernel-only") == null);
    const two = try h.get(a, "/v1/q/two");
    try std.testing.expectEqualStrings("endpoint_shape", try two.code(a));
    const slow = try h.get(a, "/v1/q/slow");
    try std.testing.expectEqual(@as(u16, 504), slow.status);
    const quick = try h.get(a, "/v1/q/slow?upto=100");
    try std.testing.expectEqual(@as(u16, 200), quick.status);
    try std.testing.expectEqualStrings("{\"n\":14}", try quick.rows());
}

test "e2e: a client that hangs up cancels its run, and the kernel is free at once" {
    const h = try Harness.start(std.testing.allocator, .{ .per_endpoint = 1, .max_total = 1 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    {
        const s = try std.net.tcpConnectToAddress(try std.net.Address.parseIp("127.0.0.1", h.port));
        try s.writeAll("GET /v1/q/slow HTTP/1.1\r\nHost: t\r\n\r\n");
        std.Thread.sleep(300 * std.time.ns_per_ms);
        s.close();
    }
    const t0 = std.time.milliTimestamp();
    const r = try h.get(a, "/v1/q/slow?upto=100");
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expect(std.time.milliTimestamp() - t0 < 3000);
}

/// The pids of this process's children named `basalt`: its kernels.
fn kernelPids(a: std.mem.Allocator) ![]posix.pid_t {
    const me = std.os.linux.getpid();
    var out: std.ArrayList(posix.pid_t) = .empty;
    var proc = try std.fs.openDirAbsolute("/proc", .{ .iterate = true });
    defer proc.close();
    var it = proc.iterate();
    while (try it.next()) |e| {
        const pid = std.fmt.parseInt(posix.pid_t, e.name, 10) catch continue;
        var buf: [512]u8 = undefined;
        const path = try std.fmt.bufPrint(&buf, "{d}/stat", .{pid});
        var sbuf: [1024]u8 = undefined;
        const stat = proc.readFile(path, &sbuf) catch continue;
        const close_paren = std.mem.lastIndexOfScalar(u8, stat, ')') orelse continue;
        if (!std.mem.endsWith(u8, stat[0..close_paren], "(basalt")) continue;
        var fields = std.mem.tokenizeScalar(u8, stat[close_paren + 2 ..], ' ');
        _ = fields.next();
        const ppid = std.fmt.parseInt(posix.pid_t, fields.next() orelse continue, 10) catch continue;
        if (ppid == me) try out.append(a, pid);
    }
    return out.items;
}

test "e2e: a kernel killed while idle is replaced, not handed to a request" {
    const h = try Harness.start(std.testing.allocator, .{ .per_endpoint = 1 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    _ = try h.get(a, "/v1/q/hello");
    const pids = try kernelPids(a);
    try std.testing.expectEqual(@as(usize, 1), pids.len);
    try posix.kill(pids[0], posix.SIG.KILL);
    std.Thread.sleep(100 * std.time.ns_per_ms);
    const r = try h.get(a, "/v1/q/hello");
    try std.testing.expectEqual(@as(u16, 200), r.status);
}

test "e2e: with every kernel spent, the one idle longest is closed, whatever its endpoint" {
    const h = try Harness.start(std.testing.allocator, .{ .max_total = 2, .per_endpoint = 1 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    for ([_][]const u8{ "/v1/q/hello", "/v1/q/slow?upto=100", "/v1/q/hello", "/v1/q/tenant?tenant=alice" }) |t| {
        const r = try h.get(a, t);
        try std.testing.expectEqual(@as(u16, 200), r.status);
        std.Thread.sleep(20 * std.time.ns_per_ms);
    }
    try std.testing.expectEqual(@as(usize, 1), h.snap("hello").idle);
    try std.testing.expectEqual(@as(usize, 0), h.snap("slow").idle);
    try std.testing.expectEqual(@as(usize, 1), h.snap("tenant").idle);
}

/// Writes `files` (path and text) under `tmp`; the folder's real path.
fn folderWith(a: std.mem.Allocator, tmp: *std.testing.TmpDir, files: []const [2][]const u8) ![]const u8 {
    for (files) |f| {
        if (std.fs.path.dirname(f[0])) |d| try tmp.dir.makePath(d);
        try tmp.dir.writeFile(.{ .sub_path = f[0], .data = f[1] });
    }
    return tmp.dir.realpathAlloc(a, ".");
}

fn expectRows(a: std.mem.Allocator, h: *Harness, target: []const u8, want: []const u8) !void {
    const r = try h.get(a, target);
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expectEqualStrings(want, try r.rows());
}

fn reloadNow(h: *Harness) bool {
    return vent.cli.reloadFolder(h.gpa, h.live.cur.cat.root, h.basalt, &h.live, &h.log, "test");
}

test "e2e: a reload keeps the kernels of the files it left alone, and starts the changed ones afresh" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const root = try folderWith(a, &tmp, &.{ .{ "a.sql", "SELECT 'a1' AS v;" }, .{ "b.sql", "SELECT 'b1' AS v;" } });
    const h = try Harness.start(std.testing.allocator, .{ .root = root, .per_endpoint = 1 });
    defer h.stop();
    try expectRows(a, h, "/v1/q/a", "{\"v\":\"a1\"}");
    try expectRows(a, h, "/v1/q/b", "{\"v\":\"b1\"}");
    const pool_a = h.live.cur.pools[h.live.cur.cat.find("a").?];

    try tmp.dir.writeFile(.{ .sub_path = "b.sql", .data = "SELECT 'b2' AS v;" });
    try tmp.dir.writeFile(.{ .sub_path = "c.sql", .data = "SELECT 'c1' AS v;" });
    try std.testing.expect(reloadNow(h));
    try std.testing.expectEqual(pool_a, h.live.cur.pools[h.live.cur.cat.find("a").?]);
    try expectRows(a, h, "/v1/q/a", "{\"v\":\"a1\"}");
    try std.testing.expectEqual(@as(u64, 1), h.snap("a").started);
    try expectRows(a, h, "/v1/q/b", "{\"v\":\"b2\"}");
    try expectRows(a, h, "/v1/q/c", "{\"v\":\"c1\"}");
    try std.testing.expectEqual(@as(usize, 4), h.pools.live());
    h.live.collect();
    try std.testing.expectEqual(@as(usize, 3), h.pools.live());

    try tmp.dir.deleteFile("c.sql");
    try std.testing.expect(reloadNow(h));
    h.live.collect();
    try std.testing.expectEqual(@as(u16, 404), (try h.get(a, "/v1/q/c")).status);
    try std.testing.expectEqual(@as(usize, 2), h.pools.live());
    try std.testing.expectEqual(@as(usize, 2), h.live.cur.cat.endpoints.len);
    var aw = std.Io.Writer.Allocating.init(a);
    try h.metrics.write(&aw.writer);
    const m = aw.written();
    try std.testing.expect(std.mem.indexOf(u8, m, "vent_requests_total{endpoint=\"a\",code=\"200\"} 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, m, "vent_requests_total{endpoint=\"c\",code=\"200\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, m, "vent_kernels{endpoint=\"a\",state=\"idle\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, m, "vent_kernels{endpoint=\"c\"") == null);
}

test "e2e: a folder basalt refuses on reload leaves the last good one served" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const root = try folderWith(a, &tmp, &.{.{ "a.sql", "SELECT 'a1' AS v;" }});
    const h = try Harness.start(std.testing.allocator, .{ .root = root });
    defer h.stop();
    const before = h.live.cur;
    try tmp.dir.writeFile(.{ .sub_path = "a.sql", .data = "SELECT 'a2' AS v;" });
    try tmp.dir.writeFile(.{ .sub_path = "broken.sql", .data = "SELEC nonsense;" });
    try std.testing.expect(!reloadNow(h));
    try std.testing.expectEqual(before, h.live.cur);
    try expectRows(a, h, "/v1/q/a", "{\"v\":\"a1\"}");
    try tmp.dir.deleteFile("broken.sql");
    try tmp.dir.deleteFile("a.sql");
    try std.testing.expect(!reloadNow(h));
    try expectRows(a, h, "/v1/q/a", "{\"v\":\"a1\"}");
}

test "e2e: a request in flight when the folder reloads is answered by the file it began with" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const root = try folderWith(a, &tmp, &.{.{ "slow.sql", "PARAM upto BIGINT DEFAULT 10;\nSELECT 'old' AS v, count(*) AS n FROM range($upto) a WHERE a.range % 7 = 3;" }});
    const h = try Harness.start(std.testing.allocator, .{ .root = root, .timeout_ms = 30_000 });
    defer h.stop();
    const Slow = struct {
        fn call(hh: *Harness, out: *[]const u8) void {
            const r = hh.get(std.heap.page_allocator, "/v1/q/slow?upto=1500000000") catch return;
            out.* = r.rows() catch "";
        }
    };
    var slow: []const u8 = "";
    const t = try std.Thread.spawn(.{}, Slow.call, .{ h, &slow });
    std.Thread.sleep(300 * std.time.ns_per_ms);
    try tmp.dir.writeFile(.{ .sub_path = "slow.sql", .data = "PARAM upto BIGINT DEFAULT 10;\nSELECT 'new' AS v, count(*) AS n FROM range($upto) a WHERE a.range % 7 = 3;" });
    try std.testing.expect(reloadNow(h));
    try expectRows(a, h, "/v1/q/slow?upto=10", "{\"v\":\"new\",\"n\":1}");
    h.live.collect();
    try std.testing.expectEqual(@as(usize, 1), h.live.old.items.len);
    t.join();
    try std.testing.expectEqualStrings("{\"v\":\"old\",\"n\":214285714}", slow);
    h.live.collect();
    try std.testing.expectEqual(@as(usize, 0), h.live.old.items.len);
    try std.testing.expectEqual(@as(usize, 1), h.pools.live());
}

test "e2e: a cached answer lasts while its file and the modules stay, and a changed one never answers from it" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const root = try folderWith(a, &tmp, &.{
        .{ "a.sql", "SELECT 'a1' AS v;" },
        .{ "b.sql", "SELECT 'b1' AS v;" },
        .{ "m.sql", "@include '_lib/m.sql';\nSELECT tag() AS v;" },
        .{ "_lib/m.sql", "EXPORT FUNCTION tag() AS 'm1';" },
    });
    const h = try Harness.start(std.testing.allocator, .{ .root = root, .cache_ttl_ms = 60_000 });
    defer h.stop();
    for ([_][]const u8{ "/v1/q/a", "/v1/q/b", "/v1/q/m" }) |t| _ = try h.get(a, t);
    try expectCached(a, h, "/v1/q/b", "{\"v\":\"b1\"}", true);

    try tmp.dir.writeFile(.{ .sub_path = "a.sql", .data = "SELECT 'a2' AS v;" });
    try std.testing.expect(reloadNow(h));
    try expectCached(a, h, "/v1/q/a", "{\"v\":\"a2\"}", false);
    try expectCached(a, h, "/v1/q/b", "{\"v\":\"b1\"}", true);
    try expectCached(a, h, "/v1/q/m", "{\"v\":\"m1\"}", true);

    try tmp.dir.writeFile(.{ .sub_path = "_lib/m.sql", .data = "EXPORT FUNCTION tag() AS 'm2';" });
    try std.testing.expect(reloadNow(h));
    try expectCached(a, h, "/v1/q/m", "{\"v\":\"m2\"}", false);
    try expectCached(a, h, "/v1/q/b", "{\"v\":\"b1\"}", false);
}

fn expectCached(a: std.mem.Allocator, h: *Harness, target: []const u8, want: []const u8, cached: bool) !void {
    const r = try h.get(a, target);
    try std.testing.expectEqualStrings(want, try r.rows());
    try std.testing.expect(std.mem.indexOf(u8, r.body, if (cached) "\"cached\":true" else "\"cached\":false") != null);
}

test "e2e: a kernel killed mid-run answers 502, and the next request gets a new one" {
    const h = try Harness.start(std.testing.allocator, .{ .per_endpoint = 1 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const Slow = struct {
        fn call(hh: *Harness, out: *Reply) void {
            var sa = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            defer sa.deinit();
            const r = hh.get(sa.allocator(), "/v1/q/slow") catch return;
            out.* = .{ .status = r.status, .head = "", .body = "" };
        }
    };
    var slow = Reply{ .status = 0, .head = "", .body = "" };
    const t = try std.Thread.spawn(.{}, Slow.call, .{ h, &slow });
    std.Thread.sleep(500 * std.time.ns_per_ms);
    const pids = try kernelPids(a);
    try std.testing.expectEqual(@as(usize, 1), pids.len);
    try posix.kill(pids[0], posix.SIG.KILL);
    t.join();
    try std.testing.expectEqual(@as(u16, 502), slow.status);
    const r = try h.get(a, "/v1/q/slow?upto=100");
    try std.testing.expectEqual(@as(u16, 200), r.status);
}

test "e2e: the response cache answers a repeat, keyed by the params" {
    const h = try Harness.start(std.testing.allocator, .{ .cache_ttl_ms = 60_000 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const first = try h.get(a, "/v1/q/finance/revenue?desde=1995-01-01");
    try std.testing.expect(std.mem.indexOf(u8, first.body, "\"cached\":false") != null);
    const again = try h.post(a, "/v1/q/finance/revenue", "{\"params\":{\"desde\":\"1995-01-01\"}}");
    try std.testing.expect(std.mem.indexOf(u8, again.body, "\"cached\":true") != null);
    try std.testing.expectEqualStrings(revenue_1995, try again.rows());
    const other = try h.get(a, "/v1/q/finance/revenue?desde=1995-06-01");
    try std.testing.expect(std.mem.indexOf(u8, other.body, "\"cached\":false") != null);
}

test "e2e: request isolation starts a fresh kernel per request" {
    const h = try Harness.start(std.testing.allocator, .{ .isolation = .request });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    for ([_][]const u8{ "alice", "bob" }) |t| {
        const r = try h.get(a, try std.fmt.allocPrint(a, "/v1/q/tenant?tenant={s}", .{t}));
        try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "{{\"v\":\"{s}-data\"}}", .{t}), try r.rows());
    }
    try std.testing.expectEqual(@as(usize, 0), h.pools.live());
}

test "e2e: HTTP refusals, routes, and pipelined requests" {
    const h = try Harness.start(std.testing.allocator, .{});
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const te = try h.raw(a, "POST /v1/q/hello HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    try std.testing.expectEqual(@as(u16, 501), te.status);
    const nohost = try h.raw(a, "GET /v1/q/hello HTTP/1.1\r\n\r\n");
    try std.testing.expectEqual(@as(u16, 400), nohost.status);
    const lib = try h.get(a, "/v1/q/_lib/money");
    try std.testing.expectEqual(@as(u16, 404), lib.status);
    const trav = try h.get(a, "/v1/q/../../etc/passwd");
    try std.testing.expectEqual(@as(u16, 404), trav.status);
    const del = try h.raw(a, "DELETE /v1/q/hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    try std.testing.expectEqual(@as(u16, 405), del.status);
    try std.testing.expect(std.mem.indexOf(u8, del.head, "Allow: GET, POST") != null);
    const health = try h.get(a, "/healthz");
    try std.testing.expectEqualStrings("{\"ok\":true}", health.body);
    const list = try h.get(a, "/v1/q");
    try std.testing.expect(std.mem.indexOf(u8, list.body, "\"name\":\"finance/revenue\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list.body, "_lib") == null);

    const both = try h.exchange(a, "GET /healthz HTTP/1.1\r\nHost: t\r\n\r\nGET /v1/q/hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    const second = std.mem.indexOf(u8, both[10..], "HTTP/1.1 200 OK") orelse return error.SecondMissing;
    try std.testing.expect(std.mem.indexOf(u8, both[10 + second ..], "\"name\":\"vent\"") != null);
}

/// Sends `request` over HTTPS with Zig std's TLS client, which offers
/// X25519MLKEM768 first, and reads the answer to the server's close.
fn httpsExchange(h: *Harness, a: std.mem.Allocator, request: []const u8) !Reply {
    const stream = try std.net.tcpConnectToAddress(try std.net.Address.parseIp("127.0.0.1", h.port));
    defer stream.close();
    const Tls = std.crypto.tls.Client;
    const bufs = try a.alloc(u8, 4 * Tls.min_buffer_len);
    var sr = stream.reader(bufs[0..Tls.min_buffer_len]);
    var sw = stream.writer(bufs[Tls.min_buffer_len .. 2 * Tls.min_buffer_len]);
    var client = try Tls.init(sr.interface(), &sw.interface, .{
        .host = .no_verification,
        .ca = .no_verification,
        .read_buffer = bufs[2 * Tls.min_buffer_len .. 3 * Tls.min_buffer_len],
        .write_buffer = bufs[3 * Tls.min_buffer_len ..],
    });
    try client.writer.writeAll(request);
    try client.writer.flush();
    try sw.interface.flush();
    var out: std.ArrayList(u8) = .empty;
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = client.reader.readSliceShort(&buf) catch break;
        if (n == 0) break;
        try out.appendSlice(a, buf[0..n]);
    }
    return Reply.parse(out.items);
}

test "e2e: HTTPS answers the revenue endpoint over a hybrid post-quantum handshake" {
    const h = try Harness.start(std.testing.allocator, .{ .tls = true });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    for (0..3) |_| {
        const r = try httpsExchange(h, a, "GET /v1/q/finance/revenue?desde=1995-01-01 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        try std.testing.expectEqual(@as(u16, 200), r.status);
        try std.testing.expectEqualStrings(revenue_1995, try r.rows());
    }
    const body = "{\"params\":{\"desde\":\"1995-06-01\",\"ate\":\"1995-06-30\"}}";
    const p = try httpsExchange(h, a, try std.fmt.allocPrint(a, "POST /v1/q/finance/revenue HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body }));
    try std.testing.expectEqualStrings("{\"l_shipmode\":\"AIR\",\"revenue\":\"200.00\",\"n\":1}", try p.rows());
}

test "e2e: mutated, cut and garbage handshakes never take the HTTPS server down" {
    const h = try Harness.start(std.testing.allocator, .{ .tls = true, .head_timeout_ms = 1500 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var ch_buf: [vent.tls_rfc8448.client_hello.len / 2]u8 = undefined;
    const ch = try std.fmt.hexToBytes(&ch_buf, vent.tls_rfc8448.client_hello);
    var record: std.ArrayList(u8) = .empty;
    try record.appendSlice(a, &.{ 0x16, 0x03, 0x01, @intCast(ch.len >> 8), @intCast(ch.len & 0xff) });
    try record.appendSlice(a, ch);
    var prng = std.Random.DefaultPrng.init(0x7e57);
    const rnd = prng.random();
    var buf: [1024]u8 = undefined;
    for (0..300) |i| {
        const m = try a.dupe(u8, record.items);
        var send: []const u8 = m;
        switch (i % 3) {
            0 => for (0..rnd.uintLessThan(usize, 8) + 1) |_| {
                m[rnd.uintLessThan(usize, m.len)] = rnd.int(u8);
            },
            1 => send = m[0..rnd.uintLessThan(usize, m.len)],
            else => rnd.bytes(m),
        }
        const s = try std.net.tcpConnectToAddress(try std.net.Address.parseIp("127.0.0.1", h.port));
        defer s.close();
        const tv = posix.timeval{ .sec = 5, .usec = 0 };
        try posix.setsockopt(s.handle, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv));
        s.writeAll(send) catch continue;
        posix.shutdown(s.handle, .send) catch {};
        while (true) {
            const n = posix.read(s.handle, &buf) catch break;
            if (n == 0) break;
        }
    }
    const r = try httpsExchange(h, a, "GET /healthz HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    try std.testing.expectEqualStrings("{\"ok\":true}", r.body);
}

test "e2e: the basalt scan cache serves repeats from memory, any params, same rows" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const logf = try tmp.dir.createFile("log", .{ .read = true });
    defer logf.close();
    const h = try Harness.start(std.testing.allocator, .{ .scan_cache = 64 << 20, .per_endpoint = 1, .log_fd = logf.handle });
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const first = try h.get(a, "/v1/q/finance/revenue?desde=1995-01-01");
    try std.testing.expectEqualStrings(revenue_1995, try first.rows());
    const narrow = try h.get(a, "/v1/q/finance/revenue?desde=1995-06-01&ate=1995-06-30");
    try std.testing.expectEqualStrings("{\"l_shipmode\":\"AIR\",\"revenue\":\"200.00\",\"n\":1}", try narrow.rows());
    const again = try h.get(a, "/v1/q/finance/revenue?desde=1995-01-01");
    try std.testing.expectEqualStrings(revenue_1995, try again.rows());
    h.stop();
    const text = try tmp.dir.readFileAlloc(a, "log", 1 << 20);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, text, "\"scan_misses\":1"));
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, text, "\"scan_hits\":1"));
}

const test_params_key = [_]u8{0x5a} ** 32;

fn withAuth(h: *Harness, a: std.mem.Allocator, target: []const u8, key: []const u8) !Reply {
    return h.raw(a, try std.fmt.allocPrint(a, "GET {s} HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n", .{ target, key }));
}

test "e2e: API keys: who calls, what each may call, and what the log keeps" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ops = vent.auth.newKey();
    const fin = vent.auth.newKey();
    const text = try std.fmt.allocPrint(a, "ops {s} *\nfin {s} finance/*\n", .{ vent.auth.hashHex(&ops), vent.auth.hashHex(&fin) });
    var why = vent.auth.Refusal{};
    var keys = vent.auth.Keys{ .arena = .init(std.testing.allocator), .callers = &.{} };
    defer keys.deinit();
    keys.callers = try vent.auth.parse(keys.arena.allocator(), text, "keys.txt", &why);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const logf = try tmp.dir.createFile("log", .{ .read = true });
    defer logf.close();
    const h = try Harness.start(std.testing.allocator, .{ .keys = &keys, .log_fd = logf.handle });
    var stopped = false;
    defer if (!stopped) h.stop();

    const none = try h.get(a, "/v1/q/finance/revenue?desde=1995-01-01");
    try std.testing.expectEqual(@as(u16, 401), none.status);
    try std.testing.expect(std.mem.indexOf(u8, none.head, "WWW-Authenticate: Bearer") != null);
    const ghost = try h.get(a, "/v1/q/no/such/endpoint");
    try std.testing.expectEqual(@as(u16, 401), ghost.status);
    const elsewhere = try h.get(a, "/admin");
    try std.testing.expectEqual(@as(u16, 401), elsewhere.status);
    const posted = try h.post(a, "/v1/q", "{}");
    try std.testing.expectEqual(@as(u16, 401), posted.status);
    const wrong = try withAuth(h, a, "/v1/q/hello", "vent_not-a-key");
    try std.testing.expectEqual(@as(u16, 401), wrong.status);
    const health = try h.get(a, "/healthz");
    try std.testing.expectEqual(@as(u16, 200), health.status);

    const ok = try withAuth(h, a, "/v1/q/finance/revenue?desde=1995-01-01", &fin);
    try std.testing.expectEqual(@as(u16, 200), ok.status);
    try std.testing.expectEqualStrings(revenue_1995, try ok.rows());
    const forbidden = try withAuth(h, a, "/v1/q/hello", &fin);
    try std.testing.expectEqual(@as(u16, 403), forbidden.status);
    try std.testing.expectEqualStrings("forbidden", try forbidden.code(a));
    const list = try withAuth(h, a, "/v1/q", &fin);
    try std.testing.expect(std.mem.indexOf(u8, list.body, "finance/revenue") != null);
    try std.testing.expect(std.mem.indexOf(u8, list.body, "\"hello\"") == null);
    const all = try withAuth(h, a, "/v1/q/hello", &ops);
    try std.testing.expectEqual(@as(u16, 200), all.status);
    const full = try withAuth(h, a, "/v1/q", &ops);
    try std.testing.expect(std.mem.indexOf(u8, full.body, "\"hello\"") != null);

    h.stop();
    stopped = true;
    const logged = try tmp.dir.readFileAlloc(a, "log", 1 << 20);
    try std.testing.expect(std.mem.indexOf(u8, logged, "\"who\":\"fin\",\"auth\":\"key\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, logged, "\"params_hmac\":\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, logged, "params_sha256") == null);
    try std.testing.expect(std.mem.indexOf(u8, logged, &fin) == null);
    try std.testing.expect(std.mem.indexOf(u8, logged, &ops) == null);
    try std.testing.expect(std.mem.indexOf(u8, logged, "1995-01-01") == null);
}

test "e2e: a caller's limits: its rate, its month's budget, its rows and the bytes one run may read" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const fast = vent.auth.newKey();
    const thin = vent.auth.newKey();
    const tiny = vent.auth.newKey();
    const text = try std.fmt.allocPrint(a, "fast {s} * rate=2/m\nthin {s} * budget=1 rows=1\ntiny {s} * timeout=300ms\n", .{ vent.auth.hashHex(&fast), vent.auth.hashHex(&thin), vent.auth.hashHex(&tiny) });
    var why = vent.auth.Refusal{};
    var keys = vent.auth.Keys{ .arena = .init(std.testing.allocator), .callers = &.{} };
    defer keys.deinit();
    keys.callers = try vent.auth.parse(keys.arena.allocator(), text, "keys.txt", &why);
    var book = try vent.ledger.Ledger.init(std.testing.allocator, null, "t", .{ .out_gib = 1e12 });
    defer book.deinit();
    book.setBudgets(&keys);
    const h = try Harness.start(std.testing.allocator, .{ .keys = &keys, .ledger = &book });
    defer h.stop();
    const q = "/v1/q/finance/revenue?desde=1995-01-01";

    try std.testing.expectEqual(@as(u16, 200), (try withAuth(h, a, q, &fast)).status);
    try std.testing.expectEqual(@as(u16, 200), (try withAuth(h, a, q, &fast)).status);
    const slowed = try withAuth(h, a, q, &fast);
    try std.testing.expectEqual(@as(u16, 429), slowed.status);
    try std.testing.expectEqualStrings("rate_limited", try slowed.code(a));
    try std.testing.expect(std.mem.indexOf(u8, slowed.head, "Retry-After: ") != null);

    const first = try withAuth(h, a, q, &thin);
    try std.testing.expectEqual(@as(u16, 200), first.status);
    try std.testing.expectEqualStrings("{\"l_shipmode\":\"AIR\",\"revenue\":\"290.00\",\"n\":2}", try first.rows());
    try std.testing.expect(std.mem.indexOf(u8, first.body, "\"truncated\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, first.body, "\"credits\":") != null);
    const spent = try withAuth(h, a, q, &thin);
    try std.testing.expectEqual(@as(u16, 429), spent.status);
    try std.testing.expectEqualStrings("budget_exhausted", try spent.code(a));

    const cut = try withAuth(h, a, "/v1/q/slow", &tiny);
    try std.testing.expectEqual(@as(u16, 504), cut.status);
    try std.testing.expectEqualStrings("timeout", try cut.code(a));

    const m = try scrape(h, a);
    try std.testing.expect(has(m, "vent_caller_requests_total{caller=\"fast\"} 2"));
    try std.testing.expect(has(m, "vent_caller_refused_total{caller=\"fast\"} 1"));
    try std.testing.expect(has(m, "vent_caller_refused_total{caller=\"thin\"} 1"));
    try std.testing.expect(has(m, "vent_caller_budget_credits{caller=\"thin\"} 1"));
    try std.testing.expect(std.mem.indexOf(u8, m, "\nvent_caller_month_credits{caller=\"thin\"} ") != null);
    try std.testing.expect(has(m, "vent_requests_total{endpoint=\"finance/revenue\",code=\"429\"} 2"));
}

test "e2e: a run that reads past its caller's scan limit is stopped and answered 422" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        const f = try tmp.dir.createFile("big.csv", .{});
        defer f.close();
        var buf: [4096]u8 = undefined;
        var w = f.writer(&buf);
        try w.interface.writeAll("n\n");
        for (0..200_000) |i| try w.interface.print("{d}\n", .{i});
        try w.interface.flush();
    }
    try tmp.dir.writeFile(.{ .sub_path = "reads.sql", .data = "SELECT count(*) AS n FROM range(3000000000) a WHERE a.range % 7 = (SELECT count(*) % 7 FROM 'big.csv');\n" });
    const root = try tmp.dir.realpathAlloc(a, ".");
    const tiny = vent.auth.newKey();
    const text = try std.fmt.allocPrint(a, "tiny {s} * scan=64KiB\n", .{vent.auth.hashHex(&tiny)});
    var why = vent.auth.Refusal{};
    var keys = vent.auth.Keys{ .arena = .init(std.testing.allocator), .callers = &.{} };
    defer keys.deinit();
    keys.callers = try vent.auth.parse(keys.arena.allocator(), text, "keys.txt", &why);
    var book = try vent.ledger.Ledger.init(std.testing.allocator, null, "t", .{});
    defer book.deinit();
    const h = try Harness.start(std.testing.allocator, .{ .keys = &keys, .ledger = &book, .root = root });
    defer h.stop();
    const r = try withAuth(h, a, "/v1/q/reads", &tiny);
    try std.testing.expectEqual(@as(u16, 422), r.status);
    try std.testing.expectEqualStrings("scan_limit", try r.code(a));
    try std.testing.expect(book.month("tiny", vent.ledger.dayOf(std.time.timestamp())).read_bytes > 64 << 10);
}

fn scrape(h: *Harness, a: std.mem.Allocator) ![]const u8 {
    var aw = std.Io.Writer.Allocating.init(a);
    try h.metrics.write(&aw.writer);
    return aw.written();
}

fn has(text: []const u8, line: []const u8) bool {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |l| if (std.mem.eql(u8, l, line)) return true;
    return false;
}

test "e2e: /metrics counts requests by endpoint and code, latency, caches and kernels" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ops = vent.auth.newKey();
    const text = try std.fmt.allocPrint(a, "ops {s} *\n", .{vent.auth.hashHex(&ops)});
    var why = vent.auth.Refusal{};
    var keys = vent.auth.Keys{ .arena = .init(std.testing.allocator), .callers = &.{} };
    defer keys.deinit();
    keys.callers = try vent.auth.parse(keys.arena.allocator(), text, "keys.txt", &why);
    const h = try Harness.start(std.testing.allocator, .{ .keys = &keys, .cache_ttl_ms = 60_000 });
    defer h.stop();
    for (0..3) |_| try std.testing.expectEqual(@as(u16, 200), (try withAuth(h, a, "/v1/q/hello", &ops)).status);
    try std.testing.expectEqual(@as(u16, 401), (try h.get(a, "/v1/q/hello")).status);
    try std.testing.expectEqual(@as(u16, 400), (try withAuth(h, a, "/v1/q/finance/revenue?desde=nope", &ops)).status);
    try std.testing.expectEqual(@as(u16, 200), (try withAuth(h, a, "/v1/q/finance/revenue?desde=1995-01-01", &ops)).status);
    try std.testing.expectEqual(@as(u16, 200), (try withAuth(h, a, "/v1/q/slow?upto=100000000", &ops)).status);

    const m = try scrape(h, a);
    try std.testing.expect(has(m, "vent_requests_total{endpoint=\"hello\",code=\"200\"} 3"));
    try std.testing.expect(has(m, "vent_requests_total{endpoint=\"hello\",code=\"401\"} 1"));
    try std.testing.expect(has(m, "vent_requests_total{endpoint=\"finance/revenue\",code=\"400\"} 1"));
    try std.testing.expect(has(m, "vent_request_duration_seconds_count{endpoint=\"hello\"} 4"));
    try std.testing.expect(has(m, "vent_request_duration_seconds_bucket{endpoint=\"hello\",le=\"+Inf\"} 4"));
    try std.testing.expect(has(m, "vent_cache_hits_total{endpoint=\"hello\"} 2"));
    try std.testing.expect(has(m, "vent_cache_misses_total{endpoint=\"hello\"} 1"));
    try std.testing.expect(has(m, "vent_queue_wait_seconds_count{endpoint=\"finance/revenue\"} 1"));
    try std.testing.expect(has(m, "vent_kernels{endpoint=\"hello\",state=\"idle\"} 1"));
    try std.testing.expect(has(m, "vent_kernels_started_total{endpoint=\"hello\"} 1"));
    try std.testing.expect(has(m, "vent_kernels_limit 4"));
    try std.testing.expect(std.mem.indexOf(u8, m, "\nvent_result_bytes_total{endpoint=\"hello\"} ") != null);
    try std.testing.expect(std.mem.indexOf(u8, m, "\nvent_kernel_cpu_seconds_total{endpoint=\"slow\"} ") != null);
    try std.testing.expect(has(m, "vent_connections_accepted_total 7"));
    try std.testing.expect(std.mem.indexOf(u8, m, "vent_kernels_resident_memory_bytes 0\n") == null);
    try std.testing.expect(std.mem.indexOf(u8, m, "1995") == null);
    try std.testing.expect(std.mem.indexOf(u8, m, "ops") == null);
    var lines = std.mem.splitScalar(u8, m, '\n');
    while (lines.next()) |l| {
        if (l.len == 0 or l[0] == '#') continue;
        const sp = std.mem.lastIndexOfScalar(u8, l, ' ') orelse return error.TestMalformedLine;
        _ = std.fmt.parseFloat(f64, l[sp + 1 ..]) catch return error.TestMalformedValue;
    }
}

/// A collector that keeps the body of every request it takes, until `done`.
const Collector = struct {
    srv: std.net.Server,
    got: std.ArrayList(u8) = .empty,
    posts: usize = 0,
    thread: std.Thread = undefined,

    fn run(c: *Collector) void {
        while (true) {
            const conn = c.srv.accept() catch return;
            defer conn.stream.close();
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(std.testing.allocator);
            var chunk: [1 << 16]u8 = undefined;
            var want: ?usize = null;
            var body_at: usize = 0;
            while (true) {
                const n = conn.stream.read(&chunk) catch break;
                if (n == 0) break;
                buf.appendSlice(std.testing.allocator, chunk[0..n]) catch return;
                if (want == null) {
                    const end = std.mem.indexOf(u8, buf.items, "\r\n\r\n") orelse continue;
                    if (std.mem.startsWith(u8, buf.items, "QUIT")) return;
                    const cl = std.mem.indexOf(u8, buf.items, "Content-Length: ") orelse return;
                    const eol = std.mem.indexOfPos(u8, buf.items, cl, "\r\n").?;
                    body_at = end + 4;
                    want = body_at + (std.fmt.parseInt(usize, buf.items[cl + 16 .. eol], 10) catch return);
                }
                if (buf.items.len >= want.?) {
                    c.got.appendSlice(std.testing.allocator, buf.items[body_at..want.?]) catch return;
                    c.posts += 1;
                    _ = conn.stream.write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") catch {};
                    break;
                }
            }
        }
    }

    fn done(c: *Collector) void {
        const s = std.net.tcpConnectToAddress(c.srv.listen_address) catch return;
        _ = s.write("QUIT\r\n\r\n") catch {};
        s.close();
        c.thread.join();
        c.srv.deinit();
        c.got.deinit(std.testing.allocator);
    }
};

test "e2e: traces: the caller's traceparent, a server span and the kernel's, no params" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var col = Collector{ .srv = try (try std.net.Address.parseIp("127.0.0.1", 0)).listen(.{ .reuse_address = true }) };
    col.thread = try std.Thread.spawn(.{}, Collector.run, .{&col});
    defer col.done();
    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}", .{col.srv.listen_address.getPort()});
    var ex = try vent.otel_exporter.Exporter.init(std.testing.allocator, try vent.otel_exporter.parseEndpoint(a, url), &.{.{ "service.name", .{ .str = "vent" } }}, "vent", "test");
    defer ex.deinit();
    try ex.start();
    const h = try Harness.start(std.testing.allocator, .{ .tracer = &ex });
    var stopped = false;
    defer if (!stopped) {
        ex.stop();
        h.stop();
    };

    const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const r = try h.raw(a, "GET /v1/q/finance/revenue?desde=1995-01-01 HTTP/1.1\r\nHost: t\r\ntraceparent: " ++ tp ++ "\r\nConnection: close\r\n\r\n");
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expect(std.mem.indexOf(u8, r.body, "\"trace_id\":\"4bf92f3577b34da6a3ce929d0e0e4736\"") != null);
    const off = try h.raw(a, "GET /v1/q/hello HTTP/1.1\r\nHost: t\r\ntraceparent: 00-11111111111111111111111111111111-00f067aa0ba902b7-00\r\nConnection: close\r\n\r\n");
    try std.testing.expectEqual(@as(u16, 200), off.status);
    _ = try h.get(a, "/healthz");
    _ = try h.get(a, "/v1/q/nope");
    _ = try h.raw(a, "LONGMETHODSECRETXYZ /v1/q/nope HTTP/1.1\r\nHost: t\r\ntraceparent: " ++ tp ++ "\r\nConnection: close\r\n\r\n");
    h.stop();
    ex.stop();
    stopped = true;

    const body = col.got.items;
    try std.testing.expectEqual(@as(usize, 1), col.posts);
    var tid: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&tid, "4bf92f3577b34da6a3ce929d0e0e4736");
    try std.testing.expectEqual(@as(usize, 4), std.mem.count(u8, body, &tid));
    try std.testing.expect(std.mem.indexOf(u8, body, &[_]u8{ 0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7 }) != null);
    for ([_][]const u8{ "GET /v1/q/finance/revenue", "kernel.acquire", "kernel.run", "http.route", "/v1/q/finance/revenue", "http.response.status_code", "vent.endpoint", "vent.kernel.pid", "service.name", "client.address", "network.peer.address", "127.0.0.1" }) |want| {
        if (std.mem.indexOf(u8, body, want) == null) {
            std.debug.print("no `{s}` in the spans\n", .{want});
            return error.TestMissing;
        }
    }
    try std.testing.expect(std.mem.indexOf(u8, body, "1995") == null);
    try std.testing.expect(std.mem.indexOf(u8, body, "desde") == null);
    try std.testing.expect(std.mem.indexOf(u8, body, "healthz") == null);
    var other: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&other, "11111111111111111111111111111111");
    try std.testing.expect(std.mem.indexOf(u8, body, &other) == null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\x2a\x03GET") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "nope") == null);
    try std.testing.expect(std.mem.indexOf(u8, body, "LONGMETHOD") == null);
    try std.testing.expect(std.mem.indexOf(u8, body, "_OTHER") != null);
    try std.testing.expectEqual(@as(u64, 5), ex.exported.load(.monotonic));
}

/// The access line of the request for `path` in `logged`.
fn lineFor(logged: []const u8, path: []const u8) ![]const u8 {
    var buf: [128]u8 = undefined;
    const key = try std.fmt.bufPrint(&buf, "\"path\":\"{s}\"", .{path});
    var it = std.mem.splitScalar(u8, logged, '\n');
    while (it.next()) |l| if (std.mem.indexOf(u8, l, key) != null) return l;
    std.debug.print("no access line for {s} in:\n{s}\n", .{ path, logged });
    return error.TestMissing;
}

fn holds(line: []const u8, part: []const u8) bool {
    return std.mem.indexOf(u8, line, part) != null;
}

test "e2e: the client is the connection, or what a trusted proxy's X-Forwarded-For names" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const plain = try tmp.dir.createFile("plain", .{ .read = true });
    defer plain.close();
    const h1 = try Harness.start(std.testing.allocator, .{ .log_fd = plain.handle });
    _ = try h1.raw(a, "GET /forged HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 203.0.113.9\r\nConnection: close\r\n\r\n");
    _ = try h1.raw(a, "GET /refused HTTP/1.1\r\nHost: t\r\nAuthorization: a\r\nAuthorization: b\r\nConnection: close\r\n\r\n");
    h1.stop();
    const l1 = try tmp.dir.readFileAlloc(a, "plain", 1 << 20);
    const forged = try lineFor(l1, "/forged");
    try std.testing.expect(holds(forged, "\"client\":\"127.0.0.1\"") and !holds(forged, "\"peer\"") and !holds(forged, "203.0.113.9"));
    try std.testing.expect(holds(l1, "\"msg\":\"request refused\"") and holds(l1, "\"reason\":\"more than one Authorization header; send one\",\"client\":\"127.0.0.1\""));

    const proxied = try tmp.dir.createFile("proxied", .{ .read = true });
    defer proxied.close();
    const trusted = [_]vent.ip.Cidr{ vent.ip.parseCidr("127.0.0.1").?, vent.ip.parseCidr("10.0.0.0/8").? };
    const h2 = try Harness.start(std.testing.allocator, .{ .log_fd = proxied.handle, .trusted = &trusted });
    _ = try h2.raw(a, "GET /via HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 6.6.6.6, 203.0.113.9\r\nConnection: close\r\n\r\n");
    _ = try h2.raw(a, "GET /chain HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 6.6.6.6, 203.0.113.9\r\nx-forwarded-for: 10.1.2.3\r\nConnection: close\r\n\r\n");
    _ = try h2.raw(a, "GET /six HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: [2001:DB8::7]:443\r\nConnection: close\r\n\r\n");
    _ = try h2.raw(a, "GET /junk HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 203.0.113.9, junk\r\nConnection: close\r\n\r\n");
    _ = try h2.raw(a, "GET /direct HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    h2.stop();
    const l2 = try tmp.dir.readFileAlloc(a, "proxied", 1 << 20);
    for ([_][]const u8{ "/via", "/chain" }) |path| {
        const l = try lineFor(l2, path);
        try std.testing.expect(holds(l, "\"client\":\"203.0.113.9\",\"peer\":\"127.0.0.1\"") and !holds(l, "6.6.6.6"));
    }
    try std.testing.expect(holds(try lineFor(l2, "/six"), "\"client\":\"2001:db8::7\",\"peer\":\"127.0.0.1\""));
    for ([_][]const u8{ "/junk", "/direct" }) |path| {
        const l = try lineFor(l2, path);
        try std.testing.expect(holds(l, "\"client\":\"127.0.0.1\"") and !holds(l, "\"peer\""));
    }
}

test "e2e: a param value basalt refuses is the client's 400, and never in the log" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const logf = try tmp.dir.createFile("log", .{ .read = true });
    defer logf.close();
    const h = try Harness.start(std.testing.allocator, .{ .log_fd = logf.handle });
    var stopped = false;
    defer if (!stopped) h.stop();
    const bad = try h.get(a, "/v1/q/stamped?at=SECRET-not-a-time");
    try std.testing.expectEqual(@as(u16, 400), bad.status);
    try std.testing.expectEqualStrings("bad_param", try bad.code(a));
    try std.testing.expect(std.mem.indexOf(u8, bad.body, "PARAM `at`") != null);
    const good = try h.get(a, "/v1/q/stamped?at=2020-01-02%2003:04:05");
    try std.testing.expectEqual(@as(u16, 200), good.status);
    h.stop();
    stopped = true;
    const logged = try tmp.dir.readFileAlloc(a, "log", 1 << 20);
    try std.testing.expect(std.mem.indexOf(u8, logged, "SECRET") == null);
    try std.testing.expect(std.mem.indexOf(u8, logged, "PARAM `at`") != null);
}

fn connectTo(h: *Harness) !std.net.Stream {
    return std.net.tcpConnectToAddress(try std.net.Address.parseIp("127.0.0.1", h.port));
}

/// Sends one keep-alive request on `s` and reads its whole answer.
fn keepAlive(s: std.net.Stream, a: std.mem.Allocator, target: []const u8) !Reply {
    try s.writeAll(try std.fmt.allocPrint(a, "GET {s} HTTP/1.1\r\nHost: t\r\n\r\n", .{target}));
    var got: std.ArrayList(u8) = .empty;
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = try s.read(&buf);
        if (n == 0) return error.TestClosed;
        try got.appendSlice(a, buf[0..n]);
        const end = std.mem.indexOf(u8, got.items, "\r\n\r\n") orelse continue;
        const cl = std.mem.indexOf(u8, got.items[0..end], "Content-Length: ") orelse return error.TestNoLength;
        const eol = std.mem.indexOfPos(u8, got.items, cl, "\r\n").?;
        const want = end + 4 + try std.fmt.parseInt(usize, got.items[cl + 16 .. eol], 10);
        if (got.items.len >= want) return Reply.parse(got.items[0..want]);
    }
}

/// Whether the server closed `s` within `ms`: a read that ends, not one that waits.
fn closedWithin(s: std.net.Stream, ms: i32) bool {
    var fds = [_]posix.pollfd{.{ .fd = s.handle, .events = posix.POLL.IN, .revents = 0 }};
    const n = posix.poll(&fds, ms) catch return false;
    if (n == 0) return false;
    var b: [16]u8 = undefined;
    const got = posix.read(s.handle, &b) catch return true;
    return got == 0;
}

test "e2e: connections that wait hold no worker: two workers serve past twenty idle ones" {
    const h = try Harness.start(std.testing.allocator, .{ .workers = 2 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var silent: [20]std.net.Stream = undefined;
    for (&silent) |*c| c.* = try connectTo(h);
    defer for (silent) |c| c.close();
    var kept: [4]std.net.Stream = undefined;
    for (&kept) |*c| {
        c.* = try connectTo(h);
        try std.testing.expectEqual(@as(u16, 200), (try keepAlive(c.*, a, "/v1/q/hello")).status);
    }
    defer for (kept) |c| c.close();
    std.Thread.sleep(100 * std.time.ns_per_ms);
    const t0 = std.time.milliTimestamp();
    try std.testing.expectEqual(@as(u16, 200), (try h.get(a, "/v1/q/hello")).status);
    try std.testing.expect(std.time.milliTimestamp() - t0 < 1000);
    try std.testing.expect(h.srv.stats.idle.load(.monotonic) >= 24);
    try std.testing.expectEqual(@as(u16, 200), (try keepAlive(kept[0], a, "/v1/q/hello")).status);
}

test "e2e: one address holds at most --per-ip connections; the next is closed unanswered" {
    const h = try Harness.start(std.testing.allocator, .{ .per_ip = 3, .accept_rate = 1000, .exempt_loopback = false });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var held: [3]std.net.Stream = undefined;
    for (&held) |*c| c.* = try connectTo(h);
    std.Thread.sleep(100 * std.time.ns_per_ms);
    const extra = try connectTo(h);
    defer extra.close();
    try std.testing.expect(closedWithin(extra, 1000));
    try std.testing.expectEqual(@as(u64, 1), h.srv.stats.refused_per_ip.load(.monotonic));
    held[0].close();
    std.Thread.sleep(100 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(u16, 200), (try h.get(a, "/healthz")).status);
    held[1].close();
    held[2].close();
}

test "e2e: one address opens at most --per-ip-rate connections a second, twice that at once" {
    const h = try Harness.start(std.testing.allocator, .{ .accept_rate = 2, .exempt_loopback = false });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var cs: [6]std.net.Stream = undefined;
    for (&cs) |*c| c.* = try connectTo(h);
    defer for (cs) |c| c.close();
    var refused: usize = 0;
    for (cs) |c| {
        if (closedWithin(c, 300)) refused += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), refused);
    try std.testing.expectEqual(@as(u64, 2), h.srv.stats.refused_rate.load(.monotonic));
    std.Thread.sleep(600 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(u16, 200), (try h.get(a, "/healthz")).status);
}

test "e2e: stalled handshakes take at most half the workers; a client already in is served" {
    const h = try Harness.start(std.testing.allocator, .{ .tls = true, .workers = 2, .head_timeout_ms = 3000 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const stream = try connectTo(h);
    defer stream.close();
    const Tls = std.crypto.tls.Client;
    const bufs = try a.alloc(u8, 4 * Tls.min_buffer_len);
    var sr = stream.reader(bufs[0..Tls.min_buffer_len]);
    var sw = stream.writer(bufs[Tls.min_buffer_len .. 2 * Tls.min_buffer_len]);
    var client = try Tls.init(sr.interface(), &sw.interface, .{ .host = .no_verification, .ca = .no_verification, .read_buffer = bufs[2 * Tls.min_buffer_len .. 3 * Tls.min_buffer_len], .write_buffer = bufs[3 * Tls.min_buffer_len ..] });
    const req = "GET /v1/q/hello HTTP/1.1\r\nHost: t\r\n\r\n";
    try client.writer.writeAll(req);
    try client.writer.flush();
    try sw.interface.flush();
    var buf: [4096]u8 = undefined;
    _ = try client.reader.readSliceShort(buf[0..1]);
    std.Thread.sleep(50 * std.time.ns_per_ms);
    _ = try client.reader.readSliceShort(buf[1..][0..@min(client.reader.bufferedLen(), buf.len - 1)]);

    var stalls: [3]std.net.Stream = undefined;
    for (&stalls) |*c| {
        c.* = try connectTo(h);
        try c.writeAll(&.{ 22, 3, 1, 1, 44, 1, 0, 1, 40, 3, 3 });
    }
    defer for (stalls) |c| c.close();
    std.Thread.sleep(200 * std.time.ns_per_ms);
    const t0 = std.time.milliTimestamp();
    try client.writer.writeAll(req);
    try client.writer.flush();
    try sw.interface.flush();
    const n = try client.reader.readSliceShort(buf[0..12]);
    try std.testing.expectEqualStrings("HTTP/1.1 200", buf[0..n]);
    try std.testing.expect(std.time.milliTimestamp() - t0 < 1000);
}

test "e2e: a stop closes the connections that wait, and counts none open or idle after" {
    const h = try Harness.start(std.testing.allocator, .{ .workers = 2 });
    var silent: [5]std.net.Stream = undefined;
    for (&silent) |*c| c.* = try connectTo(h);
    defer for (silent) |c| c.close();
    std.Thread.sleep(100 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(u64, 5), h.srv.stats.idle.load(.monotonic));
    h.srv.stop();
    h.srv.wait();
    try std.testing.expectEqual(@as(u64, 0), h.srv.stats.open.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), h.srv.stats.idle.load(.monotonic));
    for (silent) |c| try std.testing.expect(closedWithin(c, 1000));
    h.stop();
}

test "e2e: a stop refuses new connections and closes idle ones at once, while the request in flight is answered" {
    const h = try Harness.start(std.testing.allocator, .{});
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const idle = try connectTo(h);
    defer idle.close();
    try std.testing.expectEqual(@as(u16, 200), (try keepAlive(idle, a, "/healthz")).status);
    const busy = try connectTo(h);
    defer busy.close();
    try busy.writeAll("GET /v1/q/slow?upto=1500000000 HTTP/1.1\r\nHost: t\r\n\r\n");
    std.Thread.sleep(200 * std.time.ns_per_ms);
    h.srv.stop();
    try std.testing.expect(closedWithin(idle, 500));
    try std.testing.expectError(error.ConnectionRefused, connectTo(h));
    const answer = try drain(busy, a, 30_000);
    try std.testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 200 "));
    h.srv.wait();
    h.stop();
}

/// Reads `s` to its close or for at most `ms`.
fn drain(s: std.net.Stream, a: std.mem.Allocator, ms: i32) ![]const u8 {
    var got: std.ArrayList(u8) = .empty;
    var buf: [4096]u8 = undefined;
    const t0 = std.time.milliTimestamp();
    while (std.time.milliTimestamp() - t0 < ms) {
        var fds = [_]posix.pollfd{.{ .fd = s.handle, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&fds, 50) == 0) continue;
        const n = posix.read(s.handle, &buf) catch break;
        if (n == 0) break;
        try got.appendSlice(a, buf[0..n]);
    }
    return got.items;
}

test "e2e: heads and bodies dripped in hold no worker, and are served whole when the rest arrives" {
    const h = try Harness.start(std.testing.allocator, .{ .workers = 2 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var heads: [6]std.net.Stream = undefined;
    for (&heads) |*c| {
        c.* = try connectTo(h);
        try c.writeAll("GET /v1/q/hel");
    }
    defer for (heads) |c| c.close();
    const body = "{\"params\":{}}";
    var bodies: [6]std.net.Stream = undefined;
    for (&bodies) |*c| {
        c.* = try connectTo(h);
        try c.writeAll(try std.fmt.allocPrint(a, "POST /v1/q/hello HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body[0..4] }));
    }
    defer for (bodies) |c| c.close();
    std.Thread.sleep(200 * std.time.ns_per_ms);
    const t0 = std.time.milliTimestamp();
    try std.testing.expectEqual(@as(u16, 200), (try h.get(a, "/v1/q/hello")).status);
    try std.testing.expect(std.time.milliTimestamp() - t0 < 1000);
    try std.testing.expect(h.srv.stats.pending_bytes.load(.monotonic) > 0);
    for (heads) |c| try c.writeAll("lo HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    for (bodies) |c| try c.writeAll(body[4..]);
    for (heads) |c| try std.testing.expect(std.mem.startsWith(u8, try drain(c, a, 3000), "HTTP/1.1 200"));
    for (bodies) |c| try std.testing.expect(std.mem.startsWith(u8, try drain(c, a, 3000), "HTTP/1.1 200"));
    try std.testing.expectEqual(@as(u64, 0), h.srv.stats.pending_bytes.load(.monotonic));
}

test "e2e: a head that stays half in past its deadline is answered 408 by a worker" {
    const h = try Harness.start(std.testing.allocator, .{ .workers = 2, .head_timeout_ms = 800 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const c = try connectTo(h);
    defer c.close();
    try c.writeAll("GET /v1/q/hello HTTP/1.1\r\nHost:");
    try std.testing.expect(std.mem.startsWith(u8, try drain(c, a, 3000), "HTTP/1.1 408"));
}

test "e2e: requests half in hold at most --max-pending bytes; past it the connection is closed" {
    const h = try Harness.start(std.testing.allocator, .{ .workers = 2, .max_pending = 1200 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const filler = "GET /v1/q/hello HTTP/1.1\r\nHost: t\r\nX-Pad: " ++ "p" ** 400;
    var cs: [3]std.net.Stream = undefined;
    for (&cs) |*c| {
        c.* = try connectTo(h);
        try c.writeAll(filler);
        std.Thread.sleep(100 * std.time.ns_per_ms);
    }
    defer for (cs) |c| c.close();
    try std.testing.expect(closedWithin(cs[2], 1000));
    try std.testing.expectEqual(@as(u64, 1), h.srv.stats.dropped_pending.load(.monotonic));
    try cs[0].writeAll("\r\nConnection: close\r\n\r\n");
    try std.testing.expect(std.mem.startsWith(u8, try drain(cs[0], a, 3000), "HTTP/1.1 200"));
}

test "e2e: TLS records half in hold no worker, and the request is served whole after" {
    const h = try Harness.start(std.testing.allocator, .{ .tls = true, .workers = 2 });
    defer h.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const Tls = std.crypto.tls.Client;
    const Half = struct {
        stream: std.net.Stream,
        bufs: []u8,
        sr: std.net.Stream.Reader,
        sw: std.net.Stream.Writer,
        client: Tls,
        rest: []const u8,
    };
    var halves: [3]*Half = undefined;
    for (&halves) |*hp| {
        const x = try a.create(Half);
        x.stream = try connectTo(h);
        x.bufs = try a.alloc(u8, 4 * Tls.min_buffer_len);
        x.sr = x.stream.reader(x.bufs[0..Tls.min_buffer_len]);
        x.sw = x.stream.writer(x.bufs[Tls.min_buffer_len .. 2 * Tls.min_buffer_len]);
        x.client = try Tls.init(x.sr.interface(), &x.sw.interface, .{ .host = .no_verification, .ca = .no_verification, .read_buffer = x.bufs[2 * Tls.min_buffer_len .. 3 * Tls.min_buffer_len], .write_buffer = x.bufs[3 * Tls.min_buffer_len ..] });
        try x.client.writer.writeAll("GET /v1/q/hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        try x.client.writer.flush();
        const record = x.sw.interface.buffered();
        const cut = record.len / 2;
        try x.stream.writeAll(record[0..cut]);
        x.rest = try a.dupe(u8, record[cut..]);
        x.sw.interface.end = 0;
        hp.* = x;
    }
    defer for (halves) |x| x.stream.close();
    std.Thread.sleep(200 * std.time.ns_per_ms);
    const t0 = std.time.milliTimestamp();
    const r = try httpsExchange(h, a, "GET /v1/q/hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expect(std.time.milliTimestamp() - t0 < 1500);
    for (halves) |x| try x.stream.writeAll(x.rest);
    for (halves) |x| {
        var got: [12]u8 = undefined;
        const n = try x.client.reader.readSliceShort(&got);
        try std.testing.expectEqualStrings("HTTP/1.1 200", got[0..n]);
    }
}

test {
    _ = @import("cdc_test.zig");
}

test {
    _ = @import("github_test.zig");
}

/// A folder of endpoints declared with `-- @http`, writing to its own orders.csv.
fn methodsFolder(dir: std.fs.Dir) !void {
    try dir.makePath("orders");
    try dir.writeFile(.{ .sub_path = "orders/orders.csv", .data = "id,qty\n1,5\n2,7\n" });
    try dir.writeFile(.{ .sub_path = "orders/list.sql", .data = "-- @http GET returns=json,csv,tsv,ndjson,arrow,parquet,xlsx\nSELECT id, qty FROM 'orders.csv' ORDER BY id;\n" });
    try dir.writeFile(.{ .sub_path = "orders/create.sql", .data = 
        \\-- @http POST status=201
        \\PARAM id INT;
        \\PARAM qty INT;
        \\THROW '422 invalid: qty must be positive' WHEN $qty <= 0;
        \\INSERT INTO 'orders.csv' SELECT $id AS id, $qty AS qty;
        \\
    });
    try dir.writeFile(.{ .sub_path = "orders/get.sql", .data = 
        \\-- @http GET
        \\PARAM id INT;
        \\LET n = (SELECT count(*) AS c FROM 'orders.csv' WHERE id = $id);
        \\THROW '404 not_found: no such order' WHEN $n = 0;
        \\SELECT id, qty FROM 'orders.csv' WHERE id = $id;
        \\
    });
    try dir.writeFile(.{ .sub_path = "orders/remove.sql", .data = 
        \\-- @http DELETE status=204 empty=404
        \\PARAM id INT;
        \\DELETE FROM 'orders.csv' WHERE id = $id;
        \\
    });
    try dir.writeFile(.{ .sub_path = "orders/adjust.sql", .data = 
        \\-- @http PATCH
        \\PARAM id INT;
        \\PARAM qty INT;
        \\UPDATE 'orders.csv' SET qty = $qty WHERE id = $id;
        \\
    });
    try dir.makePath("orders/[id]");
    try dir.writeFile(.{ .sub_path = "orders/[id].sql", .data = 
        \\-- @http GET
        \\PARAM id INT;
        \\SELECT id, qty FROM 'orders.csv' WHERE id = $id;
        \\
    });
    try dir.writeFile(.{ .sub_path = "orders/[id]/qty.sql", .data = 
        \\-- @http PUT empty=404
        \\PARAM id INT;
        \\PARAM qty INT;
        \\UPDATE '../orders.csv' SET qty = $qty WHERE id = $id;
        \\
    });
    try dir.writeFile(.{ .sub_path = "orders/guarded.sql", .data = 
        \\-- @http GET
        \\PARAM boom BOOL DEFAULT false;
        \\THROW 'plain guard' WHEN $boom;
        \\SELECT 1 AS x;
        \\
    });
}

test "e2e: -- @http: methods, answer formats by Accept, statuses a THROW chooses, writes never cached, an empty write 404" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try methodsFolder(tmp.dir);
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const root = try tmp.dir.realpathAlloc(a, ".");
    const h = try Harness.start(std.testing.allocator, .{ .root = root, .cache_ttl_ms = 60_000 });
    defer h.stop();

    const json_list = try h.get(a, "/v1/q/orders/list");
    try std.testing.expectEqual(@as(u16, 200), json_list.status);
    try std.testing.expectEqualStrings("{\"id\":1,\"qty\":5},{\"id\":2,\"qty\":7}", try json_list.rows());
    const csv = try h.call(a, "GET", "/v1/q/orders/list", "Accept: text/csv\r\n", "");
    try std.testing.expectEqual(@as(u16, 200), csv.status);
    try std.testing.expectEqualStrings("id,qty\n1,5\n2,7\n", csv.body);
    try std.testing.expect(csv.hasLine("Content-Type: text/csv; charset=utf-8"));
    try std.testing.expect(csv.hasLine("Vent-Rows: 2"));
    const tsv = try h.call(a, "GET", "/v1/q/orders/list", "Accept: text/tab-separated-values, text/csv;q=0.5\r\n", "");
    try std.testing.expectEqualStrings("id\tqty\n1\t5\n2\t7\n", tsv.body);
    const nd = try h.call(a, "GET", "/v1/q/orders/list", "Accept: application/x-ndjson\r\n", "");
    try std.testing.expectEqualStrings("{\"id\":1,\"qty\":5}\n{\"id\":2,\"qty\":7}\n", nd.body);
    const arrow = try h.call(a, "GET", "/v1/q/orders/list", "Accept: application/vnd.apache.arrow.stream\r\n", "");
    try std.testing.expectEqual(@as(u16, 200), arrow.status);
    try std.testing.expect(arrow.hasLine("Content-Type: application/vnd.apache.arrow.stream"));
    try std.testing.expect(std.mem.startsWith(u8, arrow.body, "\xff\xff\xff\xff"));
    const pq = try h.call(a, "GET", "/v1/q/orders/list", "Accept: application/vnd.apache.parquet\r\n", "");
    try std.testing.expectEqual(@as(u16, 200), pq.status);
    try std.testing.expect(std.mem.startsWith(u8, pq.body, "PAR1") and std.mem.endsWith(u8, pq.body, "PAR1"));
    try std.testing.expect(pq.hasLine("Content-Disposition: attachment; filename=\"list.parquet\""));
    try std.testing.expect(pq.hasLine("Vent-Rows: 2"));
    const xl = try h.call(a, "GET", "/v1/q/orders/list", "Accept: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet\r\n", "");
    try std.testing.expectEqual(@as(u16, 200), xl.status);
    try std.testing.expect(std.mem.startsWith(u8, xl.body, "PK\x03\x04"));
    try std.testing.expect(xl.hasLine("Content-Disposition: attachment; filename=\"list.xlsx\""));
    const none = try h.call(a, "GET", "/v1/q/orders/list", "Accept: text/html\r\n", "");
    try std.testing.expectEqual(@as(u16, 406), none.status);
    try std.testing.expectEqualStrings("not_acceptable", try none.code(a));
    const wrong = try h.post(a, "/v1/q/orders/list", "{}");
    try std.testing.expectEqual(@as(u16, 405), wrong.status);
    try std.testing.expect(wrong.hasLine("Allow: GET"));

    const made = try h.post(a, "/v1/q/orders/create", "{\"id\":3,\"qty\":9}");
    try std.testing.expectEqual(@as(u16, 201), made.status);
    try std.testing.expect(std.mem.startsWith(u8, made.body, "{\"written\":{\"rows\":1},"));
    const again = try h.post(a, "/v1/q/orders/create", "{\"id\":3,\"qty\":9}");
    try std.testing.expectEqual(@as(u16, 201), again.status);
    const invalid = try h.post(a, "/v1/q/orders/create", "{\"id\":4,\"qty\":0}");
    try std.testing.expectEqual(@as(u16, 422), invalid.status);
    try std.testing.expectEqualStrings("invalid", try invalid.code(a));
    try std.testing.expect(std.mem.indexOf(u8, invalid.body, "\"msg\":\"qty must be positive\"") != null);
    const in_query = try h.post(a, "/v1/q/orders/create?id=5", "{\"qty\":1}");
    try std.testing.expectEqual(@as(u16, 400), in_query.status);
    const wrapped = try h.post(a, "/v1/q/orders/create", "{\"params\":{\"id\":5,\"qty\":1}}");
    try std.testing.expectEqual(@as(u16, 400), wrapped.status);
    try std.testing.expectEqualStrings("bad_param", try wrapped.code(a));
    const as_get = try h.get(a, "/v1/q/orders/create?id=5&qty=1");
    try std.testing.expectEqual(@as(u16, 405), as_get.status);
    try std.testing.expect(as_get.hasLine("Allow: POST"));

    const cached = try h.call(a, "GET", "/v1/q/orders/list", "Accept: text/csv\r\n", "");
    try std.testing.expectEqualStrings("id,qty\n1,5\n2,7\n", cached.body);
    const fresh = try h.call(a, "GET", "/v1/q/orders/get?id=3", "", "");
    try std.testing.expectEqual(@as(u16, 200), fresh.status);
    try std.testing.expectEqualStrings("{\"id\":3,\"qty\":9},{\"id\":3,\"qty\":9}", try fresh.rows());
    const missing = try h.get(a, "/v1/q/orders/get?id=99");
    try std.testing.expectEqual(@as(u16, 404), missing.status);
    try std.testing.expectEqualStrings("not_found", try missing.code(a));
    try std.testing.expect(std.mem.indexOf(u8, missing.body, "\"msg\":\"no such order\"") != null);

    const adjusted = try h.call(a, "PATCH", "/v1/q/orders/adjust", "Content-Type: application/json\r\n", "{\"id\":3,\"qty\":4}");
    try std.testing.expectEqual(@as(u16, 200), adjusted.status);
    try std.testing.expect(std.mem.startsWith(u8, adjusted.body, "{\"written\":{\"rows\":2},"));

    const gone = try h.call(a, "DELETE", "/v1/q/orders/remove?id=3", "", "");
    try std.testing.expectEqual(@as(u16, 204), gone.status);
    try std.testing.expectEqualStrings("", gone.body);
    try std.testing.expect(std.mem.indexOf(u8, gone.head, "Content-Length") == null);
    const with_body = try h.call(a, "DELETE", "/v1/q/orders/remove", "Content-Type: application/json\r\n", "{\"id\":3}");
    try std.testing.expectEqual(@as(u16, 400), with_body.status);
    const nothing = try h.call(a, "DELETE", "/v1/q/orders/remove?id=3", "", "");
    try std.testing.expectEqual(@as(u16, 404), nothing.status);
    try std.testing.expectEqualStrings("not_found", try nothing.code(a));
    const left = try tmp.dir.readFileAlloc(a, "orders/orders.csv", 1 << 16);
    try std.testing.expect(std.mem.indexOf(u8, left, "3,9") == null and std.mem.indexOf(u8, left, "2,7") != null);

    const by_path = try h.get(a, "/v1/q/orders/2");
    try std.testing.expectEqual(@as(u16, 200), by_path.status);
    try std.testing.expectEqualStrings("{\"id\":2,\"qty\":7}", try by_path.rows());
    try std.testing.expectEqualStrings("{\"id\":1,\"qty\":5},{\"id\":2,\"qty\":7}", try (try h.get(a, "/v1/q/orders/list")).rows());
    const not_int = try h.get(a, "/v1/q/orders/two");
    try std.testing.expectEqual(@as(u16, 400), not_int.status);
    try std.testing.expectEqualStrings("bad_param", try not_int.code(a));
    const twice = try h.get(a, "/v1/q/orders/2?id=1");
    try std.testing.expectEqual(@as(u16, 400), twice.status);
    try std.testing.expect(std.mem.indexOf(u8, twice.body, "comes from the path") != null);
    const set = try h.call(a, "PUT", "/v1/q/orders/2/qty", "Content-Type: application/json\r\n", "{\"qty\":70}");
    try std.testing.expectEqual(@as(u16, 200), set.status);
    try std.testing.expect(std.mem.startsWith(u8, set.body, "{\"written\":{\"rows\":1},"));
    try std.testing.expectEqual(@as(u16, 404), (try h.call(a, "PUT", "/v1/q/orders/99/qty", "Content-Type: application/json\r\n", "{\"qty\":1}")).status);
    try std.testing.expectEqual(@as(u16, 404), (try h.get(a, "/v1/q/orders/2/lines")).status);

    const hidden = try h.get(a, "/v1/q/orders/guarded?boom=true");
    try std.testing.expectEqual(@as(u16, 500), hidden.status);
    try std.testing.expectEqualStrings("query_failed", try hidden.code(a));
    try std.testing.expect(std.mem.indexOf(u8, hidden.body, "plain guard") == null);
}

test "e2e: -- @http: a header that does not read refuses the folder, naming the file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(.{ .sub_path = "bad.sql", .data = "-- @http POST returns=avro\nSELECT 1 AS x;\n" });
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const basalt = try findBasalt(std.testing.allocator);
    defer std.testing.allocator.free(basalt);
    var cat = try vent.catalog.load(std.testing.allocator, try tmp.dir.realpathAlloc(a, "."), basalt);
    defer cat.deinit();
    try std.testing.expect(cat.fatal());
    try std.testing.expectEqualStrings("bad.sql", cat.problems[0].file);
    try std.testing.expectEqualStrings("\"avro\" is no answer format; returns takes json, ndjson, csv, tsv, arrow, parquet or xlsx", cat.problems[0].msg);
}

/// `data` as a gzip member of stored deflate blocks, which basalt reads as any.
fn gzipStored(a: std.mem.Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, &.{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff });
    try out.append(a, 1);
    try out.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u16, @intCast(data.len))));
    try out.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u16, ~@as(u16, @intCast(data.len)))));
    try out.appendSlice(a, data);
    try out.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u32, std.hash.Crc32.hash(data))));
    try out.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u32, @intCast(data.len))));
    return out.items;
}

test "e2e: -- @http body=<types>: rows in the body reach the script as a file, in the type they came in" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("q/orders");
    try tmp.dir.makePath("bodies");
    try tmp.dir.writeFile(.{ .sub_path = "q/orders/orders.csv", .data = "id,qty\n1,5\n" });
    try tmp.dir.writeFile(.{ .sub_path = "q/orders/import.sql", .data = 
        \\-- @http POST body=csv,ndjson,parquet status=201
        \\PARAM body STRING;
        \\PARAM body_format STRING;
        \\PARAM bump INT DEFAULT 0;
        \\INSERT INTO 'orders.csv' SELECT id, qty + $bump AS qty FROM IDENTIFIER($body) WITH (format = $body_format);
        \\
    });
    try tmp.dir.writeFile(.{ .sub_path = "q/orders/small.sql", .data = 
        \\-- @http PUT body=csv body_max=32
        \\PARAM body STRING;
        \\INSERT INTO 'orders.csv' SELECT id, qty FROM IDENTIFIER($body) WITH (format = 'csv');
        \\
    });
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const bodies = try tmp.dir.realpathAlloc(a, "bodies");
    const h = try Harness.start(std.testing.allocator, .{ .root = try tmp.dir.realpathAlloc(a, "q"), .body_dir = bodies });
    defer h.stop();

    const csv = try h.call(a, "POST", "/v1/q/orders/import?bump=100", "Content-Type: text/csv\r\n", "id,qty\n10,1\n11,2\n");
    try std.testing.expectEqual(@as(u16, 201), csv.status);
    try std.testing.expect(std.mem.startsWith(u8, csv.body, "{\"written\":{\"rows\":2},"));
    const nd = try h.call(a, "POST", "/v1/q/orders/import", "Content-Type: application/x-ndjson\r\nContent-Encoding: gzip\r\n", try gzipStored(a, "{\"id\":12,\"qty\":3}\n"));
    try std.testing.expectEqual(@as(u16, 201), nd.status);
    try std.testing.expect(std.mem.startsWith(u8, nd.body, "{\"written\":{\"rows\":1},"));
    const rows = try tmp.dir.readFileAlloc(a, "q/orders/orders.csv", 1 << 16);
    try std.testing.expectEqualStrings("id,qty\n1,5\n10,101\n11,102\n12,3\n", rows);

    const html = try h.call(a, "POST", "/v1/q/orders/import", "Content-Type: text/html\r\n", "<p>");
    try std.testing.expectEqual(@as(u16, 415), html.status);
    try std.testing.expect(std.mem.indexOf(u8, html.body, "text/csv, application/x-ndjson, application/vnd.apache.parquet") != null);
    const pq_gz = try h.call(a, "POST", "/v1/q/orders/import", "Content-Type: application/vnd.apache.parquet\r\nContent-Encoding: gzip\r\n", "PAR1");
    try std.testing.expectEqual(@as(u16, 415), pq_gz.status);
    const br = try h.call(a, "POST", "/v1/q/orders/import", "Content-Type: text/csv\r\nContent-Encoding: br\r\n", "id\n1\n");
    try std.testing.expectEqual(@as(u16, 415), br.status);
    const named = try h.call(a, "POST", "/v1/q/orders/import?body=/etc/passwd", "Content-Type: text/csv\r\n", "id,qty\n1,1\n");
    try std.testing.expectEqual(@as(u16, 400), named.status);
    try std.testing.expectEqualStrings("bad_param", try named.code(a));
    const empty = try h.call(a, "POST", "/v1/q/orders/import", "Content-Type: text/csv\r\n", "");
    try std.testing.expectEqual(@as(u16, 400), empty.status);
    const big = try h.call(a, "PUT", "/v1/q/orders/small", "Content-Type: text/csv\r\n", "id,qty\n1,1\n2,2\n3,3\n4,4\n5,5\n6,6\n7,7\n8,8\n");
    try std.testing.expectEqual(@as(u16, 413), big.status);
    try std.testing.expectEqualStrings("body_too_large", try big.code(a));
    const small = try h.call(a, "PUT", "/v1/q/orders/small", "Content-Type: text/csv\r\n", "id,qty\n7,7\n");
    try std.testing.expectEqual(@as(u16, 200), small.status);

    var left = try tmp.dir.openDir("bodies", .{ .iterate = true });
    defer left.close();
    var it = left.iterate();
    try std.testing.expect(try it.next() == null);
}

test "e2e: -- @http body=<types>: a file that does not declare `PARAM body STRING` refuses the folder" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(.{ .sub_path = "nobody.sql", .data = "-- @http POST body=csv\nSELECT 1 AS x;\n" });
    try tmp.dir.writeFile(.{ .sub_path = "twotypes.sql", .data = "-- @http POST body=csv,ndjson\nPARAM body STRING;\nSELECT count(*) AS n FROM IDENTIFIER($body) WITH (format = 'csv');\n" });
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const basalt = try findBasalt(std.testing.allocator);
    defer std.testing.allocator.free(basalt);
    var cat = try vent.catalog.load(std.testing.allocator, try tmp.dir.realpathAlloc(a, "."), basalt);
    defer cat.deinit();
    try std.testing.expect(cat.fatal());
    try std.testing.expectEqual(@as(usize, 2), cat.problems.len);
    try std.testing.expectEqualStrings("a body of rows needs `PARAM body STRING;`, read with `FROM IDENTIFIER($body) WITH (format = 'csv')`", cat.problems[0].msg);
    try std.testing.expectEqualStrings("a body of rows needs `PARAM body_format STRING;`, read with `FROM IDENTIFIER($body) WITH (format = $body_format)`", cat.problems[1].msg);
}

test "e2e: -- @http path params: a template whose param the file lacks, or two that match the same paths, refuse the folder" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("a");
    try tmp.dir.writeFile(.{ .sub_path = "a/[x].sql", .data = "PARAM x INT;\nSELECT $x AS x;\n" });
    try tmp.dir.writeFile(.{ .sub_path = "a/[y].sql", .data = "PARAM y INT;\nSELECT $y AS y;\n" });
    try tmp.dir.writeFile(.{ .sub_path = "[k].sql", .data = "SELECT 1 AS one;\n" });
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const basalt = try findBasalt(std.testing.allocator);
    defer std.testing.allocator.free(basalt);
    var cat = try vent.catalog.load(std.testing.allocator, try tmp.dir.realpathAlloc(a, "."), basalt);
    defer cat.deinit();
    try std.testing.expect(cat.fatal());
    var lacks = false;
    var same = false;
    for (cat.problems) |p| {
        if (std.mem.eql(u8, p.msg, "the path param `[k]` needs `PARAM k` in the file, and a name other than body and body_format")) lacks = true;
        if (std.mem.eql(u8, p.msg, "`a/[x]` and `a/[y]` match the same paths; rename one")) same = true;
    }
    try std.testing.expect(lacks and same);
}

/// The text a tool call answered.
fn toolText(a: std.mem.Allocator, r: Reply) ![]const u8 {
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, r.body, .{});
    return v.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
}

/// Calls the MCP tool `name` with `args` (a JSON object) and gives its text.
fn tool(h: *Harness, a: std.mem.Allocator, key: ?[]const u8, name: []const u8, args: []const u8) ![]const u8 {
    return toolText(a, try mcpPost(h, a, key, try std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"{s}\",\"arguments\":{s}}}}}", .{ name, args })));
}

/// One MCP message POSTed to /mcp, with the key when given.
fn mcpPost(h: *Harness, a: std.mem.Allocator, key: ?[]const u8, body: []const u8) !Reply {
    const auth_line = if (key) |k| try std.fmt.allocPrint(a, "Authorization: Bearer {s}\r\n", .{k}) else "";
    return h.call(a, "POST", "/mcp", try std.fmt.allocPrint(a, "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n{s}", .{auth_line}), body);
}

test "e2e: MCP over HTTP with a tool an endpoint: initialize, the tools a key may see and call, answers and errors" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ops = vent.auth.newKey();
    const fin = vent.auth.newKey();
    const text = try std.fmt.allocPrint(a, "ops {s} *\nfin {s} finance/*\n", .{ vent.auth.hashHex(&ops), vent.auth.hashHex(&fin) });
    var why = vent.auth.Refusal{};
    var keys = vent.auth.Keys{ .arena = .init(std.testing.allocator), .callers = &.{} };
    defer keys.deinit();
    keys.callers = try vent.auth.parse(keys.arena.allocator(), text, "keys.txt", &why);
    const h = try Harness.start(std.testing.allocator, .{ .keys = &keys, .mcp_tools = .each });
    defer h.stop();

    const anon = try mcpPost(h, a, null, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
    try std.testing.expectEqual(@as(u16, 401), anon.status);
    try std.testing.expect(anon.hasLine("WWW-Authenticate: Bearer realm=\"vent\""));
    const get = try h.call(a, "GET", "/mcp", try std.fmt.allocPrint(a, "Authorization: Bearer {s}\r\n", .{&ops}), "");
    try std.testing.expectEqual(@as(u16, 405), get.status);
    try std.testing.expect(get.hasLine("Allow: POST"));

    const init = try mcpPost(h, a, &fin, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"t\",\"version\":\"1\"}}}");
    try std.testing.expectEqual(@as(u16, 200), init.status);
    const iv = try std.json.parseFromSliceLeaky(std.json.Value, a, init.body, .{});
    try std.testing.expectEqualStrings("2025-06-18", iv.object.get("result").?.object.get("protocolVersion").?.string);
    const note = try mcpPost(h, a, &fin, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
    try std.testing.expectEqual(@as(u16, 202), note.status);
    try std.testing.expectEqualStrings("", note.body);

    const fin_list = try mcpPost(h, a, &fin, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
    const fl = try std.json.parseFromSliceLeaky(std.json.Value, a, fin_list.body, .{});
    const tools = fl.object.get("result").?.object.get("tools").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), tools.len);
    try std.testing.expectEqualStrings("finance.revenue", tools[0].object.get("name").?.string);
    const req = tools[0].object.get("inputSchema").?.object.get("required").?.array.items;
    try std.testing.expectEqualStrings("desde", req[0].string);
    const ops_list = try mcpPost(h, a, &ops, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
    const ol = try std.json.parseFromSliceLeaky(std.json.Value, a, ops_list.body, .{});
    try std.testing.expect(ol.object.get("result").?.object.get("tools").?.array.items.len > 1);

    const call = try mcpPost(h, a, &fin, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"finance.revenue\",\"arguments\":{\"desde\":\"1995-06-01\",\"ate\":\"1995-06-30\"}}}");
    try std.testing.expectEqual(@as(u16, 200), call.status);
    const cv = try std.json.parseFromSliceLeaky(std.json.Value, a, call.body, .{});
    const res = cv.object.get("result").?.object;
    try std.testing.expect(!res.get("isError").?.bool);
    try std.testing.expect(res.get("structuredContent") == null);
    const said = try toolText(a, call);
    try std.testing.expect(std.mem.startsWith(u8, said, "{\"columns\":[\"l_shipmode\",\"revenue\",\"n\"],"));
    try std.testing.expect(std.mem.endsWith(u8, said, "\"rows\":[[\"AIR\",\"200.00\",1]]}"));

    const missing = try mcpPost(h, a, &fin, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"finance.revenue\",\"arguments\":{}}}");
    const mv = try std.json.parseFromSliceLeaky(std.json.Value, a, missing.body, .{});
    try std.testing.expect(mv.object.get("result").?.object.get("isError").?.bool);
    const told = try toolText(a, missing);
    try std.testing.expect(std.mem.indexOf(u8, told, "\"code\":\"bad_param\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, told, "Its params: ate date (default '1995-12-31'), desde date (required).") != null);

    const denied = try mcpPost(h, a, &fin, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"hello\",\"arguments\":{}}}");
    const dv = try std.json.parseFromSliceLeaky(std.json.Value, a, denied.body, .{});
    try std.testing.expectEqual(@as(i64, -32602), dv.object.get("error").?.object.get("code").?.integer);
    const unknown = try mcpPost(h, a, &ops, "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"resources/list\"}");
    const uv = try std.json.parseFromSliceLeaky(std.json.Value, a, unknown.body, .{});
    try std.testing.expectEqual(@as(i64, -32601), uv.object.get("error").?.object.get("code").?.integer);
    const badver = try h.call(a, "POST", "/mcp", try std.fmt.allocPrint(a, "Content-Type: application/json\r\nAuthorization: Bearer {s}\r\nMCP-Protocol-Version: 1999-01-01\r\n", .{&ops}), "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}");
    try std.testing.expectEqual(@as(u16, 400), badver.status);
}

test "e2e: MCP over stdio: one message a line, replies on their own lines, notifications unanswered" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const h = try Harness.start(std.testing.allocator, .{});
    defer h.stop();
    const input =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2099-01-01\"}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n" ++
        "\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"method\":\"tools/call\",\"params\":{\"name\":\"run\",\"arguments\":{\"name\":\"hello\"}}}\n" ++
        "not json\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}";
    var in: std.Io.Reader = .fixed(input);
    var out = std.Io.Writer.Allocating.init(a);
    try vent.cli.serveMcp(std.testing.allocator, &h.app, &in, &out.writer, &h.log);
    var lines = std.mem.splitScalar(u8, std.mem.trimRight(u8, out.written(), "\n"), '\n');
    var got: std.ArrayList(std.json.Value) = .empty;
    while (lines.next()) |l| try got.append(a, try std.json.parseFromSliceLeaky(std.json.Value, a, l, .{}));
    try std.testing.expectEqual(@as(usize, 4), got.items.len);
    try std.testing.expectEqualStrings(vent.mcp.versions[0], got.items[0].object.get("result").?.object.get("protocolVersion").?.string);
    try std.testing.expectEqualStrings("x", got.items[1].object.get("id").?.string);
    try std.testing.expect(!got.items[1].object.get("result").?.object.get("isError").?.bool);
    try std.testing.expectEqual(@as(i64, -32700), got.items[2].object.get("error").?.object.get("code").?.integer);
    try std.testing.expectEqual(@as(i64, 9), got.items[3].object.get("id").?.integer);
}

/// Sends one request to 127.0.0.1:`port` and reads the answer whole.
fn adminCall(a: std.mem.Allocator, port: u16, method: []const u8, target: []const u8, extra: []const u8, body: []const u8) !Reply {
    const s = try std.net.tcpConnectToAddress(try std.net.Address.parseIp("127.0.0.1", port));
    defer s.close();
    try s.writeAll(try std.fmt.allocPrint(a, "{s} {s} HTTP/1.1\r\nHost: t\r\n{s}Content-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ method, target, extra, body.len, body }));
    var out: std.ArrayList(u8) = .empty;
    var buf: [16 << 10]u8 = undefined;
    while (true) {
        const n = try posix.read(s.handle, &buf);
        if (n == 0) break;
        try out.appendSlice(a, buf[0..n]);
    }
    return Reply.parse(out.items);
}

test "e2e: the admin API makes, lists, changes and revokes callers, and shows their use" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(.{ .sub_path = "keys.txt", .data = "# callers\n" });
    const path = try tmp.dir.realpathAlloc(a, "keys.txt");
    var book = try vent.ledger.Ledger.init(std.testing.allocator, null, "t", .{});
    defer book.deinit();
    var reload = std.atomic.Value(bool).init(false);
    var token: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-token-0123456789", &token, .{});
    var adm = vent.admin.Admin{ .gpa = std.testing.allocator, .keys_path = path, .ledger = &book, .token = token, .reload = &reload };
    const listener = try vent.server.Listener.open(try std.net.Address.parseIp("127.0.0.1", 0));
    var srv = vent.server.Server(vent.admin.Admin){ .gpa = std.testing.allocator, .listener = listener, .cfg = .{ .workers = 2, .max_connections = 8, .max_body = 64 << 10 }, .handler = &adm };
    try srv.start();
    defer {
        srv.stop();
        srv.wait();
        srv.listener.close();
    }
    const port = listener.address.getPort();
    const auth_h = "Authorization: Bearer admin-token-0123456789\r\n";

    try std.testing.expectEqual(@as(u16, 401), (try adminCall(a, port, "GET", "/v1/callers", "", "")).status);
    try std.testing.expectEqual(@as(u16, 200), (try adminCall(a, port, "GET", "/healthz", "", "")).status);

    const made = try adminCall(a, port, "POST", "/v1/callers", auth_h, "{\"name\":\"bob\",\"grants\":[\"funds/*\"],\"options\":{\"budget\":5,\"rate\":\"10/s\"}}");
    try std.testing.expectEqual(@as(u16, 201), made.status);
    const key = (try std.json.parseFromSliceLeaky(struct { name: []const u8, key: []const u8 }, a, made.body, .{})).key;
    try std.testing.expect(reload.swap(false, .acq_rel));
    var why = vent.auth.Refusal{};
    var keys = try vent.auth.load(std.testing.allocator, path, &why);
    try std.testing.expectEqualStrings("bob", keys.byKey(key).?.name);
    try std.testing.expectEqual(@as(?u64, 5), keys.byKey(key).?.limits.budget);
    keys.deinit();
    try std.testing.expectEqual(@as(u16, 400), (try adminCall(a, port, "POST", "/v1/callers", auth_h, "{\"name\":\"bob\",\"grants\":[\"*\"]}")).status);
    try std.testing.expectEqual(@as(u16, 400), (try adminCall(a, port, "POST", "/v1/callers", auth_h, "{\"name\":\"eve\",\"grants\":[\"*\"],\"options\":{\"rate\":\"fast\"}}")).status);

    book.charge("bob", vent.ledger.dayOf(std.time.timestamp()), .{ .requests = 3, .cpu_ms = 2000 });
    const listed = try adminCall(a, port, "GET", "/v1/callers", auth_h, "");
    try std.testing.expectEqual(@as(u16, 200), listed.status);
    try std.testing.expect(std.mem.indexOf(u8, listed.body, "\"name\":\"bob\",\"kind\":\"key\",\"grants\":[\"funds/*\"],\"options\":{\"budget\":\"5\",\"rate\":\"10/s\"},\"month\":{\"requests\":3,") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed.body, "\"credits\":2.000000") != null);

    const changed = try adminCall(a, port, "PATCH", "/v1/callers/bob", auth_h, "{\"options\":{\"budget\":null,\"sql\":true,\"attr.role\":\"analyst\",\"cost\":true},\"grants\":[\"*\"]}");
    try std.testing.expectEqual(@as(u16, 200), changed.status);
    const text = try tmp.dir.readFileAlloc(a, "keys.txt", 1 << 16);
    try std.testing.expect(std.mem.startsWith(u8, text, "# callers\nbob "));
    try std.testing.expect(std.mem.endsWith(u8, text, " * rate=10/s sql=yes cost=yes attr.role=analyst\n"));
    try std.testing.expect(std.mem.indexOf(u8, changed.body, "\"cost\":\"yes\",\"attr.role\":\"analyst\"") != null);
    try std.testing.expectEqual(@as(u16, 400), (try adminCall(a, port, "PATCH", "/v1/callers/bob", auth_h, "{\"options\":{\"attr.role\":\"x\\neve cert *\"}}")).status);
    try std.testing.expectEqualStrings(text, try tmp.dir.readFileAlloc(a, "keys.txt", 1 << 16));
    try std.testing.expectEqual(@as(u16, 404), (try adminCall(a, port, "PATCH", "/v1/callers/nobody", auth_h, "{}")).status);

    const used = try adminCall(a, port, "GET", "/v1/usage?caller=bob", auth_h, "");
    try std.testing.expectEqual(@as(u16, 200), used.status);
    try std.testing.expect(std.mem.indexOf(u8, used.body, "\"caller\":\"bob\",\"usage\":{\"requests\":3,") != null);
    try std.testing.expectEqual(@as(u16, 400), (try adminCall(a, port, "GET", "/v1/usage?from=yesterday", auth_h, "")).status);

    try std.testing.expectEqual(@as(u16, 200), (try adminCall(a, port, "DELETE", "/v1/callers/bob", auth_h, "")).status);
    try std.testing.expectEqualStrings("# callers\n", try tmp.dir.readFileAlloc(a, "keys.txt", 1 << 16));
    try std.testing.expectEqual(@as(u16, 404), (try adminCall(a, port, "DELETE", "/v1/callers/bob", auth_h, "")).status);
}

/// A folder holding a prelude that serves tests/e2e/data/lineitem.csv as the view `lineitem`.
fn sqlPrelude(a: std.mem.Allocator, dir: std.fs.Dir) ![]const u8 {
    const csv = try std.fs.cwd().realpathAlloc(a, "tests/e2e/data/lineitem.csv");
    try dir.writeFile(.{ .sub_path = "prelude.sql", .data = try std.fmt.allocPrint(a, "-- Order lines, one row a line.\nCREATE VIEW lineitem AS SELECT * FROM '{s}';\n", .{csv}) });
    return dir.realpathAlloc(a, "prelude.sql");
}

test "e2e: /v1/sql runs a caller's own query over the prelude's tables, and nothing else" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const h = try Harness.start(std.testing.allocator, .{ .sql_prelude = try sqlPrelude(a, tmp.dir) });
    defer h.stop();

    const posted = try h.post(a, "/v1/sql", "{\"sql\":\"SELECT l_shipmode, count(*) AS n FROM lineitem WHERE l_shipdate >= $since GROUP BY ALL ORDER BY 1\",\"params\":{\"since\":\"1995-01-01\"}}");
    try std.testing.expectEqual(@as(u16, 200), posted.status);
    try std.testing.expectEqualStrings("{\"l_shipmode\":\"AIR\",\"n\":3},{\"l_shipmode\":\"MAIL\",\"n\":2},{\"l_shipmode\":\"SHIP\",\"n\":1},{\"l_shipmode\":\"TRUCK\",\"n\":1}", try posted.rows());
    try std.testing.expect(std.mem.indexOf(u8, posted.body, "\"cost\":{") != null);

    const got = try h.get(a, "/v1/sql?q=SELECT%20count(*)%20AS%20n%20FROM%20lineitem%20WHERE%20l_shipmode%20%3D%20$m&m=AIR");
    try std.testing.expectEqual(@as(u16, 200), got.status);
    try std.testing.expectEqualStrings("{\"n\":3}", try got.rows());
    const pq = try h.call(a, "GET", "/v1/sql?q=SELECT%20*%20FROM%20lineitem", "Accept: application/vnd.apache.parquet\r\n", "");
    try std.testing.expectEqual(@as(u16, 200), pq.status);
    try std.testing.expect(std.mem.startsWith(u8, pq.body, "PAR1") and std.mem.endsWith(u8, pq.body, "PAR1"));
    try std.testing.expect(pq.hasLine("Content-Disposition: attachment; filename=\"sql.parquet\""));
    const xl = try h.call(a, "GET", "/v1/sql?q=SELECT%20*%20FROM%20lineitem", "Accept: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet\r\n", "");
    try std.testing.expectEqual(@as(u16, 200), xl.status);
    try std.testing.expect(std.mem.startsWith(u8, xl.body, "PK\x03\x04"));
    try std.testing.expect(xl.hasLine("Content-Disposition: attachment; filename=\"sql.xlsx\""));

    const file = try h.get(a, "/v1/sql?q=SELECT%20*%20FROM%20'%2Fetc%2Fpasswd'");
    try std.testing.expectEqual(@as(u16, 400), file.status);
    try std.testing.expectEqualStrings("sql_refused", try file.code(a));
    try std.testing.expect(std.mem.indexOf(u8, file.body, "lineitem") != null);
    const env = try h.get(a, "/v1/sql?q=SELECT%20env('HOME')%20AS%20h");
    try std.testing.expectEqual(@as(u16, 400), env.status);
    try std.testing.expectEqualStrings("sql_refused", try env.code(a));
    const write = try h.post(a, "/v1/sql", "{\"sql\":\"LOAD INTO 'x.csv' AS SELECT * FROM lineitem\"}");
    try std.testing.expectEqual(@as(u16, 400), write.status);

    const typo = try h.get(a, "/v1/sql?q=SELECT%20nope%20FROM%20lineitem");
    try std.testing.expectEqual(@as(u16, 400), typo.status);
    try std.testing.expectEqualStrings("sql_failed", try typo.code(a));
    try std.testing.expect(std.mem.indexOf(u8, typo.body, "/") == null or std.mem.indexOf(u8, typo.body, "lineitem.csv") == null);
    const two = try h.post(a, "/v1/sql", "{\"sql\":\"SELECT 1 AS a; SELECT 2 AS b;\"}");
    try std.testing.expectEqual(@as(u16, 400), two.status);
    try std.testing.expectEqualStrings("one_query", try two.code(a));
    try std.testing.expectEqual(@as(u16, 400), (try h.post(a, "/v1/sql", "{\"sql\":\"SELECT $1\",\"params\":{\"1x\":1}}")).status);
    try std.testing.expectEqual(@as(u16, 400), (try h.post(a, "/v1/sql", "{\"params\":{}}")).status);

    const tables = try h.get(a, "/v1/sql/tables");
    try std.testing.expectEqual(@as(u16, 200), tables.status);
    try std.testing.expect(std.mem.indexOf(u8, tables.body, "\"name\":\"lineitem\",\"kind\":\"view\",\"doc\":\"Order lines, one row a line.\",\"columns\":[{\"column\":\"l_orderkey\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, tables.body, "lineitem.csv") == null);
    const m = try scrape(h, a);
    try std.testing.expect(has(m, "vent_requests_total{endpoint=\"sql\",code=\"200\"} 5"));
}

test "e2e: /v1/sql and the MCP sql tool serve only callers whose keys line says sql=yes" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const plain = vent.auth.newKey();
    const analyst = vent.auth.newKey();
    const text = try std.fmt.allocPrint(a, "plain {s} *\nanalyst {s} * sql=yes\n", .{ vent.auth.hashHex(&plain), vent.auth.hashHex(&analyst) });
    var why = vent.auth.Refusal{};
    var keys = vent.auth.Keys{ .arena = .init(std.testing.allocator), .callers = &.{} };
    defer keys.deinit();
    keys.callers = try vent.auth.parse(keys.arena.allocator(), text, "keys.txt", &why);
    var book = try vent.ledger.Ledger.init(std.testing.allocator, null, "t", .{});
    defer book.deinit();
    const h = try Harness.start(std.testing.allocator, .{ .keys = &keys, .ledger = &book, .sql_prelude = try sqlPrelude(a, tmp.dir) });
    defer h.stop();
    const q = "/v1/sql?q=SELECT%20count(*)%20AS%20n%20FROM%20lineitem";
    try std.testing.expectEqual(@as(u16, 401), (try h.get(a, q)).status);
    const no = try withAuth(h, a, q, &plain);
    try std.testing.expectEqual(@as(u16, 403), no.status);
    const yes = try withAuth(h, a, q, &analyst);
    try std.testing.expectEqual(@as(u16, 200), yes.status);
    try std.testing.expectEqualStrings("{\"n\":8}", try yes.rows());
    try std.testing.expectEqual(@as(u64, 1), book.month("analyst", vent.ledger.dayOf(std.time.timestamp())).requests);

    const list = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}";
    const plain_tools = try h.raw(a, try std.fmt.allocPrint(a, "POST /mcp HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ &plain, list.len, list }));
    try std.testing.expect(std.mem.indexOf(u8, plain_tools.body, "\"name\":\"sql\"") == null);
    const tools = try h.raw(a, try std.fmt.allocPrint(a, "POST /mcp HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ &analyst, list.len, list }));
    try std.testing.expect(std.mem.indexOf(u8, tools.body, "\"name\":\"sql\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, tools.body, "\"name\":\"find\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, tools.body, "l_orderkey") == null);
    const call = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"sql\",\"arguments\":{\"sql\":\"SELECT max(l_orderkey) AS k FROM lineitem WHERE l_shipmode = $m\",\"params\":{\"m\":\"AIR\"}}}}";
    const called = try h.raw(a, try std.fmt.allocPrint(a, "POST /mcp HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ &analyst, call.len, call }));
    try std.testing.expectEqual(@as(u16, 200), called.status);
    try std.testing.expect(std.mem.endsWith(u8, try toolText(a, called), "\"rows\":[[8]]}"));
    try std.testing.expect(std.mem.indexOf(u8, called.body, "\"isError\":false") != null);
}

test "e2e: the few MCP tools: find, describe, run and sql, compact answers cut at their limit, only what a key may see" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fin = vent.auth.newKey();
    const analyst = vent.auth.newKey();
    const text = try std.fmt.allocPrint(a, "fin {s} finance/*\nanalyst {s} * sql=yes\n", .{ vent.auth.hashHex(&fin), vent.auth.hashHex(&analyst) });
    var why = vent.auth.Refusal{};
    var keys = vent.auth.Keys{ .arena = .init(std.testing.allocator), .callers = &.{} };
    defer keys.deinit();
    keys.callers = try vent.auth.parse(keys.arena.allocator(), text, "keys.txt", &why);
    const h = try Harness.start(std.testing.allocator, .{ .keys = &keys, .sql_prelude = try sqlPrelude(a, tmp.dir), .cache_ttl_ms = 60_000 });
    defer h.stop();

    const listed = try mcpPost(h, a, &analyst, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
    const lv = try std.json.parseFromSliceLeaky(std.json.Value, a, listed.body, .{});
    const tools = lv.object.get("result").?.object.get("tools").?.array.items;
    try std.testing.expectEqual(@as(usize, 5), tools.len);
    for (tools, [_][]const u8{ "find", "describe", "run", "sql", "syntax" }) |got, want| try std.testing.expectEqualStrings(want, got.object.get("name").?.string);
    const fewer = try mcpPost(h, a, &fin, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
    const fv = try std.json.parseFromSliceLeaky(std.json.Value, a, fewer.body, .{});
    try std.testing.expectEqual(@as(usize, 3), fv.object.get("result").?.object.get("tools").?.array.items.len);

    try std.testing.expectEqualStrings("{\"endpoints\":[\"finance/revenue\"]}", try tool(h, a, &fin, "find", "{}"));
    const found = try tool(h, a, &analyst, "find", "{\"words\":\"order line\"}");
    try std.testing.expect(std.mem.indexOf(u8, found, "{\"name\":\"lineitem\",\"doc\":\"Order lines, one row a line.\"}") != null);
    const described = try tool(h, a, &analyst, "describe", "{\"names\":[\"finance/revenue\",\"lineitem\"]}");
    try std.testing.expect(std.mem.indexOf(u8, described, "{\"name\":\"desde\",\"type\":\"date\",\"required\":true,") != null);
    try std.testing.expect(std.mem.indexOf(u8, described, "\"columns\":{\"l_orderkey\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, try tool(h, a, &fin, "describe", "{\"names\":[\"hello\",\"lineitem\"]}"), "\"endpoint\"") == null);

    const one = "{\"name\":\"finance/revenue\",\"params\":{\"desde\":\"1995-01-01\"},\"limit\":1}";
    const cut = try tool(h, a, &fin, "run", one);
    try std.testing.expect(std.mem.indexOf(u8, cut, "\"rows\":[[\"AIR\",\"290.00\",2]],\"truncated\":true,\"note\":\"cut at 1 rows") != null);
    const whole = try tool(h, a, &fin, "run", "{\"name\":\"finance/revenue\",\"params\":{\"desde\":\"1995-01-01\"}}");
    try std.testing.expect(std.mem.endsWith(u8, whole, "[\"TRUCK\",\"10.00\",1]]}"));
    try std.testing.expectEqualStrings(cut, try tool(h, a, &fin, "run", one));
    try std.testing.expect(std.mem.indexOf(u8, try tool(h, a, &fin, "run", "{\"name\":\"hello\"}"), "\"code\":\"not_found\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, try tool(h, a, &fin, "run", "{\"name\":\"finance/revenue\",\"desde\":\"1995-01-01\"}"), "`desde` goes inside `params`") != null);
    try std.testing.expect(std.mem.indexOf(u8, try tool(h, a, &fin, "run", "{\"name\":\"finance/revenue\"}"), ", desde date (required).") != null);
    try std.testing.expect(std.mem.indexOf(u8, try tool(h, a, &fin, "run", "{\"name\":\"finance/revenue\",\"limit\":0}"), "`limit` is a whole number") != null);

    try std.testing.expect(std.mem.indexOf(u8, try tool(h, a, &analyst, "run", "{\"name\":\"sql\"}"), "`sql` is a tool of its own") != null);
    try std.testing.expect(std.mem.indexOf(u8, try tool(h, a, &analyst, "run", "{\"name\":\"lineitem\"}"), "`lineitem` is a table") != null);
    try std.testing.expect(std.mem.indexOf(u8, try tool(h, a, &fin, "run", "{\"name\":\"sql\"}"), "no endpoint `sql`") != null);
    const q = try tool(h, a, &analyst, "sql", "{\"sql\":\"SELECT l_orderkey AS k FROM lineitem ORDER BY 1\",\"limit\":2}");
    try std.testing.expect(std.mem.indexOf(u8, q, "\"rows\":[[1],[2]],\"truncated\":true") != null);
    const all = try tool(h, a, &analyst, "syntax", "{}");
    try std.testing.expect(std.mem.indexOf(u8, all, "\"date_diff\"") != null and std.mem.indexOf(u8, all, "\"median\"") != null);
    for ([_][]const u8{ "\"read_bytes\"", "\"table_history\"", "\"lines\"" }) |f| try std.testing.expect(std.mem.indexOf(u8, all, f) == null);
    const some = try tool(h, a, &analyst, "syntax", "{\"words\":\"date difference\"}");
    try std.testing.expect(std.mem.indexOf(u8, some, "\"name\":\"date_diff(") != null);
    try std.testing.expect(std.mem.indexOf(u8, some, "\"name\":\"abs(") == null);
    for (vent.dialect.guide) |g| {
        var args = std.Io.Writer.Allocating.init(a);
        try args.writer.writeAll("{\"sql\":");
        try vent.json.string(&args.writer, g.example);
        try args.writer.writeAll(if (std.mem.indexOf(u8, g.example, "$uf") != null) ",\"params\":{\"uf\":\"SP\"}}" else "}");
        const ran = try tool(h, a, &analyst, "sql", args.written());
        if (std.mem.indexOf(u8, ran, "\"rows\":[[") == null) {
            std.debug.print("the guide's example on {s} fails: {s}\n", .{ g.topic, ran });
            return error.TestGuideExample;
        }
    }
    const kept = try mcpPost(h, a, &fin, "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"syntax\",\"arguments\":{}}}");
    try std.testing.expect(std.mem.indexOf(u8, kept.body, "\"code\":-32602") != null);

    const denied = try mcpPost(h, a, &fin, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"sql\",\"arguments\":{\"sql\":\"SELECT 1\"}}}");
    try std.testing.expect(std.mem.indexOf(u8, denied.body, "\"code\":-32602") != null);
}

test "e2e: an answer cut for one caller's row limit is never served to another from the cache" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const thin = vent.auth.newKey();
    const full = vent.auth.newKey();
    const text = try std.fmt.allocPrint(a, "thin {s} * rows=1\nfull {s} *\n", .{ vent.auth.hashHex(&thin), vent.auth.hashHex(&full) });
    var why = vent.auth.Refusal{};
    var keys = vent.auth.Keys{ .arena = .init(std.testing.allocator), .callers = &.{} };
    defer keys.deinit();
    keys.callers = try vent.auth.parse(keys.arena.allocator(), text, "keys.txt", &why);
    const h = try Harness.start(std.testing.allocator, .{ .keys = &keys, .cache_ttl_ms = 60_000 });
    defer h.stop();
    const q = "/v1/q/finance/revenue?desde=1995-01-01";
    for (0..2) |_| {
        try std.testing.expectEqualStrings("{\"l_shipmode\":\"AIR\",\"revenue\":\"290.00\",\"n\":2}", try (try withAuth(h, a, q, &thin)).rows());
        try std.testing.expectEqualStrings(revenue_1995, try (try withAuth(h, a, q, &full)).rows());
    }
}

test "e2e: an answer cached for one profile is never another's, and a caller with attributes is not told what it cost" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const Who = struct { name: []const u8, options: []const u8, cached: bool, cost: bool, key: [vent.auth.key_len]u8 = undefined };
    var who = [_]Who{
        .{ .name = "sp", .options = "attr.role=analyst attr.state=SP", .cached = false, .cost = false },
        .{ .name = "sp-too", .options = "attr.state=SP attr.role=analyst", .cached = true, .cost = false },
        .{ .name = "rj", .options = "attr.role=analyst attr.state=RJ cost=yes", .cached = false, .cost = true },
        .{ .name = "anyone", .options = "", .cached = false, .cost = true },
        .{ .name = "anyone-too", .options = "cost=no", .cached = true, .cost = false },
        .{ .name = "shy", .options = "cost=no attr.role=x", .cached = false, .cost = false },
    };
    var text: std.ArrayList(u8) = .empty;
    for (&who) |*w| {
        w.key = vent.auth.newKey();
        try text.appendSlice(a, try std.fmt.allocPrint(a, "{s} {s} * sql=yes {s}\n", .{ w.name, vent.auth.hashHex(&w.key), w.options }));
    }
    var why = vent.auth.Refusal{};
    var keys = vent.auth.Keys{ .arena = .init(std.testing.allocator), .callers = &.{} };
    defer keys.deinit();
    keys.callers = try vent.auth.parse(keys.arena.allocator(), text.items, "keys.txt", &why);
    const h = try Harness.start(std.testing.allocator, .{ .keys = &keys, .cache_ttl_ms = 60_000, .sql_prelude = try sqlPrelude(a, tmp.dir) });
    defer h.stop();
    for ([_][]const u8{ "/v1/q/finance/revenue?desde=1995-01-01", "/v1/sql?q=SELECT%20count(*)%20AS%20n%20FROM%20lineitem" }) |q| for (&who) |*w| {
        const r = try withAuth(h, a, q, &w.key);
        try std.testing.expectEqual(@as(u16, 200), r.status);
        try std.testing.expectEqual(w.cached, std.mem.indexOf(u8, r.body, "\"cached\":true") != null);
        try std.testing.expectEqual(w.cost, std.mem.indexOf(u8, r.body, "\"cost\":") != null);
        try std.testing.expect(w.cost or std.mem.indexOf(u8, r.body, "row_groups") == null);
    };
}

fn sqlAs(h: *Harness, a: std.mem.Allocator, key: ?[]const u8, text: []const u8) !Reply {
    const body = try std.fmt.allocPrint(a, "{f}", .{std.json.fmt(.{ .sql = text }, .{})});
    return h.call(a, "POST", "/v1/sql", if (key) |k| try std.fmt.allocPrint(a, "Authorization: Bearer {s}\r\nContent-Type: application/json\r\n", .{k}) else "Content-Type: application/json\r\n", body);
}

test "e2e: SQL rules: each profile its rows, masks and tables, and no way round them" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("q/_lib");
    try tmp.dir.makeDir("made");
    try tmp.dir.writeFile(.{ .sub_path = "people.csv", .data = "id,state,cpf,pay,phone\n1,SP,11122233344,100,911\n2,RJ,55566677788,secret,922\n3,SP,99900011122,300,933\n4,MG,12312312312,secret,944\n" });
    try tmp.dir.writeFile(.{ .sub_path = "pay.csv", .data = "year,total\n2025,10\n2026,20\n" });
    try tmp.dir.writeFile(.{ .sub_path = "open.csv", .data = "n\n7\n" });
    try tmp.dir.writeFile(.{ .sub_path = "prelude.sql", .data = 
        \\CREATE FUNCTION sees_state(s) AS $s = $caller_state;
        \\CREATE FUNCTION hide(v) AS '***' || right($v, 2);
        \\-- Everyone.
        \\CREATE VIEW people AS SELECT id, state, CAST(cpf AS STRING) AS cpf, CAST(pay AS STRING) AS pay, CAST(phone AS STRING) AS phone FROM 'people.csv'; -- all; of them
        \\CREATE VIEW by_state AS SELECT state, count(*) AS n FROM people GROUP BY state;
        \\-- Pay.
        \\CREATE VIEW payroll AS SELECT * FROM 'pay.csv';
        \\CREATE VIEW last_pay AS SELECT max(total) AS total FROM payroll;
        \\CREATE VIEW mine AS SELECT $caller_name AS who FROM RANGE(1);
        \\CREATE FUNCTION in_states(s) AS $s IN $caller_state_list;
        \\CREATE VIEW areas AS SELECT id, state FROM 'people.csv';
        \\CREATE VIEW anyone AS SELECT * FROM 'open.csv';
        \\
    });
    try tmp.dir.writeFile(.{ .sub_path = "rules", .data = "exempt role=admin\npeople rows sees_state(state)\npeople mask cpf = hide(cpf)\npeople mask phone = 'hidden'\npayroll only role=hr,finance\nareas rows in_states(state)\n" });
    try tmp.dir.writeFile(.{ .sub_path = "q/raw.sql", .data = "SELECT id FROM '../people.csv' ORDER BY id;\n" });
    try tmp.dir.writeFile(.{ .sub_path = "q/fine.sql", .data = "SELECT n FROM '../open.csv';\n" });
    const Who = struct { name: []const u8, options: []const u8, key: [vent.auth.key_len]u8 = undefined };
    var who = [_]Who{
        .{ .name = "ana", .options = "attr.role=analyst attr.state=SP" },
        .{ .name = "rui", .options = "attr.role=hr attr.state=RJ" },
        .{ .name = "root", .options = "attr.role=admin" },
        .{ .name = "none", .options = "" },
        .{ .name = "bia", .options = "attr.role=analyst,hr attr.state=SP,MG" },
    };
    var text: std.ArrayList(u8) = .empty;
    for (&who) |*w| {
        w.key = vent.auth.newKey();
        try text.appendSlice(a, try std.fmt.allocPrint(a, "{s} {s} * sql=yes {s}\n", .{ w.name, vent.auth.hashHex(&w.key), w.options }));
    }
    var why = vent.auth.Refusal{};
    var keys = vent.auth.Keys{ .arena = .init(std.testing.allocator), .callers = &.{} };
    defer keys.deinit();
    keys.callers = try vent.auth.parse(keys.arena.allocator(), text.items, "keys.txt", &why);
    const h = try Harness.start(std.testing.allocator, .{
        .keys = &keys,
        .root = try tmp.dir.realpathAlloc(a, "q"),
        .cache_ttl_ms = 60_000,
        .body_dir = try tmp.dir.realpathAlloc(a, "made"),
        .sql_prelude = try tmp.dir.realpathAlloc(a, "prelude.sql"),
        .sql_rules = try tmp.dir.realpathAlloc(a, "rules"),
    });
    defer h.stop();
    const ana = &who[0].key;
    const rui = &who[1].key;
    const root = &who[2].key;
    const none = &who[3].key;
    const Case = struct { key: []const u8, sql: []const u8, rows: []const u8 };
    const all = "SELECT id, cpf FROM people ORDER BY id";
    for ([_]Case{
        .{ .key = ana, .sql = all, .rows = "{\"id\":1,\"cpf\":\"***44\"},{\"id\":3,\"cpf\":\"***22\"}" },
        .{ .key = rui, .sql = all, .rows = "{\"id\":2,\"cpf\":\"***88\"}" },
        .{ .key = root, .sql = "SELECT id, cpf FROM people WHERE id = 2", .rows = "{\"id\":2,\"cpf\":\"55566677788\"}" },
        .{ .key = ana, .sql = "SELECT phone FROM people WHERE id = 1", .rows = "{\"phone\":\"hidden\"}" },
        .{ .key = ana, .sql = "SELECT count(*) AS n FROM people WHERE phone = '911'", .rows = "{\"n\":0}" },
        .{ .key = ana, .sql = "SELECT * FROM people WHERE id = 1", .rows = "{\"id\":1,\"state\":\"SP\",\"cpf\":\"***44\",\"pay\":\"100\",\"phone\":\"hidden\"}" },
        .{ .key = root, .sql = "SELECT phone FROM people WHERE id = 1", .rows = "{\"phone\":\"911\"}" },
        .{ .key = none, .sql = "SELECT count(*) AS n FROM people", .rows = "{\"n\":0}" },
        .{ .key = ana, .sql = "SELECT state, n FROM by_state", .rows = "{\"state\":\"SP\",\"n\":2}" },
        .{ .key = ana, .sql = "SELECT count(*) AS n FROM people WHERE cpf = '11122233344'", .rows = "{\"n\":0}" },
        .{ .key = ana, .sql = "SELECT count(*) AS n FROM people WHERE cpf = '***44'", .rows = "{\"n\":1}" },
        .{ .key = ana, .sql = "SELECT count(*) AS n FROM people WHERE state = 'RJ' OR true", .rows = "{\"n\":2}" },
        .{ .key = ana, .sql = "SELECT sum(CAST(pay AS INT)) AS n FROM people", .rows = "{\"n\":400}" },
        .{ .key = ana, .sql = "SELECT count(*) AS n FROM people WHERE CAST(pay AS INT) > 0", .rows = "{\"n\":2}" },
        .{ .key = ana, .sql = "SELECT max(a.id) AS n FROM people a JOIN people b ON CAST(a.pay AS INT) = CAST(b.pay AS INT)", .rows = "{\"n\":3}" },
        .{ .key = ana, .sql = "SELECT CAST(pay AS INT) AS n FROM people ORDER BY n DESC LIMIT 1", .rows = "{\"n\":300}" },
        .{ .key = rui, .sql = "SELECT total FROM last_pay", .rows = "{\"total\":20}" },
        .{ .key = ana, .sql = "SELECT who FROM mine", .rows = "{\"who\":\"ana\"}" },
        .{ .key = &who[4].key, .sql = "SELECT state, count(*) AS n FROM areas GROUP BY state ORDER BY state", .rows = "{\"state\":\"MG\",\"n\":1},{\"state\":\"SP\",\"n\":2}" },
        .{ .key = &who[4].key, .sql = "SELECT count(*) AS n FROM people", .rows = "{\"n\":0}" },
        .{ .key = &who[4].key, .sql = "SELECT total FROM last_pay", .rows = "{\"total\":20}" },
        .{ .key = ana, .sql = "SELECT count(*) AS n FROM areas", .rows = "{\"n\":2}" },
        .{ .key = none, .sql = "SELECT count(*) AS n FROM areas", .rows = "{\"n\":0}" },
        .{ .key = none, .sql = "SELECT n FROM anyone", .rows = "{\"n\":7}" },
    }) |c| {
        const r = try sqlAs(h, a, c.key, c.sql);
        if (r.status != 200) std.debug.print("{s}: {s}\n", .{ c.sql, r.body });
        try std.testing.expectEqual(@as(u16, 200), r.status);
        try std.testing.expectEqualStrings(c.rows, try r.rows());
    }
    for ([_][]const u8{
        "SELECT * FROM payroll",
        "SELECT * FROM last_pay",
        "SELECT * FROM 'people.csv'",
        "SELECT * FROM 'pay.csv'",
        "LET caller_state = 'RJ'; SELECT * FROM people",
        "CREATE OR REPLACE FUNCTION sees_state(s) AS true; SELECT * FROM people",
        "CREATE OR REPLACE VIEW people AS SELECT * FROM 'people.csv'; SELECT * FROM people",
    }) |q| {
        const r = try sqlAs(h, a, ana, q);
        try std.testing.expectEqual(@as(u16, 400), r.status);
        for ([_][]const u8{ "secret", "RJ,", "55566677788" }) |leak| try std.testing.expect(std.mem.indexOf(u8, r.body, leak) == null);
    }
    const gone = try sqlAs(h, a, ana, "SELECT * FROM payroll");
    const never = try sqlAs(h, a, ana, "SELECT * FROM paynull");
    const cut = std.mem.indexOf(u8, gone.body, "trace_id").?;
    try std.testing.expectEqualStrings(try std.mem.replaceOwned(u8, a, never.body[0..cut], "paynull", "payroll"), gone.body[0..cut]);
    const forged = try h.call(a, "POST", "/v1/sql", try std.fmt.allocPrint(a, "Authorization: Bearer {s}\r\nContent-Type: application/json\r\n", .{ana}), "{\"sql\":\"SELECT count(*) AS n FROM people\",\"params\":{\"caller_state\":\"RJ\",\"caller_role\":\"admin\"}}");
    try std.testing.expectEqual(@as(u16, 400), forged.status);

    const listed = try withAuth(h, a, "/v1/sql/tables", ana);
    try std.testing.expect(std.mem.indexOf(u8, listed.body, "\"people\"") != null and std.mem.indexOf(u8, listed.body, "Everyone.") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed.body, "pay.") == null and std.mem.indexOf(u8, listed.body, "payroll") == null and std.mem.indexOf(u8, listed.body, "last_pay") == null);
    try std.testing.expect(std.mem.indexOf(u8, (try withAuth(h, a, "/v1/sql/tables", rui)).body, "payroll") != null);
    const find = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"find\",\"arguments\":{\"query\":\"pay payroll people raw fine\"}}}";
    const found = try mcpPost(h, a, ana, find);
    try std.testing.expect(std.mem.indexOf(u8, found.body, "payroll") == null and std.mem.indexOf(u8, found.body, "raw") == null);
    try std.testing.expect(std.mem.indexOf(u8, (try mcpPost(h, a, rui, find)).body, "payroll") != null);

    try std.testing.expectEqual(@as(u16, 403), (try withAuth(h, a, "/v1/q/raw", ana)).status);
    try std.testing.expectEqual(@as(u16, 403), (try withAuth(h, a, "/v1/q/raw", none)).status);
    try std.testing.expectEqual(@as(u16, 200), (try withAuth(h, a, "/v1/q/raw", root)).status);
    try std.testing.expectEqual(@as(u16, 200), (try withAuth(h, a, "/v1/q/fine", ana)).status);
    const eps = try withAuth(h, a, "/v1/q", ana);
    try std.testing.expect(std.mem.indexOf(u8, eps.body, "\"raw\"") == null and std.mem.indexOf(u8, eps.body, "\"fine\"") != null);
    const call_raw = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"run\",\"arguments\":{\"endpoint\":\"raw\"}}}";
    try std.testing.expect(std.mem.indexOf(u8, (try mcpPost(h, a, ana, call_raw)).body, "\"isError\":true") != null);
}

test "e2e: SQL rules hold for callers without keys, and rules basalt refuses stop the start" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makeDir("made");
    const made = try tmp.dir.realpathAlloc(a, "made");
    const pre = try sqlPrelude(a, tmp.dir);
    try tmp.dir.writeFile(.{ .sub_path = "rules", .data = "lineitem rows l_shipmode = $caller_mode\n" });
    const h = try Harness.start(std.testing.allocator, .{ .sql_prelude = pre, .sql_rules = try tmp.dir.realpathAlloc(a, "rules"), .body_dir = made });
    defer h.stop();
    try std.testing.expectEqualStrings("{\"n\":0}", try (try sqlAs(h, a, null, "SELECT count(*) AS n FROM lineitem")).rows());
    try std.testing.expectEqual(@as(u16, 403), (try h.get(a, "/v1/q/finance/revenue?desde=1995-01-01")).status);
    for ([_][]const u8{ "lineitem mask nope = 1\n", "lineitem rows nope = 1\n", "lineitem rows no_such_function(l_shipmode)\n" }) |bad| {
        try tmp.dir.writeFile(.{ .sub_path = "bad", .data = bad });
        var why = vent.sql.Refusal{};
        try std.testing.expectError(error.Refused, vent.sql.Served.open(std.testing.allocator, &h.pools, pre, try tmp.dir.realpathAlloc(a, "bad"), made, 20_000, null, &why));
        try std.testing.expect(std.mem.indexOf(u8, why.msg, "with the rules of") != null);
    }
}

/// A keeper over tests/e2e/data/fake_store.py, whose refreshes go as `script` says.
const FakeStore = struct {
    tmp: std.testing.TmpDir,
    arena: std.heap.ArenaAllocator,
    log: vent.log.Log,
    metrics: vent.metrics.Metrics,
    keeper: vent.copies.Keeper,

    fn start(self: *FakeStore, script: []const u8) !void {
        self.tmp = std.testing.tmpDir(.{});
        self.arena = .init(std.testing.allocator);
        const a = self.arena.allocator();
        try self.tmp.dir.makeDir("store");
        try self.tmp.dir.writeFile(.{ .sub_path = "store/script", .data = script });
        const text = "CREATE MATERIALIZED VIEW jobs REFRESH EVERY 1 SECOND AS SELECT * FROM 's3://b/jobs.parquet';\nCREATE MATERIALIZED VIEW trade REFRESH EVERY 1 HOUR AS SELECT * FROM 's3://b/trade/';\nCREATE VIEW plain AS SELECT 1 AS a;\n";
        try self.tmp.dir.writeFile(.{ .sub_path = "prelude.sql", .data = text });
        const f = try self.tmp.dir.createFile("log", .{});
        self.log = .{ .fd = f.handle };
        self.metrics = vent.metrics.Metrics.init(std.testing.allocator);
        self.keeper = (try vent.copies.Keeper.init(std.testing.allocator, try vent.sql.tablesOf(a, text), .{
            .basalt = try std.fs.cwd().realpathAlloc(a, "tests/e2e/data/fake_store.py"),
            .prelude = try self.tmp.dir.realpathAlloc(a, "prelude.sql"),
            .store = try self.tmp.dir.realpathAlloc(a, "store"),
            .keep_free = 4096,
            .log = &self.log,
            .retry_ms = 100,
        })).?;
        self.metrics.copies = &self.keeper;
        try self.keeper.start();
    }

    fn read(self: *FakeStore, name: []const u8) ![]const u8 {
        return self.tmp.dir.readFileAlloc(self.arena.allocator(), name, 1 << 20);
    }

    /// Waits until the file `name` holds `text` `n` times.
    fn until(self: *FakeStore, name: []const u8, text: []const u8, n: usize) !void {
        const deadline = std.time.milliTimestamp() + 15_000;
        while (std.time.milliTimestamp() < deadline) : (std.Thread.sleep(50 * std.time.ns_per_ms)) {
            const got = self.read(name) catch continue;
            if (std.mem.count(u8, got, text) >= n) return;
        }
        std.debug.print("{s} never held `{s}` {d} times: {s}\n", .{ name, text, n, try self.read(name) });
        return error.TestTimedOut;
    }

    fn stop(self: *FakeStore) void {
        self.keeper.deinit();
        self.metrics.deinit();
        posix.close(self.log.fd);
        self.arena.deinit();
        self.tmp.cleanup();
    }
};

test "e2e: materialized views: each is refreshed when due, by one kernel that may write the store" {
    var s: FakeStore = undefined;
    try s.start("jobs=copied,trade=skipped\njobs=unchanged\njobs=unreachable\njobs=unreachable\njobs=busy");
    defer s.stop();
    try s.until("store/seen", "refresh ", 5);
    const seen = try s.read("store/seen");
    try std.testing.expect(std.mem.indexOf(u8, seen, "--store-write --store-keep-free 4096\nrefresh jobs, trade\nrefresh jobs\nrefresh jobs\n") != null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, seen, "start "));
    std.Thread.sleep(200 * std.time.ns_per_ms);
    const said = try s.read("log");
    errdefer std.debug.print("log: {s}\n", .{said});
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, said, "\"outcome\":\"copied\""));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, said, "\"outcome\":\"unreachable\""));
    try std.testing.expect(std.mem.indexOf(u8, said, "\"view\":\"trade\",\"outcome\":\"skipped\"") != null and std.mem.indexOf(u8, said, "said so") != null);
    var aw = std.Io.Writer.Allocating.init(s.arena.allocator());
    try s.metrics.write(&aw.writer);
    for ([_][]const u8{ "vent_store_refreshes_total{outcome=\"unreachable\"} 2", "vent_store_copied_bytes_total 1000", "vent_store_limit_seconds{view=\"trade\"} 7200", "vent_store_limit_seconds{view=\"jobs\"} 300", "vent_store_checked_timestamp_seconds{view=\"jobs\"} 1", "vent_store_view_outcome{view=\"trade\",outcome=\"skipped\"} 1", "vent_store_restarts_total 0" }) |line| {
        if (std.mem.indexOf(u8, aw.written(), line) == null) {
            std.debug.print("no `{s}` in the metrics\n", .{line});
            return error.TestExpectedMetric;
        }
    }
    try std.testing.expect(std.mem.indexOf(u8, aw.written(), "vent_store_checked_timestamp_seconds{view=\"trade\"}") == null);
}

test "e2e: materialized views: a kernel that dies or refuses is started again and every view asked about, and a hung one does not hold up vent's end" {
    var s: FakeStore = undefined;
    try s.start("die\nrefuse\njobs=copied,trade=copied\nhang");
    var running = true;
    defer if (running) s.stop();
    try s.until("store/seen", "refresh ", 4);
    const seen = try s.read("store/seen");
    try std.testing.expectEqual(@as(usize, 3), std.mem.count(u8, seen, "start "));
    try std.testing.expectEqual(@as(usize, 3), std.mem.count(u8, seen, "refresh jobs, trade\n"));
    const t0 = std.time.milliTimestamp();
    running = false;
    s.stop();
    try std.testing.expect(std.time.milliTimestamp() - t0 < 4000);
}
