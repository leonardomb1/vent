//! The HTTP API:
//!
//!   GET  /healthz              `{"ok":true}`
//!   GET  /v1/q                 every endpoint and its params
//!   GET  /v1/q/<name>?k=v      runs <name>.sql, params from the query string
//!   POST /v1/q/<name>          runs it, params from `{"params":{...}}`
//!   POST /mcp                  the endpoints as MCP tools (mcp.zig)
//!   POST /v1/sql               the caller's own SQL, `{"sql":"...","params":{...}}`,
//!                              in kernels sandboxed with --sql-prelude (sql.zig)
//!   GET  /v1/sql?q=...&k=v     the same, its params strings from the query string
//!   GET  /v1/sql/tables        the tables SQL may read, with their columns
//!
//! A file whose first line is `-- @http <METHOD> ...` takes that method alone,
//! its params where the line says, and answers in the formats it lists
//! (route.zig): Accept picks one, 406 when it names none. A run answers
//! `{"rows":[...],"stats":{...},"trace_id":"..."}`, rows spliced from the
//! kernel's NDJSON lines as they are, never decoded and encoded again; in another
//! format the kernel's bytes as they are, the row count and a cut in headers; a
//! write that gives no result `{"written":{"rows":n},...}`, n the rows it loaded.
//! An error answers `{"error":{"status":...,"code":"...","msg":"..."},"trace_id":"..."}`.
//! A body of rows is written to a file of its own in the private body folder,
//! named to the script as `$body` (`$body_format` its type) and deleted when the
//! run ends, answered or not.
//! A fired THROW whose message reads `<4xx> <code>: <text>` is that error, the
//! text the script's own: the kernel marks it thrown, so no other message can
//! pass for one.
//! What a kernel says when a query fails goes to the log, not to the client: it
//! can name files, hosts and tables a caller has no business seeing, so the
//! client gets the trace id to ask about it with. The log gets it with the
//! request's param values taken out (`redact`): basalt quotes a value it cannot
//! read, and the log never holds one. A value basalt refuses for its PARAM's type
//! (vent cannot judge a timestamp exactly) is the client's 400, with basalt's
//! words, which hold only the client's own value.
//!
//! With a keys file a caller proves who it is, with `Authorization: Bearer <key>`
//! or a client certificate whose name the file lists, before anything else is
//! said: an unknown caller gets 401 even for a path that does not exist, a known
//! one 403 for an endpoint its grants do not cover, and `GET /v1/q` lists only
//! the endpoints it may call. `/healthz` stays open. The access line then names
//! the caller (never its key) and an HMAC of the params under a key made at
//! start, which tells equal requests of one run apart without keeping what they
//! asked: a plain hash of a date or a small id could be guessed back, a keyed one
//! cannot without the key, which never leaves the process.
//!
//! Each line names the `client`: the connection's address, or behind a proxy
//! given in `--trusted-proxy` the address its X-Forwarded-For names (ip.zig's
//! rule), with the proxy as `peer`. A header from any other address is ignored,
//! so a client cannot choose what the log says of it. The limits per address
//! still count connections, which a proxy shares between its clients.
//!
//! A request may carry a W3C `traceparent`; its trace id then becomes the
//! request's, in the answer and the log too. With an OTLP exporter a request that
//! is sampled (the caller's flag when it sent one, else `--otlp-sample` of trace
//! ids) gives a server span, with `kernel.acquire` and `kernel.run` under it when
//! a kernel ran; /healthz gives none. Its attributes follow OpenTelemetry's HTTP
//! and TLS conventions, and add the caller, endpoint, rows and cache use: never
//! a param, the query string or a key. A method HTTP does not define is named
//! `_OTHER`, so a client cannot choose a span's name. A span's times are one
//! wall-clock reading at the start and the monotonic clock after it, so a clock
//! step cannot turn a span inside out.
//!
//! A run is watched to its end: the kernel's frames, the request's deadline and
//! the client's socket together. A client that hangs up or a deadline that
//! passes cancels the run in the kernel; a kernel that does not stop within the
//! grace is killed. An endpoint answers one result: a file whose run gives two is
//! cancelled and reported, never answered with half of what it computed.

const std = @import("std");
const clock = @import("../base/clock.zig");
const netip = @import("../base/ip.zig");
const server = @import("../http/server.zig");
const tls = @import("../tls/server.zig");
const request = @import("../http/request.zig");
const url = @import("../http/url.zig");
const json = @import("../base/json.zig");
const routing = @import("route.zig");
const mcp = @import("mcp.zig");
const agent = @import("agent.zig");
const build_options = @import("build_options");
const trace = @import("../base/trace.zig");
const protocol = @import("../kernel/protocol.zig");
const kernel = @import("../kernel/kernel.zig");
const catalog = @import("catalog.zig");
const params = @import("params.zig");
const pool = @import("pool.zig");
const live = @import("live.zig");
const cache = @import("cache.zig");
const log = @import("log.zig");
const auth = @import("auth.zig");
const ledger = @import("ledger.zig");
const metrics = @import("metrics.zig");
const sql_mod = @import("sql.zig");
const rules = @import("rules.zig");
const proto = @import("../otel/proto.zig");
const otlp = @import("../otel/otlp.zig");
const exporter = @import("../otel/exporter.zig");

pub const Config = struct {
    max_rows: u64 = 100_000,
    timeout_ms: u64 = 30_000,
    queue_timeout_ms: u64 = 5_000,
    cancel_grace_ms: u64 = 5_000,
    max_response: usize = 64 << 20,
    /// The private folder a request body of rows is written to for its run;
    /// empty when none was made, and such an endpoint is then unavailable.
    body_dir: []const u8 = "",
};

const json_type = "application/json";

/// What the access line reports of a request.
pub const Access = struct {
    /// The generation of the served folder the request was admitted to.
    gen: *const live.Gen,
    /// Who sent the request, and the trusted proxy it came through, if any.
    client: netip.Addr = 0,
    proxy: ?netip.Addr = null,
    /// The catalog endpoint the path names, known or not to the caller.
    index: ?usize = null,
    /// What the path gives its template's `[param]` segments.
    path_params: []const catalog.PathParam = &.{},
    endpoint: []const u8 = "",
    rows: u64 = 0,
    cached: bool = false,
    pid: i64 = 0,
    scan: ?protocol.ScanCache = null,
    /// What the run cost, as its kernel reported it.
    cost: ?protocol.Cost = null,
    /// The caller's limits from its keys file line.
    limits: auth.Limits = .{},
    /// The caller's attributes, as the response cache tells profiles apart.
    profile: auth.Profile = auth.no_profile,
    attrs: []const auth.Attr = &.{},
    /// Whether the answer says what its run cost.
    told_cost: bool = true,
    /// The counters the request is counted under when it names no catalog endpoint.
    stats: ?*metrics.PerEndpoint = null,
    who: []const u8 = "",
    how: []const u8 = "",
    params_mac: ?[32]u8 = null,
    /// Monotonic nanoseconds of the wait for a kernel and of the run in it.
    queue_ns: ?[2]i64 = null,
    run_ns: ?[2]i64 = null,
};

/// A span's clock: the wall time once, at the start, then the monotonic clock.
const SpanClock = struct {
    wall: u64,
    mono: i64,

    fn at(self: SpanClock, mono: i64) u64 {
        return self.wall + @as(u64, @intCast(@max(mono - self.mono, 0)));
    }
};

fn wallNs() u64 {
    return @intCast(@max(std.time.nanoTimestamp(), 0));
}

pub const App = struct {
    gpa: std.mem.Allocator,
    /// The served folder; a reload swaps it while requests run on the one they hold.
    live: *live.Live,
    pools: *pool.Pools,
    cache: ?*cache.Cache,
    cfg: Config,
    log: *log.Log,
    /// Whether callers must prove who they are; fixed at start.
    auth: bool = false,
    /// The callers and their grants; a reload swaps it under `keys_lock`, which
    /// each check holds shared from start to end.
    keys: ?*auth.Keys = null,
    keys_lock: std.Thread.RwLock = .{},
    /// The key of the access line's params HMAC, random per start.
    params_key: *const [32]u8,
    metrics: ?*metrics.Metrics = null,
    tracer: ?*exporter.Exporter = null,
    /// The share of trace ids traced when the caller sent no `traceparent`.
    sample: f64 = 1,
    /// The proxies whose X-Forwarded-For names the client.
    trusted: []const netip.Cidr = &.{},
    /// What each caller used, and whether it may go on; null counts nothing.
    ledger: ?*ledger.Ledger = null,
    /// `/v1/sql`'s sandboxed kernels and tables; null serves no SQL.
    sql: ?*sql_mod.Served = null,
    /// Whether a request with no caller may send SQL: vent without keys, on loopback.
    sql_open: bool = false,
    /// The tools the MCP server offers.
    mcp_tools: agent.Tools = .few,
    /// The name the MCP server gives itself.
    mcp_name: []const u8 = "vent",
    /// The counters `/v1/sql` is counted under, as endpoint `sql`.
    sql_stats: ?*metrics.PerEndpoint = null,

    pub fn serve(self: *App, ex: *server.Exchange) void {
        const t0 = clock.ms();
        const t0_us = clock.us();
        const sc = SpanClock{ .wall = wallNs(), .mono = clock.ns() };
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const head = ex.head.?;
        var id = trace.new();
        var parent: ?trace.Parent = null;
        if (head.header("traceparent")) |tp| if (trace.parent(tp)) |p| {
            parent = p;
            id = p.trace;
        };
        const g = self.live.hold();
        defer self.live.drop(g);
        var acc = Access{ .gen = g, .client = ex.peer() };
        if (self.trusted.len > 0 and netip.inAny(self.trusted, acc.client)) if (forwarded(head, self.trusted)) |c| {
            acc.proxy = acc.client;
            acc.client = c;
        };
        self.route(a, ex, head, &id, &acc) catch |e| {
            self.fail(a, ex, &id, 500, "internal", "the server could not answer this request");
            var l = self.log.line(self.gpa, .@"error");
            _ = l.str("msg", "request failed inside vent").str("trace_id", &id).str("error", @errorName(e));
            l.done();
        };
        var l = self.log.line(self.gpa, .info);
        _ = l.str("msg", "request").str("trace_id", &id).str("method", head.method_text).str("path", head.path)
            .int("status", ex.status).int("bytes", ex.sent).int("ms", @intCast(@max(clock.ms() - t0, 0)));
        addresses(&l, acc.client, acc.proxy);
        if (acc.endpoint.len > 0) _ = l.str("endpoint", acc.endpoint).int("rows", acc.rows).flag("cached", acc.cached);
        if (acc.pid != 0) _ = l.int("kernel_pid", @intCast(acc.pid));
        if (acc.scan) |s| _ = l.int("scan_hits", s.hits).int("scan_misses", s.misses).int("scan_bytes", s.bytes);
        if (acc.cost) |c| {
            _ = l.int("cpu_ms", @intCast(c.cpu_ms)).int("bytes_out", @intCast(c.bytes_out));
            if (c.bytes_read) |b| _ = l.int("bytes_read", @intCast(b));
        }
        if (ex.tlsInfo()) |t| _ = l.str("tls_group", t.group).str("tls_suite", t.suite);
        if (acc.who.len > 0) _ = l.str("who", acc.who).str("auth", acc.how);
        if (acc.params_mac) |m| _ = l.str("params_hmac", &m);
        l.done();
        if (self.metrics) |m| m.request(acc.stats orelse if (acc.index) |i| g.stats[i] else null, ex.status, @intCast(@max(clock.us() - t0_us, 0)));
        if (self.tracer) |tr| if (!std.mem.eql(u8, head.path, "/healthz")) {
            const keep = if (parent) |p| p.sampled else trace.sampled(&id, self.sample);
            if (keep) self.spans(tr, a, ex, head, &id, parent, &acc, sc) catch {};
        };
    }

    /// Hands the request's spans, encoded, to the exporter.
    fn spans(_: *App, tr: *exporter.Exporter, a: std.mem.Allocator, ex: *server.Exchange, head: *const request.Head, id: *const trace.Id, parent: ?trace.Parent, acc: *const Access, sc: SpanClock) !void {
        var w = proto.Writer{ .gpa = a };
        var tid: [16]u8 = undefined;
        _ = try std.fmt.hexToBytes(&tid, id);
        const root = trace.spanId();
        const http_route: ?[]const u8 = if (acc.index) |i| try std.fmt.allocPrint(a, "/v1/q/{s}", .{acc.gen.cat.endpoints[i].name}) else null;
        const method = otelMethod(head.method);
        const verb = if (head.method == .other) "HTTP" else method;
        const name = if (http_route) |r| try std.fmt.allocPrint(a, "{s} {s}", .{ verb, r }) else verb;
        const s = try otlp.Span.begin(&w, .{ .trace = tid, .span = root, .parent = if (parent) |p| p.span else null, .remote_parent = parent != null }, name, .server, sc.wall, sc.at(clock.ns()));
        try s.attr("http.request.method", .{ .str = method });
        if (http_route) |r| try s.attr("http.route", .{ .str = r });
        try s.attr("http.response.status_code", .{ .int = ex.status });
        try s.attr("network.protocol.version", .{ .str = "1.1" });
        var cb: [netip.max_text]u8 = undefined;
        try s.attr("client.address", .{ .str = netip.format(acc.client, &cb) });
        var pb: [netip.max_text]u8 = undefined;
        try s.attr("network.peer.address", .{ .str = netip.format(acc.proxy orelse acc.client, &pb) });
        const t = ex.tlsInfo();
        try s.attr("url.scheme", .{ .str = if (t != null) "https" else "http" });
        if (t) |info| {
            try s.attr("tls.protocol.version", .{ .str = "1.3" });
            try s.attr("tls.cipher", .{ .str = info.suite });
            try s.attr("tls.curve", .{ .str = info.group });
        }
        if (acc.who.len > 0) {
            try s.attr("vent.caller", .{ .str = acc.who });
            try s.attr("vent.auth", .{ .str = acc.how });
        }
        if (acc.endpoint.len > 0) {
            try s.attr("vent.endpoint", .{ .str = acc.endpoint });
            try s.attr("vent.rows", .{ .int = @intCast(acc.rows) });
            try s.attr("vent.cached", .{ .boolean = acc.cached });
        }
        const failed = ex.status >= 500;
        if (failed) {
            try s.attr("error.type", .{ .str = try std.fmt.allocPrint(a, "{d}", .{ex.status}) });
            try s.fail("");
        }
        s.end();
        var n: u64 = 1;
        if (acc.queue_ns) |q| {
            const c = try otlp.Span.begin(&w, .{ .trace = tid, .span = trace.spanId(), .parent = root }, "kernel.acquire", .internal, sc.at(q[0]), sc.at(q[1]));
            c.end();
            n += 1;
        }
        if (acc.run_ns) |r| {
            const c = try otlp.Span.begin(&w, .{ .trace = tid, .span = trace.spanId(), .parent = root }, "kernel.run", .internal, sc.at(r[0]), sc.at(r[1]));
            if (acc.pid != 0) try c.attr("vent.kernel.pid", .{ .int = acc.pid });
            try c.attr("vent.rows", .{ .int = @intCast(acc.rows) });
            if (acc.scan) |scan| {
                try c.attr("vent.scan_cache.hits", .{ .int = @intCast(scan.hits) });
                try c.attr("vent.scan_cache.misses", .{ .int = @intCast(scan.misses) });
            }
            if (failed) try c.fail("");
            c.end();
            n += 1;
        }
        tr.push(w.buf.items, n);
    }

    pub fn tlsDone(self: *App, t: *tls.Conn) void {
        if (self.metrics) |m| m.tlsDone(t);
    }

    /// Logs a failed TLS handshake: what vent or the client said, and how far it got.
    pub fn tlsFailed(self: *App, t: *tls.Conn, e: anyerror, peer: netip.Addr) void {
        if (self.metrics) |m| m.tlsFailed(t);
        var l = self.log.line(self.gpa, .info);
        _ = l.str("msg", "tls handshake failed").str("error", @errorName(e));
        addresses(&l, peer, null);
        if (t.sent_alert) |a| _ = l.str("sent_alert", @tagName(a));
        if (t.peer_alert) |a| _ = l.int("peer_alert", a);
        if (t.group) |g| _ = l.str("tls_group", g.name());
        l.done();
    }

    pub fn refuse(self: *App, ex: *server.Exchange, p: request.Problem) void {
        var buf: [1024]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&buf);
        const id = trace.new();
        self.fail(fba.allocator(), ex, &id, p.status, codeFor(p.status), p.msg);
        var l = self.log.line(self.gpa, .info);
        _ = l.str("msg", "request refused").str("trace_id", &id).int("status", p.status).str("reason", p.msg);
        addresses(&l, ex.peer(), null);
        l.done();
        if (self.metrics) |m| m.request(null, p.status, null);
    }

    fn route(self: *App, a: std.mem.Allocator, ex: *server.Exchange, head: *const request.Head, id: *const trace.Id, acc: *Access) !void {
        const path = head.path;
        if (std.mem.eql(u8, path, "/healthz")) {
            if (!onlyGet(self, a, ex, head, id)) return;
            return ex.respond(200, json_type, &.{}, "{\"ok\":true}");
        }
        if (std.mem.eql(u8, path, "/mcp")) return self.mcpHttp(a, ex, head, id, acc);
        if (std.mem.eql(u8, path, "/v1/sql") or std.mem.eql(u8, path, "/v1/sql/tables")) return self.sqlHttp(a, ex, head, id, acc, path.len > "/v1/sql".len);
        const prefix = "/v1/q/";
        const listing = std.mem.eql(u8, path, "/v1/q") or std.mem.eql(u8, path, "/v1/q/");
        const endpoint: ?[]const u8 = if (!listing and std.mem.startsWith(u8, path, prefix)) path[prefix.len..] else null;
        if (endpoint) |name| if (catalog.validName(name)) if (try acc.gen.cat.match(a, name)) |m| {
            acc.index = m.index;
            acc.path_params = m.params;
        };
        var aw = std.Io.Writer.Allocating.init(a);
        if (!try self.admit(a, ex, head, id, acc, endpoint, if (listing) &aw.writer else null)) return;
        if (listing) {
            if (!onlyGet(self, a, ex, head, id)) return;
            return ex.respond(200, json_type, &.{}, aw.written());
        }
        if (endpoint) |name| {
            if (acc.index) |i| return self.run(a, ex, head, i, id, acc);
            return self.fail(a, ex, id, 404, "not_found", try std.fmt.allocPrint(a, "no endpoint `{s}`; GET /v1/q lists them", .{name[0..@min(name.len, 128)]}));
        }
        return self.fail(a, ex, id, 404, "not_found", "no such path; endpoints are under /v1/q/");
    }

    /// Admits the caller, to `endpoint` when one is named, or with `list` writes
    /// the listing it may see; otherwise answers 401 or 403 and returns false.
    /// The answer is written after the keys lock is let go: a client slow to read
    /// it must not hold up a reload, and with it every other request.
    fn admit(self: *App, a: std.mem.Allocator, ex: *server.Exchange, head: *const request.Head, id: *const trace.Id, acc: *Access, endpoint: ?[]const u8, list: ?*std.Io.Writer) !bool {
        if (!self.auth) {
            const sees = Sees{ .cat = &acc.gen.cat, .rules = self.ruled() };
            if (list) |w| try acc.gen.cat.writeList(w, Sees.lets, &sees);
            if (acc.index) |i| if (!Sees.lets(&sees, acc.gen.cat.endpoints[i].name)) {
                self.fail(a, ex, id, 403, "forbidden", try std.fmt.allocPrint(a, "`{s}` is not served to callers without a key", .{acc.gen.cat.endpoints[i].name}));
                return false;
            };
            return true;
        }
        const d = try self.judge(a, ex, head, acc, endpoint, list) orelse return true;
        const challenge = [_]@import("../http/response.zig").Extra{.{ .name = "WWW-Authenticate", .value = "Bearer realm=\"vent\"" }};
        self.failWith(a, ex, id, d.status, if (d.status == 401) "unauthorized" else "forbidden", d.msg, if (d.status == 401) &challenge else &.{});
        return false;
    }

    const Denial = struct { status: u16, msg: []const u8 };

    /// Who calls and whether it may, under the keys lock; null when admitted.
    fn judge(self: *App, a: std.mem.Allocator, ex: *server.Exchange, head: *const request.Head, acc: *Access, endpoint: ?[]const u8, list: ?*std.Io.Writer) !?Denial {
        return self.judgeGrants(a, ex, head, acc, endpoint, list, null);
    }

    /// `judge`, copying the caller's grants into `grants` when admitted.
    fn judgeGrants(self: *App, a: std.mem.Allocator, ex: *server.Exchange, head: *const request.Head, acc: *Access, endpoint: ?[]const u8, list: ?*std.Io.Writer, grants: ?*[]const []const u8) !?Denial {
        self.keys_lock.lockShared();
        defer self.keys_lock.unlockShared();
        const keys = self.keys.?;
        const caller: *const auth.Caller = blk: {
            if (head.header("authorization")) |h| {
                const token = bearer(h) orelse return .{ .status = 401, .msg = "the Authorization header takes `Bearer <key>`" };
                if (keys.byKey(token)) |c| break :blk c;
                return .{ .status = 401, .msg = "the key is not known" };
            }
            if (ex.tlsInfo()) |t| if (t.peer) |cn| {
                if (keys.byCert(cn)) |c| break :blk c;
                acc.who = try a.dupe(u8, cn);
                acc.how = "cert";
                return .{ .status = 403, .msg = try std.fmt.allocPrint(a, "the certificate `{s}` is not listed in the keys file", .{cn}) };
            };
            return .{ .status = 401, .msg = "this server takes an API key (Authorization: Bearer <key>) or a client certificate" };
        };
        acc.who = try a.dupe(u8, caller.name);
        acc.how = @tagName(caller.kind);
        acc.limits = caller.limits;
        acc.attrs = try copyAttrs(a, caller.attrs);
        acc.profile = auth.profileOf(caller.attrs, if (self.ruled()) |r| (if (r.readsName()) caller.name else null) else null);
        acc.told_cost = caller.toldCost();
        const named = if (acc.index) |i| acc.gen.cat.endpoints[i].name else endpoint;
        const kept = if (self.ruled()) |r| (if (acc.index) |i| r.blocks(caller.attrs, &acc.gen.cat.endpoints[i]) else false) else false;
        if (named) |e| if (!caller.allows(e) or kept)
            return .{ .status = 403, .msg = try std.fmt.allocPrint(a, "`{s}` may not call `{s}`", .{ caller.name, e[0..@min(e.len, 128)] }) };
        const sees = Sees{ .cat = &acc.gen.cat, .rules = self.ruled(), .attrs = caller.attrs, .grants = caller.grants };
        if (list) |w| try acc.gen.cat.writeList(w, Sees.lets, &sees);
        if (grants) |g| {
            g.* = try sees.named(a) orelse blk: {
                const copy = try a.alloc([]const u8, caller.grants.len);
                for (caller.grants, copy) |x, *y| y.* = try a.dupe(u8, x);
                break :blk copy;
            };
        }
        return null;
    }

    fn copyAttrs(a: std.mem.Allocator, attrs: []const auth.Attr) ![]const auth.Attr {
        const out = try a.alloc(auth.Attr, attrs.len);
        for (attrs, out) |t, *o| o.* = .{ .name = try a.dupe(u8, t.name), .value = try a.dupe(u8, t.value) };
        return out;
    }

    /// The rules on what callers may see, when there are any.
    fn ruled(self: *const App) ?*const rules.Rules {
        const s = self.sql orelse return null;
        return if (s.rules) |*r| r else null;
    }

    /// The endpoints a caller may call: those its grants cover (null covers every
    /// one) that no rule keeps from it.
    const Sees = struct {
        cat: *const catalog.Catalog,
        rules: ?*const rules.Rules,
        attrs: []const auth.Attr = &.{},
        grants: ?[]const []const u8 = null,

        fn lets(ctx: *const anyopaque, name: []const u8) bool {
            const self: *const Sees = @ptrCast(@alignCast(ctx));
            if (!auth.granted(self.grants, name)) return false;
            const r = self.rules orelse return true;
            return !r.blocks(self.attrs, &self.cat.endpoints[self.cat.find(name) orelse return false]);
        }

        /// Their names, as grants; null without rules, when the caller's own say it.
        fn named(self: *const Sees, a: std.mem.Allocator) !?[]const []const u8 {
            if (self.rules == null) return null;
            var out: std.ArrayList([]const u8) = .empty;
            for (self.cat.endpoints) |*ep| if (lets(self, ep.name)) try out.append(a, ep.name);
            return out.items;
        }
    };

    /// Serves `keys` from the next request on; returns the keys it replaces,
    /// which no request holds any more.
    pub fn swapKeys(self: *App, keys: *auth.Keys) *auth.Keys {
        self.keys_lock.lock();
        defer self.keys_lock.unlock();
        const old = self.keys.?;
        self.keys = keys;
        return old;
    }

    fn onlyGet(self: *App, a: std.mem.Allocator, ex: *server.Exchange, head: *const request.Head, id: *const trace.Id) bool {
        if (head.method == .GET) return true;
        self.failWith(a, ex, id, 405, "method_not_allowed", "this path takes GET", &.{.{ .name = "Allow", .value = "GET" }});
        return false;
    }

    fn run(self: *App, a: std.mem.Allocator, ex: *server.Exchange, head: *const request.Head, i: usize, id: *const trace.Id, acc: *Access) !void {
        const ep = &acc.gen.cat.endpoints[i];
        acc.endpoint = ep.name;
        const rt = &ep.route;
        var given = switch (try takeParams(a, head, ex.body, rt)) {
            .ok => |g| g,
            .bad => |b| return self.failWith(a, ex, id, b.status, b.code, b.msg, if (b.allow) |v| &.{.{ .name = "Allow", .value = v }} else &.{}),
        };
        const fmt = routing.pick(rt.returns(), head.header("accept")) orelse
            return self.fail(a, ex, id, 406, "not_acceptable", try offeredText(a, rt));
        if (acc.path_params.len > 0) {
            for (given) |g| for (acc.path_params) |pp| if (std.mem.eql(u8, g.name, pp.name))
                return self.fail(a, ex, id, 400, "bad_param", try std.fmt.allocPrint(a, "`{s}` comes from the path; it is not given again", .{pp.name}));
            const all = try a.alloc(params.Given, given.len + acc.path_params.len);
            @memcpy(all[0..given.len], given);
            for (acc.path_params, all[given.len..]) |pp, *g| g.* = .{ .name = pp.name, .value = .{ .text = pp.value } };
            given = all;
        }
        var spooled: ?[]const u8 = null;
        defer if (spooled) |p| std.fs.deleteFileAbsolute(p) catch {};
        if (rt.body == .data) switch (try spool(a, self.cfg.body_dir, head, ex.body, ep, given)) {
            .ok => |s| {
                spooled = s.path;
                given = s.given;
            },
            .bad => |b| return self.fail(a, ex, id, b.status, b.code, b.msg),
        };
        switch (try self.execute(a, i, given, fmt, if (rt.reads()) ex.fd() else null, id, acc)) {
            .answer => |r| return self.answer(a, ex, id, r.answer, r.t0),
            .failure => |f| return self.failWith(a, ex, id, f.status, f.code, f.msg, f.extra),
            .gone => ex.status = 499,
        }
    }

    pub const Failure = struct { status: u16, code: []const u8, msg: []const u8, extra: []const @import("../http/response.zig").Extra = &.{} };

    /// What a call of an endpoint came to: its answer and when it began, the
    /// error to answer, or nothing, as the caller hung up.
    pub const Result = union(enum) {
        answer: struct { answer: Answer, t0: i64 },
        failure: Failure,
        gone,
    };

    /// Calls endpoint `i` of the request's generation with the params `given`,
    /// answering in `fmt`: binds and checks the params, answers from the cache
    /// when it may, else runs the file in a kernel of the endpoint's pool, and
    /// maps what the kernel says to an answer or an error. `watch` is the
    /// caller's connection, whose hang-up cancels the run; null runs it to its
    /// end. Every way in (HTTP, MCP) calls an endpoint through here.
    pub fn execute(self: *App, a: std.mem.Allocator, i: usize, given: []params.Given, fmt: routing.Format, watch: ?std.posix.fd_t, id: *const trace.Id, acc: *Access) !Result {
        return self.metered(a, acc, executeRun, .{ self, a, i, given, fmt, watch, id, acc });
    }

    /// Runs `f(args)` for the caller when its rate and budget let it, and charges
    /// it what the run used: every way to run a query goes through here.
    fn metered(self: *App, a: std.mem.Allocator, acc: *Access, comptime f: anytype, args: anytype) !Result {
        const book = if (acc.who.len > 0) self.ledger else null;
        const today = ledger.dayOf(std.time.timestamp());
        if (book) |l| if (try gate(a, l, acc, today)) |refused| {
            l.charge(acc.who, today, .{ .refused = 1 });
            return refused;
        };
        const r = try @call(.auto, f, args);
        if (book) |l| charge(l, acc, today);
        return r;
    }

    fn executeRun(self: *App, a: std.mem.Allocator, i: usize, given: []params.Given, fmt: routing.Format, watch: ?std.posix.fd_t, id: *const trace.Id, acc: *Access) !Result {
        const t0 = clock.ms();
        const ep = &acc.gen.cat.endpoints[i];
        acc.endpoint = ep.name;
        const rt = &ep.route;
        const bound = switch (try params.bind(a, ep, given)) {
            .ok => |s| s,
            .bad => |m| return fail400(m),
        };
        acc.params_mac = paramsMac(self.params_key, bound);
        const version = std.mem.toBytes(ep.hash);
        const most = std.mem.toBytes(self.runLimits(acc.limits).max_rows);
        const key = try std.mem.concat(a, u8, &.{ &acc.profile, ep.name, "\x00", &version, &most, @tagName(fmt), "\x00", bound });
        const job = Job{ .pool = acc.gen.pools[i], .name = ep.name, .script_json = ep.script_json, .bound = bound, .key = if (rt.reads()) key else null, .stats = acc.gen.stats[i] };
        const ran = switch (try self.runJob(a, job, fmt, watch, id, acc, t0)) {
            .cached => |c| return .{ .answer = .{ .answer = c, .t0 = t0 } },
            .stop => |r| return r,
            .done => |d| d,
        };
        const st = ran.st;
        const out = &ran.out;
        if (out.multi) {
            self.logKernel(id, ep.name, "the file gave more than one result; an endpoint answers one (make the earlier ones CTEs or `LET t = TABLE (...)`)", null);
            return .{ .failure = .{ .status = 500, .code = "endpoint_shape", .msg = "this endpoint's query gives more than one result; the server log says how to fix it" } };
        }
        if (!st.ok) {
            const err = st.@"error" orelse protocol.ErrorInfo{ .msg = "no message" };
            if (err.thrown) if (routing.thrown(err.msg)) |th| return .{ .failure = .{ .status = th.status, .code = th.code, .msg = th.msg } };
            const refused = paramRefused(ep, err.msg);
            self.logKernel(id, ep.name, redact(a, err.msg, bound, refused), err.transient);
            if (refused != null) return fail400(err.msg);
            if (err.transient) return unavailable();
            return .{ .failure = .{ .status = 500, .code = "query_failed", .msg = "the query failed; the server log has the reason under this trace id" } };
        }
        const touched = (st.rows_loaded orelse 0) + (st.rows_changed orelse 0);
        if (rt.empty) |code| if (touched == 0)
            return .{ .failure = .{ .status = code, .code = "not_found", .msg = "nothing matched: the write wrote, deleted and updated no row" } };
        var answer_ = self.finish(a, job, fmt, st, out, acc);
        answer_.status = rt.status;
        answer_.written = if (!rt.reads() and out.results == 0) touched else null;
        return .{ .answer = .{ .answer = answer_, .t0 = t0 } };
    }

    /// What one run is: the pool its kernels come from, the script and its bound
    /// params, the cache key that answers a repeat (null caches nothing), and
    /// the counters it is counted under.
    const Job = struct {
        pool: *pool.Pool,
        name: []const u8,
        script_json: []const u8,
        bound: []const u8,
        key: ?[]const u8,
        stats: ?*metrics.PerEndpoint,
    };

    /// A job's end: an answer from the cache, a result that ends the request, or
    /// a finished run's status, rows and limits.
    const Ran = union(enum) {
        cached: Answer,
        stop: Result,
        done: struct { st: protocol.Status, out: Outcome, lim: Run },
    };

    /// Answers `job` from the cache, or runs it in a kernel of its pool: the part
    /// of a call endpoints and SQL share. What a kernel says, it answers itself
    /// only for the outcomes that mean the same for both: the caller gone, the
    /// kernel lost, the time or the size passed, a run limit.
    fn runJob(self: *App, a: std.mem.Allocator, job: Job, fmt: routing.Format, watch: ?std.posix.fd_t, id: *const trace.Id, acc: *Access, t0: i64) !Ran {
        const m = job.stats;
        const answers = if (job.key != null) self.cache else null;
        if (answers) |c| {
            if (try c.get(a, job.key.?, t0)) |hit| {
                acc.rows = hit.rows;
                acc.cached = true;
                if (m) |e| {
                    e.cache_hits.add(1);
                    e.rows.add(hit.rows);
                }
                return .{ .cached = .{ .format = fmt, .body = hit.rows_json, .schema = hit.schema, .rows = hit.rows, .truncated = hit.truncated, .age_ms = hit.age_ms, .name = job.name } };
            }
            if (m) |e| e.cache_misses.add(1);
        }

        const q0 = clock.us();
        const q0n = clock.ns();
        const k = self.pools.acquire(job.pool, t0 + @as(i64, @intCast(self.cfg.queue_timeout_ms))) catch |e| {
            if (m) |me| me.queue.observe(@intCast(@max(clock.us() - q0, 0)));
            acc.queue_ns = .{ q0n, clock.ns() };
            if (e == error.Busy) return .{ .stop = .{ .failure = .{ .status = 503, .code = "busy", .msg = "every kernel for this endpoint is busy; retry shortly", .extra = &.{.{ .name = "Retry-After", .value = "1" }} } } };
            var l = self.log.line(self.gpa, .@"error");
            _ = l.str("msg", "cannot start a kernel").str("trace_id", id).str("endpoint", job.name).str("error", @errorName(e));
            l.done();
            return .{ .stop = .{ .failure = .{ .status = 503, .code = "unavailable", .msg = "the server cannot start a kernel for this endpoint" } } };
        };
        if (m) |e| e.queue.observe(@intCast(@max(clock.us() - q0, 0)));
        const r0n = clock.ns();
        acc.queue_ns = .{ q0n, r0n };
        acc.pid = k.pid();
        var out = Outcome{};
        const lim = self.runLimits(acc.limits);
        const healthy = self.drive(a, watch, k, job.script_json, job.bound, fmt, lim, &out);
        acc.run_ns = .{ r0n, clock.ns() };
        self.pools.release(job.pool, k, healthy);

        if (out.gone) return .{ .stop = .gone };
        if (out.exited) {
            self.logKernel(id, job.name, "the kernel exited during the run", null);
            return .{ .stop = .{ .failure = .{ .status = 502, .code = "kernel_failed", .msg = "the query's kernel stopped; the server log has the trace id" } } };
        }
        if (out.timed_out) return .{ .stop = .{ .failure = .{ .status = 504, .code = "timeout", .msg = "the query ran past its time and was cancelled" } } };
        if (out.too_large) {
            self.logKernel(id, job.name, "the result passed --max-response and was cancelled", null);
            return .{ .stop = .{ .failure = .{ .status = 500, .code = "result_too_large", .msg = "the result is larger than the server answers; narrow the query" } } };
        }
        const st = out.status orelse return .{ .stop = .{ .failure = .{ .status = 502, .code = "kernel_failed", .msg = "the query's kernel gave no status" } } };
        acc.scan = st.scan_cache;
        acc.cost = st.cost;
        if (m) |e| {
            if (st.cost) |c| e.cost(c);
            if (st.store) |r| if (self.metrics) |me| {
                me.store_copy.add(r.copy);
                me.store_source.add(r.source);
            };
            if (st.scan_cache) |sc| {
                e.scan_hits.add(sc.hits);
                e.scan_misses.add(sc.misses);
            }
        }
        if (limited(st)) |f| return .{ .stop = .{ .failure = try f.say(a, lim) } };
        return .{ .done = .{ .st = st, .out = out, .lim = lim } };
    }

    /// A finished run's answer, counted and cached under its job.
    fn finish(self: *App, a: std.mem.Allocator, job: Job, fmt: routing.Format, st: protocol.Status, out: *const Outcome, acc: *Access) Answer {
        const schema = agent.schemaText(a, out.columns) catch "";
        const body = if (fmt == .json) spliceRows(out.rows.items) else out.rows.items;
        const truncated = st.truncated or out.truncated;
        acc.rows = out.n_rows;
        if (job.stats) |e| e.rows.add(out.n_rows);
        if (job.key) |key| if (self.cache) |c| c.put(key, body, schema, out.n_rows, truncated, clock.ms());
        return .{
            .format = fmt,
            .body = body,
            .schema = schema,
            .rows = out.n_rows,
            .truncated = truncated,
            .query_ms = st.elapsed_ms,
            .name = job.name,
            .cost = if (acc.told_cost) st.cost else null,
            .credits = if (acc.told_cost) self.creditsOf(st.cost) else null,
        };
    }

    fn fail400(msg: []const u8) Result {
        return .{ .failure = .{ .status = 400, .code = "bad_param", .msg = msg } };
    }

    fn unavailable() Result {
        return .{ .failure = .{ .status = 503, .code = "unavailable", .msg = "a source of this query is unavailable; retry later", .extra = &.{.{ .name = "Retry-After", .value = "5" }} } };
    }

    const Outcome = struct {
        rows: std.ArrayList(u8) = .empty,
        n_rows: u64 = 0,
        columns: ?[]const protocol.Column = null,
        results: u32 = 0,
        truncated: bool = false,
        status: ?protocol.Status = null,
        multi: bool = false,
        too_large: bool = false,
        timed_out: bool = false,
        gone: bool = false,
        exited: bool = false,
    };

    /// What one run may take: the server's limits, lowered by the caller's.
    pub const Run = struct {
        max_rows: u64,
        timeout_ms: u64,
        kernel: protocol.RunLimits = .{},
    };

    pub fn runLimits(self: *const App, l: auth.Limits) Run {
        const timeout = @min(l.timeout_ms orelse self.cfg.timeout_ms, self.cfg.timeout_ms);
        return .{
            .max_rows = @min(l.rows orelse self.cfg.max_rows, self.cfg.max_rows),
            .timeout_ms = timeout,
            .kernel = .{ .timeout_ms = if (l.timeout_ms != null) timeout else null, .max_scan_bytes = l.scan },
        };
    }

    /// The credits a run's cost comes to, with a ledger.
    fn creditsOf(self: *const App, cost: ?protocol.Cost) ?f64 {
        const l = self.ledger orelse return null;
        const c = cost orelse return null;
        return l.weights.credits(.{ .cpu_ms = c.cpu_ms, .read_bytes = c.bytes_read orelse 0, .out_bytes = c.bytes_out });
    }

    /// Runs `script_json` in `k` to its status frame; false when the kernel must not be reused.
    fn drive(self: *App, a: std.mem.Allocator, watch_fd: ?std.posix.fd_t, k: *kernel.Kernel, script_json: []const u8, bound: []const u8, fmt: routing.Format, lim: Run, out: *Outcome) bool {
        const run_id = k.nextId();
        var aw = std.Io.Writer.Allocating.init(a);
        protocol.writeRunLimited(&aw.writer, run_id, script_json, bound, lim.max_rows, fmt.kernel(), lim.kernel) catch return false;
        if (!k.send(aw.written())) {
            out.exited = true;
            return false;
        }
        var idbuf: [24]u8 = undefined;
        const want = std.fmt.bufPrint(&idbuf, "{d}", .{run_id}) catch unreachable;
        var deadline = clock.ms() + @as(i64, @intCast(lim.timeout_ms));
        var cancelled = false;
        var watch: ?std.posix.fd_t = watch_fd;
        while (true) {
            switch (k.wait(deadline, watch)) {
                .data => |d| {
                    if (cancelled) continue;
                    if (out.rows.items.len + d.len > self.cfg.max_response) {
                        out.too_large = true;
                        cancelled = self.cancel(k, run_id, &deadline);
                        continue;
                    }
                    out.rows.appendSlice(a, d) catch {
                        out.too_large = true;
                        cancelled = self.cancel(k, run_id, &deadline);
                    };
                },
                .header => |h| switch (protocol.kindOf(a, h) catch .other) {
                    .result => {
                        out.results += 1;
                        if (out.results > 1) {
                            out.multi = true;
                            if (!cancelled) cancelled = self.cancel(k, run_id, &deadline);
                            continue;
                        }
                        const r = protocol.parse(protocol.Result, a, h) catch continue;
                        out.n_rows = r.rows;
                        out.truncated = r.truncated;
                        out.columns = r.columns;
                    },
                    .status => {
                        const s = protocol.parse(protocol.Status, a, h) catch return false;
                        if (s.id == null or !std.mem.eql(u8, s.id.?, want)) continue;
                        out.status = s;
                        return true;
                    },
                    .other => {},
                },
                .timeout => {
                    if (cancelled) return false;
                    out.timed_out = true;
                    cancelled = self.cancel(k, run_id, &deadline);
                },
                .client_gone => {
                    out.gone = true;
                    watch = null;
                    if (!cancelled) cancelled = self.cancel(k, run_id, &deadline);
                },
                .exited => {
                    out.exited = true;
                    return false;
                },
            }
        }
    }

    fn cancel(self: *App, k: *kernel.Kernel, run_id: u64, deadline: *i64) bool {
        var buf: [64]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        protocol.writeCancel(&w, run_id) catch {};
        _ = k.send(w.buffered());
        deadline.* = clock.ms() + @as(i64, @intCast(self.cfg.cancel_grace_ms));
        return true;
    }

    /// The SQL served, when the request's caller may send it.
    fn sqlFor(self: *const App, acc: *const Access) ?*sql_mod.Sql {
        const s = self.sql orelse return null;
        if (!(if (self.auth) acc.limits.sql else self.sql_open)) return null;
        return s.of(acc.profile, .{ .name = if (acc.who.len > 0) acc.who else null, .attrs = acc.attrs }) catch |e| {
            var l = self.log.line(self.gpa, .@"error");
            _ = l.str("msg", "cannot serve a caller's SQL tables").str("caller", acc.who).str("error", @errorName(e));
            l.done();
            return null;
        };
    }

    /// The formats `/v1/sql` answers in, JSON first.
    const sql_formats = [_]routing.Format{ .json, .ndjson, .csv, .tsv, .arrow, .parquet, .xlsx };

    /// `/v1/sql` and `/v1/sql/tables`: the caller proves who it is as for an
    /// endpoint, and needs `sql=yes` on its keys line.
    fn sqlHttp(self: *App, a: std.mem.Allocator, ex: *server.Exchange, head: *const request.Head, id: *const trace.Id, acc: *Access, tables: bool) !void {
        if (self.sql == null) return self.fail(a, ex, id, 404, "not_found", "this server serves no SQL; it was started without --sql-prelude");
        acc.endpoint = "sql";
        acc.stats = self.sql_stats;
        if (self.auth) {
            if (try self.judge(a, ex, head, acc, null, null)) |d| {
                const challenge = [_]@import("../http/response.zig").Extra{.{ .name = "WWW-Authenticate", .value = "Bearer realm=\"vent\"" }};
                return self.failWith(a, ex, id, d.status, if (d.status == 401) "unauthorized" else "forbidden", d.msg, if (d.status == 401) &challenge else &.{});
            }
            if (!acc.limits.sql) return self.fail(a, ex, id, 403, "forbidden", try std.fmt.allocPrint(a, "`{s}` may not send SQL: its keys file line needs sql=yes", .{acc.who}));
        } else if (!self.sql_open) return self.fail(a, ex, id, 403, "forbidden", "SQL is served to callers with keys (--keys), or on loopback without them");
        if (tables) {
            if (!onlyGet(self, a, ex, head, id)) return;
            const s = self.sqlFor(acc) orelse return self.fail(a, ex, id, 503, "unavailable", "the SQL tables cannot be served now; retry shortly");
            return ex.respond(200, json_type, &.{}, s.listing);
        }
        const asked = switch (try sqlRequest(a, head, ex.body)) {
            .ok => |r| r,
            .bad => |b| return self.failWith(a, ex, id, b.status, b.code, b.msg, if (b.allow) |v| &.{.{ .name = "Allow", .value = v }} else &.{}),
        };
        const fmt = routing.pick(&sql_formats, head.header("accept")) orelse
            return self.fail(a, ex, id, 406, "not_acceptable", "/v1/sql answers application/json, application/x-ndjson, text/csv, text/tab-separated-values, application/vnd.apache.arrow.stream, application/vnd.apache.parquet or application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
        switch (try self.executeSql(a, asked.sql, asked.params, fmt, ex.fd(), id, acc)) {
            .answer => |r| return self.answer(a, ex, id, r.answer, r.t0),
            .failure => |f| return self.failWith(a, ex, id, f.status, f.code, f.msg, f.extra),
            .gone => ex.status = 499,
        }
    }

    /// Runs the caller's `text` with `params_json` (an object of scalars) in a
    /// sandboxed kernel, metered as an endpoint's run is. HTTP and MCP call it.
    pub fn executeSql(self: *App, a: std.mem.Allocator, text: []const u8, params_json: []const u8, fmt: routing.Format, watch: ?std.posix.fd_t, id: *const trace.Id, acc: *Access) !Result {
        acc.endpoint = "sql";
        acc.stats = self.sql_stats;
        return self.metered(a, acc, executeSqlRun, .{ self, a, text, params_json, fmt, watch, id, acc });
    }

    fn executeSqlRun(self: *App, a: std.mem.Allocator, text: []const u8, params_json: []const u8, fmt: routing.Format, watch: ?std.posix.fd_t, id: *const trace.Id, acc: *Access) !Result {
        const s = self.sqlFor(acc) orelse return unavailable();
        const t0 = clock.ms();
        var sj = std.Io.Writer.Allocating.init(a);
        try json.string(&sj.writer, text);
        const both = try std.mem.concat(a, u8, &.{ text, "\x00", params_json });
        acc.params_mac = paramsMac(self.params_key, both);
        const version = std.mem.toBytes(s.hash);
        const most = std.mem.toBytes(self.runLimits(acc.limits).max_rows);
        const key = try std.mem.concat(a, u8, &.{ &acc.profile, "\x00sql\x00", &version, &most, @tagName(fmt), "\x00", both });
        const job = Job{ .pool = s.pool, .name = "sql", .script_json = sj.written(), .bound = params_json, .key = key, .stats = self.sql_stats };
        const ran = switch (try self.runJob(a, job, fmt, watch, id, acc, t0)) {
            .cached => |c| return .{ .answer = .{ .answer = c, .t0 = t0 } },
            .stop => |r| return r,
            .done => |d| d,
        };
        if (ran.out.multi) return .{ .failure = .{ .status = 400, .code = "one_query", .msg = "a request answers one query; make the others CTEs of it" } };
        if (!ran.st.ok) {
            const err = ran.st.@"error" orelse protocol.ErrorInfo{ .msg = "no message" };
            self.logKernel(id, "sql", redact(a, err.msg, params_json, null), err.transient);
            if (err.transient) return unavailable();
            const code = if (std.mem.startsWith(u8, err.msg, "sandbox:")) "sql_refused" else "sql_failed";
            return .{ .failure = .{ .status = 400, .code = code, .msg = try sql_mod.scrub(a, err.msg) } };
        }
        return .{ .answer = .{ .answer = self.finish(a, job, fmt, ran.st, &ran.out, acc), .t0 = t0 } };
    }

    const Answer = struct {
        format: routing.Format,
        status: u16 = 200,
        body: []const u8,
        /// The columns as agent.zig writes them; "" when the kernel told none.
        schema: []const u8 = "",
        rows: u64,
        truncated: bool,
        query_ms: ?u64 = null,
        age_ms: ?u64 = null,
        /// The rows a write loaded, when it answered no result.
        written: ?u64 = null,
        /// The endpoint's name, a downloaded file's name.
        name: []const u8 = "",
        /// What the run cost; none for an answer from the cache.
        cost: ?protocol.Cost = null,
        /// The credits that cost comes to, with a ledger.
        credits: ?f64 = null,
    };

    /// A run's answer: the JSON envelope, or the kernel's bytes as they are in
    /// another format, with the count and a cut told in headers instead.
    fn answer(self: *App, a: std.mem.Allocator, ex: *server.Exchange, id: *const trace.Id, r: Answer, t0: i64) !void {
        _ = self;
        if (r.status == 204) return ex.respond(204, "", &.{}, "");
        if (r.format != .json) {
            var extra: [4]@import("../http/response.zig").Extra = undefined;
            extra[0] = .{ .name = "Vent-Trace-Id", .value = id };
            extra[1] = .{ .name = "Vent-Rows", .value = try std.fmt.allocPrint(a, "{d}", .{r.rows}) };
            var n: usize = 2;
            if (r.format.download()) {
                const base = r.name[if (std.mem.lastIndexOfScalar(u8, r.name, '/')) |s| s + 1 else 0..];
                extra[n] = .{ .name = "Content-Disposition", .value = try std.fmt.allocPrint(a, "attachment; filename=\"{s}.{s}\"", .{ base, @tagName(r.format) }) };
                n += 1;
            }
            if (r.truncated) {
                extra[n] = .{ .name = "Vent-Truncated", .value = "true" };
                n += 1;
            }
            return ex.respond(r.status, r.format.mime(), extra[0..n], r.body);
        }
        ex.respond(r.status, json_type, &.{}, try answerJson(a, id, r, t0));
    }

    /// A JSON answer as vent writes it: `{"rows":[...],"stats":{...}}`, or
    /// `{"written":{"rows":n},...}` for a write that gave no result.
    fn answerJson(a: std.mem.Allocator, id: *const trace.Id, r: Answer, t0: i64) ![]const u8 {
        var aw = std.Io.Writer.Allocating.init(a);
        try aw.ensureTotalCapacity(r.body.len + 256);
        const w = &aw.writer;
        if (r.written) |rows| {
            try w.print("{{\"written\":{{\"rows\":{d}}},\"stats\":{{\"elapsed_ms\":{d}", .{ rows, @max(clock.ms() - t0, 0) });
            if (r.query_ms) |q| try w.print(",\"query_ms\":{d}", .{q});
            try writeCost(w, r.cost, r.credits);
            try w.print("}},\"trace_id\":\"{s}\"}}", .{id});
            return aw.written();
        }
        try w.writeAll("{\"rows\":[");
        try w.writeAll(r.body);
        try w.print("],\"stats\":{{\"rows\":{d},\"truncated\":{},\"elapsed_ms\":{d}", .{ r.rows, r.truncated, @max(clock.ms() - t0, 0) });
        if (r.query_ms) |q| try w.print(",\"query_ms\":{d}", .{q});
        try w.print(",\"cached\":{}", .{r.age_ms != null});
        if (r.age_ms) |age| try w.print(",\"cache_age_s\":{d}", .{age / 1000});
        try writeCost(w, r.cost, r.credits);
        try w.print("}},\"trace_id\":\"{s}\"}}", .{id});
        return aw.written();
    }

    /// An error as vent answers it: `{"error":{"status":...,"code":...,"msg":...}}`.
    fn errorJson(a: std.mem.Allocator, id: *const trace.Id, status: u16, code: []const u8, msg: []const u8) ![]const u8 {
        var aw = std.Io.Writer.Allocating.init(a);
        const w = &aw.writer;
        try w.print("{{\"error\":{{\"status\":{d},\"code\":\"{s}\",\"msg\":", .{ status, code });
        try json.string(w, msg);
        try w.print("}},\"trace_id\":\"{s}\"}}", .{id});
        return aw.written();
    }

    /// MCP over Streamable HTTP: one JSON-RPC message a POST, its reply the JSON
    /// body, a notification 202 with none. vent keeps no session and sends no
    /// stream of its own, so GET is 405. The caller proves who it is as for the
    /// API, and sees and calls the tools its grants cover.
    fn mcpHttp(self: *App, a: std.mem.Allocator, ex: *server.Exchange, head: *const request.Head, id: *const trace.Id, acc: *Access) !void {
        if (head.method != .POST) return self.failWith(a, ex, id, 405, "method_not_allowed", "/mcp takes POST: one JSON-RPC message a request", &.{.{ .name = "Allow", .value = "POST" }});
        if (head.header("mcp-protocol-version")) |v| if (!mcp.supported(std.mem.trim(u8, v, " ")))
            return self.fail(a, ex, id, 400, "bad_request", try std.fmt.allocPrint(a, "MCP-Protocol-Version `{s}` is not one vent speaks: {s}", .{ v[0..@min(v.len, 32)], mcp.versions[0] }));
        var grants: ?[]const []const u8 = null;
        if (self.auth) {
            var g: []const []const u8 = &.{};
            if (try self.judgeGrants(a, ex, head, acc, null, null, &g)) |d| {
                const challenge = [_]@import("../http/response.zig").Extra{.{ .name = "WWW-Authenticate", .value = "Bearer realm=\"vent\"" }};
                return self.failWith(a, ex, id, d.status, if (d.status == 401) "unauthorized" else "forbidden", d.msg, if (d.status == 401) &challenge else &.{});
            }
            grants = g;
        } else grants = try (Sees{ .cat = &acc.gen.cat, .rules = self.ruled() }).named(a);
        const reply = try self.mcpMessage(a, ex.body, grants, id, acc);
        if (reply) |r| return ex.respond(200, json_type, &.{}, r);
        ex.respond(202, json_type, &.{}, "");
    }

    /// Answers one MCP message: the reply's JSON, or null for a notification.
    /// `grants` limits the tools to those globs; null offers every tool.
    pub fn mcpMessage(self: *App, a: std.mem.Allocator, text: []const u8, grants: ?[]const []const u8, id: *const trace.Id, acc: *Access) !?[]const u8 {
        var aw = std.Io.Writer.Allocating.init(a);
        const w = &aw.writer;
        const req = switch (try mcp.parse(a, text)) {
            .ok => |r| r,
            .bad => |b| {
                try mcp.writeError(w, b.id, b.code, b.msg);
                return aw.written();
            },
        };
        if (req.id == null) return null;
        const cat = &acc.gen.cat;
        if (std.mem.eql(u8, req.method, "initialize")) {
            const asked: ?[]const u8 = if (req.params) |p| if (p == .object) if (p.object.get("protocolVersion")) |v| if (v == .string) v.string else null else null else null else null;
            try mcp.writeInitialize(w, req.id, mcp.negotiate(asked), self.mcp_name, build_options.version, agent.instructions(self.mcp_tools));
        } else if (std.mem.eql(u8, req.method, "ping")) {
            try mcp.writeResultHead(w, req.id);
            try w.writeAll("{}}");
        } else if (std.mem.eql(u8, req.method, "tools/list")) {
            const v = self.agentView(acc, grants);
            try mcp.writeResultHead(w, req.id);
            try w.writeAll("{\"tools\":[");
            switch (self.mcp_tools) {
                .few => try agent.writeTools(w, v, self.sqlFor(acc) != null),
                .each => {
                    var n: usize = 0;
                    for (cat.endpoints) |*ep| {
                        if (!v.shows(ep)) continue;
                        if (n > 0) try w.writeByte(',');
                        try mcp.writeTool(w, a, ep);
                        n += 1;
                    }
                    if (self.sqlFor(acc)) |s| {
                        if (n > 0) try w.writeByte(',');
                        try agent.writeSqlTool(w, s.describe);
                        try w.writeByte(',');
                        try agent.writeSyntaxTool(w);
                    }
                },
            }
            try w.writeAll("]}}");
        } else if (std.mem.eql(u8, req.method, "tools/call")) {
            const p = req.params orelse std.json.Value{ .null = {} };
            const name: []const u8 = if (p == .object) if (p.object.get("name")) |v| if (v == .string) v.string else "" else "" else "";
            const args = if (p == .object) p.object.get("arguments") orelse std.json.Value{ .null = {} } else std.json.Value{ .null = {} };
            if (args != .object and args != .null) {
                try mcp.writeError(w, req.id, mcp.invalid_params, "`arguments` is an object");
                return aw.written();
            }
            const said = try self.mcpCall(a, name, if (args == .object) args.object else .init(a), grants, id, acc);
            switch (said) {
                .rows => |r| try mcp.writeToolResult(w, req.id, r, false),
                .failed => |f| try mcp.writeToolResult(w, req.id, try errorJson(a, id, f.status, f.code, f.msg), true),
                .no_tool => try mcp.writeError(w, req.id, mcp.invalid_params, try std.fmt.allocPrint(a, "no tool `{s}`; tools/list lists them", .{name[0..@min(name.len, 128)]})),
                .gone => return null,
            }
        } else {
            try mcp.writeError(w, req.id, mcp.method_not_found, try std.fmt.allocPrint(a, "vent does not answer `{s}`; it offers tools", .{req.method[0..@min(req.method.len, 64)]}));
        }
        return aw.written();
    }

    /// What a tool call came to: its JSON text, vent's error, a name that is no
    /// tool, or nothing, as the caller hung up.
    const Said = union(enum) { rows: []const u8, failed: Failure, no_tool, gone };

    const Args = std.json.ObjectMap;

    fn agentView(self: *const App, acc: *const Access, grants: ?[]const []const u8) agent.View {
        return .{ .cat = &acc.gen.cat, .grants = grants, .tables = if (self.sqlFor(acc)) |s| s.tables else &.{} };
    }

    /// Runs the tool `name`: `sql`, one of agent.zig's, or an endpoint's own.
    fn mcpCall(self: *App, a: std.mem.Allocator, name: []const u8, args: Args, grants: ?[]const []const u8, id: *const trace.Id, acc: *Access) !Said {
        const v = self.agentView(acc, grants);
        if (std.mem.eql(u8, name, mcp.sql_tool) and self.sqlFor(acc) != null) return self.mcpSql(a, args, id, acc);
        if (std.mem.eql(u8, name, agent.syntax_tool)) if (self.sqlFor(acc)) |s| {
            const words = args.get("words") orelse std.json.Value{ .string = "" };
            if (words != .string) return badArgs("`words` is a string, such as `date difference`");
            var out = std.Io.Writer.Allocating.init(a);
            try agent.writeSyntax(&out.writer, a, s.functions, words.string);
            return .{ .rows = out.written() };
        };
        if (self.mcp_tools == .each) {
            const i = try mcp.findTool(a, v.cat, name) orelse return .no_tool;
            if (!v.shows(&v.cat.endpoints[i])) return .no_tool;
            return self.mcpRun(a, .{ .index = i, .params = &.{} }, args, null, id, acc);
        }
        var aw = std.Io.Writer.Allocating.init(a);
        if (std.mem.eql(u8, name, "find")) {
            const words = args.get("words") orelse std.json.Value{ .string = "" };
            if (words != .string) return badArgs("`words` is a string, such as `fund quotes`");
            try agent.writeFind(&aw.writer, a, v, words.string);
            return .{ .rows = aw.written() };
        }
        if (std.mem.eql(u8, name, "describe")) {
            const bad = "`names` is a list of names, 1 to 20, as `find` gives them";
            const given = args.get("names") orelse return badArgs(bad);
            var names: std.ArrayList([]const u8) = .empty;
            switch (given) {
                .string => |s| try names.append(a, s),
                .array => |l| for (l.items) |x| if (x == .string) try names.append(a, x.string) else return badArgs(bad),
                else => return badArgs(bad),
            }
            if (names.items.len == 0 or names.items.len > 20) return badArgs(bad);
            try agent.writeDescribe(&aw.writer, a, v, names.items);
            return .{ .rows = aw.written() };
        }
        if (std.mem.eql(u8, name, "run")) {
            const which = args.get("name") orelse return badArgs("`name` is the endpoint to run, as `find` gives it");
            if (which != .string) return badArgs("`name` is the endpoint to run, as `find` gives it");
            var it = args.iterator();
            while (it.next()) |e| for ([_][]const u8{ "name", "params", "limit" }) |k| {
                if (std.mem.eql(u8, e.key_ptr.*, k)) break;
            } else return badArgs(try std.fmt.allocPrint(a, "`run` takes name, params and limit; `{s}` goes inside `params`", .{e.key_ptr.*[0..@min(e.key_ptr.len, 64)]}));
            const m = try v.endpoint(a, which.string) orelse
                return .{ .failed = .{ .status = 404, .code = "not_found", .msg = try agent.noEndpoint(a, v, which.string) } };
            const inner = args.get("params") orelse std.json.Value{ .null = {} };
            if (inner != .object and inner != .null) return badArgs("`params` is an object of param: value");
            const limit = limitOf(args) orelse return badArgs(bad_limit);
            return self.mcpRun(a, m, if (inner == .object) inner.object else .init(a), limit, id, acc);
        }
        return .no_tool;
    }

    const bad_limit = "`limit` is a whole number from 1";

    fn badArgs(msg: []const u8) Said {
        return .{ .failed = .{ .status = 400, .code = "bad_request", .msg = msg } };
    }

    /// The `limit` argument, `agent.default_rows` when not given; null for one
    /// that is no whole number from 1.
    fn limitOf(args: Args) ?u64 {
        const n: u64 = switch (args.get("limit") orelse return agent.default_rows) {
            .null => return agent.default_rows,
            .integer => |x| if (x > 0) @intCast(x) else 0,
            .number_string, .string => |s| std.fmt.parseInt(u64, s, 10) catch 0,
            else => 0,
        };
        return if (n == 0) null else n;
    }

    /// Lowers the rows the request may have to `limit`.
    fn capRows(acc: *Access, limit: u64) void {
        acc.limits.rows = @min(acc.limits.rows orelse limit, limit);
    }

    fn mcpRun(self: *App, a: std.mem.Allocator, m: catalog.Matched, args: Args, limit: ?u64, id: *const trace.Id, acc: *Access) !Said {
        acc.index = m.index;
        if (limit) |n| capRows(acc, n);
        var given: std.ArrayList(params.Given) = .empty;
        for (m.params) |p| try given.append(a, .{ .name = p.name, .value = .{ .text = p.value } });
        var it = args.iterator();
        while (it.next()) |e| try given.append(a, .{ .name = e.key_ptr.*, .value = .{ .json = e.value_ptr.* } });
        var said = try self.mcpSaid(a, try self.execute(a, m.index, given.items, .json, null, id, acc), limit != null, id);
        if (said == .failed and std.mem.eql(u8, said.failed.code, "bad_param"))
            said.failed.msg = try std.fmt.allocPrint(a, "{s}. {s}", .{ said.failed.msg, try agent.signature(a, &acc.gen.cat.endpoints[m.index]) });
        return said;
    }

    fn mcpSql(self: *App, a: std.mem.Allocator, args: Args, id: *const trace.Id, acc: *Access) !Said {
        capRows(acc, limitOf(args) orelse return badArgs(bad_limit));
        var asked = args;
        _ = asked.orderedRemove("limit");
        const body = try std.json.Stringify.valueAlloc(a, std.json.Value{ .object = asked }, .{});
        const head = request.Head{ .method = .POST, .method_text = "POST", .path = "/v1/sql", .query = "", .http10 = false, .keep_alive = true, .len = 0 };
        return switch (try sqlRequest(a, &head, body)) {
            .ok => |r| self.mcpSaid(a, try self.executeSql(a, r.sql, r.params, .json, null, id, acc), true, id),
            .bad => |b| .{ .failed = .{ .status = b.status, .code = b.code, .msg = b.msg } },
        };
    }

    /// A run's result for an agent: its rows compact (agent.zig), `limited` when
    /// the tool took a `limit`; a write's count as the API answers it.
    fn mcpSaid(_: *App, a: std.mem.Allocator, r: Result, limited_: bool, id: *const trace.Id) !Said {
        const got = switch (r) {
            .gone => return .gone,
            .failure => |f| return .{ .failed = f },
            .answer => |x| x,
        };
        const ans = got.answer;
        if (ans.written == null) {
            const cut: ?[]const u8 = if (!ans.truncated) null else try std.fmt.allocPrint(a, "cut at {d} rows; there are more. Aggregate or filter{s}", .{ ans.rows, if (limited_) ", or raise `limit`" else "" });
            if (try agent.compactRows(a, ans.schema, ans.body, cut)) |text| return .{ .rows = text };
        }
        return .{ .rows = try answerJson(a, id, ans, got.t0) };
    }

    fn fail(self: *App, a: std.mem.Allocator, ex: *server.Exchange, id: *const trace.Id, status: u16, code: []const u8, msg: []const u8) void {
        self.failWith(a, ex, id, status, code, msg, &.{});
    }

    fn failWith(self: *App, a: std.mem.Allocator, ex: *server.Exchange, id: *const trace.Id, status: u16, code: []const u8, msg: []const u8, extra: []const @import("../http/response.zig").Extra) void {
        _ = self;
        var aw = std.Io.Writer.Allocating.init(a);
        const w = &aw.writer;
        w.print("{{\"error\":{{\"status\":{d},\"code\":\"{s}\",\"msg\":", .{ status, code }) catch {};
        json.string(w, msg) catch {};
        w.print("}},\"trace_id\":\"{s}\"}}", .{id}) catch {};
        ex.respond(status, json_type, extra, aw.written());
    }

    fn logKernel(self: *App, id: *const trace.Id, endpoint: []const u8, msg: []const u8, transient: ?bool) void {
        var l = self.log.line(self.gpa, .warn);
        _ = l.str("msg", "query failed").str("trace_id", id).str("endpoint", endpoint).str("error", msg);
        if (transient) |t| _ = l.flag("transient", t);
        l.done();
    }
};

/// A run's cost inside `stats`: `,"cost":{...}`, nothing when none is known.
fn writeCost(w: *std.Io.Writer, cost: ?protocol.Cost, credits: ?f64) !void {
    const c = cost orelse return;
    try w.print(",\"cost\":{{\"cpu_ms\":{d},\"bytes_out\":{d}", .{ c.cpu_ms, c.bytes_out });
    if (credits) |cr| try w.print(",\"credits\":{d:.6}", .{cr});
    if (c.bytes_read) |b| try w.print(",\"bytes_read\":{d}", .{b});
    try w.print(",\"row_groups_read\":{d},\"row_groups_skipped\":{d}}}", .{ c.row_groups_read, c.row_groups_skipped });
}

/// Whether the caller may run one more request: its rate on this vent, and its
/// budget for the month on every vent; the refusal when not.
fn gate(a: std.mem.Allocator, l: *ledger.Ledger, acc: *const Access, today: ledger.Day) !?App.Result {
    if (acc.limits.rate) |rate| if (l.take(acc.who, rate, clock.ms())) |wait_ms| {
        const secs = @max(1, (wait_ms + 999) / 1000);
        return .{ .failure = .{ .status = 429, .code = "rate_limited", .msg = try std.fmt.allocPrint(a, "`{s}` may make {d} requests a {s}; retry in {d}s", .{ acc.who, rate.n, windowName(rate.window_ms), secs }), .extra = try retryAfter(a, secs) } };
    };
    if (acc.limits.budget) |budget| {
        if (l.credits(acc.who, today) >= @as(f64, @floatFromInt(budget))) {
            var buf: [10]u8 = undefined;
            const next = ledger.nextMonth(today);
            const secs: u64 = @intCast(@max(1, @as(i64, next) * std.time.s_per_day - std.time.timestamp()));
            return .{ .failure = .{ .status = 429, .code = "budget_exhausted", .msg = try std.fmt.allocPrint(a, "`{s}` has spent its {d} credits for this month; the budget renews on {s} (UTC)", .{ acc.who, budget, ledger.isoDay(next, &buf) }), .extra = try retryAfter(a, secs) } };
        }
    }
    return null;
}

/// Charges the caller what its request used: its run's cost and rows, or only
/// the request when the cache answered or nothing ran.
fn charge(l: *ledger.Ledger, acc: *const Access, today: ledger.Day) void {
    const c = acc.cost orelse protocol.Cost{};
    l.charge(acc.who, today, .{ .requests = 1, .cpu_ms = c.cpu_ms, .read_bytes = c.bytes_read orelse 0, .out_bytes = c.bytes_out, .rows = acc.rows });
}

/// The run limit a kernel says stopped a run.
const Limited = enum {
    timeout,
    max_scan_bytes,

    fn say(self: Limited, a: std.mem.Allocator, lim: App.Run) !App.Failure {
        return switch (self) {
            .timeout => .{ .status = 504, .code = "timeout", .msg = try std.fmt.allocPrint(a, "the query ran past {d} ms and was cancelled", .{lim.timeout_ms}) },
            .max_scan_bytes => .{ .status = 422, .code = "scan_limit", .msg = try std.fmt.allocPrint(a, "the query read more than this key may in one run ({d} bytes); narrow it with filters on the columns its tables are sorted by", .{lim.kernel.max_scan_bytes orelse 0}) },
        };
    }
};

fn limited(st: protocol.Status) ?Limited {
    if (!st.cancelled) return null;
    return std.meta.stringToEnum(Limited, st.limit orelse return null);
}

fn windowName(ms: u64) []const u8 {
    return switch (ms) {
        1000 => "second",
        60_000 => "minute",
        3_600_000 => "hour",
        else => "day",
    };
}

fn retryAfter(a: std.mem.Allocator, secs: u64) ![]const @import("../http/response.zig").Extra {
    const extra = try a.alloc(@import("../http/response.zig").Extra, 1);
    extra[0] = .{ .name = "Retry-After", .value = try std.fmt.allocPrint(a, "{d}", .{secs}) };
    return extra;
}

const SqlAsk = struct { sql: []const u8, params: []const u8 };

const SqlTaken = union(enum) {
    ok: SqlAsk,
    bad: struct { status: u16, code: []const u8, msg: []const u8, allow: ?[]const u8 = null },
};

/// The SQL and params of a `/v1/sql` request: POST `{"sql","params"}`, or GET
/// `q=` with every other query pair a string param. The params come out as a
/// JSON object of scalars, each named by an identifier.
fn sqlRequest(a: std.mem.Allocator, head: *const request.Head, body: []const u8) !SqlTaken {
    var given: std.ArrayList(struct { []const u8, std.json.Value }) = .empty;
    var text: ?[]const u8 = null;
    switch (head.method) {
        .GET => {
            const ps = try url.pairs(a, head.query) orelse return .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "the query string has a bad escape" } };
            for (ps) |p| {
                if (std.mem.eql(u8, p.key, "q")) text = p.value else try given.append(a, .{ p.key, .{ .string = p.value } });
            }
        },
        .POST => {
            const v = std.json.parseFromSliceLeaky(std.json.Value, a, body, .{}) catch return .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "the body is `{\"sql\":\"...\",\"params\":{...}}`" } };
            if (v != .object) return .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "the body is `{\"sql\":\"...\",\"params\":{...}}`" } };
            var it = v.object.iterator();
            while (it.next()) |e| {
                if (std.mem.eql(u8, e.key_ptr.*, "sql")) {
                    if (e.value_ptr.* != .string) return .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "`sql` is a string" } };
                    text = e.value_ptr.string;
                } else if (std.mem.eql(u8, e.key_ptr.*, "params")) {
                    if (e.value_ptr.* != .object) return .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "`params` is an object of name: value" } };
                    var pit = e.value_ptr.object.iterator();
                    while (pit.next()) |pe| try given.append(a, .{ pe.key_ptr.*, pe.value_ptr.* });
                } else return .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "the body takes `sql` and `params`" } };
            }
        },
        else => return .{ .bad = .{ .status = 405, .code = "method_not_allowed", .msg = "/v1/sql takes GET or POST", .allow = "GET, POST" } },
    }
    const sql_text = text orelse return .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "give the query: `q=` in a GET, `sql` in a POST body" } };
    if (std.mem.trim(u8, sql_text, " \t\r\n").len == 0) return .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "the query is empty" } };
    if (given.items.len > 64) return .{ .bad = .{ .status = 400, .code = "bad_param", .msg = "a query takes 64 params at most" } };
    var aw = std.Io.Writer.Allocating.init(a);
    const w = &aw.writer;
    try w.writeByte('{');
    for (given.items, 0..) |g, i| {
        if (!identifier(g[0])) return .{ .bad = .{ .status = 400, .code = "bad_param", .msg = try std.fmt.allocPrint(a, "`{s}` is not a param name: letters, digits and `_`, not first a digit", .{g[0][0..@min(g[0].len, 64)]}) } };
        switch (g[1]) {
            .string, .integer, .float, .bool, .number_string => {},
            else => return .{ .bad = .{ .status = 400, .code = "bad_param", .msg = try std.fmt.allocPrint(a, "`{s}` is a string, a number or a bool", .{g[0]}) } },
        }
        if (i > 0) try w.writeByte(',');
        try json.string(w, g[0]);
        try w.writeByte(':');
        try std.json.Stringify.value(g[1], .{}, w);
    }
    try w.writeByte('}');
    return .{ .ok = .{ .sql = sql_text, .params = aw.written() } };
}

fn identifier(s: []const u8) bool {
    if (s.len == 0 or s.len > 128 or std.ascii.isDigit(s[0])) return false;
    for (s) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_')) return false;
    return true;
}

/// The method as OpenTelemetry names it: one HTTP defines, else `_OTHER`.
fn otelMethod(m: request.Method) []const u8 {
    return if (m == .other) "_OTHER" else @tagName(m);
}

/// The PARAM a kernel's message refuses a value for, when it begins
/// "PARAM `<name>`:" and `ep` declares that name.
fn paramRefused(ep: *const catalog.Endpoint, msg: []const u8) ?[]const u8 {
    const head = "PARAM `";
    if (!std.mem.startsWith(u8, msg, head)) return null;
    const close = std.mem.indexOfScalarPos(u8, msg, head.len, '`') orelse return null;
    if (close + 1 >= msg.len or msg[close + 1] != ':') return null;
    const name = msg[head.len..close];
    return if (ep.param(name) != null) name else null;
}

/// A kernel's message for the log, with the run's param values (`bound`, the
/// JSON object the kernel was given) taken out:
///   - each value of 3 bytes or more becomes `…`, longest first, and so does a
///     message's end that is the start of one (basalt cuts long messages short);
///   - after the "PARAM `<name>`: `" of a value basalt refused (`refused`),
///     everything up to its closing "` is not ", or to the end, becomes `…`, as
///     basalt may cut it or show it rewritten (a URL loses its credentials).
/// Shorter values are left, as they also spell line numbers and words.
fn redact(a: std.mem.Allocator, msg: []const u8, bound: []const u8, refused: ?[]const u8) []const u8 {
    return redactOr(a, msg, bound, refused) catch "(the kernel's message is withheld: the run's params could not be read back to keep them out of it)";
}

fn redactOr(a: std.mem.Allocator, msg: []const u8, bound: []const u8, refused: ?[]const u8) ![]const u8 {
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, bound, .{});
    if (v != .object) return error.NotParams;
    var values: std.ArrayList([]const u8) = .empty;
    var it = v.object.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.* == .string and e.value_ptr.string.len >= 3) try values.append(a, e.value_ptr.string);
    }
    const vs = values.items;
    for (0..vs.len) |i| {
        var j = i;
        while (j > 0 and vs[j - 1].len < vs[j].len) : (j -= 1) std.mem.swap([]const u8, &vs[j - 1], &vs[j]);
    }
    var head: []const u8 = "";
    var rest = msg;
    if (refused) |r| {
        const open = try std.mem.concat(a, u8, &.{ "PARAM `", r, "`: `" });
        if (std.mem.startsWith(u8, msg, open)) {
            const close = std.mem.lastIndexOf(u8, msg, "` is not ");
            head = try std.mem.concat(a, u8, &.{ open, "…" });
            rest = if (close) |c| if (c >= open.len) msg[c..] else "" else "";
        }
    }
    for (vs) |val| rest = try std.mem.replaceOwned(u8, a, rest, val, "…");
    for (vs) |val| {
        var k = @min(val.len - 1, rest.len);
        while (k >= 3) : (k -= 1) if (std.mem.endsWith(u8, rest, val[0..k])) {
            rest = try std.mem.concat(a, u8, &.{ rest[0 .. rest.len - k], "…" });
            break;
        };
    }
    return std.mem.concat(a, u8, &.{ head, rest });
}

/// The first 16 bytes of HMAC-SHA256(key, bound params), as hex.
/// The client a trusted proxy's X-Forwarded-For headers name, all of them in order.
fn forwarded(head: *const request.Head, trusted: []const netip.Cidr) ?netip.Addr {
    var values: [request.max_headers][]const u8 = undefined;
    var n: usize = 0;
    for (head.headers[0..head.n_headers]) |h| if (std.ascii.eqlIgnoreCase(h.name, "x-forwarded-for")) {
        values[n] = h.value;
        n += 1;
    };
    return netip.forwardedFor(values[0..n], trusted);
}

/// The access line's `client`, and `peer` when a trusted proxy passed it on.
fn addresses(l: *log.Line, client: netip.Addr, proxy: ?netip.Addr) void {
    var cb: [netip.max_text]u8 = undefined;
    _ = l.str("client", netip.format(client, &cb));
    if (proxy) |p| {
        var pb: [netip.max_text]u8 = undefined;
        _ = l.str("peer", netip.format(p, &pb));
    }
}

fn paramsMac(key: *const [32]u8, bound: []const u8) [32]u8 {
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, bound, key);
    return std.fmt.bytesToHex(mac[0..16].*, .lower);
}

/// The key in an `Authorization: Bearer <key>` value.
fn bearer(value: []const u8) ?[]const u8 {
    const scheme = "bearer ";
    if (value.len <= scheme.len or !std.ascii.eqlIgnoreCase(value[0..scheme.len], scheme)) return null;
    const token = std.mem.trim(u8, value[scheme.len..], " \t");
    return if (token.len == 0) null else token;
}

fn codeFor(status: u16) []const u8 {
    return switch (status) {
        408 => "timeout",
        413 => "too_large",
        414 => "uri_too_long",
        417 => "expectation_failed",
        431 => "head_too_large",
        501 => "not_implemented",
        505 => "http_version",
        else => "bad_request",
    };
}

/// The kernel's NDJSON rows as the inside of a JSON array, in place: a row holds
/// no raw newline (JSON escapes it), so each line break becomes a comma.
fn spliceRows(bytes: []u8) []u8 {
    var s = bytes;
    while (s.len > 0 and s[s.len - 1] == '\n') s = s[0 .. s.len - 1];
    std.mem.replaceScalar(u8, s, '\n', ',');
    return s;
}

const Taken = union(enum) {
    ok: []params.Given,
    bad: struct { status: u16, code: []const u8, msg: []const u8, allow: ?[]const u8 = null },
};

/// The params a call gives, where its endpoint's route takes them from: the
/// query string, `{"params":{...}}` (a read's POST) or the body's object
/// (`body=params`). A method the route does not take is 405.
fn takeParams(a: std.mem.Allocator, head: *const request.Head, body: []const u8, rt: *const routing.Route) !Taken {
    const m = rt.method orelse return switch (head.method) {
        .GET => if (try fromQuery(a, head.query)) |g| .{ .ok = g } else malformedQuery(),
        .POST => if (head.query.len > 0)
            .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "a POST takes its params in the JSON body, not the query string" } }
        else
            bodyTaken(try fromBody(a, head, body, .wrapped)),
        else => .{ .bad = .{ .status = 405, .code = "method_not_allowed", .msg = "an endpoint takes GET or POST", .allow = "GET, POST" } },
    };
    if (!std.mem.eql(u8, head.method_text, @tagName(m)))
        return .{ .bad = .{ .status = 405, .code = "method_not_allowed", .msg = try std.fmt.allocPrint(a, "this endpoint takes {s}", .{@tagName(m)}), .allow = @tagName(m) } };
    return switch (rt.body) {
        .none => if (body.len > 0)
            .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "this endpoint takes no body; its params come from the query string" } }
        else if (try fromQuery(a, head.query)) |g| .{ .ok = g } else malformedQuery(),
        .params => if (head.query.len > 0)
            .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "this endpoint takes its params in the JSON body, not the query string" } }
        else
            bodyTaken(try fromBody(a, head, body, .flat)),
        .data => blk: {
            if (body.len == 0) break :blk .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "this endpoint takes rows in its body" } };
            const g = try fromQuery(a, head.query) orelse break :blk malformedQuery();
            for (g) |x| if (std.mem.eql(u8, x.name, "body") or std.mem.eql(u8, x.name, "body_format"))
                break :blk .{ .bad = .{ .status = 400, .code = "bad_param", .msg = try std.fmt.allocPrint(a, "`{s}` is the request body's; it is not given in the query string", .{x.name}) } };
            break :blk .{ .ok = g };
        },
    };
}

/// A body of rows written for its run: the file, and the params that name it.
const Spooled = union(enum) {
    ok: struct { path: []const u8, given: []params.Given },
    bad: struct { status: u16, code: []const u8, msg: []const u8 },
};

/// Writes the body to a file of its own in `dir`, named for its compression
/// (basalt reads a .gz or .zst through), and gives `$body` its path and
/// `$body_format` its type, when the file declares that param.
fn spool(a: std.mem.Allocator, dir: []const u8, head: *const request.Head, body: []const u8, ep: *const catalog.Endpoint, given: []params.Given) !Spooled {
    const rt = &ep.route;
    const ct = head.header("content-type") orelse "";
    const in = rt.inputOf(ct) orelse {
        var aw = std.Io.Writer.Allocating.init(a);
        try aw.writer.writeAll("this endpoint takes a body of ");
        for (rt.inputs(), 0..) |x, j| {
            if (j > 0) try aw.writer.writeAll(", ");
            try aw.writer.writeAll(x.mimes()[0]);
        }
        return .{ .bad = .{ .status = 415, .code = "unsupported_media_type", .msg = aw.written() } };
    };
    const enc = std.mem.trim(u8, head.header("content-encoding") orelse "", " \t");
    const suffix: []const u8 = if (enc.len == 0 or std.ascii.eqlIgnoreCase(enc, "identity"))
        ""
    else if (std.ascii.eqlIgnoreCase(enc, "gzip") or std.ascii.eqlIgnoreCase(enc, "x-gzip"))
        ".gz"
    else if (std.ascii.eqlIgnoreCase(enc, "zstd"))
        ".zst"
    else
        return .{ .bad = .{ .status = 415, .code = "unsupported_media_type", .msg = "Content-Encoding takes gzip or zstd" } };
    if (suffix.len > 0 and !in.compressible())
        return .{ .bad = .{ .status = 415, .code = "unsupported_media_type", .msg = try std.fmt.allocPrint(a, "a {s} body is sent as it is: it compresses its own pages", .{@tagName(in)}) } };
    if (rt.body_max) |most| if (body.len > most)
        return .{ .bad = .{ .status = 413, .code = "body_too_large", .msg = "the body is larger than this endpoint's body_max" } };
    if (dir.len == 0) return .{ .bad = .{ .status = 503, .code = "unavailable", .msg = "this server keeps no folder for request bodies" } };
    var id: [16]u8 = undefined;
    std.crypto.random.bytes(&id);
    const path = try std.fmt.allocPrint(a, "{s}/{s}{s}", .{ dir, std.fmt.bytesToHex(id, .lower), suffix });
    const f = try std.fs.createFileAbsolute(path, .{ .exclusive = true, .mode = 0o600 });
    defer f.close();
    f.writeAll(body) catch |e| {
        std.fs.deleteFileAbsolute(path) catch {};
        return e;
    };
    const extra: usize = if (ep.param("body_format") != null) 2 else 1;
    const all = try a.alloc(params.Given, given.len + extra);
    @memcpy(all[0..given.len], given);
    all[given.len] = .{ .name = "body", .value = .{ .text = path } };
    if (extra == 2) all[given.len + 1] = .{ .name = "body_format", .value = .{ .text = @tagName(in) } };
    return .{ .ok = .{ .path = path, .given = all } };
}

fn malformedQuery() Taken {
    return .{ .bad = .{ .status = 400, .code = "bad_request", .msg = "the query string holds a malformed %-escape" } };
}

fn bodyTaken(b: BodyOutcome) Taken {
    return switch (b) {
        .ok => |g| .{ .ok = g },
        .bad => |x| .{ .bad = .{ .status = x.status, .code = if (x.status == 415) "unsupported_media_type" else "bad_request", .msg = x.msg } },
    };
}

/// What a 406 says: the formats the endpoint answers in.
fn offeredText(a: std.mem.Allocator, rt: *const routing.Route) ![]const u8 {
    var aw = std.Io.Writer.Allocating.init(a);
    try aw.writer.writeAll("this endpoint answers ");
    for (rt.returns(), 0..) |f, j| {
        if (j > 0) try aw.writer.writeAll(", ");
        try aw.writer.writeAll(f.mime());
    }
    try aw.writer.writeAll("; Accept names none of them");
    return aw.written();
}

fn fromQuery(a: std.mem.Allocator, query: []const u8) !?[]params.Given {
    const ps = try url.pairs(a, query) orelse return null;
    const out = try a.alloc(params.Given, ps.len);
    for (ps, out) |p, *g| g.* = .{ .name = p.key, .value = .{ .text = p.value } };
    return out;
}

const BodyOutcome = union(enum) {
    ok: []params.Given,
    bad: struct { status: u16, msg: []const u8 },
};

/// How a JSON body holds the params: `{"params":{...}}` for a read endpoint's
/// POST, the object itself for an endpoint whose header says `body=params`.
const BodyShape = enum { wrapped, flat };

fn fromBody(a: std.mem.Allocator, head: *const request.Head, body: []const u8, shape: BodyShape) !BodyOutcome {
    const want = if (shape == .wrapped) "{\"params\":{...}}" else "{\"name\": value, ...}";
    if (body.len == 0) return .{ .ok = &.{} };
    const ct = head.header("content-type") orelse "";
    const semi = std.mem.indexOfScalar(u8, ct, ';') orelse ct.len;
    if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, ct[0..semi], " "), json_type))
        return .{ .bad = .{ .status = 415, .msg = try std.fmt.allocPrint(a, "the body must be application/json: {s}", .{want}) } };
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, body, .{ .parse_numbers = false }) catch
        return .{ .bad = .{ .status = 400, .msg = "the body is not JSON, or holds a key twice" } };
    if (v != .object) return .{ .bad = .{ .status = 400, .msg = try std.fmt.allocPrint(a, "the body must be a JSON object: {s}", .{want}) } };
    const ps = if (shape == .flat) v else blk: {
        var it = v.object.iterator();
        while (it.next()) |e| if (!std.mem.eql(u8, e.key_ptr.*, "params"))
            return .{ .bad = .{ .status = 400, .msg = try std.fmt.allocPrint(a, "the body takes only `params`, not `{s}`", .{e.key_ptr.*[0..@min(e.key_ptr.len, 64)]}) } };
        const inner = v.object.get("params") orelse return .{ .ok = &.{} };
        if (inner != .object) return .{ .bad = .{ .status = 400, .msg = "`params` must be a JSON object of name: value" } };
        break :blk inner;
    };
    const out = try a.alloc(params.Given, ps.object.count());
    var pit = ps.object.iterator();
    var n: usize = 0;
    while (pit.next()) |e| : (n += 1) out[n] = .{ .name = e.key_ptr.*, .value = .{ .json = e.value_ptr.* } };
    return .{ .ok = out };
}

test "handler.redact: the run's values leave the kernel's message, longest first" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const bound = "{\"at\":\"x\",\"who\":\"alice\",\"id\":\"alice-2\",\"n\":\"7\"}";
    try std.testing.expectEqualStrings("PARAM `at`: `…` is not a timestamp", redact(a, "PARAM `at`: `x` is not a timestamp", bound, "at"));
    try std.testing.expectEqualStrings("line 7: no row for … nor …", redact(a, "line 7: no row for alice nor alice-2", bound, null));
    try std.testing.expectEqualStrings("(the kernel's message is withheld: the run's params could not be read back to keep them out of it)", redact(a, "alice", "not json", null));
    try std.testing.expectEqualStrings("boom", redact(a, "boom", "{}", null));
    try std.testing.expectEqualStrings("boom at 7", redact(a, "boom at 7", "{\"n\":\"7\"}", null));
    try std.testing.expectEqualStrings("one …", redact(a, "one alice", "{\"w\":\"alice\"}", null));
    const with_url = "{\"at\":\"https://u:p@db.internal/x\"}";
    try std.testing.expectEqualStrings("PARAM `at`: `…` is not a timestamp", redact(a, "PARAM `at`: `https://db.internal/x` is not a timestamp", with_url, "at"));
    try std.testing.expectEqualStrings("PARAM `at`: `…", redact(a, "PARAM `at`: `https://db.int", with_url, "at"));
    try std.testing.expectEqualStrings("cannot open /data/…", redact(a, "cannot open /data/secretvalu", "{\"f\":\"secretvalue-123\"}", null));
}

test "handler.paramsMac: HMAC-SHA256 under the server's key, so a value cannot be guessed back" {
    const key = [_]u8{7} ** 32;
    const bound = "[\"1995-01-01\"]";
    var full: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&full, bound, &key);
    const want = std.fmt.bytesToHex(full[0..16].*, .lower);
    try std.testing.expectEqualStrings(&want, &paramsMac(&key, bound));
    var plain: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bound, &plain, .{});
    try std.testing.expect(!std.mem.eql(u8, &std.fmt.bytesToHex(plain[0..16].*, .lower), &paramsMac(&key, bound)));
    try std.testing.expect(!std.mem.eql(u8, &paramsMac(&key, bound), &paramsMac(&([_]u8{8} ** 32), bound)));
}

test "handler.spliceRows: NDJSON lines become array elements" {
    var buf = "{\"a\":1}\n{\"a\":2}\n".*;
    try std.testing.expectEqualStrings("{\"a\":1},{\"a\":2}", spliceRows(&buf));
    var empty = "".*;
    try std.testing.expectEqualStrings("", spliceRows(&empty));
}
