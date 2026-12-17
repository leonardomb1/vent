//! Sends spans to an OpenTelemetry collector: OTLP over HTTP, in protobuf, to
//! `<base>/v1/traces`. A request's thread hands its spans over already encoded
//! (`push`), into a buffer of at most `max_pending` bytes kept from the start, so
//! handing over never allocates and never waits on the network. One thread sends
//! what is pending every `interval_ms`, or sooner once `flush_at` bytes wait, then
//! once more at `stop`. A collector that is down, slow or refusing costs the
//! spans of that batch, counted in `dropped`, never a request's time: nothing is
//! retried, and a full buffer drops new spans rather than grow.
//!
//! The base URL is `http://host[:port][/path]`, port 4318 by default, as
//! OTEL_EXPORTER_OTLP_ENDPOINT gives it. Plain HTTP only: a collector agent on
//! the same host or network forwards onward over its own TLS. std's TLS client
//! parses the server's certificate with std's unchecked parser (see
//! tls/x509.zig), so vent does not speak HTTPS as a client until it can do so
//! with its own. Connecting and each read and write give up after
//! `io_timeout_ms`.

const std = @import("std");
const posix = std.posix;
const proto = @import("proto.zig");
const otlp = @import("otlp.zig");

pub const max_pending = 4 << 20;
const flush_at = 512 << 10;
const interval_ms = 2000;
const io_timeout_ms = 5000;

pub const Endpoint = struct {
    host: []const u8,
    port: u16,
    /// The request target: the base path and `/v1/traces`.
    target: []const u8,
    /// The Host header: the host and port as given.
    authority: []const u8,
};

pub const UrlError = error{ NotHttp, BadUrl, OutOfMemory };

/// The collector `url` names; `a` keeps its strings.
pub fn parseEndpoint(a: std.mem.Allocator, url: []const u8) UrlError!Endpoint {
    const scheme = "http://";
    if (!std.ascii.startsWithIgnoreCase(url, scheme)) return error.NotHttp;
    const rest = url[scheme.len..];
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    const authority = rest[0..slash];
    var path = rest[slash..];
    if (std.mem.indexOfAny(u8, url, "@?# \t\r\n") != null or authority.len == 0) return error.BadUrl;
    while (path.len > 0 and path[path.len - 1] == '/') path = path[0 .. path.len - 1];
    var host = authority;
    var port: u16 = 4318;
    if (authority[0] == '[') {
        const close = std.mem.indexOfScalar(u8, authority, ']') orelse return error.BadUrl;
        host = authority[1..close];
        const after = authority[close + 1 ..];
        if (after.len > 0) {
            if (after[0] != ':') return error.BadUrl;
            port = std.fmt.parseInt(u16, after[1..], 10) catch return error.BadUrl;
        }
    } else if (std.mem.lastIndexOfScalar(u8, authority, ':')) |c| {
        host = authority[0..c];
        port = std.fmt.parseInt(u16, authority[c + 1 ..], 10) catch return error.BadUrl;
    }
    if (host.len == 0 or port == 0) return error.BadUrl;
    return .{ .host = host, .port = port, .target = try std.mem.concat(a, u8, &.{ path, "/v1/traces" }), .authority = authority };
}

/// Told when exporting starts failing and when it works again, with why.
pub const Report = struct {
    ctx: *anyopaque,
    f: *const fn (ctx: *anyopaque, ok: bool, why: []const u8) void,
};

pub const Exporter = struct {
    gpa: std.mem.Allocator,
    endpoint: Endpoint,
    resource: proto.Writer,
    scope: proto.Writer,
    report: ?Report = null,
    mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    pending: std.ArrayList(u8) = .empty,
    sending: std.ArrayList(u8) = .empty,
    pending_spans: u64 = 0,
    stopping: bool = false,
    thread: ?std.Thread = null,
    healthy: bool = true,
    exported: std.atomic.Value(u64) = .init(0),
    dropped: std.atomic.Value(u64) = .init(0),

    /// An exporter to `endpoint` for spans of the resource `attrs` describes.
    pub fn init(gpa: std.mem.Allocator, endpoint: Endpoint, attrs: []const otlp.Attr, scope_name: []const u8, scope_version: []const u8) !Exporter {
        var e = Exporter{ .gpa = gpa, .endpoint = endpoint, .resource = .{ .gpa = gpa }, .scope = .{ .gpa = gpa } };
        errdefer e.deinit();
        try otlp.resource(&e.resource, attrs);
        try otlp.scope(&e.scope, scope_name, scope_version);
        try e.pending.ensureTotalCapacityPrecise(gpa, max_pending);
        try e.sending.ensureTotalCapacityPrecise(gpa, max_pending);
        return e;
    }

    pub fn deinit(self: *Exporter) void {
        self.resource.deinit();
        self.scope.deinit();
        self.pending.deinit(self.gpa);
        self.sending.deinit(self.gpa);
    }

    pub fn start(self: *Exporter) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    /// Sends what is pending and ends the sending thread.
    pub fn stop(self: *Exporter) void {
        self.mu.lock();
        self.stopping = true;
        self.cond.signal();
        self.mu.unlock();
        if (self.thread) |t| t.join();
        self.thread = null;
    }

    /// Queues `n` spans, `spans` being their encoded ScopeSpans.spans entries.
    pub fn push(self: *Exporter, spans: []const u8, n: u64) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.stopping or spans.len > self.pending.capacity - self.pending.items.len) {
            _ = self.dropped.fetchAdd(n, .monotonic);
            return;
        }
        self.pending.appendSliceAssumeCapacity(spans);
        self.pending_spans += n;
        if (self.pending.items.len >= flush_at) self.cond.signal();
    }

    fn run(self: *Exporter) void {
        while (true) {
            self.mu.lock();
            if (!self.stopping and self.pending.items.len < flush_at) {
                self.cond.timedWait(&self.mu, interval_ms * std.time.ns_per_ms) catch {};
            }
            const last = self.stopping;
            std.mem.swap(std.ArrayList(u8), &self.pending, &self.sending);
            const n = self.pending_spans;
            self.pending_spans = 0;
            self.mu.unlock();
            if (self.sending.items.len > 0) {
                if (self.post(self.sending.items)) {
                    _ = self.exported.fetchAdd(n, .monotonic);
                } else {
                    _ = self.dropped.fetchAdd(n, .monotonic);
                }
                self.sending.clearRetainingCapacity();
            }
            if (last) return;
        }
    }

    fn note(self: *Exporter, ok: bool, why: []const u8) void {
        if (ok == self.healthy) return;
        self.healthy = ok;
        if (self.report) |r| r.f(r.ctx, ok, why);
    }

    /// Posts one request of `spans`; whether the collector took it.
    fn post(self: *Exporter, spans: []const u8) bool {
        var hw = proto.Writer{ .gpa = self.gpa };
        defer hw.deinit();
        otlp.head(&hw, self.resource.buf.items, self.scope.buf.items, spans.len) catch return false;
        var req_buf: [1024]u8 = undefined;
        const req = std.fmt.bufPrint(&req_buf, "POST {s} HTTP/1.1\r\nHost: {s}\r\nContent-Type: application/x-protobuf\r\nContent-Length: {d}\r\nConnection: close\r\nUser-Agent: vent\r\n\r\n", .{ self.endpoint.target, self.endpoint.authority, hw.buf.items.len + spans.len }) catch return false;
        const fd = connect(self.gpa, self.endpoint) catch |e| {
            self.note(false, @errorName(e));
            return false;
        };
        defer posix.close(fd);
        for ([_][]const u8{ req, hw.buf.items, spans }) |part| sendAll(fd, part) catch |e| {
            self.note(false, @errorName(e));
            return false;
        };
        const code = statusOf(fd) catch |e| {
            self.note(false, @errorName(e));
            return false;
        };
        if (code < 200 or code >= 300) {
            var why: [48]u8 = undefined;
            self.note(false, std.fmt.bufPrint(&why, "the collector answered {d}", .{code}) catch "the collector refused");
            return false;
        }
        self.note(true, "");
        return true;
    }
};

/// A connected socket to `ep`, its reads and writes bounded by `io_timeout_ms`.
fn connect(gpa: std.mem.Allocator, ep: Endpoint) !posix.socket_t {
    const list = try std.net.getAddressList(gpa, ep.host, ep.port);
    defer list.deinit();
    var last: anyerror = error.UnknownHostName;
    for (list.addrs) |addr| return connectOne(addr) catch |e| {
        last = e;
        continue;
    };
    return last;
}

fn connectOne(addr: std.net.Address) !posix.socket_t {
    const fd = try posix.socket(addr.any.family, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, posix.IPPROTO.TCP);
    errdefer posix.close(fd);
    posix.connect(fd, &addr.any, addr.getOsSockLen()) catch |e| switch (e) {
        error.WouldBlock => {
            var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
            if (try posix.poll(&fds, io_timeout_ms) == 0) return error.ConnectionTimedOut;
            try posix.getsockoptError(fd);
        },
        else => return e,
    };
    const flags = try posix.fcntl(fd, posix.F.GETFL, 0);
    _ = try posix.fcntl(fd, posix.F.SETFL, flags & ~@as(usize, 1 << @bitOffsetOf(posix.O, "NONBLOCK")));
    const tv = posix.timeval{ .sec = io_timeout_ms / 1000, .usec = 0 };
    try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv));
    try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv));
    return fd;
}

fn sendAll(fd: posix.socket_t, bytes: []const u8) !void {
    var off: usize = 0;
    while (off < bytes.len) off += try posix.send(fd, bytes[off..], posix.MSG.NOSIGNAL);
}

/// The status code of the response on `fd`, from its status line.
fn statusOf(fd: posix.socket_t) !u16 {
    var buf: [256]u8 = undefined;
    var n: usize = 0;
    while (n < buf.len) {
        const got = try posix.recv(fd, buf[n..], 0);
        if (got == 0) break;
        n += got;
        if (std.mem.indexOf(u8, buf[0..n], "\r\n") != null) break;
    }
    const line = buf[0..n];
    if (line.len < 12 or !std.mem.startsWith(u8, line, "HTTP/1.")) return error.NotHttpResponse;
    return std.fmt.parseInt(u16, line[9..12], 10) catch error.NotHttpResponse;
}

test "exporter.parseEndpoint: base URLs, ports and the refusals" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const e = try parseEndpoint(a, "http://collector");
    try std.testing.expectEqualStrings("collector", e.host);
    try std.testing.expectEqual(@as(u16, 4318), e.port);
    try std.testing.expectEqualStrings("/v1/traces", e.target);
    const f = try parseEndpoint(a, "http://10.0.0.5:4318/otlp/");
    try std.testing.expectEqualStrings("10.0.0.5", f.host);
    try std.testing.expectEqualStrings("/otlp/v1/traces", f.target);
    try std.testing.expectEqualStrings("10.0.0.5:4318", f.authority);
    const g = try parseEndpoint(a, "http://[::1]:9999");
    try std.testing.expectEqualStrings("::1", g.host);
    try std.testing.expectEqual(@as(u16, 9999), g.port);
    try std.testing.expectError(error.NotHttp, parseEndpoint(a, "https://collector:4318"));
    for ([_][]const u8{ "http://", "http://:4318", "http://h:0", "http://h:99999", "http://u@h", "http://h/x?y", "http://[::1", "http://[::1]x" }) |bad|
        try std.testing.expectError(error.BadUrl, parseEndpoint(a, bad));
}

test "exporter: batches reach a collector whole; a full buffer and a dead collector drop and count" {
    const gpa = std.testing.allocator;
    const listener = try std.net.Address.parseIp("127.0.0.1", 0);
    var srv = try listener.listen(.{ .reuse_address = true });
    defer srv.deinit();
    const Collector = struct {
        fn serve(s: *std.net.Server, got: *std.ArrayList(u8), a: std.mem.Allocator) void {
            const c = s.accept() catch return;
            defer c.stream.close();
            var buf: [1 << 16]u8 = undefined;
            var have: usize = 0;
            var want: ?usize = null;
            while (true) {
                const n = c.stream.read(buf[have..]) catch return;
                if (n == 0) return;
                have += n;
                const text = buf[0..have];
                const end = std.mem.indexOf(u8, text, "\r\n\r\n") orelse continue;
                if (want == null) {
                    const cl = std.mem.indexOf(u8, text, "Content-Length: ") orelse return;
                    const eol = std.mem.indexOfPos(u8, text, cl, "\r\n").?;
                    want = end + 4 + (std.fmt.parseInt(usize, text[cl + 16 .. eol], 10) catch return);
                }
                if (have >= want.?) {
                    got.appendSlice(a, text[end + 4 .. want.?]) catch return;
                    _ = c.stream.write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") catch {};
                    return;
                }
            }
        }
    };
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(gpa);
    const t = try std.Thread.spawn(.{}, Collector.serve, .{ &srv, &got, gpa });
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const url = try std.fmt.allocPrint(ar.allocator(), "http://127.0.0.1:{d}", .{srv.listen_address.getPort()});
    var e = try Exporter.init(gpa, try parseEndpoint(ar.allocator(), url), &.{.{ "service.name", .{ .str = "vent" } }}, "vent", "0.0.0");
    defer e.deinit();
    try e.start();
    var w = proto.Writer{ .gpa = gpa };
    defer w.deinit();
    const s = try otlp.Span.begin(&w, .{ .trace = [_]u8{1} ** 16, .span = [_]u8{2} ** 8 }, "GET", .server, 1, 2);
    s.end();
    e.push(w.buf.items, 1);
    e.push(w.buf.items, 1);
    e.stop();
    t.join();
    try std.testing.expectEqual(@as(u64, 2), e.exported.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, got.items, w.buf.items));
    try std.testing.expect(std.mem.indexOf(u8, got.items, "vent") != null);

    var dead = try Exporter.init(gpa, try parseEndpoint(ar.allocator(), "http://127.0.0.1:1"), &.{}, "vent", "0.0.0");
    defer dead.deinit();
    try dead.start();
    dead.push(w.buf.items, 1);
    const big = try gpa.alloc(u8, max_pending);
    defer gpa.free(big);
    dead.push(big, 7);
    dead.stop();
    try std.testing.expectEqual(@as(u64, 0), dead.exported.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 8), dead.dropped.load(.monotonic));
}
