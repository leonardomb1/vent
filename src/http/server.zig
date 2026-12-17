//! The HTTP/1.1 server: one listening socket and a fixed set of worker threads,
//! each accepting and serving one connection at a time (keep-alive, pipelined
//! requests in order). A fixed set keeps threads, memory and descriptors bounded;
//! a connection past it waits in the listen backlog.
//!
//! Every read has a deadline: a request head must arrive whole within
//! `head_timeout_ms` of its first byte, so a client dripping bytes is cut; an
//! idle keep-alive connection closes after `idle_timeout_ms`; a body must arrive
//! within `body_timeout_ms`; a response must drain within `write_timeout_ms`.
//! Sockets are close-on-exec, so no kernel process inherits a client's.
//!
//! With `tls` set every connection is TLS 1.3 (tls/server.zig): the handshake
//! must end within `head_timeout_ms`, and the connection ends with close_notify.
//!
//! The handler type `H` has `serve(*H, *Exchange)` for each parsed request, and
//! `refuse(*H, *Exchange, request.Problem)` for a head the parser refused: the
//! handler owns the body's format, the server only HTTP. `tlsFailed(*H,
//! *tls.Conn, anyerror)` and `tlsDone(*H, *tls.Conn)`, when `H` declares them,
//! hear of each failed and each finished handshake. `stats` counts connections.

const std = @import("std");
const clock = @import("../base/clock.zig");
const posix = std.posix;
const request = @import("request.zig");
const response = @import("response.zig");
const sys = @import("../base/sys.zig");
const tls = @import("../tls/server.zig");

pub const Config = struct {
    workers: usize = 64,
    max_body: usize = 1 << 20,
    head_timeout_ms: u32 = 10_000,
    idle_timeout_ms: u32 = 5_000,
    body_timeout_ms: u32 = 30_000,
    write_timeout_ms: u32 = 30_000,
    tls: ?*tls.Config = null,
};

/// Connections accepted and served now, which /metrics reads.
pub const Stats = struct {
    accepted: std.atomic.Value(u64) = .init(0),
    open: std.atomic.Value(u64) = .init(0),
};

/// How long one poll waits before the loop looks at `stopping` again.
const poll_slice_ms = 200;

pub const Listener = struct {
    fd: posix.socket_t,
    address: std.net.Address,

    /// Binds and listens on `addr`; port 0 takes a free one, which `address` then holds.
    pub fn open(addr: std.net.Address) !Listener {
        const fd = try posix.socket(addr.any.family, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, posix.IPPROTO.TCP);
        errdefer posix.close(fd);
        try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1)));
        try posix.bind(fd, &addr.any, addr.getOsSockLen());
        try posix.listen(fd, 512);
        var bound: std.net.Address = addr;
        var len: posix.socklen_t = addr.getOsSockLen();
        try posix.getsockname(fd, &bound.any, &len);
        return .{ .fd = fd, .address = bound };
    }

    pub fn close(self: Listener) void {
        posix.close(self.fd);
    }
};

/// One connection's bytes: what was read past the current request waits here
/// for the next one.
pub const Conn = struct {
    fd: posix.socket_t,
    buf: [request.max_head]u8 = undefined,
    len: usize = 0,
    body: std.ArrayList(u8) = .empty,
    broken: bool = false,
    tls: ?*tls.Conn = null,

    /// Sends `parts` in order before the deadline; marks the connection broken
    /// when it cannot. Over TLS they are packed into as few records as fit.
    fn sendParts(self: *Conn, parts: []const []const u8, timeout_ms: u32) void {
        if (self.broken) return;
        if (self.tls) |t| {
            t.write(parts, clock.ms() + timeout_ms) catch {
                self.broken = true;
            };
            return;
        }
        for (parts, 0..) |part, i| self.sendAll(part, i + 1 < parts.len, timeout_ms);
    }

    fn sendAll(self: *Conn, bytes: []const u8, more: bool, timeout_ms: u32) void {
        if (self.broken) return;
        if (self.tls != null) return self.sendParts(&.{bytes}, timeout_ms);
        const deadline = clock.ms() + timeout_ms;
        var off: usize = 0;
        const flags: u32 = posix.MSG.NOSIGNAL | (if (more) @as(u32, posix.MSG.MORE) else 0);
        while (off < bytes.len) {
            const n = posix.send(self.fd, bytes[off..], flags | posix.MSG.DONTWAIT) catch |e| switch (e) {
                error.WouldBlock => {
                    const left = deadline - clock.ms();
                    if (left <= 0 or !waitFd(self.fd, posix.POLL.OUT, @intCast(@min(left, std.math.maxInt(i32))))) {
                        self.broken = true;
                        return;
                    }
                    continue;
                },
                else => {
                    self.broken = true;
                    return;
                },
            };
            off += n;
        }
    }
};

/// One request and the means to answer it.
pub const Exchange = struct {
    conn: *Conn,
    /// Null for a head the parser refused.
    head: ?*const request.Head,
    body: []const u8,
    keep_alive: bool,
    write_timeout_ms: u32,
    status: u16 = 0,
    sent: usize = 0,

    pub fn fd(self: *const Exchange) posix.socket_t {
        return self.conn.fd;
    }

    /// Sends the response; a second call is ignored.
    pub fn respond(self: *Exchange, status: u16, content_type: []const u8, extra: []const response.Extra, body: []const u8) void {
        if (self.status != 0) return;
        self.status = status;
        var hbuf: [2048]u8 = undefined;
        var w = std.Io.Writer.fixed(&hbuf);
        response.head(&w, status, content_type, body.len, self.keep_alive, extra, std.time.timestamp()) catch {
            self.conn.broken = true;
            return;
        };
        self.conn.sendParts(&.{ w.buffered(), body }, self.write_timeout_ms);
        self.sent = w.buffered().len + body.len;
    }

    pub const TlsInfo = struct { group: []const u8, suite: []const u8, peer: ?[]const u8 };

    /// The group and suite the connection negotiated; null over plain HTTP.
    pub fn tlsInfo(self: *const Exchange) ?TlsInfo {
        const t = self.conn.tls orelse return null;
        return .{ .group = if (t.group) |g| g.name() else "", .suite = if (t.suite) |s| s.name() else "", .peer = t.peerName() };
    }

    /// Whether the client closed or reset its side: a run it waits on can stop.
    pub fn gone(self: *const Exchange) bool {
        var fds = [_]posix.pollfd{.{ .fd = self.conn.fd, .events = sys.POLLRDHUP, .revents = 0 }};
        const n = posix.poll(&fds, 0) catch return false;
        return n > 0 and (fds[0].revents & (sys.POLLRDHUP | posix.POLL.HUP | posix.POLL.ERR)) != 0;
    }
};

/// Whether `fd` became ready for `events` within `timeout_ms`.
pub fn waitFd(fd: posix.fd_t, events: i16, timeout_ms: i32) bool {
    var fds = [_]posix.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
    const n = posix.poll(&fds, timeout_ms) catch return false;
    return n > 0;
}

pub fn Server(comptime H: type) type {
    return struct {
        const Self = @This();

        gpa: std.mem.Allocator,
        listener: Listener,
        cfg: Config,
        handler: *H,
        stopping: std.atomic.Value(bool) = .init(false),
        threads: []std.Thread = &.{},
        stats: Stats = .{},

        /// Starts the workers on an open listener.
        pub fn start(self: *Self) !void {
            self.threads = try self.gpa.alloc(std.Thread, self.cfg.workers);
            var started: usize = 0;
            errdefer {
                self.stop();
                for (self.threads[0..started]) |t| t.join();
                self.gpa.free(self.threads);
            }
            while (started < self.threads.len) : (started += 1) {
                self.threads[started] = try std.Thread.spawn(.{ .stack_size = 1 << 20 }, worker, .{self});
            }
        }

        /// Stops accepting; connections finish the request they are serving.
        pub fn stop(self: *Self) void {
            self.stopping.store(true, .release);
            posix.shutdown(self.listener.fd, .both) catch {};
        }

        /// Waits for every worker to end, after `stop`.
        pub fn wait(self: *Self) void {
            for (self.threads) |t| t.join();
            self.gpa.free(self.threads);
            self.threads = &.{};
        }

        fn stopped(self: *Self) bool {
            return self.stopping.load(.acquire);
        }

        fn worker(self: *Self) void {
            var conn = Conn{ .fd = -1 };
            defer conn.body.deinit(self.gpa);
            var tconn: ?*tls.Conn = null;
            if (self.cfg.tls) |tc| {
                tconn = self.gpa.create(tls.Conn) catch return;
                tconn.?.* = .{ .cfg = tc, .stop = &self.stopping };
            }
            defer if (tconn) |t| {
                t.wipe();
                self.gpa.destroy(t);
            };
            while (!self.stopped()) {
                const fd = posix.accept(self.listener.fd, null, null, posix.SOCK.CLOEXEC) catch |e| switch (e) {
                    error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded, error.SystemResources => {
                        std.Thread.sleep(50 * std.time.ns_per_ms);
                        continue;
                    },
                    else => {
                        if (self.stopped()) return;
                        continue;
                    },
                };
                posix.setsockopt(fd, posix.IPPROTO.TCP, posix.TCP.NODELAY, &std.mem.toBytes(@as(c_int, 1))) catch {};
                _ = self.stats.accepted.fetchAdd(1, .monotonic);
                _ = self.stats.open.fetchAdd(1, .monotonic);
                defer _ = self.stats.open.fetchSub(1, .monotonic);
                conn.fd = fd;
                conn.len = 0;
                conn.broken = false;
                conn.tls = null;
                if (tconn) |t| {
                    t.reset(fd);
                    if (t.handshake(clock.ms() + self.cfg.head_timeout_ms)) {
                        conn.tls = t;
                        if (@hasDecl(H, "tlsDone")) H.tlsDone(self.handler, t);
                    } else |e| {
                        if (@hasDecl(H, "tlsFailed")) H.tlsFailed(self.handler, t, e);
                        t.wipe();
                        posix.close(fd);
                        continue;
                    }
                }
                self.serveConn(&conn);
                if (conn.tls) |t| {
                    t.close();
                    t.wipe();
                }
                posix.close(fd);
                if (conn.body.capacity > self.cfg.max_body) {
                    conn.body.deinit(self.gpa);
                    conn.body = .empty;
                }
            }
        }

        fn serveConn(self: *Self, conn: *Conn) void {
            while (!self.stopped() and !conn.broken) {
                const first_wait = if (conn.len == 0) self.cfg.idle_timeout_ms else self.cfg.head_timeout_ms;
                if (conn.len == 0 and !self.readMore(conn, first_wait)) return;
                const head_deadline = clock.ms() + self.cfg.head_timeout_ms;
                var head: request.Head = undefined;
                while (true) {
                    switch (request.parse(conn.buf[0..conn.len])) {
                        .head => |h| {
                            head = h;
                            break;
                        },
                        .bad => |p| {
                            var ex = Exchange{ .conn = conn, .head = null, .body = "", .keep_alive = false, .write_timeout_ms = self.cfg.write_timeout_ms };
                            H.refuse(self.handler, &ex, p);
                            return;
                        },
                        .partial => {
                            const left = head_deadline - clock.ms();
                            if (left <= 0 or !self.readMore(conn, @intCast(left))) {
                                if (conn.len > 0 and !conn.broken) {
                                    var ex = Exchange{ .conn = conn, .head = null, .body = "", .keep_alive = false, .write_timeout_ms = self.cfg.write_timeout_ms };
                                    H.refuse(self.handler, &ex, .{ .status = 408, .msg = "the request head did not arrive in time" });
                                }
                                return;
                            }
                        },
                    }
                }
                if (head.content_length > self.cfg.max_body) {
                    var ex = Exchange{ .conn = conn, .head = &head, .body = "", .keep_alive = false, .write_timeout_ms = self.cfg.write_timeout_ms };
                    H.refuse(self.handler, &ex, .{ .status = 413, .msg = "the request body is larger than --max-body" });
                    return;
                }
                const in_buf = conn.len - head.len >= head.content_length;
                const body = self.readBody(conn, &head) orelse {
                    if (!conn.broken) {
                        var ex = Exchange{ .conn = conn, .head = &head, .body = "", .keep_alive = false, .write_timeout_ms = self.cfg.write_timeout_ms };
                        H.refuse(self.handler, &ex, .{ .status = 408, .msg = "the request body did not arrive in time" });
                    }
                    return;
                };
                var ex = Exchange{ .conn = conn, .head = &head, .body = body, .keep_alive = head.keep_alive and !self.stopped(), .write_timeout_ms = self.cfg.write_timeout_ms };
                H.serve(self.handler, &ex);
                if (ex.status == 0) H.refuse(self.handler, &ex, .{ .status = 500, .msg = "the handler sent no response" });
                if (!ex.keep_alive) return;
                const consumed = head.len + if (in_buf) body.len else 0;
                std.mem.copyForwards(u8, conn.buf[0 .. conn.len - consumed], conn.buf[consumed..conn.len]);
                conn.len -= consumed;
            }
        }

        /// The body of `head`: in `conn.buf` when it arrived with the head, else read
        /// into `conn.body`. Null when it did not arrive in time.
        fn readBody(self: *Self, conn: *Conn, head: *const request.Head) ?[]const u8 {
            const want: usize = @intCast(head.content_length);
            const have = conn.len - head.len;
            if (have >= want) return conn.buf[head.len .. head.len + want];
            if (head.expect_continue) conn.sendAll("HTTP/1.1 100 Continue\r\n\r\n", false, self.cfg.write_timeout_ms);
            conn.body.clearRetainingCapacity();
            conn.body.ensureTotalCapacity(self.gpa, want) catch return null;
            conn.body.appendSliceAssumeCapacity(conn.buf[head.len..conn.len]);
            conn.len = head.len;
            const deadline = clock.ms() + self.cfg.body_timeout_ms;
            while (conn.body.items.len < want) {
                const left = deadline - clock.ms();
                if (left <= 0) return null;
                const room = conn.body.allocatedSlice()[conn.body.items.len..want];
                const n = self.recvInto(conn, room, @intCast(left)) orelse return null;
                conn.body.items.len += n;
            }
            return conn.body.items;
        }

        /// Reads what arrived into `conn.buf` within `timeout_ms`; false on timeout,
        /// a closed peer, a full buffer or a stop.
        fn readMore(self: *Self, conn: *Conn, timeout_ms: u32) bool {
            if (conn.len == conn.buf.len) return false;
            const n = self.recvInto(conn, conn.buf[conn.len..], timeout_ms) orelse return false;
            conn.len += n;
            return true;
        }

        /// What arrived into `buf` within `timeout_ms`, decrypted over TLS; null on
        /// timeout, a closed peer or a stop.
        fn recvInto(self: *Self, conn: *Conn, buf: []u8, timeout_ms: u32) ?usize {
            if (conn.tls) |t| {
                const n = t.read(buf, clock.ms() + timeout_ms) catch |e| {
                    if (e != error.Timeout) conn.broken = true;
                    return null;
                };
                if (n == 0) conn.broken = true;
                return if (n == 0) null else n;
            }
            const deadline = clock.ms() + timeout_ms;
            while (true) {
                const left = deadline - clock.ms();
                if (left <= 0 or !self.waitReadable(conn.fd, @intCast(left))) return null;
                const n = posix.recv(conn.fd, buf, posix.MSG.DONTWAIT) catch |e| switch (e) {
                    error.WouldBlock => continue,
                    else => {
                        conn.broken = true;
                        return null;
                    },
                };
                if (n == 0) {
                    conn.broken = true;
                    return null;
                }
                return n;
            }
        }

        /// Waits for `fd` to be readable, in slices so a stop is seen.
        fn waitReadable(self: *Self, fd: posix.fd_t, timeout_ms: u32) bool {
            const deadline = clock.ms() + timeout_ms;
            while (!self.stopped()) {
                const left = deadline - clock.ms();
                if (left <= 0) return false;
                if (waitFd(fd, posix.POLL.IN, @intCast(@min(left, poll_slice_ms)))) return true;
            }
            return false;
        }
    };
}
