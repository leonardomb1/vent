//! The HTTP/1.1 server: one listening socket, one poller thread, and a fixed set
//! of worker threads that serve requests (keep-alive, pipelined requests in
//! order). The poller holds, in epoll, every connection no worker needs: a new
//! one until its first bytes arrive, an idle one between requests, and one whose
//! request is half in. A worker gets a connection only once it has something to
//! read, reads what has arrived and no more, and gives the connection back once
//! its answer is sent and nothing more waits, or once a request stops half in
//! (a head, a body, a TLS record): that request's bytes so far go with the
//! connection (`Pending`, and `tls.Saved.carry`), within `max_pending` bytes in
//! all, and its own deadline goes to the poller. No worker waits on a client's
//! bytes, so a client that sends slowly costs memory, not a worker; a request
//! whose deadline passes half in is answered 408 by the next worker.
//!
//! Limits, checked at accept, where refusing costs least: `max_connections`
//! open at once; `per_ip` per address (an IPv6 /64 counts as one) and
//! `accept_rate` new connections a second per address, twice that at once,
//! loopback exempt unless `exempt_loopback` is off. A refused connection is
//! closed unanswered. At most half the workers handshake at once, so a flood of
//! handshakes leaves workers for the clients already in, and at most
//! `per_ip_workers` serve one address at once (loopback exempt): its other
//! connections wait their turn in order, so a few addresses that are slow to
//! handshake or to read their answers cannot take every worker.
//!
//! Every request has deadlines: its head must arrive whole within
//! `head_timeout_ms` of its first byte, so a client dripping bytes is cut; an
//! idle keep-alive connection closes after `idle_timeout_ms`; a body must arrive
//! within `body_timeout_ms` of its head; a response must drain within
//! `write_timeout_ms`, the one wait a worker still does.
//! Sockets are close-on-exec, so no kernel process inherits a client's.
//!
//! With `tls` set every connection is TLS 1.3 (tls/server.zig): the handshake
//! must end within `head_timeout_ms`, and the connection ends with close_notify.
//!
//! The handler type `H` has `serve(*H, *Exchange)` for each parsed request, and
//! `refuse(*H, *Exchange, request.Problem)` for a head the parser refused: the
//! handler owns the body's format, the server only HTTP. `tlsFailed(*H,
//! *tls.Conn, anyerror, ip.Addr)` and `tlsDone(*H, *tls.Conn)`, when `H` declares
//! them, hear of each failed (with the peer's address) and each finished
//! handshake. `stats` counts connections.

const std = @import("std");
const clock = @import("../base/clock.zig");
const netip = @import("../base/ip.zig");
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
    max_connections: usize = 4096,
    /// How long a worker waits for the next request after an answer before it
    /// gives the connection back to the poller: a client that asks again at once
    /// is served without the round trip through epoll, one that does not costs
    /// the worker no more than this.
    linger_ms: u32 = 1,
    /// Bytes held at once for requests half in: their heads, bodies so far, and
    /// TLS records half read. A connection whose request would pass it is closed.
    max_pending: usize = 64 << 20,
    /// Workers one address takes at once; 0 is an eighth of them.
    per_ip_workers: u32 = 0,
    per_ip: u32 = 32,
    accept_rate: u32 = 20,
    exempt_loopback: bool = true,
};

/// Connections accepted, open, idle in the poller, and refused by each limit,
/// which /metrics reads.
pub const Stats = struct {
    accepted: std.atomic.Value(u64) = .init(0),
    open: std.atomic.Value(u64) = .init(0),
    idle: std.atomic.Value(u64) = .init(0),
    refused_full: std.atomic.Value(u64) = .init(0),
    refused_per_ip: std.atomic.Value(u64) = .init(0),
    refused_rate: std.atomic.Value(u64) = .init(0),
    /// Bytes held for requests half in, and connections closed for want of room.
    pending_bytes: std.atomic.Value(u64) = .init(0),
    dropped_pending: std.atomic.Value(u64) = .init(0),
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
    peer: netip.Addr = 0,
    buf: [request.max_head]u8 = undefined,
    len: usize = 0,
    body: std.ArrayList(u8) = .empty,
    broken: bool = false,
    tls: ?*tls.Conn = null,
    /// The request being read: when its first byte arrived (0 between requests),
    /// its head's length once whole, the body it declares, whether that body is
    /// being read into `body`, its deadline then, and whether 100 Continue went.
    started: i64 = 0,
    head_len: usize = 0,
    want: usize = 0,
    in_body: bool = false,
    body_deadline: i64 = 0,
    continued: bool = false,

    fn begin(self: *Conn, fd: posix.socket_t, peer: netip.Addr) void {
        self.fd = fd;
        self.peer = peer;
        self.len = 0;
        self.broken = false;
        self.tls = null;
        self.started = 0;
        self.head_len = 0;
        self.want = 0;
        self.in_body = false;
        self.body_deadline = 0;
        self.continued = false;
        self.body.clearRetainingCapacity();
    }

    /// Whether the TLS layer holds bytes of the client's not yet read.
    fn tlsHolds(self: *const Conn) bool {
        const t = self.tls orelse return false;
        return !t.idle();
    }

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

    /// The address of the connection's other end: the client, or a proxy.
    pub fn peer(self: *const Exchange) netip.Addr {
        return self.conn.peer;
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
        poller: ?std.Thread = null,
        stats: Stats = .{},
        epfd: posix.fd_t = -1,
        wake_fd: posix.fd_t = -1,
        entries: []Entry = &.{},
        slots: Slots = .{},
        ips: Ips = .{},
        q: Queue = .{},

        /// Starts the workers, then the poller, on an open listener: no connection
        /// is accepted before every thread runs, so a start that fails leaves none.
        pub fn start(self: *Self) !void {
            const flags = try posix.fcntl(self.listener.fd, posix.F.GETFL, 0);
            _ = try posix.fcntl(self.listener.fd, posix.F.SETFL, flags | @as(usize, 1 << @bitOffsetOf(posix.O, "NONBLOCK")));
            self.entries = try self.gpa.alloc(Entry, self.cfg.max_connections);
            errdefer self.gpa.free(self.entries);
            for (self.entries, 0..) |*e, i| e.* = .{ .next = @intCast(i + 1) };
            self.slots = .{ .free = 0 };
            const per_ip_workers = if (self.cfg.per_ip_workers > 0) self.cfg.per_ip_workers else @max(1, @as(u32, @intCast(@min(self.cfg.workers / 8, std.math.maxInt(u32)))));
            try self.q.init(self.gpa, self.cfg.max_connections, if (self.cfg.tls != null) @max(1, self.cfg.workers / 2) else std.math.maxInt(usize), per_ip_workers);
            errdefer self.q.deinit(self.gpa);
            self.epfd = try posix.epoll_create1(linux.EPOLL.CLOEXEC);
            errdefer posix.close(self.epfd);
            self.wake_fd = try posix.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
            errdefer posix.close(self.wake_fd);
            try self.watch(.ADD, self.listener.fd, tag_listener, linux.EPOLL.IN);
            try self.watch(.ADD, self.wake_fd, tag_wake, linux.EPOLL.IN);
            self.threads = try self.gpa.alloc(std.Thread, self.cfg.workers);
            var started: usize = 0;
            errdefer {
                self.stop();
                for (self.threads[0..started]) |t| t.join();
                self.gpa.free(self.threads);
                self.threads = &.{};
            }
            while (started < self.threads.len) : (started += 1) {
                self.threads[started] = try std.Thread.spawn(.{ .stack_size = 1 << 20 }, worker, .{self});
            }
            self.poller = try std.Thread.spawn(.{ .stack_size = 1 << 20 }, pollLoop, .{self});
        }

        /// Stops accepting, refusing new connects, and closes idle connections;
        /// connections finish the request they are serving.
        pub fn stop(self: *Self) void {
            self.stopping.store(true, .release);
            self.wake();
            self.q.mu.lock();
            self.q.cond.broadcast();
            self.q.mu.unlock();
        }

        /// Waits for the poller and every worker to end, after `stop`, then closes
        /// the connections still open.
        pub fn wait(self: *Self) void {
            if (self.epfd < 0) return;
            if (self.poller) |p| p.join();
            self.poller = null;
            for (self.threads) |t| t.join();
            self.gpa.free(self.threads);
            self.threads = &.{};
            for (self.entries, 0..) |*e, i| if (e.fd >= 0) self.close(@intCast(i));
            self.q.deinit(self.gpa);
            self.ips.deinit(self.gpa);
            self.gpa.free(self.entries);
            self.entries = &.{};
            posix.close(self.epfd);
            posix.close(self.wake_fd);
            self.epfd = -1;
            self.wake_fd = -1;
        }

        fn stopped(self: *Self) bool {
            return self.stopping.load(.acquire);
        }

        fn wake(self: *Self) void {
            if (self.wake_fd < 0) return;
            _ = posix.write(self.wake_fd, &std.mem.toBytes(@as(u64, 1))) catch {};
        }

        fn watch(self: *Self, op: enum { ADD, MOD }, fd: posix.fd_t, tag: u64, events: u32) !void {
            var ev = linux.epoll_event{ .events = events, .data = .{ .u64 = tag } };
            try posix.epoll_ctl(self.epfd, if (op == .ADD) linux.EPOLL.CTL_ADD else linux.EPOLL.CTL_MOD, fd, &ev);
        }

        /// Waits in epoll on the listener and on every connection no worker holds:
        /// a new one until its first bytes, an idle one until its next request.
        /// Each that becomes readable goes to the workers; each past its deadline
        /// is closed. On a stop it takes the listener out of listening, so a new
        /// connect is refused at once (its owner still closes the descriptor),
        /// and closes the connections it holds, which it would never read again,
        /// so a client or a proxy goes elsewhere at once, as the requests in
        /// flight finish.
        fn pollLoop(self: *Self) void {
            var evs: [128]linux.epoll_event = undefined;
            var last_sweep = clock.ms();
            var paused_until: ?i64 = null;
            while (!self.stopped()) {
                const n = posix.epoll_wait(self.epfd, &evs, sweep_ms);
                const now = clock.ms();
                for (evs[0..n]) |ev| switch (ev.data.u64) {
                    tag_listener => if (!self.acceptAll(now)) {
                        _ = posix.epoll_ctl(self.epfd, linux.EPOLL.CTL_DEL, self.listener.fd, null) catch {};
                        paused_until = now + 50;
                    },
                    tag_wake => {
                        var b: [8]u8 = undefined;
                        _ = posix.read(self.wake_fd, &b) catch {};
                    },
                    else => |v| self.ready(@truncate(v - tag_base), @intCast((v - tag_base) >> 32)),
                };
                self.takeBack(now);
                if (now - last_sweep >= sweep_ms) {
                    last_sweep = now;
                    self.sweep(now);
                    self.ips.prune(now, self.cfg.accept_rate);
                    if (paused_until) |p| if (now >= p) {
                        if (self.watch(.ADD, self.listener.fd, tag_listener, linux.EPOLL.IN)) {
                            paused_until = null;
                        } else |_| {
                            paused_until = now + 50;
                        }
                    };
                }
            }
            posix.shutdown(self.listener.fd, .recv) catch {};
            for (self.entries, 0..) |*e, i| if (e.waiting) self.close(@intCast(i));
        }

        /// Accepts up to `accept_batch` waiting connections the limits let in, so
        /// a flood of connects never keeps the poller from the rest of its work;
        /// false when the process is out of descriptors, so it pauses accepting.
        fn acceptAll(self: *Self, now: i64) bool {
            for (0..accept_batch) |_| {
                var addr: posix.sockaddr.storage = undefined;
                var len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
                const fd = posix.accept(self.listener.fd, @ptrCast(&addr), &len, posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK) catch |e| switch (e) {
                    error.WouldBlock => return true,
                    error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded, error.SystemResources => return false,
                    else => return true,
                };
                var key = ipKey(&addr, self.cfg.exempt_loopback);
                _ = self.stats.accepted.fetchAdd(1, .monotonic);
                if (self.stats.open.load(.monotonic) >= self.cfg.max_connections) {
                    _ = self.stats.refused_full.fetchAdd(1, .monotonic);
                    posix.close(fd);
                    continue;
                }
                if (key) |k| switch (self.ips.admit(self.gpa, k, now, self.cfg.per_ip, self.cfg.accept_rate)) {
                    .ok => {},
                    .untracked => key = null,
                    .per_ip => {
                        _ = self.stats.refused_per_ip.fetchAdd(1, .monotonic);
                        posix.close(fd);
                        continue;
                    },
                    .rate => {
                        _ = self.stats.refused_rate.fetchAdd(1, .monotonic);
                        posix.close(fd);
                        continue;
                    },
                };
                const i = self.slots.take(self.entries) orelse {
                    if (key) |k| self.ips.leave(k);
                    _ = self.stats.refused_full.fetchAdd(1, .monotonic);
                    posix.close(fd);
                    continue;
                };
                posix.setsockopt(fd, posix.IPPROTO.TCP, posix.TCP.NODELAY, &std.mem.toBytes(@as(c_int, 1))) catch {};
                const e = &self.entries[i];
                e.* = .{ .fd = fd, .ip = key orelse 0, .peer = netip.ofSockaddr(&addr) orelse 0, .limited = key != null, .fresh = true, .deadline = now + self.cfg.head_timeout_ms, .waiting = true, .gen = e.gen +% 1, .next = e.next };
                _ = self.stats.open.fetchAdd(1, .monotonic);
                _ = self.stats.idle.fetchAdd(1, .monotonic);
                self.watch(.ADD, fd, e.tag(i), wait_events) catch self.close(i);
            }
            return true;
        }

        /// Gives a connection whose bytes arrived to the workers; an event of a
        /// connection the entry no longer holds (an earlier generation) is dropped.
        fn ready(self: *Self, i: u32, gen: u32) void {
            if (i >= self.entries.len) return;
            const e = &self.entries[i];
            if (!e.waiting or e.gen != gen) return;
            e.waiting = false;
            _ = self.stats.idle.fetchSub(1, .monotonic);
            self.q.push(i, e.fresh and self.cfg.tls != null);
        }

        /// Waits again on the connections workers handed back idle.
        fn takeBack(self: *Self, now: i64) void {
            var back: [128]u32 = undefined;
            while (true) {
                const n = self.q.takeBack(&back);
                if (n == 0) return;
                for (back[0..n]) |i| {
                    const e = &self.entries[i];
                    e.deadline = if (e.pending) |pr| pr.deadline(self.cfg) else now + self.cfg.idle_timeout_ms;
                    e.waiting = true;
                    _ = self.stats.idle.fetchAdd(1, .monotonic);
                    self.watch(.MOD, e.fd, e.tag(i), wait_events) catch self.close(i);
                }
            }
        }

        /// Closes the waiting connections past their deadline.
        fn sweep(self: *Self, now: i64) void {
            for (self.entries, 0..) |*e, i| if (e.waiting and e.deadline <= now) {
                if (e.pending == null) {
                    self.close(@intCast(i));
                    continue;
                }
                e.waiting = false;
                e.expired = true;
                _ = self.stats.idle.fetchSub(1, .monotonic);
                posix.epoll_ctl(self.epfd, linux.EPOLL.CTL_DEL, e.fd, null) catch {};
                self.q.push(@intCast(i), false);
            };
        }

        /// Closes entry `i`'s socket and gives its room back: to the slab, to its
        /// address's count, and to the idle count when the poller held it. It
        /// leaves epoll first: a process forked meanwhile holds the socket until it
        /// execs, and the registration would outlive the close.
        fn close(self: *Self, i: u32) void {
            const e = &self.entries[i];
            if (e.waiting) {
                e.waiting = false;
                _ = self.stats.idle.fetchSub(1, .monotonic);
            }
            posix.epoll_ctl(self.epfd, linux.EPOLL.CTL_DEL, e.fd, null) catch {};
            posix.close(e.fd);
            e.fd = -1;
            self.release(e);
            e.saved.drop(self.gpa);
            e.expired = false;
            if (e.limited) self.ips.leave(e.ip);
            e.limited = false;
            _ = self.stats.open.fetchSub(1, .monotonic);
            self.slots.give(self.entries, i);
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
            while (self.q.take(&self.stopping, self.entries)) |job| {
                self.serveEntry(job, &conn, tconn);
                if (conn.body.capacity > self.cfg.max_body) {
                    conn.body.deinit(self.gpa);
                    conn.body = .empty;
                }
            }
        }

        fn serveEntry(self: *Self, job: Queue.Job, conn: *Conn, tconn: ?*tls.Conn) void {
            const i = job.i;
            const handshake = job.handshake;
            const e = &self.entries[i];
            const ip = e.ip;
            defer self.q.done(job, ip);
            conn.begin(e.fd, e.peer);
            if (tconn) |t| {
                if (e.fresh) {
                    t.reset(e.fd);
                    const ok = t.handshake(e.deadline);
                    if (handshake) self.q.handshakeDone();
                    if (ok) |_| {
                        if (@hasDecl(H, "tlsDone")) H.tlsDone(self.handler, t);
                    } else |err| {
                        if (@hasDecl(H, "tlsFailed")) H.tlsFailed(self.handler, t, err, e.peer);
                        t.wipe();
                        return self.close(i);
                    }
                } else t.restore(&e.saved, e.fd, self.gpa);
                conn.tls = t;
            }
            e.fresh = false;
            self.unpark(e, conn) catch {
                if (conn.tls) |t| t.wipe();
                return self.close(i);
            };
            if (e.expired) {
                e.expired = false;
                if (conn.len > 0 or conn.in_body or conn.tlsHolds()) {
                    var ex = Exchange{ .conn = conn, .head = null, .body = "", .keep_alive = false, .write_timeout_ms = self.cfg.write_timeout_ms };
                    H.refuse(self.handler, &ex, .{ .status = 408, .msg = if (conn.in_body) "the request body did not arrive in time" else "the request head did not arrive in time" });
                }
                return self.finish(i, conn);
            }
            switch (self.serveConn(conn)) {
                .idle, .wait => if (!self.stopped()) {
                    if (self.park(e, conn)) {
                        self.q.handBack(i);
                        self.wake();
                        return;
                    } else |_| {
                        _ = self.stats.dropped_pending.fetchAdd(1, .monotonic);
                    }
                },
                .done => {},
            }
            self.finish(i, conn);
        }

        /// Ends entry `i`'s connection, close_notify first over TLS.
        fn finish(self: *Self, i: u32, conn: *Conn) void {
            if (conn.tls) |t| {
                t.close();
                t.wipe();
            }
            self.close(i);
        }

        /// What a worker made of a connection's turn: `idle` when an answer went
        /// and nothing of the next request arrived, `wait` when a request stopped
        /// half in, `done` to close.
        const Outcome = enum { idle, done, wait };

        /// Serves the requests the connection sends with what has arrived, never
        /// waiting on the client but for the linger after an answer.
        fn serveConn(self: *Self, conn: *Conn) Outcome {
            var served: usize = 0;
            while (!self.stopped() and !conn.broken) {
                if (conn.started == 0) {
                    if (conn.len == 0) {
                        if (served > 0 and !conn.tlsHolds()) {
                            if (self.q.queued.load(.monotonic) > 0 and served >= turn_max) return .idle;
                            const linger: i32 = if (self.q.queued.load(.monotonic) > 0) 0 else @intCast(self.cfg.linger_ms);
                            if (!waitFd(conn.fd, posix.POLL.IN, linger)) return .idle;
                        }
                        switch (self.readNow(conn, conn.buf[0..])) {
                            .got => |n| conn.len = n,
                            .closed => return .done,
                            .none => {
                                if (!conn.tlsHolds()) return .idle;
                                conn.started = clock.ms();
                                return .wait;
                            },
                        }
                    }
                    conn.started = clock.ms();
                }
                if (conn.head_len == 0) {
                    const h = switch (request.parse(conn.buf[0..conn.len])) {
                        .head => |h| h,
                        .bad => |pr| {
                            var ex = Exchange{ .conn = conn, .head = null, .body = "", .keep_alive = false, .write_timeout_ms = self.cfg.write_timeout_ms };
                            H.refuse(self.handler, &ex, pr);
                            return .done;
                        },
                        .partial => {
                            if (clock.ms() >= conn.started + self.cfg.head_timeout_ms) {
                                var ex = Exchange{ .conn = conn, .head = null, .body = "", .keep_alive = false, .write_timeout_ms = self.cfg.write_timeout_ms };
                                H.refuse(self.handler, &ex, .{ .status = 408, .msg = "the request head did not arrive in time" });
                                return .done;
                            }
                            switch (self.readNow(conn, conn.buf[conn.len..])) {
                                .got => |n| conn.len += n,
                                .none => return .wait,
                                .closed => return .done,
                            }
                            continue;
                        },
                    };
                    if (h.content_length > self.cfg.max_body) {
                        var ex = Exchange{ .conn = conn, .head = &h, .body = "", .keep_alive = false, .write_timeout_ms = self.cfg.write_timeout_ms };
                        H.refuse(self.handler, &ex, .{ .status = 413, .msg = "the request body is larger than --max-body" });
                        return .done;
                    }
                    conn.head_len = h.len;
                    conn.want = @intCast(h.content_length);
                    if (conn.len - h.len < conn.want) {
                        conn.body.clearRetainingCapacity();
                        conn.body.ensureTotalCapacity(self.gpa, conn.want) catch return .done;
                        conn.body.appendSliceAssumeCapacity(conn.buf[h.len..conn.len]);
                        conn.len = h.len;
                        conn.in_body = true;
                        conn.body_deadline = clock.ms() + self.cfg.body_timeout_ms;
                        if (h.expect_continue and !conn.continued) {
                            conn.continued = true;
                            conn.sendAll("HTTP/1.1 100 Continue\r\n\r\n", false, self.cfg.write_timeout_ms);
                            if (conn.broken) return .done;
                        }
                    }
                }
                if (conn.in_body) while (conn.body.items.len < conn.want) {
                    if (clock.ms() >= conn.body_deadline) {
                        var ex = Exchange{ .conn = conn, .head = null, .body = "", .keep_alive = false, .write_timeout_ms = self.cfg.write_timeout_ms };
                        H.refuse(self.handler, &ex, .{ .status = 408, .msg = "the request body did not arrive in time" });
                        return .done;
                    }
                    switch (self.readNow(conn, conn.body.allocatedSlice()[conn.body.items.len..conn.want])) {
                        .got => |n| conn.body.items.len += n,
                        .none => return .wait,
                        .closed => return .done,
                    }
                };
                var head = switch (request.parse(conn.buf[0..conn.head_len])) {
                    .head => |h| h,
                    else => return .done,
                };
                const body = if (conn.in_body) conn.body.items else conn.buf[conn.head_len..][0..conn.want];
                var ex = Exchange{ .conn = conn, .head = &head, .body = body, .keep_alive = head.keep_alive and !self.stopped(), .write_timeout_ms = self.cfg.write_timeout_ms };
                H.serve(self.handler, &ex);
                if (ex.status == 0) H.refuse(self.handler, &ex, .{ .status = 500, .msg = "the handler sent no response" });
                if (!ex.keep_alive) return .done;
                const consumed = conn.head_len + if (conn.in_body) 0 else conn.want;
                std.mem.copyForwards(u8, conn.buf[0 .. conn.len - consumed], conn.buf[consumed..conn.len]);
                conn.len -= consumed;
                conn.started = 0;
                conn.head_len = 0;
                conn.want = 0;
                conn.in_body = false;
                conn.continued = false;
                conn.body.clearRetainingCapacity();
                served += 1;
            }
            return .done;
        }

        const Read = union(enum) { got: usize, none, closed };

        /// What has arrived into `buf`, decrypted over TLS, without waiting.
        fn readNow(self: *Self, conn: *Conn, buf: []u8) Read {
            if (buf.len == 0) return .none;
            if (conn.tls) |t| {
                const n = t.readAvailable(buf, clock.ms() + self.cfg.write_timeout_ms) catch |e| {
                    if (e == error.Timeout) return .none;
                    conn.broken = true;
                    return .closed;
                };
                if (n == 0) {
                    conn.broken = true;
                    return .closed;
                }
                return .{ .got = n };
            }
            const n = posix.recv(conn.fd, buf, posix.MSG.DONTWAIT) catch |e| switch (e) {
                error.WouldBlock => return .none,
                else => {
                    conn.broken = true;
                    return .closed;
                },
            };
            if (n == 0) {
                conn.broken = true;
                return .closed;
            }
            return .{ .got = n };
        }

        /// Gives what entry `e`'s connection holds to the entry, while the poller
        /// waits on it: over TLS its keys and the client's bytes not yet read, and
        /// a request half in, with its progress. Fails, and frees what it took,
        /// when `max_pending` has no room for it or memory runs short.
        fn park(self: *Self, e: *Entry, conn: *Conn) !void {
            const half = conn.started != 0;
            const body_len = if (conn.in_body) conn.body.items.len else 0;
            const carry = if (conn.tls) |t| t.carryLen() else 0;
            const cost = (if (half) conn.len + body_len + @sizeOf(Pending) else 0) + carry;
            if (cost > 0) try self.reserve(cost);
            errdefer _ = self.stats.pending_bytes.fetchSub(cost, .monotonic);
            var pr: ?*Pending = null;
            if (half) {
                const bytes = try self.gpa.alloc(u8, conn.len + body_len);
                errdefer {
                    std.crypto.secureZero(u8, bytes);
                    self.gpa.free(bytes);
                }
                @memcpy(bytes[0..conn.len], conn.buf[0..conn.len]);
                if (conn.in_body) @memcpy(bytes[conn.len..], conn.body.items);
                const made = try self.gpa.create(Pending);
                made.* = .{ .bytes = bytes, .buf_len = conn.len, .started = conn.started, .head_len = conn.head_len, .want = conn.want, .in_body = conn.in_body, .body_deadline = conn.body_deadline, .continued = conn.continued };
                pr = made;
            }
            errdefer if (pr) |made| self.freePending(made);
            if (conn.tls) |t| try t.save(&e.saved, self.gpa);
            e.pending = pr;
            e.cost = cost;
        }

        /// Counts `cost` bytes against `max_pending`, or fails without counting.
        fn reserve(self: *Self, cost: usize) !void {
            var cur = self.stats.pending_bytes.load(.monotonic);
            while (true) {
                if (cur + cost > self.cfg.max_pending) return error.PendingFull;
                cur = self.stats.pending_bytes.cmpxchgWeak(cur, cur + cost, .monotonic, .monotonic) orelse return;
            }
        }

        /// Puts what `park` kept back into the worker's `conn`.
        fn unpark(self: *Self, e: *Entry, conn: *Conn) !void {
            defer self.release(e);
            const pr = e.pending orelse return;
            if (pr.in_body) try conn.body.ensureTotalCapacity(self.gpa, pr.want);
            @memcpy(conn.buf[0..pr.buf_len], pr.bytes[0..pr.buf_len]);
            conn.len = pr.buf_len;
            if (pr.in_body) conn.body.appendSliceAssumeCapacity(pr.bytes[pr.buf_len..]);
            conn.started = pr.started;
            conn.head_len = pr.head_len;
            conn.want = pr.want;
            conn.in_body = pr.in_body;
            conn.body_deadline = pr.body_deadline;
            conn.continued = pr.continued;
        }

        /// Frees entry `e`'s request half in, and gives back what it counted.
        fn release(self: *Self, e: *Entry) void {
            if (e.pending) |pr| self.freePending(pr);
            e.pending = null;
            _ = self.stats.pending_bytes.fetchSub(e.cost, .monotonic);
            e.cost = 0;
        }

        fn freePending(self: *Self, pr: *Pending) void {
            std.crypto.secureZero(u8, pr.bytes);
            self.gpa.free(pr.bytes);
            self.gpa.destroy(pr);
        }
    };
}

const linux = std.os.linux;

/// epoll tags: the listener, the wake-up eventfd, then entry i as base + i.
const tag_listener = 0;
const tag_wake = 1;
const tag_base = 2;
/// How often the poller closes connections past their deadline.
const sweep_ms = 250;
/// Connections one listener wake-up accepts before the poller does its other work.
const accept_batch = 64;
/// Requests one turn serves on a connection while others wait for a worker.
const turn_max = 32;
const wait_events = linux.EPOLL.IN | linux.EPOLL.RDHUP | linux.EPOLL.ONESHOT;

/// One open connection. While `waiting` the poller holds it; otherwise a worker,
/// or a queue between them, does. `saved` keeps an idle TLS connection's keys.
const Entry = struct {
    fd: posix.socket_t = -1,
    /// The address the limits count against: an IPv6 /64, 0 when untracked.
    ip: u128 = 0,
    /// The peer's whole address.
    peer: netip.Addr = 0,
    limited: bool = false,
    fresh: bool = false,
    waiting: bool = false,
    deadline: i64 = 0,
    /// Bumped each time the entry takes a new socket, and carried in its epoll
    /// tag, so an event of an earlier socket in the same slot is told apart.
    gen: u32 = 0,
    next: u32 = 0,
    saved: tls.Saved = .{},
    /// A request half in, its bytes counted as `cost` with the TLS carry; and
    /// whether its deadline passed, for the worker to answer 408.
    pending: ?*Pending = null,
    cost: usize = 0,
    expired: bool = false,

    fn tag(self: *const Entry, i: u32) u64 {
        return tag_base + ((@as(u64, self.gen) << 32) | i);
    }
};

/// A request half in, kept with its connection while the poller holds it: what
/// arrived (`buf_len` bytes for the head buffer, then the body so far) and how far
/// the request got.
const Pending = struct {
    bytes: []u8,
    buf_len: usize,
    started: i64,
    head_len: usize,
    want: usize,
    in_body: bool,
    body_deadline: i64,
    continued: bool,

    fn deadline(self: *const Pending, cfg: Config) i64 {
        return if (self.in_body) self.body_deadline else self.started + cfg.head_timeout_ms;
    }
};

/// The entries not in use, as a list through `Entry.next`.
const Slots = struct {
    mu: std.Thread.Mutex = .{},
    free: u32 = 0,

    fn take(self: *Slots, entries: []Entry) ?u32 {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.free >= entries.len) return null;
        const i = self.free;
        self.free = entries[i].next;
        return i;
    }

    fn give(self: *Slots, entries: []Entry, i: u32) void {
        self.mu.lock();
        defer self.mu.unlock();
        entries[i].next = self.free;
        self.free = i;
    }
};

/// A FIFO of entry indexes; an entry is in at most one ring at a time, so a
/// ring as long as the entries never fills.
const Ring = struct {
    buf: []u32 = &.{},
    head: usize = 0,
    len: usize = 0,

    fn push(self: *Ring, v: u32) void {
        std.debug.assert(self.len < self.buf.len);
        self.buf[(self.head + self.len) % self.buf.len] = v;
        self.len += 1;
    }

    fn pop(self: *Ring) ?u32 {
        if (self.len == 0) return null;
        const v = self.buf[self.head];
        self.head = (self.head + 1) % self.buf.len;
        self.len -= 1;
        return v;
    }
};

/// What passes between the poller and the workers: connections with bytes to
/// read (`ready`), new TLS ones whose handshake waits for a slot (`fresh`), and
/// idle ones a worker gave back (`back`). At most `hs_slots` workers handshake at
/// once, so a flood of handshakes leaves workers for the clients already in. At
/// most `per_ip` workers serve one counted address at once: a connection of an
/// address at its count is parked behind that address's others, in order, and
/// goes back to its queue when one of them is done.
const Queue = struct {
    mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    ready: Ring = .{},
    fresh: Ring = .{},
    back: Ring = .{},
    hs_busy: usize = 0,
    hs_slots: usize = 0,
    /// Connections in `ready` and `fresh`, which a worker reads without the lock
    /// to tell whether others wait.
    queued: std.atomic.Value(usize) = .init(0),
    per_ip: u32 = std.math.maxInt(u32),
    gpa: std.mem.Allocator = undefined,
    busy: std.AutoHashMapUnmanaged(u128, Busy) = .empty,
    /// Per entry: the next parked entry of its address.
    park_next: []u32 = &.{},

    /// A connection for a worker, and whether taking it counted against its
    /// address: the worker's own to give back, never the slot's, which another
    /// worker may take again before this one is done.
    const Job = struct { i: u32, handshake: bool, counted: bool = false };
    const none = std.math.maxInt(u32);
    /// An address's workers, and its parked connections, those with a request
    /// to serve apart from those to handshake, which come out after them.
    const Busy = struct { n: u32 = 0, ready: List = .{}, fresh: List = .{} };
    const List = struct { head: u32 = none, tail: u32 = none };

    fn init(self: *Queue, gpa: std.mem.Allocator, cap: usize, slots: usize, per_ip: u32) !void {
        self.gpa = gpa;
        self.ready.buf = try gpa.alloc(u32, cap);
        errdefer gpa.free(self.ready.buf);
        self.fresh.buf = try gpa.alloc(u32, cap);
        errdefer gpa.free(self.fresh.buf);
        self.back.buf = try gpa.alloc(u32, cap);
        errdefer gpa.free(self.back.buf);
        self.park_next = try gpa.alloc(u32, cap);
        self.hs_slots = slots;
        self.per_ip = per_ip;
    }

    fn deinit(self: *Queue, gpa: std.mem.Allocator) void {
        gpa.free(self.ready.buf);
        gpa.free(self.fresh.buf);
        gpa.free(self.back.buf);
        gpa.free(self.park_next);
        self.busy.deinit(gpa);
        self.* = .{};
    }

    /// Whether a worker may take entry `i` for its address, and if so whether
    /// that counts against it; null when it is parked instead. Under `mu`.
    fn admit(self: *Queue, entries: []const Entry, i: u32, fresh: bool) ?bool {
        const e = &entries[i];
        if (!e.limited) return false;
        const gop = self.busy.getOrPut(self.gpa, e.ip) catch return false;
        if (!gop.found_existing) gop.value_ptr.* = .{};
        const b = gop.value_ptr;
        if (b.n < self.per_ip) {
            b.n += 1;
            return true;
        }
        const l = if (fresh) &b.fresh else &b.ready;
        self.park_next[i] = none;
        if (l.tail == none) l.head = i else self.park_next[l.tail] = i;
        l.tail = i;
        return null;
    }

    fn unpark(self: *Queue, l: *List) ?u32 {
        const i = l.head;
        if (i == none) return null;
        l.head = self.park_next[i];
        if (l.head == none) l.tail = none;
        return i;
    }

    /// A worker is done with `job`, of address `ip`: when taking it counted,
    /// the next of that address's parked connections goes back to its queue.
    fn done(self: *Queue, job: Job, ip: u128) void {
        if (!job.counted) return;
        self.mu.lock();
        defer self.mu.unlock();
        const b = self.busy.getPtr(ip) orelse return;
        b.n -|= 1;
        if (self.unpark(&b.ready)) |j| {
            self.ready.push(j);
        } else if (self.unpark(&b.fresh)) |j| {
            self.fresh.push(j);
        } else {
            if (b.n == 0) _ = self.busy.remove(ip);
            return;
        }
        _ = self.queued.fetchAdd(1, .monotonic);
        self.cond.signal();
    }

    fn push(self: *Queue, i: u32, handshake: bool) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (handshake) self.fresh.push(i) else self.ready.push(i);
        _ = self.queued.fetchAdd(1, .monotonic);
        self.cond.signal();
    }

    /// The next connection for a worker; null once stopping, the connections
    /// still queued or parked left for `wait` to close.
    fn take(self: *Queue, stopping: *const std.atomic.Value(bool), entries: []const Entry) ?Job {
        self.mu.lock();
        defer self.mu.unlock();
        while (true) {
            if (stopping.load(.acquire)) return null;
            while (self.ready.pop()) |i| {
                _ = self.queued.fetchSub(1, .monotonic);
                if (self.admit(entries, i, false)) |counted| return .{ .i = i, .handshake = false, .counted = counted };
            }
            while (self.hs_busy < self.hs_slots) {
                const i = self.fresh.pop() orelse break;
                _ = self.queued.fetchSub(1, .monotonic);
                if (self.admit(entries, i, true)) |counted| {
                    self.hs_busy += 1;
                    return .{ .i = i, .handshake = true, .counted = counted };
                }
            }
            self.cond.wait(&self.mu);
        }
    }

    fn handshakeDone(self: *Queue) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.hs_busy -= 1;
        self.cond.signal();
    }

    fn handBack(self: *Queue, i: u32) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.back.push(i);
    }

    fn takeBack(self: *Queue, out: []u32) usize {
        self.mu.lock();
        defer self.mu.unlock();
        var n: usize = 0;
        while (n < out.len) : (n += 1) out[n] = self.back.pop() orelse break;
        return n;
    }
};

/// Connections per address and a token bucket of new ones: `rate` a second,
/// `2 * rate` at once. An address that holds none and whose bucket is full again
/// is forgotten at the next sweep. With `max_ips` addresses known, a new one is
/// let in untracked: its connections still count against `max_connections`, and
/// a flood of addresses cannot lock out the next client.
const Ips = struct {
    mu: std.Thread.Mutex = .{},
    map: std.AutoHashMapUnmanaged(u128, Ip) = .empty,

    const Ip = struct { open: u32 = 0, tokens: f64, last_ms: i64 };
    const Admit = enum { ok, per_ip, rate, untracked };
    const max_ips = 65536;

    fn admit(self: *Ips, gpa: std.mem.Allocator, key: u128, now: i64, per_ip: u32, rate: u32) Admit {
        self.mu.lock();
        defer self.mu.unlock();
        const burst: f64 = @floatFromInt(@as(u64, rate) * 2);
        if (!self.map.contains(key) and self.map.count() >= max_ips) return .untracked;
        const gop = self.map.getOrPut(gpa, key) catch return .untracked;
        if (!gop.found_existing) gop.value_ptr.* = .{ .tokens = burst, .last_ms = now };
        const ip = gop.value_ptr;
        refill(ip, now, rate, burst);
        if (ip.open >= per_ip) return .per_ip;
        if (ip.tokens < 1) return .rate;
        ip.tokens -= 1;
        ip.open += 1;
        return .ok;
    }

    fn leave(self: *Ips, key: u128) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.map.getPtr(key)) |ip| ip.open -|= 1;
    }

    fn prune(self: *Ips, now: i64, rate: u32) void {
        self.mu.lock();
        defer self.mu.unlock();
        const burst: f64 = @floatFromInt(@as(u64, rate) * 2);
        var it = self.map.iterator();
        while (it.next()) |kv| {
            refill(kv.value_ptr, now, rate, burst);
            if (kv.value_ptr.open == 0 and kv.value_ptr.tokens >= burst) self.map.removeByPtr(kv.key_ptr);
        }
    }

    fn deinit(self: *Ips, gpa: std.mem.Allocator) void {
        self.map.deinit(gpa);
        self.* = .{};
    }

    fn refill(ip: *Ip, now: i64, rate: u32, burst: f64) void {
        const dt: f64 = @floatFromInt(@max(now - ip.last_ms, 0));
        ip.tokens = @min(burst, ip.tokens + dt * @as(f64, @floatFromInt(rate)) / 1000);
        ip.last_ms = now;
    }
};

/// The address a connection is counted under: an IPv4 address, or an IPv6 /64,
/// which one holder usually has whole; null for loopback when it is exempt.
fn ipKey(addr: *const posix.sockaddr.storage, exempt_loopback: bool) ?u128 {
    switch (addr.family) {
        posix.AF.INET => {
            const a: *const posix.sockaddr.in = @ptrCast(@alignCast(addr));
            const b = std.mem.asBytes(&a.addr);
            if (exempt_loopback and b[0] == 127) return null;
            return 0xffff_0000_0000 | @as(u128, std.mem.readInt(u32, b[0..4], .big));
        },
        posix.AF.INET6 => {
            const a: *const posix.sockaddr.in6 = @ptrCast(@alignCast(addr));
            const b = a.addr;
            if (std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff) {
                if (exempt_loopback and b[12] == 127) return null;
                return 0xffff_0000_0000 | @as(u128, std.mem.readInt(u32, b[12..16], .big));
            }
            if (exempt_loopback and std.mem.allEqual(u8, b[0..15], 0) and b[15] == 1) return null;
            return std.mem.readInt(u128, &b, .big) & ~@as(u128, std.math.maxInt(u64));
        },
        else => return null,
    }
}

test "server: an epoll tag carries the entry and its generation" {
    var e = Entry{ .gen = 0xdead_beef };
    const v = e.tag(77) - tag_base;
    try std.testing.expectEqual(@as(u32, 77), @as(u32, @truncate(v)));
    try std.testing.expectEqual(@as(u32, 0xdead_beef), @as(u32, @intCast(v >> 32)));
    e.gen +%= 1;
    try std.testing.expect(e.tag(77) != v + tag_base);
}

test "server: a waiting connection costs one small entry, its keys included" {
    try std.testing.expect(@sizeOf(Entry) <= 2048);
}

test "server.ipKey: IPv4, an IPv6 /64, and loopback exempt or not" {
    var st: posix.sockaddr.storage = undefined;
    const v4: *posix.sockaddr.in = @ptrCast(@alignCast(&st));
    v4.* = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x0a000005) };
    try std.testing.expectEqual(@as(?u128, 0xffff_0a00_0005), ipKey(&st, true));
    v4.addr = std.mem.nativeToBig(u32, 0x7f000001);
    try std.testing.expectEqual(@as(?u128, null), ipKey(&st, true));
    try std.testing.expect(ipKey(&st, false) != null);
    const v6: *posix.sockaddr.in6 = @ptrCast(@alignCast(&st));
    v6.* = .{ .port = 0, .flowinfo = 0, .scope_id = 0, .addr = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22 } };
    const a = ipKey(&st, true).?;
    v6.addr[15] = 0x99;
    try std.testing.expectEqual(a, ipKey(&st, true).?);
    v6.addr[7] = 2;
    try std.testing.expect(a != ipKey(&st, true).?);
    v6.addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 5 };
    try std.testing.expectEqual(@as(?u128, 0xffff_0a00_0005), ipKey(&st, true));
    v6.addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try std.testing.expectEqual(@as(?u128, null), ipKey(&st, true));
}

test "server.Ips: per-address count and token bucket, refilled with time and forgotten when quiet" {
    const gpa = std.testing.allocator;
    var ips = Ips{};
    defer ips.deinit(gpa);
    for (0..4) |_| try std.testing.expectEqual(Ips.Admit.ok, ips.admit(gpa, 1, 0, 10, 2));
    try std.testing.expectEqual(Ips.Admit.rate, ips.admit(gpa, 1, 0, 10, 2));
    try std.testing.expectEqual(Ips.Admit.ok, ips.admit(gpa, 1, 500, 10, 2));
    try std.testing.expectEqual(Ips.Admit.ok, ips.admit(gpa, 2, 0, 1, 2));
    try std.testing.expectEqual(Ips.Admit.per_ip, ips.admit(gpa, 2, 0, 1, 2));
    ips.leave(2);
    try std.testing.expectEqual(Ips.Admit.ok, ips.admit(gpa, 2, 0, 1, 2));
    ips.leave(2);
    for (0..5) |_| ips.leave(1);
    ips.prune(10_000, 2);
    try std.testing.expectEqual(@as(usize, 0), ips.map.count());
}

test "server.Ips: every quiet address is forgotten at a sweep, and a full table lets new ones in untracked" {
    const gpa = std.testing.allocator;
    var ips = Ips{};
    defer ips.deinit(gpa);
    for (0..Ips.max_ips) |k| {
        try std.testing.expectEqual(Ips.Admit.ok, ips.admit(gpa, k, 0, 10, 2));
        ips.leave(k);
    }
    try std.testing.expectEqual(Ips.Admit.untracked, ips.admit(gpa, Ips.max_ips + 1, 0, 10, 2));
    ips.prune(10_000, 2);
    try std.testing.expectEqual(@as(usize, 0), ips.map.count());
    try std.testing.expectEqual(Ips.Admit.ok, ips.admit(gpa, Ips.max_ips + 1, 10_000, 10, 2));
}

test "server.Queue: an address at its worker count waits behind the others, in order" {
    const gpa = std.testing.allocator;
    var q = Queue{};
    try q.init(gpa, 8, std.math.maxInt(usize), 1);
    defer q.deinit(gpa);
    var entries = [_]Entry{ .{ .ip = 1, .limited = true }, .{ .ip = 1, .limited = true }, .{ .ip = 2, .limited = true }, .{ .ip = 1, .limited = true }, .{ .ip = 0, .limited = false } };
    var stop = std.atomic.Value(bool).init(false);
    for ([_]u32{ 0, 1, 3, 2, 4 }) |i| q.push(i, false);
    const j0 = q.take(&stop, &entries).?;
    try std.testing.expectEqual(@as(u32, 0), j0.i);
    const j2 = q.take(&stop, &entries).?;
    try std.testing.expectEqual(@as(u32, 2), j2.i);
    const j4 = q.take(&stop, &entries).?;
    try std.testing.expectEqual(@as(u32, 4), j4.i);
    try std.testing.expect(!j4.counted);
    q.done(j4, 0);
    q.done(j0, 1);
    const j1 = q.take(&stop, &entries).?;
    try std.testing.expectEqual(@as(u32, 1), j1.i);
    q.done(j1, 1);
    const j3 = q.take(&stop, &entries).?;
    try std.testing.expectEqual(@as(u32, 3), j3.i);
    q.done(j3, 1);
    q.done(j2, 2);
    try std.testing.expectEqual(@as(usize, 0), q.busy.count());
}

test "server.Queue: an address's parked request goes before its parked handshake" {
    const gpa = std.testing.allocator;
    var q = Queue{};
    try q.init(gpa, 8, 0, 1);
    defer q.deinit(gpa);
    var entries = [_]Entry{ .{ .ip = 1, .limited = true }, .{ .ip = 1, .limited = true }, .{ .ip = 1, .limited = true } };
    var stop = std.atomic.Value(bool).init(false);
    q.push(0, false);
    const j0 = q.take(&stop, &entries).?;
    try std.testing.expectEqual(@as(u32, 0), j0.i);
    q.hs_slots = 1;
    q.push(1, true);
    q.push(2, false);
    q.mu.lock();
    _ = q.admit(&entries, 1, true);
    _ = q.admit(&entries, 2, false);
    _ = q.fresh.pop();
    _ = q.ready.pop();
    _ = q.queued.fetchSub(2, .monotonic);
    q.mu.unlock();
    q.hs_slots = 0;
    q.done(j0, 1);
    try std.testing.expectEqual(@as(u32, 2), q.take(&stop, &entries).?.i);
}

test "server.Queue: a slot taken again before the first worker is done counts each worker once" {
    const gpa = std.testing.allocator;
    var q = Queue{};
    try q.init(gpa, 4, std.math.maxInt(usize), 4);
    defer q.deinit(gpa);
    var entries = [_]Entry{.{ .ip = 7, .limited = true }};
    var stop = std.atomic.Value(bool).init(false);
    q.push(0, false);
    const first = q.take(&stop, &entries).?;
    q.push(0, false);
    const second = q.take(&stop, &entries).?;
    q.done(first, 7);
    q.done(second, 7);
    try std.testing.expectEqual(@as(usize, 0), q.busy.count());
}
