//! The response cache several vents share: answers kept in a Valkey (or Redis)
//! server, so a vent answers what another one already ran. cache.zig asks it only
//! for what its own memory misses.
//!
//! It can only save work, never fail a request. Every wait is bounded; once a call
//! fails the server is left alone for `rest_ms`, and requests run their queries as
//! without it. Answers are stored by a thread of its own, from a queue that drops
//! what does not fit, so no request waits for a write.
//!
//! A key is the SHA-256 of cache.zig's key (what the caller may see, the endpoint and
//! its file's version, or the SQL prelude's, the row limit, the format and the
//! params) under `prefix`, so the server holds no param in the clear in its keys and
//! two vents meet on an answer only when they would give the same one. The vents
//! that share a server and a prefix must serve the same data. A value carries when
//! its query ran, by the wall clock, so an answer's age counts from then whichever
//! vent serves it, and the server drops it when the TTL ends.
//!
//! The protocol is RESP2 over plain TCP: AUTH, SELECT, GET and SET PX.

const std = @import("std");
const posix = std.posix;
const net = @import("../base/net.zig");
const log = @import("log.zig");

/// What a request may wait for the server to connect, and for each read or write.
const connect_ms = 250;
const io_ms = 500;
/// How long the server is left alone after a failure.
const rest_ms = 5000;
/// The largest answer stored, and the most bytes waiting to be.
pub const max_value = 16 << 20;
const max_queued = 64 << 20;
const max_idle = 16;

pub const Target = struct {
    host: []const u8,
    port: u16,
    user: []const u8 = "",
    db: u32 = 0,
};

pub const UrlError = error{ BadScheme, HasPassword, BadUrl };

/// The server `url` names: `redis://[user@]host[:port][/db]`, or `valkey://`.
pub fn parse(url: []const u8) UrlError!Target {
    const rest = for ([_][]const u8{ "redis://", "valkey://" }) |s| {
        if (std.ascii.startsWithIgnoreCase(url, s)) break url[s.len..];
    } else return error.BadScheme;
    if (std.mem.indexOfAny(u8, rest, "?# \t\r\n") != null) return error.BadUrl;
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    var authority = rest[0..slash];
    var out = Target{ .host = "", .port = 0 };
    if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at| {
        out.user = authority[0..at];
        if (std.mem.indexOfScalar(u8, out.user, ':') != null) return error.HasPassword;
        authority = authority[at + 1 ..];
    }
    const a = try net.parse(authority, 6379);
    out.host = a.host;
    out.port = a.port;
    if (slash + 1 < rest.len) out.db = std.fmt.parseInt(u32, rest[slash + 1 ..], 10) catch return error.BadUrl;
    return out;
}

pub const Found = struct { rows_json: []const u8, schema: []const u8, rows: u64, truncated: bool, age_ms: u64 };

const Key = [32]u8;
const Waiting = struct { key: Key, value: []u8 };

/// A stored value's head: the format, whether the answer was cut, when its query ran
/// (Unix milliseconds), its rows and its schema's length; the schema and the rows'
/// text follow.
const head_len = 1 + 1 + 8 + 8 + 4;
const format = 1;

pub const Shared = struct {
    gpa: std.mem.Allocator,
    target: Target,
    password: []const u8,
    prefix: []const u8,
    ttl_ms: u64,
    log: ?*log.Log = null,
    mu: std.Thread.Mutex = .{},
    idle: [max_idle]posix.socket_t = undefined,
    n_idle: usize = 0,
    /// When it may be asked again, by the wall clock; 0 while it answers.
    rests_until: std.atomic.Value(i64) = .init(0),
    failing: bool = false,
    /// The storing thread's own: whether the log said the server refuses answers.
    told_refused: bool = false,
    queue_mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    queue: std.ArrayList(Waiting) = .empty,
    queued_bytes: usize = 0,
    stopping: bool = false,
    thread: ?std.Thread = null,
    hits: std.atomic.Value(u64) = .init(0),
    misses: std.atomic.Value(u64) = .init(0),
    errors: std.atomic.Value(u64) = .init(0),
    stored: std.atomic.Value(u64) = .init(0),
    dropped: std.atomic.Value(u64) = .init(0),

    pub fn start(self: *Shared) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    /// Ends the storing thread, what still waits left unstored, and closes every
    /// connection. Call once no request uses it.
    pub fn deinit(self: *Shared) void {
        self.queue_mu.lock();
        self.stopping = true;
        self.cond.signal();
        self.queue_mu.unlock();
        if (self.thread) |t| t.join();
        for (self.queue.items) |w| self.gpa.free(w.value);
        self.queue.deinit(self.gpa);
        for (self.idle[0..self.n_idle]) |fd| posix.close(fd);
    }

    /// Whether the last call reached the server.
    pub fn up(self: *Shared) bool {
        return self.rests_until.load(.monotonic) == 0;
    }

    /// The answer kept for `key` that is younger than the TTL, in `arena`; null when
    /// there is none or the server cannot say.
    pub fn get(self: *Shared, arena: std.mem.Allocator, key: []const u8) ?Found {
        if (self.resting()) return null;
        var name: [128]u8 = undefined;
        const value = self.call(arena, &.{ "GET", self.nameOf(&name, digest(key)) }) catch |e| {
            self.failed(e);
            return null;
        };
        self.worked();
        const found = if (value) |v| read(v, self.ttl_ms) else null;
        _ = (if (found != null) &self.hits else &self.misses).fetchAdd(1, .monotonic);
        return found;
    }

    /// Queues an answer whose query ran just now, to be stored.
    pub fn put(self: *Shared, key: []const u8, rows_json: []const u8, schema: []const u8, rows: u64, truncated: bool) void {
        const len = head_len + schema.len + rows_json.len;
        if (len > max_value or self.resting()) return;
        const v = self.gpa.alloc(u8, len) catch return;
        v[0] = format;
        v[1] = @intFromBool(truncated);
        std.mem.writeInt(i64, v[2..10], std.time.milliTimestamp(), .little);
        std.mem.writeInt(u64, v[10..18], rows, .little);
        std.mem.writeInt(u32, v[18..22], @intCast(schema.len), .little);
        @memcpy(v[head_len..][0..schema.len], schema);
        @memcpy(v[head_len + schema.len ..], rows_json);
        self.queue_mu.lock();
        defer self.queue_mu.unlock();
        if (self.stopping or self.queued_bytes + len > max_queued) return self.drop(v);
        self.queue.append(self.gpa, .{ .key = digest(key), .value = v }) catch return self.drop(v);
        self.queued_bytes += len;
        self.cond.signal();
    }

    fn drop(self: *Shared, v: []u8) void {
        self.gpa.free(v);
        _ = self.dropped.fetchAdd(1, .monotonic);
    }

    fn run(self: *Shared) void {
        var ttl: [20]u8 = undefined;
        const px = std.fmt.bufPrint(&ttl, "{d}", .{self.ttl_ms}) catch unreachable;
        while (true) {
            self.queue_mu.lock();
            while (self.queue.items.len == 0 and !self.stopping) self.cond.wait(&self.queue_mu);
            if (self.stopping) return self.queue_mu.unlock();
            const w = self.queue.orderedRemove(0);
            self.queued_bytes -= w.value.len;
            self.queue_mu.unlock();
            if (self.resting()) {
                self.drop(w.value);
                continue;
            }
            defer self.gpa.free(w.value);
            var name: [128]u8 = undefined;
            var none: [0]u8 = .{};
            var fba = std.heap.FixedBufferAllocator.init(&none);
            _ = self.call(fba.allocator(), &.{ "SET", self.nameOf(&name, w.key), w.value, "PX", px }) catch |e| {
                _ = self.dropped.fetchAdd(1, .monotonic);
                if (e == error.Refused) self.refused() else self.failed(e);
                continue;
            };
            self.worked();
            _ = self.stored.fetchAdd(1, .monotonic);
        }
    }

    fn nameOf(self: *const Shared, buf: *[128]u8, key: Key) []const u8 {
        return std.fmt.bufPrint(buf, "{s}:{d}:{s}", .{ self.prefix, format, std.fmt.bytesToHex(key, .lower) }) catch unreachable;
    }

    /// Whether the server is being left alone. When the rest ends one caller is let
    /// through to try it, and the others wait for what it finds.
    fn resting(self: *Shared) bool {
        const until = self.rests_until.load(.monotonic);
        if (until == 0) return false;
        const now = std.time.milliTimestamp();
        return now < until or self.rests_until.cmpxchgStrong(until, now + rest_ms, .monotonic, .monotonic) != null;
    }

    fn failed(self: *Shared, e: anyerror) void {
        _ = self.errors.fetchAdd(1, .monotonic);
        self.rests_until.store(std.time.milliTimestamp() + rest_ms, .monotonic);
        self.mu.lock();
        const told = self.failing;
        self.failing = true;
        for (self.idle[0..self.n_idle]) |fd| posix.close(fd);
        self.n_idle = 0;
        self.mu.unlock();
        if (told) return;
        if (self.log) |l| {
            var ln = l.line(self.gpa, .warn);
            _ = ln.str("msg", "the shared cache does not answer; queries run without it, and it is asked again every few seconds").str("cache", self.target.host).str("error", @errorName(e));
            ln.done();
        }
    }

    /// The server took the call but not the answer: it is full, or the user may not
    /// write. Reads go on.
    fn refused(self: *Shared) void {
        _ = self.errors.fetchAdd(1, .monotonic);
        if (self.told_refused) return;
        self.told_refused = true;
        if (self.log) |l| {
            var ln = l.line(self.gpa, .warn);
            _ = ln.str("msg", "the shared cache refuses to store answers: give it a maxmemory-policy that evicts, such as allkeys-lru, and a user that may SET").str("cache", self.target.host);
            ln.done();
        }
    }

    fn worked(self: *Shared) void {
        if (self.rests_until.load(.monotonic) == 0) return;
        self.rests_until.store(0, .monotonic);
        self.mu.lock();
        const told = self.failing;
        self.failing = false;
        self.mu.unlock();
        if (told) if (self.log) |l| {
            var ln = l.line(self.gpa, .info);
            _ = ln.str("msg", "the shared cache answers again").str("cache", self.target.host);
            ln.done();
        };
    }

    /// Sends one command and reads its reply: a bulk string's bytes in `a`, null for
    /// a nil or a status. A connection kept idle may have been closed meanwhile, so a
    /// failure on one is tried once more on a new one.
    fn call(self: *Shared, a: std.mem.Allocator, args: []const []const u8) !?[]const u8 {
        if (self.take()) |fd| {
            if (exchange(fd, a, args)) |r| {
                self.keep(fd);
                return r;
            } else |e| {
                posix.close(fd);
                if (e == error.OutOfMemory or e == error.Refused or e == error.WouldBlock) return e;
            }
        }
        const fd = try net.connect(self.gpa, .{ .host = self.target.host, .port = self.target.port }, connect_ms, io_ms);
        errdefer posix.close(fd);
        if (self.password.len > 0) {
            const auth = [_][]const u8{ "AUTH", self.target.user, self.password };
            _ = try exchange(fd, a, if (self.target.user.len > 0) &auth else &.{ auth[0], auth[2] });
        }
        if (self.target.db != 0) {
            var n: [10]u8 = undefined;
            _ = try exchange(fd, a, &.{ "SELECT", std.fmt.bufPrint(&n, "{d}", .{self.target.db}) catch unreachable });
        }
        const r = try exchange(fd, a, args);
        self.keep(fd);
        return r;
    }

    fn take(self: *Shared) ?posix.socket_t {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.n_idle == 0) return null;
        self.n_idle -= 1;
        return self.idle[self.n_idle];
    }

    fn keep(self: *Shared, fd: posix.socket_t) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.n_idle == max_idle) return posix.close(fd);
        self.idle[self.n_idle] = fd;
        self.n_idle += 1;
    }
};

fn digest(key: []const u8) Key {
    var out: Key = undefined;
    std.crypto.hash.sha2.Sha256.hash(key, &out, .{});
    return out;
}

/// The answer in the stored value `v`, unless it is past `ttl_ms`, of another format
/// or cut short.
fn read(v: []const u8, ttl_ms: u64) ?Found {
    if (v.len < head_len or v[0] != format or v[1] > 1) return null;
    const schema_len = std.mem.readInt(u32, v[18..22], .little);
    if (schema_len > v.len - head_len) return null;
    const age: u64 = @intCast(@max(std.time.milliTimestamp() -| std.mem.readInt(i64, v[2..10], .little), 0));
    if (age >= ttl_ms) return null;
    return .{ .rows_json = v[head_len + schema_len ..], .schema = v[head_len..][0..schema_len], .rows = std.mem.readInt(u64, v[10..18], .little), .truncated = v[1] == 1, .age_ms = age };
}

/// Sends `args` as one command on `fd` and reads the one reply.
fn exchange(fd: posix.socket_t, a: std.mem.Allocator, args: []const []const u8) !?[]const u8 {
    var hb: [512]u8 = undefined;
    var n = (std.fmt.bufPrint(&hb, "*{d}\r\n", .{args.len}) catch unreachable).len;
    for (args) |arg| {
        n += (std.fmt.bufPrint(hb[n..], "${d}\r\n", .{arg.len}) catch unreachable).len;
        if (arg.len + 2 + 16 > hb.len - n) {
            try net.sendAll(fd, hb[0..n]);
            try net.sendAll(fd, arg);
            n = 0;
        } else {
            @memcpy(hb[n..][0..arg.len], arg);
            n += arg.len;
        }
        @memcpy(hb[n..][0..2], "\r\n");
        n += 2;
    }
    try net.sendAll(fd, hb[0..n]);

    var buf: [4096]u8 = undefined;
    var have: usize = 0;
    const eol = while (true) {
        if (std.mem.indexOf(u8, buf[0..have], "\r\n")) |i| break i;
        if (have == buf.len) return error.NotAReply;
        const got = try posix.recv(fd, buf[have..], 0);
        if (got == 0) return error.Closed;
        have += got;
    };
    if (eol == 0) return error.NotAReply;
    const line = buf[1..eol];
    switch (buf[0]) {
        '+', ':' => return null,
        '-' => return error.Refused,
        '$' => {
            const len = std.fmt.parseInt(i64, line, 10) catch return error.NotAReply;
            if (len < 0) return null;
            if (len > max_value) return error.NotAReply;
            const size: usize = @intCast(len);
            const out = try a.alloc(u8, size + 2);
            const first = buf[eol + 2 .. have];
            if (first.len > out.len) return error.NotAReply;
            @memcpy(out[0..first.len], first);
            var at = first.len;
            while (at < out.len) {
                const got = try posix.recv(fd, out[at..], 0);
                if (got == 0) return error.Closed;
                at += got;
            }
            if (!std.mem.endsWith(u8, out, "\r\n")) return error.NotAReply;
            return out[0..size];
        },
        else => return error.NotAReply,
    }
}

test "shared.parse: servers, users, databases and the refusals" {
    const t = try parse("redis://cache.internal");
    try std.testing.expectEqualStrings("cache.internal", t.host);
    try std.testing.expectEqual(@as(u16, 6379), t.port);
    const u = try parse("valkey://vent@10.0.0.5:7000/3");
    try std.testing.expectEqualStrings("vent", u.user);
    try std.testing.expectEqual(@as(u16, 7000), u.port);
    try std.testing.expectEqual(@as(u32, 3), u.db);
    try std.testing.expectError(error.BadScheme, parse("rediss://cache"));
    try std.testing.expectError(error.HasPassword, parse("redis://u:p@cache"));
    for ([_][]const u8{ "redis://", "redis://h:0", "redis://h/x", "redis://h?x=1" }) |bad| try std.testing.expectError(error.BadUrl, parse(bad));
}

/// A server of one shape of reply after another, for the tests.
const Fake = struct {
    srv: std.net.Server,
    replies: []const []const u8,
    seen: std.ArrayList(u8) = .empty,

    fn serve(self: *Fake) void {
        const c = self.srv.accept() catch return;
        defer c.stream.close();
        for (self.replies) |r| {
            var buf: [8192]u8 = undefined;
            const n = c.stream.read(&buf) catch return;
            if (n == 0) return;
            self.seen.appendSlice(std.testing.allocator, buf[0..n]) catch return;
            c.stream.writeAll(r) catch return;
        }
    }
};

test "shared: logs in, reads what is kept, and a refusal or a dead server costs only itself" {
    const gpa = std.testing.allocator;
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    var v: [head_len + 4]u8 = undefined;
    v[0] = format;
    v[1] = 1;
    std.mem.writeInt(i64, v[2..10], std.time.milliTimestamp() - 100, .little);
    std.mem.writeInt(u64, v[10..18], 7, .little);
    std.mem.writeInt(u32, v[18..22], 2, .little);
    @memcpy(v[head_len..], "s:r1");
    const bulk = try std.fmt.allocPrint(a, "${d}\r\n{s}\r\n", .{ v.len, v });
    const listener = try std.net.Address.parseIp("127.0.0.1", 0);
    var f = Fake{ .srv = try listener.listen(.{ .reuse_address = true }), .replies = &.{ "+OK\r\n", "+OK\r\n", bulk, "$-1\r\n", "-ERR no\r\n" } };
    defer f.srv.deinit();
    defer f.seen.deinit(gpa);
    const t = try std.Thread.spawn(.{}, Fake.serve, .{&f});
    var s = Shared{ .gpa = gpa, .target = .{ .host = "127.0.0.1", .port = f.srv.listen_address.getPort(), .user = "vent", .db = 2 }, .password = "secret", .prefix = "vent", .ttl_ms = 60_000 };
    defer s.deinit();
    const hit = s.get(a, "k").?;
    try std.testing.expectEqualStrings("s:", hit.schema);
    try std.testing.expectEqualStrings("r1", hit.rows_json);
    try std.testing.expectEqual(@as(u64, 7), hit.rows);
    try std.testing.expect(hit.truncated and hit.age_ms >= 100 and hit.age_ms < 60_000);
    try std.testing.expect(s.get(a, "k") == null);
    try std.testing.expect(s.up());
    try std.testing.expect(s.get(a, "k") == null);
    try std.testing.expect(!s.up());
    try std.testing.expect(s.get(a, "k") == null);
    try std.testing.expectEqual(@as(u64, 1), s.errors.load(.monotonic));
    t.join();
    try std.testing.expect(std.mem.startsWith(u8, f.seen.items, "*3\r\n$4\r\nAUTH\r\n$4\r\nvent\r\n$6\r\nsecret\r\n*2\r\n$6\r\nSELECT\r\n$1\r\n2\r\n*2\r\n$3\r\nGET\r\n"));
}

test "shared.read: what is old, foreign or cut short is no answer" {
    var v: [head_len + 3]u8 = @splat(0);
    v[0] = format;
    std.mem.writeInt(i64, v[2..10], std.time.milliTimestamp(), .little);
    try std.testing.expect(read(&v, 1000) != null);
    std.mem.writeInt(u32, v[18..22], 4, .little);
    try std.testing.expect(read(&v, 1000) == null);
    std.mem.writeInt(u32, v[18..22], 3, .little);
    std.mem.writeInt(i64, v[2..10], std.time.milliTimestamp() - 1000, .little);
    try std.testing.expect(read(&v, 1000) == null);
    std.mem.writeInt(i64, v[2..10], std.math.minInt(i64), .little);
    try std.testing.expect(read(&v, 1000) == null);
    v[0] = 9;
    try std.testing.expect(read(&v, 1000) == null);
    try std.testing.expect(read("x", 1000) == null);
}
