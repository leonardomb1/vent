//! Outgoing plain TCP with every wait bounded, for the servers vent itself calls: a
//! trace collector and a shared cache.

const std = @import("std");
const posix = std.posix;

pub const Address = struct { host: []const u8, port: u16 };

/// The host and port of `authority` (`host`, `host:port`, `[v6]:port`).
pub fn parse(authority: []const u8, default_port: u16) error{BadUrl}!Address {
    if (authority.len == 0) return error.BadUrl;
    var out = Address{ .host = authority, .port = default_port };
    if (authority[0] == '[') {
        const close = std.mem.indexOfScalar(u8, authority, ']') orelse return error.BadUrl;
        out.host = authority[1..close];
        const after = authority[close + 1 ..];
        if (after.len > 0) {
            if (after[0] != ':') return error.BadUrl;
            out.port = std.fmt.parseInt(u16, after[1..], 10) catch return error.BadUrl;
        }
    } else if (std.mem.lastIndexOfScalar(u8, authority, ':')) |c| {
        out.host = authority[0..c];
        out.port = std.fmt.parseInt(u16, authority[c + 1 ..], 10) catch return error.BadUrl;
    }
    if (out.host.len == 0 or out.port == 0) return error.BadUrl;
    return out;
}

/// A connected socket to `at`, made within `connect_ms`, each of its reads and writes
/// bounded by `io_ms`.
pub fn connect(gpa: std.mem.Allocator, at: Address, connect_ms: u31, io_ms: u31) !posix.socket_t {
    const list = try std.net.getAddressList(gpa, at.host, at.port);
    defer list.deinit();
    var last: anyerror = error.UnknownHostName;
    for (list.addrs) |addr| return connectOne(addr, connect_ms, io_ms) catch |e| {
        last = e;
        continue;
    };
    return last;
}

fn connectOne(addr: std.net.Address, connect_ms: u31, io_ms: u31) !posix.socket_t {
    const fd = try posix.socket(addr.any.family, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, posix.IPPROTO.TCP);
    errdefer posix.close(fd);
    posix.connect(fd, &addr.any, addr.getOsSockLen()) catch |e| switch (e) {
        error.WouldBlock => {
            var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
            if (try posix.poll(&fds, connect_ms) == 0) return error.ConnectionTimedOut;
            try posix.getsockoptError(fd);
        },
        else => return e,
    };
    const flags = try posix.fcntl(fd, posix.F.GETFL, 0);
    _ = try posix.fcntl(fd, posix.F.SETFL, flags & ~@as(usize, 1 << @bitOffsetOf(posix.O, "NONBLOCK")));
    const tv = posix.timeval{ .sec = io_ms / 1000, .usec = @as(i64, io_ms % 1000) * 1000 };
    try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv));
    try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv));
    if (addr.any.family != posix.AF.UNIX) posix.setsockopt(fd, posix.IPPROTO.TCP, posix.TCP.NODELAY, std.mem.asBytes(&@as(c_int, 1))) catch {};
    return fd;
}

pub fn sendAll(fd: posix.socket_t, bytes: []const u8) !void {
    var off: usize = 0;
    while (off < bytes.len) off += try posix.send(fd, bytes[off..], posix.MSG.NOSIGNAL);
}

test "net.parse: hosts, ports and the refusals" {
    try std.testing.expectEqual(@as(u16, 6379), (try parse("cache", 6379)).port);
    try std.testing.expectEqualStrings("::1", (try parse("[::1]:7000", 6379)).host);
    try std.testing.expectEqual(@as(u16, 7000), (try parse("10.0.0.5:7000", 6379)).port);
    for ([_][]const u8{ "", ":1", "h:0", "h:99999", "[::1", "[::1]x" }) |bad| try std.testing.expectError(error.BadUrl, parse(bad, 1));
}
