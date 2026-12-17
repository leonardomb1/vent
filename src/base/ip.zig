//! IP addresses as one 128-bit number, an IPv4 address in its IPv4-mapped IPv6
//! form (::ffff:a.b.c.d), so both families compare, mask and print one way; CIDR
//! ranges of them; and the client a request came from through proxies vent is
//! told to trust.
//!
//! The client behind proxies is X-Forwarded-For read from the right: each proxy
//! appends the address it took the request from, so the rightmost entry that is
//! not itself a trusted proxy is the first one no trusted proxy can vouch past.
//! Anything left of it was written by the client and is never believed.

const std = @import("std");
const posix = std.posix;

pub const Addr = u128;

/// The longest text `format` writes.
pub const max_text = 39;

const v4_mapped: u128 = 0xffff << 32;

pub fn fromV4(b: [4]u8) Addr {
    return v4_mapped | std.mem.readInt(u32, &b, .big);
}

pub fn isV4(a: Addr) bool {
    return a >> 32 == 0xffff;
}

/// The address of a socket's peer; null for a family without one.
pub fn ofSockaddr(addr: *const posix.sockaddr.storage) ?Addr {
    switch (addr.family) {
        posix.AF.INET => {
            const a: *const posix.sockaddr.in = @ptrCast(@alignCast(addr));
            return fromV4(std.mem.asBytes(&a.addr)[0..4].*);
        },
        posix.AF.INET6 => {
            const a: *const posix.sockaddr.in6 = @ptrCast(@alignCast(addr));
            return std.mem.readInt(u128, &a.addr, .big);
        },
        else => return null,
    }
}

/// A bare IPv4 or IPv6 address, such as 192.0.2.7 or 2001:db8::7.
pub fn parse(text: []const u8) ?Addr {
    if (text.len == 0 or text.len > 45) return null;
    if (std.mem.indexOfScalar(u8, text, ':') == null) {
        const a = std.net.Ip4Address.parse(text, 0) catch return null;
        return fromV4(std.mem.asBytes(&a.sa.addr)[0..4].*);
    }
    if (std.mem.indexOfScalar(u8, text, '%') != null) return null;
    const a = std.net.Ip6Address.parse(text, 0) catch return null;
    return std.mem.readInt(u128, &a.sa.addr, .big);
}

/// An X-Forwarded-For entry: an address, IPv4 with a port (192.0.2.7:443), or
/// IPv6 in brackets with or without one ([2001:db8::7]:443), as some proxies
/// write them.
pub fn parseHost(text: []const u8) ?Addr {
    if (text.len > 0 and text[0] == '[') {
        const close = std.mem.indexOfScalar(u8, text, ']') orelse return null;
        const rest = text[close + 1 ..];
        if (rest.len > 0 and !isPort(rest)) return null;
        const a = parse(text[1..close]) orelse return null;
        return if (isV4(a)) null else a;
    }
    if (std.mem.indexOfScalar(u8, text, ':')) |c| if (std.mem.indexOfScalarPos(u8, text, c + 1, ':') == null) {
        if (!isPort(text[c..])) return null;
        const a = parse(text[0..c]) orelse return null;
        return if (isV4(a)) a else null;
    };
    return parse(text);
}

fn isPort(text: []const u8) bool {
    if (text.len < 2 or text.len > 6 or text[0] != ':') return false;
    for (text[1..]) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

/// `a` as text: dotted for IPv4, RFC 5952's compressed form for IPv6.
pub fn format(a: Addr, buf: *[max_text]u8) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    if (isV4(a)) {
        const v: u32 = @truncate(a);
        w.print("{d}.{d}.{d}.{d}", .{ v >> 24, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff }) catch unreachable;
        return w.buffered();
    }
    var groups: [8]u16 = undefined;
    for (&groups, 0..) |*g, i| g.* = @truncate(a >> @intCast(112 - 16 * i));
    var best: usize = 0;
    var best_len: usize = 0;
    var i: usize = 0;
    while (i < 8) {
        if (groups[i] != 0) {
            i += 1;
            continue;
        }
        var j = i;
        while (j < 8 and groups[j] == 0) j += 1;
        if (j - i > best_len) {
            best = i;
            best_len = j - i;
        }
        i = j;
    }
    if (best_len < 2) best_len = 0;
    i = 0;
    while (i < 8) {
        if (best_len > 0 and i == best) {
            w.writeAll("::") catch unreachable;
            i += best_len;
            continue;
        }
        w.print("{x}", .{groups[i]}) catch unreachable;
        i += 1;
        if (i < 8 and !(best_len > 0 and i == best)) w.writeByte(':') catch unreachable;
    }
    return w.buffered();
}

/// A range: `bits` leading bits of `addr`, counted over the 128-bit form.
pub const Cidr = struct {
    addr: Addr,
    bits: u8,

    pub fn contains(self: Cidr, a: Addr) bool {
        if (self.bits == 0) return true;
        const shift: u7 = @intCast(128 - @as(u16, self.bits));
        return a >> shift == self.addr >> shift;
    }
};

/// `10.0.0.0/8`, `fd00::/8`, or one address (`127.0.0.1`, `::1`). Null when
/// the address has bits set past the prefix, which reads as a typo.
pub fn parseCidr(text: []const u8) ?Cidr {
    const slash = std.mem.indexOfScalar(u8, text, '/');
    const a = parse(text[0 .. slash orelse text.len]) orelse return null;
    const width: u8 = if (isV4(a)) 32 else 128;
    const prefix: u8 = if (slash) |s| std.fmt.parseInt(u8, text[s + 1 ..], 10) catch return null else width;
    if (prefix > width or (slash != null and text[slash.? + 1] == '+')) return null;
    const c = Cidr{ .addr = a, .bits = prefix + (128 - width) };
    if (c.bits == 0) return if (a == 0) c else null;
    if (c.bits < 128) {
        const host: u7 = @intCast(128 - @as(u16, c.bits));
        if (a & ((@as(u128, 1) << host) - 1) != 0) return null;
    }
    return c;
}

pub fn inAny(ranges: []const Cidr, a: Addr) bool {
    for (ranges) |r| if (r.contains(a)) return true;
    return false;
}

/// The client by the X-Forwarded-For `values` (each header's, in the order they
/// came) a trusted proxy sent: the rightmost entry outside `trusted`. Null when
/// there is none, or an entry on the way is not an address, since a trusted
/// proxy writes only addresses and what it vouches for ends there.
pub fn forwardedFor(values: []const []const u8, trusted: []const Cidr) ?Addr {
    var v = values.len;
    while (v > 0) {
        v -= 1;
        var rest = values[v];
        while (true) {
            const comma = std.mem.lastIndexOfScalar(u8, rest, ',');
            const entry = std.mem.trim(u8, if (comma) |c| rest[c + 1 ..] else rest, " \t");
            const a = parseHost(entry) orelse return null;
            if (!inAny(trusted, a)) return a;
            rest = if (comma) |c| rest[0..c] else break;
        }
    }
    return null;
}

fn expectText(want: []const u8, a: Addr) !void {
    var buf: [max_text]u8 = undefined;
    try std.testing.expectEqualStrings(want, format(a, &buf));
}

test "ip: addresses parse to one form and print back" {
    try expectText("192.0.2.7", parse("192.0.2.7").?);
    try std.testing.expectEqual(parse("192.0.2.7").?, parse("::ffff:192.0.2.7").?);
    try expectText("2001:db8::7", parse("2001:DB8:0:0:0:0:0:7").?);
    try expectText("::1", parse("::1").?);
    try expectText("::", parse("::").?);
    try expectText("2001:db8:0:1:1:1:1:1", parse("2001:db8:0:1:1:1:1:1").?);
    try expectText("2001:db8::1:0:0:1", parse("2001:db8:0:0:1:0:0:1").?);
    try expectText("fe80::", parse("fe80::").?);
    for ([_][]const u8{ "", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.4 ", "fe80::1%eth0", "gg::1", "1.2.3.4:80" }) |bad|
        try std.testing.expect(parse(bad) == null);
}

test "ip: X-Forwarded-For entries take ports and brackets" {
    try std.testing.expectEqual(parse("192.0.2.7").?, parseHost("192.0.2.7:443").?);
    try std.testing.expectEqual(parse("2001:db8::7").?, parseHost("[2001:db8::7]:443").?);
    try std.testing.expectEqual(parse("2001:db8::7").?, parseHost("[2001:db8::7]").?);
    try std.testing.expectEqual(parse("2001:db8::7").?, parseHost("2001:db8::7").?);
    for ([_][]const u8{ "192.0.2.7:", "192.0.2.7:x", "[192.0.2.7]", "[::1]x", "unknown", "_hidden" }) |bad|
        try std.testing.expect(parseHost(bad) == null);
}

test "ip: CIDR ranges of either family" {
    const ten = parseCidr("10.0.0.0/8").?;
    try std.testing.expect(ten.contains(parse("10.200.1.1").?));
    try std.testing.expect(!ten.contains(parse("11.0.0.1").?));
    try std.testing.expect(!ten.contains(parse("::a00:1").?));
    const one = parseCidr("127.0.0.1").?;
    try std.testing.expect(one.contains(parse("127.0.0.1").?) and !one.contains(parse("127.0.0.2").?));
    try std.testing.expect(parseCidr("fd00::/8").?.contains(parse("fd12::1").?));
    try std.testing.expect(parseCidr("::/0").?.contains(parse("1.2.3.4").?));
    try std.testing.expect(parseCidr("0.0.0.0/0").?.contains(parse("1.2.3.4").?));
    for ([_][]const u8{ "10.0.0.1/8", "10.0.0.0/33", "fd00::/129", "10.0.0.0/", "10.0.0.0/+8", "x/8", "::1/x", "::1/0" }) |bad|
        try std.testing.expect(parseCidr(bad) == null);
}

test "ip.forwardedFor: the rightmost address outside the trusted proxies" {
    const trusted = [_]Cidr{ parseCidr("127.0.0.1").?, parseCidr("10.0.0.0/8").? };
    const client = parse("203.0.113.9").?;
    try std.testing.expectEqual(client, forwardedFor(&.{"203.0.113.9"}, &trusted).?);
    try std.testing.expectEqual(client, forwardedFor(&.{"6.6.6.6, 203.0.113.9, 10.1.2.3"}, &trusted).?);
    try std.testing.expectEqual(client, forwardedFor(&.{ "6.6.6.6", "203.0.113.9,10.1.2.3" }, &trusted).?);
    try std.testing.expectEqual(client, forwardedFor(&.{ "garbage, 203.0.113.9", "10.1.2.3" }, &trusted).?);
    try std.testing.expect(forwardedFor(&.{"10.1.2.3, 127.0.0.1"}, &trusted) == null);
    try std.testing.expect(forwardedFor(&.{"203.0.113.9, garbage"}, &trusted) == null);
    try std.testing.expect(forwardedFor(&.{"203.0.113.9,"}, &trusted) == null);
    try std.testing.expect(forwardedFor(&.{}, &trusted) == null);
}

fn fuzzForwarded(_: void, input: []const u8) anyerror!void {
    const trusted = [_]Cidr{ parseCidr("127.0.0.1").?, parseCidr("10.0.0.0/8").?, parseCidr("fd00::/8").? };
    const half = input.len / 2;
    const a = forwardedFor(&.{ input[0..half], input[half..] }, &trusted) orelse return;
    try std.testing.expect(!inAny(&trusted, a));
    var buf: [max_text]u8 = undefined;
    try std.testing.expectEqual(a, parse(format(a, &buf)).?);
}

test "fuzz: ip.forwardedFor gives an untrusted address that prints and parses back" {
    try std.testing.fuzz({}, fuzzForwarded, .{ .corpus = &.{ "6.6.6.6, 203.0.113.9,10.1.2.3", "[2001:db8::7]:443, fd00::1", "192.0.2.7:80,127.0.0.1" } });
}
