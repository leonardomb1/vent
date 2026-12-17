//! A ClientHello (RFC 8446 §4.1.2), parsed strictly. Refused with the alert the
//! RFC names: a compression list other than the null method alone, an extension
//! twice, a key share twice for one group or for a group the client does not list,
//! a pre_shared_key that is not the last extension, and any length that runs past
//! its field. Lists stay as the raw bytes they came in, read on demand.

const std = @import("std");
const wire = @import("wire.zig");

pub const max_shares = 8;

pub const Ext = enum(u16) {
    server_name = 0,
    supported_groups = 10,
    signature_algorithms = 13,
    alpn = 16,
    pre_shared_key = 41,
    early_data = 42,
    supported_versions = 43,
    cookie = 44,
    psk_key_exchange_modes = 45,
    key_share = 51,
    _,
};

pub const Share = struct { group: u16, data: []const u8 };

pub const Hello = struct {
    random: [32]u8,
    session_id: []const u8,
    suites: []const u8,
    tls13: bool = false,
    groups: []const u8 = "",
    shares: [max_shares]Share = undefined,
    n_shares: usize = 0,
    sig_algs: []const u8 = "",
    alpn: ?[]const u8 = null,
    sni: ?[]const u8 = null,
    early_data: bool = false,
    psk: bool = false,
    psk_modes: bool = false,
    has_key_share: bool = false,

    pub fn offersSuite(self: *const Hello, s: u16) bool {
        return has16(self.suites, s);
    }

    pub fn offersGroup(self: *const Hello, g: u16) bool {
        return has16(self.groups, g);
    }

    pub fn offersSig(self: *const Hello, s: u16) bool {
        return has16(self.sig_algs, s);
    }

    pub fn share(self: *const Hello, g: u16) ?[]const u8 {
        for (self.shares[0..self.n_shares]) |s| if (s.group == g) return s.data;
        return null;
    }

    /// Whether ALPN offers `proto`; true when the client sent no ALPN at all.
    pub fn alpnOffers(self: *const Hello, proto: []const u8) bool {
        const list = self.alpn orelse return true;
        var r = wire.Reader{ .buf = list };
        while (!r.done()) {
            const p = r.vec(u8) catch return false;
            if (std.mem.eql(u8, p, proto)) return true;
        }
        return false;
    }
};

fn has16(list: []const u8, v: u16) bool {
    var i: usize = 0;
    while (i + 1 < list.len) : (i += 2) {
        if (std.mem.readInt(u16, list[i..][0..2], .big) == v) return true;
    }
    return false;
}

pub const Error = error{ Decode, IllegalParameter };

/// Parses a ClientHello's body (after its 4-byte handshake header).
pub fn parse(body: []const u8) Error!Hello {
    var r = wire.Reader{ .buf = body };
    _ = try r.int(u16);
    var h = Hello{ .random = (try r.bytes(32))[0..32].*, .session_id = try r.vec(u8), .suites = try r.vec(u16) };
    if (h.session_id.len > 32) return error.IllegalParameter;
    if (h.suites.len < 2 or h.suites.len % 2 != 0) return error.Decode;
    const compression = try r.vec(u8);
    if (compression.len != 1 or compression[0] != 0) return error.IllegalParameter;
    if (r.done()) return h;
    var exts = wire.Reader{ .buf = try r.vec(u16) };
    if (!r.done()) return error.Decode;

    var seen: [64]u16 = undefined;
    var n_seen: usize = 0;
    while (!exts.done()) {
        if (h.psk) return error.IllegalParameter;
        const t = try exts.int(u16);
        const data = try exts.vec(u16);
        for (seen[0..n_seen]) |s| if (s == t) return error.IllegalParameter;
        if (n_seen == seen.len) return error.Decode;
        seen[n_seen] = t;
        n_seen += 1;
        var e = wire.Reader{ .buf = data };
        switch (@as(Ext, @enumFromInt(t))) {
            .supported_versions => {
                const list = try e.vec(u8);
                if (list.len < 2 or list.len % 2 != 0) return error.Decode;
                h.tls13 = has16(list, 0x0304);
            },
            .supported_groups => {
                h.groups = try e.vec(u16);
                if (h.groups.len < 2 or h.groups.len % 2 != 0) return error.Decode;
            },
            .signature_algorithms => {
                h.sig_algs = try e.vec(u16);
                if (h.sig_algs.len < 2 or h.sig_algs.len % 2 != 0) return error.Decode;
            },
            .key_share => {
                h.has_key_share = true;
                var ks = wire.Reader{ .buf = try e.vec(u16) };
                while (!ks.done()) {
                    const g = try ks.int(u16);
                    const kd = try ks.vec(u16);
                    if (kd.len == 0) return error.Decode;
                    for (h.shares[0..h.n_shares]) |s| if (s.group == g) return error.IllegalParameter;
                    if (h.n_shares == max_shares) return error.IllegalParameter;
                    h.shares[h.n_shares] = .{ .group = g, .data = kd };
                    h.n_shares += 1;
                }
            },
            .alpn => {
                const list = try e.vec(u16);
                var a = wire.Reader{ .buf = list };
                if (a.done()) return error.Decode;
                while (!a.done()) if ((try a.vec(u8)).len == 0) return error.Decode;
                h.alpn = list;
            },
            .server_name => {
                var names = wire.Reader{ .buf = try e.vec(u16) };
                while (!names.done()) {
                    const kind = try names.int(u8);
                    const name = try names.vec(u16);
                    if (kind == 0 and h.sni == null) h.sni = name;
                }
            },
            .early_data => h.early_data = true,
            .psk_key_exchange_modes => {
                h.psk_modes = true;
                e.pos = e.buf.len;
            },
            .pre_shared_key => {
                h.psk = true;
                e.pos = e.buf.len;
            },
            else => e.pos = e.buf.len,
        }
        if (!e.done()) return error.Decode;
    }
    for (h.shares[0..h.n_shares]) |s| if (!h.offersGroup(s.group)) return error.IllegalParameter;
    return h;
}

fn unhex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "hello.parse: RFC 8448's ClientHello" {
    @setEvalBranchQuota(10_000);
    const ch = unhex(@import("testdata/rfc8448.zig").client_hello);
    const h = try parse(ch[4..]);
    try std.testing.expect(h.tls13);
    try std.testing.expect(h.offersSuite(0x1301) and h.offersSuite(0x1303) and h.offersSuite(0x1302));
    try std.testing.expect(h.offersGroup(0x001d) and !h.offersGroup(0x11ec));
    try std.testing.expectEqual(@as(usize, 1), h.n_shares);
    try std.testing.expectEqual(@as(usize, 32), h.share(0x001d).?.len);
    try std.testing.expect(h.offersSig(0x0403));
    try std.testing.expectEqualStrings("server", h.sni.?);
    try std.testing.expect(h.alpnOffers("http/1.1"));
}

/// A minimal ClientHello body with `exts` as its extension block.
fn helloWith(buf: []u8, compression: []const u8, exts: []const u8) []const u8 {
    var w = wire.Writer{ .buf = buf };
    w.int(u16, 0x0303) catch unreachable;
    w.put(&([_]u8{1} ** 32)) catch unreachable;
    w.int(u8, 0) catch unreachable;
    w.put(&.{ 0, 2, 0x13, 0x01 }) catch unreachable;
    w.int(u8, @intCast(compression.len)) catch unreachable;
    w.put(compression) catch unreachable;
    w.int(u16, @intCast(exts.len)) catch unreachable;
    w.put(exts) catch unreachable;
    return w.written();
}

test "hello.parse: the refusals the RFC names" {
    var buf: [256]u8 = undefined;
    const versions = [_]u8{ 0, 43, 0, 3, 2, 3, 4 };
    const groups = [_]u8{ 0, 10, 0, 4, 0, 2, 0, 0x1d };
    try std.testing.expect((try parse(helloWith(&buf, &.{0}, &(versions ++ groups)))).tls13);
    try std.testing.expectError(error.IllegalParameter, parse(helloWith(&buf, &.{ 0, 1 }, &versions)));
    try std.testing.expectError(error.IllegalParameter, parse(helloWith(&buf, &.{1}, &versions)));
    try std.testing.expectError(error.IllegalParameter, parse(helloWith(&buf, &.{0}, &(versions ++ versions))));
    const share_other = [_]u8{ 0, 51, 0, 6, 0, 4, 0, 0x17, 0, 0 };
    try std.testing.expectError(error.Decode, parse(helloWith(&buf, &.{0}, &(groups ++ share_other))));
    const share_p256 = [_]u8{ 0, 51, 0, 7, 0, 5, 0, 0x17, 0, 1, 4 };
    try std.testing.expectError(error.IllegalParameter, parse(helloWith(&buf, &.{0}, &(groups ++ share_p256))));
    const twice = [_]u8{ 0, 51, 0, 12, 0, 10, 0, 0x1d, 0, 1, 9, 0, 0x1d, 0, 1, 9 };
    try std.testing.expectError(error.IllegalParameter, parse(helloWith(&buf, &.{0}, &(groups ++ twice))));
    const psk = [_]u8{ 0, 41, 0, 0 };
    try std.testing.expectError(error.IllegalParameter, parse(helloWith(&buf, &.{0}, &(psk ++ versions))));
    const truncated = [_]u8{ 0, 43, 0, 9, 2, 3, 4 };
    try std.testing.expectError(error.Decode, parse(helloWith(&buf, &.{0}, &truncated)));
}

test "hello.parse: no input is read past its end, whatever is cut off" {
    @setEvalBranchQuota(10_000);
    const ch = unhex(@import("testdata/rfc8448.zig").client_hello);
    const body = ch[4..];
    for (0..body.len) |n| {
        if (parse(body[0..n])) |_| {} else |_| {}
    }
    var prng = std.Random.DefaultPrng.init(0x5eed);
    var buf: [ch.len - 4]u8 = undefined;
    for (0..20_000) |_| {
        @memcpy(&buf, body);
        const k = prng.random().uintLessThan(usize, 6) + 1;
        for (0..k) |_| buf[prng.random().uintLessThan(usize, buf.len)] = prng.random().int(u8);
        if (parse(&buf)) |_| {} else |_| {}
    }
}

fn fuzzHello(_: void, input: []const u8) anyerror!void {
    _ = parse(input) catch return;
}

test "fuzz: hello.parse reads any ClientHello body in bounds" {
    try std.testing.fuzz({}, fuzzHello, .{ .corpus = &.{""} });
}
