//! A ClientHello (RFC 8446 §4.1.2), parsed strictly. Refused with the alert the
//! RFC names: a compression list other than the null method alone, an extension
//! twice, a key share twice for one group or for a group the client does not list,
//! a pre_shared_key that is not the last extension, and any length that runs past
//! its field. Lists stay as the raw bytes they came in, read on demand. Any number
//! of extensions and key shares is read, the size of the message the only bound:
//! a share for a group vent does not know is skipped, not kept. `fixed` digests
//! all that a second ClientHello must repeat (RFC 8446 §4.1.2): every field and
//! extension, in order, but the ones it may change (key_share, pre_shared_key,
//! early_data, cookie, padding).

const std = @import("std");
const wire = @import("wire.zig");
const kex = @import("kex.zig");

pub const max_shares = 8;

comptime {
    if (std.meta.fields(kex.Group).len > max_shares) @compileError("a share for each group vent knows must fit in `shares`");
}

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
    legacy_version: u16 = 0x0303,
    fixed: [32]u8 = undefined,
    random: [32]u8,
    session_id: []const u8,
    suites: []const u8,
    tls13: bool = false,
    groups: []const u8 = "",
    shares: [max_shares]Share = undefined,
    n_shares: usize = 0,
    /// Every share the client sent, for groups vent knows or not.
    share_count: usize = 0,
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
    const legacy = try r.int(u16);
    var h = Hello{ .legacy_version = legacy, .random = (try r.bytes(32))[0..32].*, .session_id = try r.vec(u8), .suites = try r.vec(u16) };
    if (h.session_id.len > 32) return error.IllegalParameter;
    if (h.suites.len < 2 or h.suites.len % 2 != 0) return error.Decode;
    const compression = try r.vec(u8);
    if (compression.len != 1 or compression[0] != 0) return error.IllegalParameter;
    var fixed = std.crypto.hash.sha2.Sha256.init(.{});
    fixed.update(body[0..r.pos]);
    if (r.done()) {
        fixed.final(&h.fixed);
        return h;
    }
    var exts = wire.Reader{ .buf = try r.vec(u16) };
    if (!r.done()) return error.Decode;

    var seen = std.StaticBitSet(1 << 16).initEmpty();
    var share_seen = std.StaticBitSet(1 << 16).initEmpty();
    while (!exts.done()) {
        if (h.psk) return error.IllegalParameter;
        const t = try exts.int(u16);
        const data = try exts.vec(u16);
        if (seen.isSet(t)) return error.IllegalParameter;
        seen.set(t);
        switch (t) {
            @intFromEnum(Ext.key_share), @intFromEnum(Ext.pre_shared_key), @intFromEnum(Ext.early_data), @intFromEnum(Ext.cookie), padding_ext => {},
            else => {
                var hdr: [4]u8 = undefined;
                std.mem.writeInt(u16, hdr[0..2], t, .big);
                std.mem.writeInt(u16, hdr[2..4], @intCast(data.len), .big);
                fixed.update(&hdr);
                fixed.update(data);
            },
        }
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
                    if (share_seen.isSet(g)) return error.IllegalParameter;
                    share_seen.set(g);
                    h.share_count += 1;
                    _ = std.meta.intToEnum(kex.Group, g) catch continue;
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
    var gs = wire.Reader{ .buf = h.groups };
    while (!gs.done()) share_seen.unset(gs.int(u16) catch break);
    if (share_seen.count() != 0) return error.IllegalParameter;
    fixed.final(&h.fixed);
    return h;
}

/// RFC 7685's padding extension, which a second ClientHello may change.
const padding_ext = 21;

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
    @setEvalBranchQuota(10_000);
    const ch = comptime unhex(@import("testdata/rfc8448.zig").client_hello);
    try std.testing.fuzz({}, fuzzHello, .{ .corpus = &.{ch[4..]} });
}

test "hello.parse: a thousand unknown extensions and key shares for unknown groups" {
    var exts: [16384]u8 = undefined;
    var w = wire.Writer{ .buf = &exts };
    try w.put(&.{ 0, 43, 0, 3, 2, 3, 4 });
    try w.put(&.{ 0, 10, 0, 6, 0, 4, 0x00, 0x1d, 0x30, 0x00 });
    try w.put(&.{ 0, 51, 0, 14, 0, 12, 0x30, 0x00, 0, 2, 9, 9, 0x00, 0x1d, 0, 2, 7, 7 });
    for (0..1000) |i| {
        try w.int(u16, @intCast(0x5000 + i));
        try w.put(&.{ 0, 1, 0xaa });
    }
    var buf: [17000]u8 = undefined;
    const h = try parse(helloWith(&buf, &.{0}, w.written()));
    try std.testing.expect(h.tls13);
    try std.testing.expectEqual(@as(usize, 1), h.n_shares);
    try std.testing.expectEqual(@as(u16, 0x001d), h.shares[0].group);
    try std.testing.expectEqual(@as(u16, 0x0303), h.legacy_version);
    var dup: [64]u8 = undefined;
    var d = wire.Writer{ .buf = &dup };
    try d.put(&.{ 0, 51, 0, 14, 0, 12, 0x30, 0x00, 0, 2, 9, 9, 0x30, 0x00, 0, 2, 7, 7 });
    try std.testing.expectError(error.IllegalParameter, parse(helloWith(&buf, &.{0}, d.written())));
}

test "hello.parse: `fixed` holds through key_share, early_data, cookie and padding, not a reordering" {
    var buf: [512]u8 = undefined;
    var b2: [512]u8 = undefined;
    const versions = [_]u8{ 0, 43, 0, 3, 2, 3, 4 };
    const groups = [_]u8{ 0, 10, 0, 4, 0, 2, 0, 0x1d };
    const sigs = [_]u8{ 0, 13, 0, 4, 0, 2, 4, 3 };
    const a = try parse(helloWith(&buf, &.{0}, &(versions ++ groups ++ sigs ++ [_]u8{ 0, 42, 0, 0 })));
    const b = try parse(helloWith(&b2, &.{0}, &(versions ++ groups ++ [_]u8{ 0, 21, 0, 3, 0, 0, 0 } ++ sigs ++ [_]u8{ 0, 51, 0, 8, 0, 6, 0, 0x1d, 0, 2, 9, 9 } ++ [_]u8{ 0, 44, 0, 2, 0, 0 })));
    try std.testing.expectEqualSlices(u8, &a.fixed, &b.fixed);
    const c = try parse(helloWith(&b2, &.{0}, &(groups ++ versions ++ sigs)));
    try std.testing.expect(!std.mem.eql(u8, &a.fixed, &c.fixed));
}

test "hello.parse: every share counts, and one for a group the client does not list is refused, known or not" {
    var buf: [512]u8 = undefined;
    const versions = [_]u8{ 0, 43, 0, 3, 2, 3, 4 };
    const groups = [_]u8{ 0, 10, 0, 6, 0, 4, 0, 0x1d, 0x30, 0x00 };
    const h = try parse(helloWith(&buf, &.{0}, &(versions ++ groups ++ [_]u8{ 0, 51, 0, 14, 0, 12, 0x30, 0x00, 0, 2, 9, 9, 0, 0x1d, 0, 2, 7, 7 })));
    try std.testing.expectEqual(@as(usize, 2), h.share_count);
    try std.testing.expectEqual(@as(usize, 1), h.n_shares);
    try std.testing.expectError(error.IllegalParameter, parse(helloWith(&buf, &.{0}, &(versions ++ groups ++ [_]u8{ 0, 51, 0, 14, 0, 12, 0x40, 0x00, 0, 2, 9, 9, 0, 0x1d, 0, 2, 7, 7 }))));
}

test "hello.parse: thousands of groups and shares are checked in one pass each" {
    const gpa = std.testing.allocator;
    const n_groups = 20000;
    const n_shares = 4500;
    const exts = try gpa.alloc(u8, 7 + 6 + 2 * n_groups + 6 + 5 * n_shares);
    defer gpa.free(exts);
    var w = wire.Writer{ .buf = exts };
    try w.put(&.{ 0, 43, 0, 3, 2, 3, 4 });
    try w.int(u16, 10);
    try w.int(u16, @intCast(2 + 2 * n_groups));
    try w.int(u16, @intCast(2 * n_groups));
    for (0..n_groups) |i| try w.int(u16, @intCast(0x8000 + i));
    try w.int(u16, 51);
    try w.int(u16, @intCast(2 + 5 * n_shares));
    try w.int(u16, @intCast(5 * n_shares));
    for (0..n_shares) |i| {
        try w.int(u16, @intCast(0x8000 + n_groups - 1 - i));
        try w.put(&.{ 0, 1, 7 });
    }
    const body = try gpa.alloc(u8, w.written().len + 64);
    defer gpa.free(body);
    const t0 = std.time.milliTimestamp();
    const h = try parse(helloWith(body, &.{0}, w.written()));
    const ms = std.time.milliTimestamp() - t0;
    try std.testing.expectEqual(@as(usize, n_shares), h.share_count);
    try std.testing.expect(ms < 200);
}
