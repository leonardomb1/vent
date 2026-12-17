//! TLS's length-prefixed fields (RFC 8446 §3), read and written with every bound
//! checked: a length that runs past its message is `error.Decode`, never a read
//! past the buffer, whatever a peer sends.

const std = @import("std");

pub const Error = error{Decode};

pub const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn int(self: *Reader, comptime T: type) Error!T {
        const n = @divExact(@typeInfo(T).int.bits, 8);
        if (self.buf.len - self.pos < n) return error.Decode;
        const v = std.mem.readInt(T, self.buf[self.pos..][0..n], .big);
        self.pos += n;
        return v;
    }

    pub fn bytes(self: *Reader, n: usize) Error![]const u8 {
        if (self.buf.len - self.pos < n) return error.Decode;
        const s = self.buf[self.pos .. self.pos + n];
        self.pos += n;
        return s;
    }

    /// A field prefixed by its length as a `L` (u8, u16 or u24).
    pub fn vec(self: *Reader, comptime L: type) Error![]const u8 {
        return self.bytes(try self.int(L));
    }

    pub fn done(self: *const Reader) bool {
        return self.pos == self.buf.len;
    }
};

/// A message under construction in a fixed buffer; `begin` and `end` frame a
/// length-prefixed field whose length is known only once it is written.
pub const Writer = struct {
    buf: []u8,
    len: usize = 0,

    pub const Overflow = error{Overflow};

    pub fn put(self: *Writer, s: []const u8) Overflow!void {
        if (self.buf.len - self.len < s.len) return error.Overflow;
        @memcpy(self.buf[self.len..][0..s.len], s);
        self.len += s.len;
    }

    pub fn int(self: *Writer, comptime T: type, v: T) Overflow!void {
        var b: [@divExact(@typeInfo(T).int.bits, 8)]u8 = undefined;
        std.mem.writeInt(T, &b, v, .big);
        try self.put(&b);
    }

    /// Reserves a `L` length prefix; `end` fills it in.
    pub fn begin(self: *Writer, comptime L: type) Overflow!usize {
        const at = self.len;
        try self.int(L, 0);
        return at;
    }

    pub fn end(self: *Writer, comptime L: type, at: usize) Overflow!void {
        const n = @divExact(@typeInfo(L).int.bits, 8);
        const len = self.len - at - n;
        if (len > std.math.maxInt(L)) return error.Overflow;
        std.mem.writeInt(L, self.buf[at..][0..n], @intCast(len), .big);
    }

    pub fn written(self: *const Writer) []const u8 {
        return self.buf[0..self.len];
    }
};

test "wire.Reader: fields, and lengths that run past the message" {
    var r = Reader{ .buf = &.{ 0x01, 0x00, 0x00, 0x02, 0xaa, 0xbb, 0x05, 0x01 } };
    try std.testing.expectEqual(@as(u8, 1), try r.int(u8));
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, try r.vec(u24));
    try std.testing.expectError(error.Decode, r.vec(u8));
    var e = Reader{ .buf = &.{0x00} };
    try std.testing.expectError(error.Decode, e.int(u16));
}

test "wire.Writer: nested length prefixes are patched" {
    var buf: [32]u8 = undefined;
    var w = Writer{ .buf = &buf };
    const outer = try w.begin(u16);
    try w.int(u8, 7);
    const inner = try w.begin(u24);
    try w.put("ab");
    try w.end(u24, inner);
    try w.end(u16, outer);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x06, 0x07, 0x00, 0x00, 0x02, 'a', 'b' }, w.written());
    var tiny: [1]u8 = undefined;
    var t = Writer{ .buf = &tiny };
    try std.testing.expectError(error.Overflow, t.int(u16, 1));
}
