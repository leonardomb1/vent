//! Protocol Buffers' wire format, the part OTLP's messages use: varints, 64- and
//! 32-bit fixed fields, and length-delimited strings, bytes and messages. A
//! nested message is written in place: `begin` leaves room for the longest
//! length varint, `end` writes the length and moves the message back over the
//! room it did not need, so a message is built in one buffer without knowing its
//! size first. Fields at their default (0, empty) are left out, as proto3 does,
//! except through the `Present` forms, for a oneof member, whose presence is the
//! value: an attribute of 0, false or "" must still say so.

const std = @import("std");

const Wire = enum(u3) { varint = 0, fixed64 = 1, len = 2, fixed32 = 5 };

/// Room for a length: a u32 takes at most five varint bytes.
const max_len_bytes = 5;

pub const Writer = struct {
    gpa: std.mem.Allocator,
    buf: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *Writer) void {
        self.buf.deinit(self.gpa);
    }

    pub fn uint(self: *Writer, field: u32, v: u64) !void {
        if (v == 0) return;
        try self.tag(field, .varint);
        try self.varint(v);
    }

    pub fn int(self: *Writer, field: u32, v: i64) !void {
        try self.uint(field, @bitCast(v));
    }

    pub fn boolean(self: *Writer, field: u32, v: bool) !void {
        try self.uint(field, @intFromBool(v));
    }

    pub fn fixed64(self: *Writer, field: u32, v: u64) !void {
        if (v == 0) return;
        try self.tag(field, .fixed64);
        try self.buf.appendSlice(self.gpa, &std.mem.toBytes(std.mem.nativeToLittle(u64, v)));
    }

    pub fn fixed32(self: *Writer, field: u32, v: u32) !void {
        if (v == 0) return;
        try self.tag(field, .fixed32);
        try self.buf.appendSlice(self.gpa, &std.mem.toBytes(std.mem.nativeToLittle(u32, v)));
    }

    pub fn uintPresent(self: *Writer, field: u32, v: u64) !void {
        try self.tag(field, .varint);
        try self.varint(v);
    }

    pub fn bytesPresent(self: *Writer, field: u32, b: []const u8) !void {
        try self.tag(field, .len);
        try self.varint(b.len);
        try self.buf.appendSlice(self.gpa, b);
    }

    pub fn stringPresent(self: *Writer, field: u32, s: []const u8) !void {
        if (std.unicode.utf8ValidateSlice(s)) return self.bytesPresent(field, s);
        try self.tag(field, .len);
        try self.varint(utf8Len(s));
        try appendUtf8(self, s);
    }

    pub fn bytes(self: *Writer, field: u32, b: []const u8) !void {
        if (b.len == 0) return;
        try self.tag(field, .len);
        try self.varint(b.len);
        try self.buf.appendSlice(self.gpa, b);
    }

    /// A string field: proto3 strings are UTF-8, so a byte that is not is
    /// written as U+FFFD, rather than have a collector refuse the batch.
    pub fn string(self: *Writer, field: u32, s: []const u8) !void {
        if (s.len == 0) return;
        try self.stringPresent(field, s);
    }

    /// The head of a length-delimited `field` whose `len` bytes the caller
    /// writes or sends after it.
    pub fn header(self: *Writer, field: u32, len: usize) !void {
        try self.tag(field, .len);
        try self.varint(len);
    }

    /// Opens a nested message as `field`; `end` closes it.
    pub fn begin(self: *Writer, field: u32) !usize {
        try self.tag(field, .len);
        try self.buf.appendNTimes(self.gpa, 0, max_len_bytes);
        return self.buf.items.len;
    }

    pub fn end(self: *Writer, start: usize) void {
        const len = self.buf.items.len - start;
        var tmp: [max_len_bytes]u8 = undefined;
        const n = encodeVarint(&tmp, len);
        const room = start - max_len_bytes;
        @memcpy(self.buf.items[room..][0..n], tmp[0..n]);
        if (n < max_len_bytes) {
            std.mem.copyForwards(u8, self.buf.items[room + n ..], self.buf.items[start..]);
            self.buf.shrinkRetainingCapacity(self.buf.items.len - (max_len_bytes - n));
        }
    }

    fn tag(self: *Writer, field: u32, wire: Wire) !void {
        try self.varint((@as(u64, field) << 3) | @intFromEnum(wire));
    }

    fn varint(self: *Writer, v: u64) !void {
        var tmp: [10]u8 = undefined;
        try self.buf.appendSlice(self.gpa, tmp[0..encodeVarint(&tmp, v)]);
    }
};

/// The length of `s` with each byte of an invalid sequence as U+FFFD.
fn utf8Len(s: []const u8) usize {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const k = validAt(s, i);
        if (k == 0) {
            n += 3;
            i += 1;
        } else {
            n += k;
            i += k;
        }
    }
    return n;
}

fn appendUtf8(w: *Writer, s: []const u8) !void {
    var i: usize = 0;
    while (i < s.len) {
        const k = validAt(s, i);
        if (k == 0) {
            try w.buf.appendSlice(w.gpa, "\xef\xbf\xbd");
            i += 1;
        } else {
            try w.buf.appendSlice(w.gpa, s[i..][0..k]);
            i += k;
        }
    }
}

/// The length of the valid UTF-8 sequence at `s[i]`, or 0.
fn validAt(s: []const u8, i: usize) usize {
    const k = std.unicode.utf8ByteSequenceLength(s[i]) catch return 0;
    if (s.len - i < k) return 0;
    _ = std.unicode.utf8Decode(s[i..][0..k]) catch return 0;
    return k;
}

/// The varint form of `v` in `out`; its length.
pub fn encodeVarint(out: []u8, v: u64) usize {
    var x = v;
    var i: usize = 0;
    while (x >= 0x80) : (i += 1) {
        out[i] = @as(u8, @truncate(x)) | 0x80;
        x >>= 7;
    }
    out[i] = @truncate(x);
    return i + 1;
}

/// The bytes of a length-delimited `field` header for a payload of `len`.
pub fn lenHeader(out: []u8, field: u32, len: usize) usize {
    const n = encodeVarint(out, (@as(u64, field) << 3) | @intFromEnum(Wire.len));
    return n + encodeVarint(out[n..], len);
}

test "proto: the encoding guide's examples" {
    var w = Writer{ .gpa = std.testing.allocator };
    defer w.deinit();
    try w.uint(1, 150);
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x96, 0x01 }, w.buf.items);
    w.buf.clearRetainingCapacity();
    try w.string(2, "testing");
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x07, 0x74, 0x65, 0x73, 0x74, 0x69, 0x6e, 0x67 }, w.buf.items);
    w.buf.clearRetainingCapacity();
    const m = try w.begin(3);
    try w.uint(1, 150);
    w.end(m);
    try std.testing.expectEqualSlices(u8, &.{ 0x1a, 0x03, 0x08, 0x96, 0x01 }, w.buf.items);
    w.buf.clearRetainingCapacity();
    try w.int(1, -2);
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 }, w.buf.items);
    w.buf.clearRetainingCapacity();
    try w.uint(1, 0);
    try w.string(2, "");
    try std.testing.expectEqual(@as(usize, 0), w.buf.items.len);
    try w.uintPresent(1, 0);
    try w.bytesPresent(2, "");
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x00, 0x12, 0x00 }, w.buf.items);
}

test "proto: nested messages of every length size, and defaults left out" {
    var w = Writer{ .gpa = std.testing.allocator };
    defer w.deinit();
    for ([_]usize{ 0, 1, 127, 128, 16_383, 16_384, 70_000 }) |n| {
        w.buf.clearRetainingCapacity();
        const outer = try w.begin(1);
        const inner = try w.begin(2);
        try w.buf.appendNTimes(w.gpa, 'x', n);
        w.end(inner);
        try w.uint(3, 0);
        try w.fixed64(4, 0);
        w.end(outer);
        var hdr: [16]u8 = undefined;
        const ih = lenHeader(&hdr, 2, n);
        var ohdr: [16]u8 = undefined;
        const oh = lenHeader(&ohdr, 1, ih + n);
        try std.testing.expectEqual(oh + ih + n, w.buf.items.len);
        try std.testing.expectEqualSlices(u8, ohdr[0..oh], w.buf.items[0..oh]);
        try std.testing.expectEqualSlices(u8, hdr[0..ih], w.buf.items[oh..][0..ih]);
    }
}

test "proto: a string that is not UTF-8 is written as UTF-8, its bad bytes replaced" {
    var w = Writer{ .gpa = std.testing.allocator };
    defer w.deinit();
    try w.string(1, "a\xffb");
    try std.testing.expectEqualSlices(u8, &.{ 0x0a, 0x05, 'a', 0xef, 0xbf, 0xbd, 'b' }, w.buf.items);
    w.buf.clearRetainingCapacity();
    try w.stringPresent(1, "\xc3");
    try std.testing.expectEqualSlices(u8, &.{ 0x0a, 0x03, 0xef, 0xbf, 0xbd }, w.buf.items);
    w.buf.clearRetainingCapacity();
    try w.string(1, "ok ✓");
    try std.testing.expectEqualSlices(u8, "\x0a\x06ok ✓", w.buf.items);
}

fn fuzzUtf8(_: void, input: []const u8) anyerror!void {
    var w = Writer{ .gpa = std.testing.allocator };
    defer w.deinit();
    try w.stringPresent(1, input);
    var i: usize = 1;
    var n: u64 = 0;
    var shift: u6 = 0;
    while (true) : (i += 1) {
        n |= @as(u64, w.buf.items[i] & 0x7f) << shift;
        if (w.buf.items[i] & 0x80 == 0) break;
        shift += 7;
    }
    try std.testing.expectEqual(w.buf.items.len - i - 1, n);
    try std.testing.expect(std.unicode.utf8ValidateSlice(w.buf.items[i + 1 ..]));
}

test "fuzz: a protobuf string is valid UTF-8 of the length its header says" {
    try std.testing.fuzz({}, fuzzUtf8, .{ .corpus = &.{ "ok", "\xff", "\xc3\xa9\xe2", "" } });
}
