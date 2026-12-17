//! The frames `basalt kernel` writes on stdout: a JSON header line each, and
//! after a `data` header exactly `len` raw bytes (`{"type":"data","id":…,"len":N}`).
//! `Decoder` takes the bytes as they arrive, split anywhere, and hands back
//! whole frames. A frame's slice points into the decoder and holds until the next
//! `feed`.

const std = @import("std");

/// The longest header line taken: a status frame stays far below it, so a longer
/// line means the stream is not the kernel protocol.
pub const max_line = 16 << 20;

pub const Frame = union(enum) {
    /// A header line other than `data`'s, its newline dropped.
    header: []const u8,
    /// The raw bytes one `data` frame carries.
    data: []const u8,
};

pub const Error = error{ OutOfMemory, BadFrame };

pub const Decoder = struct {
    buf: std.ArrayList(u8) = .empty,
    start: usize = 0,
    /// Bytes of the current `data` frame not yet read, after its header.
    want: ?usize = null,

    pub fn deinit(self: *Decoder, gpa: std.mem.Allocator) void {
        self.buf.deinit(gpa);
    }

    pub fn reset(self: *Decoder) void {
        self.buf.clearRetainingCapacity();
        self.start = 0;
        self.want = null;
    }

    pub fn feed(self: *Decoder, gpa: std.mem.Allocator, bytes: []const u8) Error!void {
        if (self.start > 0) {
            const rest = self.buf.items[self.start..];
            std.mem.copyForwards(u8, self.buf.items[0..rest.len], rest);
            self.buf.items.len = rest.len;
            self.start = 0;
        }
        try self.buf.appendSlice(gpa, bytes);
    }

    /// The next whole frame, or null until more bytes are fed.
    pub fn next(self: *Decoder) Error!?Frame {
        const avail = self.buf.items[self.start..];
        if (self.want) |n| {
            if (avail.len < n) return null;
            self.start += n;
            self.want = null;
            return .{ .data = avail[0..n] };
        }
        const nl = std.mem.indexOfScalar(u8, avail, '\n') orelse {
            if (avail.len > max_line) return error.BadFrame;
            return null;
        };
        const line = avail[0..nl];
        self.start += nl + 1;
        if (std.mem.startsWith(u8, line, "{\"type\":\"data\"")) {
            self.want = dataLen(line) orelse return error.BadFrame;
            return self.next();
        }
        return .{ .header = line };
    }
};

/// The `len` of a data header. The kernel writes `type`, `id`, `len` in that
/// order, so the last `,"len":` is the field's even when the id spells it.
fn dataLen(line: []const u8) ?usize {
    const key = ",\"len\":";
    const at = std.mem.lastIndexOf(u8, line, key) orelse return null;
    const rest = line[at + key.len ..];
    if (rest.len < 2 or rest[rest.len - 1] != '}') return null;
    return std.fmt.parseInt(usize, rest[0 .. rest.len - 1], 10) catch null;
}

const sample =
    "{\"type\":\"data\",\"id\":\"1\",\"len\":9}\n{\"v\":42}\n" ++
    "{\"type\":\"result\",\"id\":\"1\",\"rows\":1}\n" ++
    "{\"type\":\"status\",\"id\":\"1\",\"ok\":true}\n";

fn collect(gpa: std.mem.Allocator, chunks: []const []const u8, out: *std.ArrayList(u8)) !void {
    var d = Decoder{};
    defer d.deinit(gpa);
    for (chunks) |c| {
        try d.feed(gpa, c);
        while (try d.next()) |f| switch (f) {
            .header => |h| try out.print(gpa, "H[{s}]", .{h}),
            .data => |b| try out.print(gpa, "D[{s}]", .{b}),
        };
    }
}

test "frame.Decoder: whole frames from one chunk" {
    const gpa = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try collect(gpa, &.{sample}, &out);
    try std.testing.expectEqualStrings("D[{\"v\":42}\n]H[{\"type\":\"result\",\"id\":\"1\",\"rows\":1}]H[{\"type\":\"status\",\"id\":\"1\",\"ok\":true}]", out.items);
}

test "frame.Decoder: the same frames from every split, byte by byte included" {
    const gpa = std.testing.allocator;
    var want: std.ArrayList(u8) = .empty;
    defer want.deinit(gpa);
    try collect(gpa, &.{sample}, &want);
    for (1..sample.len) |cut| {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        try collect(gpa, &.{ sample[0..cut], sample[cut..] }, &out);
        try std.testing.expectEqualStrings(want.items, out.items);
    }
    var bytes: [sample.len][]const u8 = undefined;
    for (sample, 0..) |_, i| bytes[i] = sample[i .. i + 1];
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try collect(gpa, &bytes, &out);
    try std.testing.expectEqualStrings(want.items, out.items);
}

test "frame.Decoder: data bytes may hold newlines and look like headers" {
    const gpa = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try collect(gpa, &.{"{\"type\":\"data\",\"id\":\"x\\\",\\\"len\\\":9\",\"len\":5}\n{\n}\n\n"}, &out);
    try std.testing.expectEqualStrings("D[{\n}\n\n]", out.items);
}

test "frame.Decoder: a data header without a length is not the protocol" {
    var d = Decoder{};
    defer d.deinit(std.testing.allocator);
    try d.feed(std.testing.allocator, "{\"type\":\"data\",\"id\":\"1\"}\n");
    try std.testing.expectError(error.BadFrame, d.next());
}
