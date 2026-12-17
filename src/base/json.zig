//! JSON text vent writes itself. Strings are escaped as RFC 8259 requires, and a
//! byte that is not valid UTF-8 becomes U+FFFD, so whatever a client, a file name
//! or a kernel message holds comes out as one valid JSON string.

const std = @import("std");

const replacement = "\u{FFFD}";

/// Writes `s` as a JSON string, quotes included.
pub fn string(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    try w.writeByte('"');
    var start: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c >= 0x20 and c < 0x7f and c != '"' and c != '\\') {
            i += 1;
            continue;
        }
        if (c >= 0x80) {
            const n = std.unicode.utf8ByteSequenceLength(c) catch 0;
            if (n != 0 and i + n <= s.len and std.unicode.utf8ValidateSlice(s[i .. i + n])) {
                i += n;
                continue;
            }
        }
        try w.writeAll(s[start..i]);
        switch (c) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            0...8, 0x0b, 0x0c, 0x0e...0x1f, 0x7f => try w.print("\\u{x:0>4}", .{c}),
            else => try w.writeAll(replacement),
        }
        i += 1;
        start = i;
    }
    try w.writeAll(s[start..]);
    try w.writeByte('"');
}

/// `s` as a JSON string in `gpa`'s memory.
pub fn allocString(gpa: std.mem.Allocator, s: []const u8) ![]u8 {
    var aw = std.Io.Writer.Allocating.init(gpa);
    errdefer aw.deinit();
    try string(&aw.writer, s);
    return aw.toOwnedSlice();
}

fn expectString(want: []const u8, in: []const u8) !void {
    const got = try allocString(std.testing.allocator, in);
    defer std.testing.allocator.free(got);
    try std.testing.expectEqualStrings(want, got);
}

test "json.string: escapes what RFC 8259 requires and keeps valid UTF-8" {
    try expectString("\"plain\"", "plain");
    try expectString("\"a\\\"b\\\\c\"", "a\"b\\c");
    try expectString("\"l1\\nl2\\r\\t\"", "l1\nl2\r\t");
    try expectString("\"\\u0000\\u001f\\u007f\"", "\x00\x1f\x7f");
    try expectString("\"ação ✓\"", "ação ✓");
}

test "json.string: invalid UTF-8 becomes U+FFFD, one per bad byte" {
    try expectString("\"a\u{FFFD}b\"", "a\xffb");
    try expectString("\"\u{FFFD}\u{FFFD}\"", "\xc3\xff");
    try expectString("\"x\u{FFFD}\u{FFFD}\"", "x\xe2\x82");
}

test "json.string: the output parses back to the input" {
    const in = "k=\"v\"\n\\ \x01 é";
    const got = try allocString(std.testing.allocator, in);
    defer std.testing.allocator.free(got);
    const back = try std.json.parseFromSlice([]const u8, std.testing.allocator, got, .{});
    defer back.deinit();
    try std.testing.expectEqualStrings(in, back.value);
}

fn fuzzString(_: void, input: []const u8) anyerror!void {
    var buf: [1 << 16]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    string(&w, input[0..@min(input.len, 8 << 10)]) catch return;
    const back = try std.json.parseFromSlice([]const u8, std.testing.allocator, w.buffered(), .{});
    defer back.deinit();
    if (std.unicode.utf8ValidateSlice(input[0..@min(input.len, 8 << 10)])) try std.testing.expectEqualStrings(input[0..@min(input.len, 8 << 10)], back.value);
}

test "fuzz: json.string always writes one JSON string, the input itself when it is UTF-8" {
    try std.testing.fuzz({}, fuzzString, .{ .corpus = &.{ "plain", "q\"uote\\back\nline\x00nul\x1f", "\xff\xfe bad \xc3", "✓ ok \u{10FFFF}" } });
}
