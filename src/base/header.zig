//! A served file's settings line, its first line `-- @<name> word word ...`:
//! `vent cdc` reads `-- @cdc`, `vent http` reads `-- @http`. Each word is
//! `key=value` or a bare word (a key with no value). A first line that is no
//! `-- @` line means no header; a first line `-- @` of another name, a key given
//! twice, and the header anywhere but the first line are refused, so a typo is
//! never read as no settings. A UTF-8 BOM and CRLF line ends are allowed.

const std = @import("std");

pub const Word = struct {
    key: []const u8,
    value: ?[]const u8,
};

pub const Read = union(enum) {
    none,
    ok: []const Word,
    bad: []const u8,
};

/// The words of `sql`'s `-- @<name>` header (`name` without the `@`), or why it
/// is refused, in `a`.
pub fn read(a: std.mem.Allocator, sql: []const u8, comptime name: []const u8) !Read {
    const tag = "@" ++ name;
    const text = if (std.mem.startsWith(u8, sql, "\xEF\xBB\xBF")) sql[3..] else sql;
    var lines = std.mem.splitScalar(u8, text, '\n');
    const first = std.mem.trimRight(u8, lines.first(), "\r");
    while (lines.next()) |line| if (named(line, tag)) return .{ .bad = "`-- " ++ tag ++ "` must be the first line, and appear once" };
    const body = after(first) orelse return .none;

    var words = std.mem.tokenizeAny(u8, body, " \t\r");
    const head = words.next() orelse "";
    if (!std.mem.eql(u8, head, tag)) return .{ .bad = try std.fmt.allocPrint(a, "unknown header \"{s}\", expected \"" ++ tag ++ "\"", .{head}) };
    var out: std.ArrayList(Word) = .empty;
    while (words.next()) |word| {
        const eq = std.mem.indexOfScalar(u8, word, '=');
        const key = word[0 .. eq orelse word.len];
        for (out.items) |w| if (std.mem.eql(u8, w.key, key)) return .{ .bad = try std.fmt.allocPrint(a, "\"{s}\" is set twice", .{key}) };
        try out.append(a, .{ .key = key, .value = if (eq) |e| word[e + 1 ..] else null });
    }
    return .{ .ok = out.items };
}

/// What follows `--` on a line that is `-- @...`; null for any other line.
fn after(line: []const u8) ?[]const u8 {
    const t = std.mem.trimLeft(u8, line, " \t");
    if (!std.mem.startsWith(u8, t, "--")) return null;
    const rest = std.mem.trimLeft(u8, t[2..], " \t");
    if (!std.mem.startsWith(u8, rest, "@")) return null;
    return rest;
}

/// Whether `line` is `-- <tag>` with `tag` ending at a non-word character.
fn named(line: []const u8, tag: []const u8) bool {
    const h = after(line) orelse return false;
    if (!std.mem.startsWith(u8, h, tag)) return false;
    if (h.len == tag.len) return true;
    const c = h[tag.len];
    return !(std.ascii.isAlphanumeric(c) or c == '_');
}

test "header.read: none, words, bare words, a BOM and CRLF" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expect(try read(a, "SELECT 1;", "http") == .none);
    try std.testing.expect(try read(a, "-- a comment\nSELECT 1;", "http") == .none);
    const r = try read(a, "\xEF\xBB\xBF-- @http POST status=201\r\nSELECT 1;", "http");
    const ws = r.ok;
    try std.testing.expectEqual(@as(usize, 2), ws.len);
    try std.testing.expectEqualStrings("POST", ws[0].key);
    try std.testing.expect(ws[0].value == null);
    try std.testing.expectEqualStrings("status", ws[1].key);
    try std.testing.expectEqualStrings("201", ws[1].value.?);
}

test "header.read: refusals" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expectEqualStrings("unknown header \"@cdc\", expected \"@http\"", (try read(a, "-- @cdc every=1s", "http")).bad);
    try std.testing.expectEqualStrings("\"status\" is set twice", (try read(a, "-- @http status=200 status=201", "http")).bad);
    try std.testing.expectEqualStrings("`-- @http` must be the first line, and appear once", (try read(a, "SELECT 1;\n-- @http GET", "http")).bad);
    try std.testing.expect(try read(a, "SELECT 1;\n-- @httpx is not the header", "http") == .none);
}
