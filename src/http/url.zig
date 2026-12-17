//! Query strings (`?k=v&k2=v2`): split on `&` and the first `=`, each part
//! percent-decoded with `+` read as a space, as HTML forms and curl's
//! `--data-urlencode` send them. A malformed escape is refused rather than kept
//! as typed, so what a param receives is never a guess.

const std = @import("std");

pub const Pair = struct { key: []const u8, value: []const u8 };

/// `s` percent-decoded into `out`, which must hold `s.len` bytes; `+` becomes a
/// space. Null on a `%` not followed by two hex digits.
pub fn decode(out: []u8, s: []const u8) ?[]u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (c == '%') {
            if (i + 2 >= s.len) return null;
            const hi = std.fmt.charToDigit(s[i + 1], 16) catch return null;
            const lo = std.fmt.charToDigit(s[i + 2], 16) catch return null;
            out[n] = hi * 16 + lo;
            i += 2;
        } else {
            out[n] = if (c == '+') ' ' else c;
        }
        n += 1;
    }
    return out[0..n];
}

/// Every pair of `query`, decoded into `arena`: empty parts (`a=1&&b=2`) are
/// skipped, a part without `=` is a key with an empty value. Null on a bad escape.
pub fn pairs(arena: std.mem.Allocator, query: []const u8) !?[]Pair {
    var list: std.ArrayList(Pair) = .empty;
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |part| {
        if (part.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, part, '=') orelse part.len;
        const kbuf = try arena.alloc(u8, eq);
        const key = decode(kbuf, part[0..eq]) orelse return null;
        const raw = if (eq < part.len) part[eq + 1 ..] else "";
        const vbuf = try arena.alloc(u8, raw.len);
        const value = decode(vbuf, raw) orelse return null;
        try list.append(arena, .{ .key = key, .value = value });
    }
    return list.items;
}

test "url.decode: escapes, plus, and bad escapes" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("a b/c", decode(&buf, "a+b%2Fc").?);
    try std.testing.expectEqualStrings("é", decode(&buf, "%C3%A9").?);
    try std.testing.expectEqualStrings("100%", decode(&buf, "100%25").?);
    try std.testing.expect(decode(&buf, "bad%2") == null);
    try std.testing.expect(decode(&buf, "bad%zz") == null);
    try std.testing.expect(decode(&buf, "%") == null);
}

test "url.pairs: split, decode, skip empty parts" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const ps = (try pairs(ar.allocator(), "desde=1995-01-01&&ate=1995%2D12%2D31&flag&q=a+b")).?;
    try std.testing.expectEqual(@as(usize, 4), ps.len);
    try std.testing.expectEqualStrings("desde", ps[0].key);
    try std.testing.expectEqualStrings("1995-12-31", ps[1].value);
    try std.testing.expectEqualStrings("flag", ps[2].key);
    try std.testing.expectEqualStrings("", ps[2].value);
    try std.testing.expectEqualStrings("a b", ps[3].value);
    try std.testing.expect((try pairs(ar.allocator(), "a=%G0")) == null);
}

fn fuzzPairs(_: void, input: []const u8) anyerror!void {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const ps = try pairs(ar.allocator(), input) orelse return;
    var total: usize = 0;
    for (ps) |p| total += p.key.len + p.value.len;
    try std.testing.expect(total <= input.len);
}

test "fuzz: url.pairs decodes within its input or refuses" {
    try std.testing.fuzz({}, fuzzPairs, .{ .corpus = &.{ "a=1&b=%41%2b+c", "desde=1995-01-01&ate=", "%", "%zz", "=&&=x", "a=%C3%A9" } });
}
