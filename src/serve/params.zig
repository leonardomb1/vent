//! A request's params, checked against what the endpoint's file declares before
//! a kernel sees them. An unknown name, a repeated one, a missing required one,
//! and a value plainly not of its PARAM's type are refused with a message that
//! says which and why. Types vent cannot judge exactly (timestamp, time, uuid,
//! json, bytes) go to basalt as text, and basalt decides.
//!
//! What passes becomes the `params` object of the kernel request: every value a
//! JSON string, as `basalt run -p` passes them, and keys in name order, so two
//! equal requests give equal text, which is also the response cache's key.

const std = @import("std");
const json = @import("../base/json.zig");
const catalog = @import("catalog.zig");

pub const Value = union(enum) {
    /// From a query string: untyped text.
    text: []const u8,
    /// From a JSON body, its numbers kept as written.
    json: std.json.Value,
};

pub const Given = struct { name: []const u8, value: Value };

pub const Outcome = union(enum) {
    ok: []const u8,
    bad: []const u8,
};

pub fn bind(arena: std.mem.Allocator, ep: *const catalog.Endpoint, given: []const Given) !Outcome {
    for (given, 0..) |g, i| {
        if (ep.param(g.name) == null) return .{ .bad = try unknown(arena, ep, g.name) };
        for (given[0..i]) |h| if (std.mem.eql(u8, h.name, g.name))
            return .{ .bad = try std.fmt.allocPrint(arena, "param `{s}` is given twice", .{g.name}) };
    }
    var aw = std.Io.Writer.Allocating.init(arena);
    const w = &aw.writer;
    try w.writeByte('{');
    var first = true;
    for (ep.params) |p| {
        const g = for (given) |g| {
            if (std.mem.eql(u8, g.name, p.name)) break g;
        } else {
            if (p.required()) return .{ .bad = try std.fmt.allocPrint(arena, "param `{s}` is required: {s} {s}", .{ p.name, article(p.type_name), p.type_name }) };
            continue;
        };
        const text = switch (g.value) {
            .text => |t| t,
            .json => |v| switch (v) {
                .string, .number_string => |s| s,
                .bool => |b| if (b) "true" else "false",
                .integer => |n| try std.fmt.allocPrint(arena, "{d}", .{n}),
                .float => |f| try std.fmt.allocPrint(arena, "{d}", .{f}),
                .null => return .{ .bad = try std.fmt.allocPrint(arena, "param `{s}` is null; leave it out to take its default", .{p.name}) },
                .array, .object => return .{ .bad = try std.fmt.allocPrint(arena, "param `{s}` takes {s} {s}, not a JSON array or object", .{ p.name, article(p.type_name), p.type_name }) },
            },
        };
        if (!fits(p.type_name, text)) return .{ .bad = try std.fmt.allocPrint(arena, "param `{s}`: `{s}` is not {s} {s}", .{ p.name, clip(text), article(p.type_name), p.type_name }) };
        if (wholeDigits(p.type_name)) |most| if (intDigits(text) > most)
            return .{ .bad = try std.fmt.allocPrint(arena, "param `{s}`: `{s}` has more than {d} digits before the point, past {s}", .{ p.name, clip(text), most, p.type_name }) };
        if (!first) try w.writeByte(',');
        first = false;
        try json.string(w, p.name);
        try w.writeByte(':');
        try json.string(w, text);
    }
    try w.writeByte('}');
    return .{ .ok = aw.written() };
}

fn unknown(arena: std.mem.Allocator, ep: *const catalog.Endpoint, name: []const u8) ![]const u8 {
    if (ep.params.len == 0) return std.fmt.allocPrint(arena, "`{s}` takes no params, and `{s}` is not one", .{ ep.name, clip(name) });
    var aw = std.Io.Writer.Allocating.init(arena);
    try aw.writer.print("`{s}` is not a param of `{s}`; it takes ", .{ clip(name), ep.name });
    for (ep.params, 0..) |p, i| {
        if (i > 0) try aw.writer.writeAll(", ");
        try aw.writer.writeAll(p.name);
    }
    return aw.written();
}

fn clip(s: []const u8) []const u8 {
    return s[0..@min(s.len, 64)];
}

fn article(type_name: []const u8) []const u8 {
    return if (type_name.len > 0 and std.mem.indexOfScalar(u8, "aeiou", type_name[0]) != null) "an" else "a";
}

/// Whether `text` is plainly of `type_name`, for the types vent can judge.
pub fn fits(type_name: []const u8, text: []const u8) bool {
    if (std.mem.eql(u8, type_name, "int")) return isInt(text);
    if (std.mem.eql(u8, type_name, "float")) return isFloat(text);
    if (std.mem.startsWith(u8, type_name, "decimal")) return isDecimal(text);
    if (std.mem.eql(u8, type_name, "bool")) return std.ascii.eqlIgnoreCase(text, "true") or std.ascii.eqlIgnoreCase(text, "false");
    if (std.mem.eql(u8, type_name, "date")) return isDate(text);
    return true;
}

/// The digits a `decimal(p,s)` holds before the point, `p - s`; null for other
/// types. Digits past `s` after the point are rounded by basalt, not refused.
fn wholeDigits(type_name: []const u8) ?usize {
    const prefix = "decimal(";
    if (!std.mem.startsWith(u8, type_name, prefix) or type_name[type_name.len - 1] != ')') return null;
    const inner = type_name[prefix.len .. type_name.len - 1];
    const comma = std.mem.indexOfScalar(u8, inner, ',') orelse return null;
    const p = std.fmt.parseInt(usize, std.mem.trim(u8, inner[0..comma], " "), 10) catch return null;
    const s = std.fmt.parseInt(usize, std.mem.trim(u8, inner[comma + 1 ..], " "), 10) catch return null;
    return if (s <= p) p - s else null;
}

/// Significant digits before the point of a decimal text.
fn intDigits(t: []const u8) usize {
    var s = t;
    if (s.len > 0 and s[0] == '-') s = s[1..];
    const whole = s[0 .. std.mem.indexOfScalar(u8, s, '.') orelse s.len];
    const lead = std.mem.indexOfNone(u8, whole, "0") orelse whole.len;
    return whole.len - lead;
}

fn isInt(t: []const u8) bool {
    _ = std.fmt.parseInt(i64, t, 10) catch return false;
    return t.len > 0 and t[0] != '+';
}

fn isFloat(t: []const u8) bool {
    if (t.len == 0) return false;
    for (t) |c| if (!(std.ascii.isDigit(c) or c == '-' or c == '+' or c == '.' or c == 'e' or c == 'E')) return false;
    const v = std.fmt.parseFloat(f64, t) catch return false;
    return std.math.isFinite(v);
}

fn isDecimal(t: []const u8) bool {
    var s = t;
    if (s.len > 0 and s[0] == '-') s = s[1..];
    const dot = std.mem.indexOfScalar(u8, s, '.') orelse s.len;
    const whole = s[0..dot];
    const frac = if (dot < s.len) s[dot + 1 ..] else "";
    if (whole.len == 0 or (dot < s.len and frac.len == 0)) return false;
    for (whole) |c| if (!std.ascii.isDigit(c)) return false;
    for (frac) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

fn isDate(t: []const u8) bool {
    if (t.len != 10 or t[4] != '-' or t[7] != '-') return false;
    const y = std.fmt.parseInt(u16, t[0..4], 10) catch return false;
    const m = std.fmt.parseInt(u8, t[5..7], 10) catch return false;
    const d = std.fmt.parseInt(u8, t[8..10], 10) catch return false;
    if (m < 1 or m > 12 or d < 1) return false;
    const leap = (y % 4 == 0 and y % 100 != 0) or y % 400 == 0;
    const days = [_]u8{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    return d <= days[m - 1];
}

const test_ep = catalog.Endpoint{
    .name = "finance/revenue",
    .path = "",
    .dir = "",
    .script_json = "\"\"",
    .params = &.{
        .{ .name = "ate", .type_name = "date", .default = "'1999-01-01'", .doc = null },
        .{ .name = "desde", .type_name = "date", .default = null, .doc = null },
        .{ .name = "n", .type_name = "int", .default = "10", .doc = null },
    },
};

fn expectBad(given: []const Given, want: []const u8) !void {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    switch (try bind(ar.allocator(), &test_ep, given)) {
        .ok => |s| {
            std.debug.print("unexpectedly bound: {s}\n", .{s});
            return error.TestExpectedBad;
        },
        .bad => |m| try std.testing.expectEqualStrings(want, m),
    }
}

test "params.bind: values in name order, every one a JSON string" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const out = try bind(ar.allocator(), &test_ep, &.{
        .{ .name = "n", .value = .{ .json = .{ .number_string = "5" } } },
        .{ .name = "desde", .value = .{ .text = "1995-01-01" } },
    });
    try std.testing.expectEqualStrings("{\"desde\":\"1995-01-01\",\"n\":\"5\"}", out.ok);
}

test "params.bind: the refusals say which param and why" {
    try expectBad(&.{}, "param `desde` is required: a date");
    try expectBad(&.{.{ .name = "x", .value = .{ .text = "1" } }}, "`x` is not a param of `finance/revenue`; it takes ate, desde, n");
    try expectBad(&.{ .{ .name = "desde", .value = .{ .text = "1995-01-01" } }, .{ .name = "desde", .value = .{ .text = "1996-01-01" } } }, "param `desde` is given twice");
    try expectBad(&.{.{ .name = "desde", .value = .{ .text = "1995-02-29" } }}, "param `desde`: `1995-02-29` is not a date");
    try expectBad(&.{ .{ .name = "desde", .value = .{ .text = "1995-01-01" } }, .{ .name = "n", .value = .{ .text = "1.5" } } }, "param `n`: `1.5` is not an int");
    try expectBad(&.{.{ .name = "desde", .value = .{ .json = .null } }}, "param `desde` is null; leave it out to take its default");
}

test "params.bind: a decimal is refused past its digits before the point, rounded after it" {
    const ep = catalog.Endpoint{ .name = "e", .path = "", .dir = "", .script_json = "\"\"", .params = &.{
        .{ .name = "d", .type_name = "decimal(18,2)", .default = null, .doc = null },
    } };
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expect((try bind(a, &ep, &.{.{ .name = "d", .value = .{ .text = "-1234567890123456.255" } }})) == .ok);
    try std.testing.expect((try bind(a, &ep, &.{.{ .name = "d", .value = .{ .text = "0001234567890123456" } }})) == .ok);
    const out = try bind(a, &ep, &.{.{ .name = "d", .value = .{ .text = "12345678901234567.25" } }});
    try std.testing.expectEqualStrings("param `d`: `12345678901234567.25` has more than 16 digits before the point, past decimal(18,2)", out.bad);
}

test "params.fits: the types vent judges" {
    try std.testing.expect(fits("int", "-42"));
    try std.testing.expect(!fits("int", "+42"));
    try std.testing.expect(!fits("int", "99999999999999999999"));
    try std.testing.expect(fits("float", "1.5e3"));
    try std.testing.expect(!fits("float", "nan"));
    try std.testing.expect(!fits("float", "inf"));
    try std.testing.expect(fits("decimal(18,2)", "-12345678901234567.25"));
    try std.testing.expect(!fits("decimal(18,2)", "1."));
    try std.testing.expect(!fits("decimal(18,2)", "1e3"));
    try std.testing.expect(fits("bool", "TRUE"));
    try std.testing.expect(!fits("bool", "1"));
    try std.testing.expect(fits("date", "2024-02-29"));
    try std.testing.expect(!fits("date", "2023-02-29"));
    try std.testing.expect(!fits("date", "2023-13-01"));
    try std.testing.expect(fits("timestamp", "anything basalt decides"));
}
