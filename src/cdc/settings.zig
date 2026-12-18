//! A feed's schedule, read from its first line as basalt-cdc reads it:
//!
//!   -- @cdc every=1s idle=5s timeout=280s paused=false
//!
//! `every` is the wait after a run that loaded rows (5s), `idle` the longest wait
//! while nothing changes (30s, and never shorter than `every` unless it is given),
//! `timeout` how long a run may take before it is stopped and the feed halts
//! (280s), `paused` whether it runs at all (false). A duration is a whole number
//! of ms, s, m or h, from 1ms to 24h. A file whose first line is no `-- @` line
//! runs on the defaults. A first line `-- @` that is not `-- @cdc`, an unknown or
//! repeated setting, a value that does not read, and an `-- @cdc` line anywhere
//! but first are refused, so a typo never runs a feed on defaults.

const std = @import("std");
const header = @import("../base/header.zig");

pub const Settings = struct {
    every_ms: u64 = 5_000,
    idle_ms: u64 = 30_000,
    timeout_ms: u64 = 280_000,
    paused: bool = false,
};

pub const Parsed = union(enum) { ok: Settings, bad: []const u8 };

const day_ms = 24 * std.time.ms_per_hour;

/// The settings of `sql`, or why its header is refused, in `a`.
pub fn parse(a: std.mem.Allocator, sql: []const u8) !Parsed {
    const words = switch (try header.read(a, sql, "cdc")) {
        .none => return .{ .ok = .{} },
        .bad => |m| return .{ .bad = m },
        .ok => |ws| ws,
    };
    var s = Settings{};
    var idle_given = false;
    for (words) |w| {
        const key = w.key;
        const value = w.value orelse "";
        if (std.mem.eql(u8, key, "every") or std.mem.eql(u8, key, "idle") or std.mem.eql(u8, key, "timeout")) {
            const ms = duration(value) orelse return .{ .bad = try std.fmt.allocPrint(a, "\"{s}\" is not a duration from 1ms to 24h, such as 5s or 2m", .{value}) };
            if (key[0] == 'e') s.every_ms = ms else if (key[0] == 'i') {
                s.idle_ms = ms;
                idle_given = true;
            } else s.timeout_ms = ms;
        } else if (std.mem.eql(u8, key, "paused")) {
            s.paused = if (std.mem.eql(u8, value, "true")) true else if (std.mem.eql(u8, value, "false")) false else return .{ .bad = try std.fmt.allocPrint(a, "\"{s}\" is not true or false", .{value}) };
        } else return .{ .bad = try std.fmt.allocPrint(a, "unknown setting \"{s}\"", .{key}) };
    }
    if (!idle_given) s.idle_ms = @max(s.idle_ms, s.every_ms);
    if (s.idle_ms < s.every_ms) return .{ .bad = "idle is shorter than every" };
    return .{ .ok = s };
}

/// A whole number of ms, s, m or h, from 1ms to 24h, in milliseconds.
fn duration(text: []const u8) ?u64 {
    const digits = for (text, 0..) |c, i| {
        if (!std.ascii.isDigit(c)) break i;
    } else text.len;
    if (digits == 0) return null;
    const unit: u64 = if (std.mem.eql(u8, text[digits..], "ms")) 1 else if (std.mem.eql(u8, text[digits..], "s")) std.time.ms_per_s else if (std.mem.eql(u8, text[digits..], "m")) std.time.ms_per_min else if (std.mem.eql(u8, text[digits..], "h")) std.time.ms_per_hour else return null;
    const n = std.fmt.parseInt(u64, text[0..digits], 10) catch return null;
    const ms = std.math.mul(u64, n, unit) catch return null;
    if (ms == 0 or ms > day_ms) return null;
    return ms;
}

fn expectOk(sql: []const u8) !Settings {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    return switch (try parse(ar.allocator(), sql)) {
        .ok => |s| s,
        .bad => |m| {
            std.debug.print("refused: {s}\n", .{m});
            return error.TestUnexpectedRefusal;
        },
    };
}

fn expectBad(sql: []const u8, want: []const u8) !void {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    switch (try parse(ar.allocator(), sql)) {
        .ok => return error.TestExpectedRefusal,
        .bad => |m| try std.testing.expectEqualStrings(want, m),
    }
}

test "settings.parse: no header runs on the defaults" {
    const s = try expectOk("SELECT 1;\n");
    try std.testing.expectEqual(Settings{}, s);
    try std.testing.expectEqual(Settings{}, try expectOk("-- a plain comment\nSELECT 1;"));
}

test "settings.parse: every setting, a BOM and CRLF" {
    const s = try expectOk("\xEF\xBB\xBF-- @cdc every=1s idle=5s timeout=2m paused=true\r\nSELECT 1;");
    try std.testing.expectEqual(@as(u64, 1_000), s.every_ms);
    try std.testing.expectEqual(@as(u64, 5_000), s.idle_ms);
    try std.testing.expectEqual(@as(u64, 120_000), s.timeout_ms);
    try std.testing.expect(s.paused);
    try std.testing.expectEqual(@as(u64, 250), (try expectOk("--@cdc every=250ms")).every_ms);
}

test "settings.parse: idle follows every unless it is given" {
    const s = try expectOk("-- @cdc every=1m");
    try std.testing.expectEqual(@as(u64, 60_000), s.idle_ms);
    try std.testing.expectEqual(@as(u64, 30_000), (try expectOk("-- @cdc every=10s")).idle_ms);
    try expectBad("-- @cdc every=1m idle=10s", "idle is shorter than every");
}

test "settings.parse: refusals say what is wrong" {
    try expectBad("-- @cron every=1s", "unknown header \"@cron\", expected \"@cdc\"");
    try expectBad("-- @cdc every=1s every=2s", "\"every\" is set twice");
    try expectBad("-- @cdc every=1", "\"1\" is not a duration from 1ms to 24h, such as 5s or 2m");
    try expectBad("-- @cdc timeout=25h", "\"25h\" is not a duration from 1ms to 24h, such as 5s or 2m");
    try expectBad("-- @cdc idle=0s", "\"0s\" is not a duration from 1ms to 24h, such as 5s or 2m");
    try expectBad("-- @cdc every=99999999999999999999h", "\"99999999999999999999h\" is not a duration from 1ms to 24h, such as 5s or 2m");
    try expectBad("-- @cdc paused=yes", "\"yes\" is not true or false");
    try expectBad("-- @cdc paused", "\"\" is not true or false");
    try expectBad("-- @cdc color=red", "unknown setting \"color\"");
    try expectBad("SELECT 1;\n-- @cdc every=1s", "`-- @cdc` must be the first line, and appear once");
    try expectBad("-- @cdc every=1s\n  --  @cdc idle=5s", "`-- @cdc` must be the first line, and appear once");
    _ = try expectOk("SELECT 1;\n-- @cdcx is not the header");
}
