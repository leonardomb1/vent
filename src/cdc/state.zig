//! What a feed does after a run, as basalt-cdc decides it: a run that loaded rows
//! waits `every`; one that loaded none backs off from `every`, doubling, to at
//! most `idle`; one that failed backs off from a base (`every`, at least 1s, for
//! an error basalt calls transient, else 30s), doubling, to at most 5 minutes; one
//! that ran past its timeout halts the feed until its SQL changes or vent starts
//! again; one stopped by vent's own stop changes nothing. A feed that never
//! loaded is on its first load, which runs in the heavy slots.

const std = @import("std");
const settings = @import("settings.zig");

pub const Outcome = union(enum) {
    loaded: u64,
    quiet,
    failed: struct { transient: bool, msg: []const u8 },
    timeout,
    stopped,
};

pub const Kind = std.meta.Tag(Outcome);

pub const State = struct {
    first: bool = true,
    halted: bool = false,
    failures: u32 = 0,
    quiet: u32 = 0,
};

const max_retry_ms = 5 * std.time.ms_per_min;

/// `base` doubled `times` times (at most 20), capped at `max`.
fn backoff(base: u64, times: u32, max: u64) u64 {
    const shift: u6 = @intCast(@min(times, 20));
    return @min(std.math.mul(u64, base, @as(u64, 1) << shift) catch max, max);
}

/// The state after `outcome` and how long to wait before the next run.
pub fn next(st: State, outcome: Outcome, s: settings.Settings) struct { state: State, wait_ms: u64 } {
    return switch (outcome) {
        .loaded => .{ .state = .{ .first = false }, .wait_ms = s.every_ms },
        .quiet => blk: {
            const quiet = st.quiet + 1;
            break :blk .{ .state = .{ .first = false, .quiet = quiet }, .wait_ms = backoff(s.every_ms, quiet, s.idle_ms) };
        },
        .failed => |f| blk: {
            const base: u64 = if (f.transient) @max(s.every_ms, std.time.ms_per_s) else 30 * std.time.ms_per_s;
            var after = st;
            after.failures += 1;
            break :blk .{ .state = after, .wait_ms = backoff(base, st.failures, max_retry_ms) };
        },
        .timeout => blk: {
            var after = st;
            after.halted = true;
            break :blk .{ .state = after, .wait_ms = 0 };
        },
        .stopped => .{ .state = st, .wait_ms = 0 },
    };
}

const s5 = settings.Settings{ .every_ms = 5_000, .idle_ms = 30_000 };

test "state.next: a load waits every and leaves the first load" {
    const r = next(.{}, .{ .loaded = 10 }, s5);
    try std.testing.expectEqual(@as(u64, 5_000), r.wait_ms);
    try std.testing.expect(!r.state.first);
    const after_fail = next(.{ .first = false, .failures = 3 }, .{ .loaded = 1 }, s5);
    try std.testing.expectEqual(@as(u32, 0), after_fail.state.failures);
}

test "state.next: quiet runs back off from every to idle" {
    var st = State{ .first = false };
    const want = [_]u64{ 10_000, 20_000, 30_000, 30_000 };
    for (want) |w| {
        const r = next(st, .quiet, s5);
        try std.testing.expectEqual(w, r.wait_ms);
        st = r.state;
    }
    const after = next(st, .{ .loaded = 1 }, s5);
    try std.testing.expectEqual(@as(u32, 0), after.state.quiet);
}

test "state.next: failures back off from their base to 5 minutes, and keep the first load" {
    var st = State{};
    const transient = [_]u64{ 5_000, 10_000, 20_000 };
    for (transient) |w| {
        const r = next(st, .{ .failed = .{ .transient = true, .msg = "" } }, s5);
        try std.testing.expectEqual(w, r.wait_ms);
        try std.testing.expect(r.state.first);
        st = r.state;
    }
    st = .{};
    const hard = [_]u64{ 30_000, 60_000, 120_000, 240_000, 300_000, 300_000 };
    for (hard) |w| {
        const r = next(st, .{ .failed = .{ .transient = false, .msg = "" } }, s5);
        try std.testing.expectEqual(w, r.wait_ms);
        st = r.state;
    }
    const fast = settings.Settings{ .every_ms = 100, .idle_ms = 100 };
    try std.testing.expectEqual(@as(u64, 1_000), next(.{}, .{ .failed = .{ .transient = true, .msg = "" } }, fast).wait_ms);
    try std.testing.expectEqual(@as(u64, 300_000), next(.{ .failures = 40 }, .{ .failed = .{ .transient = false, .msg = "" } }, s5).wait_ms);
}

test "state.next: a timeout halts, a stop changes nothing" {
    const t = next(.{ .first = false, .failures = 2 }, .timeout, s5);
    try std.testing.expect(t.state.halted);
    try std.testing.expectEqual(@as(u32, 2), t.state.failures);
    const st = State{ .first = false, .quiet = 4 };
    try std.testing.expectEqual(st, next(st, .stopped, s5).state);
}
