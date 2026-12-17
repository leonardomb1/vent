//! A monotonic clock for deadlines, ages and latencies. It never moves with the
//! wall clock, so setting the system time can neither stretch, cut nor wrap a
//! timeout. Wall time stays for what people read: log lines and the Date header.

const std = @import("std");

pub fn ms() i64 {
    const ts = std.posix.clock_gettime(.MONOTONIC) catch @panic("CLOCK_MONOTONIC is unavailable");
    return @as(i64, ts.sec) * std.time.ms_per_s + @divTrunc(@as(i64, ts.nsec), std.time.ns_per_ms);
}

/// Nanoseconds on the same clock.
pub fn ns() i64 {
    const ts = std.posix.clock_gettime(.MONOTONIC) catch @panic("CLOCK_MONOTONIC is unavailable");
    return @as(i64, ts.sec) * std.time.ns_per_s + @as(i64, ts.nsec);
}

/// Microseconds on the same clock, for latencies.
pub fn us() i64 {
    const ts = std.posix.clock_gettime(.MONOTONIC) catch @panic("CLOCK_MONOTONIC is unavailable");
    return @as(i64, ts.sec) * std.time.us_per_s + @divTrunc(@as(i64, ts.nsec), std.time.ns_per_us);
}

test "clock.ms: never goes back" {
    var last = ms();
    for (0..1000) |_| {
        const now = ms();
        try std.testing.expect(now >= last);
        last = now;
    }
}
