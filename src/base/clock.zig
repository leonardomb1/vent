//! A monotonic millisecond clock for deadlines and ages. It never moves with the
//! wall clock, so setting the system time can neither stretch, cut nor wrap a
//! timeout. Wall time stays for what people read: log lines and the Date header.

const std = @import("std");

pub fn ms() i64 {
    const ts = std.posix.clock_gettime(.MONOTONIC) catch @panic("CLOCK_MONOTONIC is unavailable");
    return @as(i64, ts.sec) * std.time.ms_per_s + @divTrunc(@as(i64, ts.nsec), std.time.ns_per_ms);
}

test "clock.ms: never goes back" {
    var last = ms();
    for (0..1000) |_| {
        const now = ms();
        try std.testing.expect(now >= last);
        last = now;
    }
}
