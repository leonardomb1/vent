//! Sizes and durations as flags and settings spell them. Sizes read as basalt's
//! do (`512MB`, `2GiB`: K, M, G and T are powers of 1024 with or without `i`), so
//! one value means the same in both programs; durations take a unit, since a bare
//! number of seconds or milliseconds is easy to misread.

const std = @import("std");

/// Bytes in `txt`: digits and an optional unit (B, K, KB, KiB, M, ... TiB), case
/// ignored. Null when it is not a size or does not fit 64 bits.
pub fn size(txt: []const u8) ?u64 {
    const t = std.mem.trim(u8, txt, " \t");
    var n: usize = 0;
    while (n < t.len and std.ascii.isDigit(t[n])) n += 1;
    if (n == 0) return null;
    const v = std.fmt.parseInt(u64, t[0..n], 10) catch return null;
    const unit = std.mem.trim(u8, t[n..], " \t");
    const units = [_]struct { []const u8, u6 }{
        .{ "", 0 },     .{ "b", 0 },
        .{ "k", 10 },   .{ "kb", 10 },
        .{ "kib", 10 }, .{ "m", 20 },
        .{ "mb", 20 },  .{ "mib", 20 },
        .{ "g", 30 },   .{ "gb", 30 },
        .{ "gib", 30 }, .{ "t", 40 },
        .{ "tb", 40 },  .{ "tib", 40 },
    };
    for (units) |u| {
        if (std.ascii.eqlIgnoreCase(unit, u[0])) return std.math.shlExact(u64, v, u[1]) catch null;
    }
    return null;
}

/// Milliseconds in `txt`: digits and a unit (ms, s, m, h), or a bare `0`. Null
/// otherwise.
pub fn duration(txt: []const u8) ?u64 {
    const t = std.mem.trim(u8, txt, " \t");
    var n: usize = 0;
    while (n < t.len and std.ascii.isDigit(t[n])) n += 1;
    if (n == 0) return null;
    const v = std.fmt.parseInt(u64, t[0..n], 10) catch return null;
    const unit = t[n..];
    if (unit.len == 0) return if (v == 0) 0 else null;
    const units = [_]struct { []const u8, u64 }{ .{ "ms", 1 }, .{ "s", 1000 }, .{ "m", 60_000 }, .{ "h", 3_600_000 } };
    for (units) |u| {
        if (std.mem.eql(u8, unit, u[0])) return std.math.mul(u64, v, u[1]) catch null;
    }
    return null;
}

test "units.size: suffixes, case and refusals" {
    try std.testing.expectEqual(@as(?u64, 1024), size("1024"));
    try std.testing.expectEqual(@as(?u64, 512 << 20), size("512MB"));
    try std.testing.expectEqual(@as(?u64, 2 << 30), size("2GiB"));
    try std.testing.expectEqual(@as(?u64, 64 << 10), size("64 kib"));
    try std.testing.expectEqual(@as(?u64, null), size("lots"));
    try std.testing.expectEqual(@as(?u64, null), size("12PB"));
    try std.testing.expectEqual(@as(?u64, null), size("99999999999999999999T"));
}

test "units.duration: units, zero, and refusals" {
    try std.testing.expectEqual(@as(?u64, 250), duration("250ms"));
    try std.testing.expectEqual(@as(?u64, 30_000), duration("30s"));
    try std.testing.expectEqual(@as(?u64, 300_000), duration("5m"));
    try std.testing.expectEqual(@as(?u64, 7_200_000), duration("2h"));
    try std.testing.expectEqual(@as(?u64, 0), duration("0"));
    try std.testing.expectEqual(@as(?u64, null), duration("30"));
    try std.testing.expectEqual(@as(?u64, null), duration("1d"));
    try std.testing.expectEqual(@as(?u64, null), duration("s"));
}
