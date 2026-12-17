//! Trace ids: 16 random bytes as 32 lowercase hex digits, the W3C trace-id form,
//! so the id a response and a log line carry is the one an OTLP span will.

const std = @import("std");

pub const Id = [32]u8;

/// A fresh trace id from the OS CSPRNG; never all zeros, which W3C reserves.
pub fn new() Id {
    var raw: [16]u8 = undefined;
    while (true) {
        std.crypto.random.bytes(&raw);
        if (!std.mem.allEqual(u8, &raw, 0)) break;
    }
    return std.fmt.bytesToHex(raw, .lower);
}

test "trace.new: 32 lowercase hex digits, distinct per call" {
    const a = new();
    const b = new();
    for (a) |c| try std.testing.expect(std.ascii.isDigit(c) or (c >= 'a' and c <= 'f'));
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
}
