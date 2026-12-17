//! Trace ids: 16 random bytes as 32 lowercase hex digits, the W3C trace-id form,
//! so the id a response and a log line carry is the one an OTLP span will. A
//! request may bring its own in a W3C `traceparent` header (Trace Context level
//! 1), and its spans then join the caller's trace. Which traces are kept is
//! OpenTelemetry's TraceIdRatioBased rule: the id's last 8 bytes, as a number,
//! below the ratio of 2^64.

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

/// A span id: 8 random bytes, never all zeros.
pub fn spanId() [8]u8 {
    var raw: [8]u8 = undefined;
    while (true) {
        std.crypto.random.bytes(&raw);
        if (!std.mem.allEqual(u8, &raw, 0)) return raw;
    }
}

/// What a `traceparent` header names: the trace, the caller's span, and whether
/// the caller keeps the trace.
pub const Parent = struct { trace: Id, span: [8]u8, sampled: bool };

/// `traceparent` read as version 00 lays it out: `00-<32 hex>-<16 hex>-<2 hex>`,
/// lowercase. A later version is read the same way when its fields go on after a
/// `-`; version ff, upper-case hex and an all-zero id are refused. Null when the
/// header is not one.
pub fn parent(header: []const u8) ?Parent {
    const h = std.mem.trim(u8, header, " \t");
    if (h.len < 55 or h[2] != '-' or h[35] != '-' or h[52] != '-') return null;
    if (!lowerHex(h[0..2]) or !lowerHex(h[3..35]) or !lowerHex(h[36..52]) or !lowerHex(h[53..55])) return null;
    if (std.mem.eql(u8, h[0..2], "ff")) return null;
    if (std.mem.eql(u8, h[0..2], "00") and h.len != 55) return null;
    if (h.len > 55 and h[55] != '-') return null;
    if (std.mem.allEqual(u8, h[3..35], '0') or std.mem.allEqual(u8, h[36..52], '0')) return null;
    var out = Parent{ .trace = h[3..35].*, .span = undefined, .sampled = false };
    _ = std.fmt.hexToBytes(&out.span, h[36..52]) catch return null;
    var flags: [1]u8 = undefined;
    _ = std.fmt.hexToBytes(&flags, h[53..55]) catch return null;
    out.sampled = flags[0] & 1 != 0;
    return out;
}

fn lowerHex(s: []const u8) bool {
    for (s) |c| if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return false;
    return true;
}

/// Whether the trace `id` is kept at `ratio` (0 keeps none, 1 every one).
pub fn sampled(id: *const Id, ratio: f64) bool {
    if (ratio >= 1) return true;
    if (!(ratio > 0)) return false;
    var raw: [8]u8 = undefined;
    _ = std.fmt.hexToBytes(&raw, id[16..32]) catch return false;
    const x = std.mem.readInt(u64, &raw, .big);
    return @as(f64, @floatFromInt(x)) < ratio * 18446744073709551616.0;
}

test "trace.parent: the W3C examples, and what it refuses" {
    const p = parent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").?;
    try std.testing.expectEqualStrings("4bf92f3577b34da6a3ce929d0e0e4736", &p.trace);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7 }, &p.span);
    try std.testing.expect(p.sampled);
    try std.testing.expect(!parent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00").?.sampled);
    try std.testing.expect(parent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-what-comes-next") != null);
    for ([_][]const u8{
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x",
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
        "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01x",
        "",
    }) |bad| try std.testing.expect(parent(bad) == null);
}

test "trace.sampled: the id's last 8 bytes against the ratio" {
    const low: Id = "ffffffffffffffff0000000000000001".*;
    const high: Id = "0000000000000000ffffffffffffff00".*;
    try std.testing.expect(sampled(&low, 0.001));
    try std.testing.expect(!sampled(&high, 0.999));
    try std.testing.expect(sampled(&high, 1));
    try std.testing.expect(!sampled(&low, 0));
    var kept: usize = 0;
    for (0..4000) |_| {
        const id = new();
        if (sampled(&id, 0.25)) kept += 1;
    }
    try std.testing.expect(kept > 800 and kept < 1200);
}

test "trace.new: 32 lowercase hex digits, distinct per call" {
    const a = new();
    const b = new();
    for (a) |c| try std.testing.expect(std.ascii.isDigit(c) or (c >= 'a' and c <= 'f'));
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
}

fn fuzzParent(_: void, input: []const u8) anyerror!void {
    const p = parent(input) orelse return;
    for (p.trace) |c| try std.testing.expect(std.ascii.isDigit(c) or (c >= 'a' and c <= 'f'));
    try std.testing.expect(!std.mem.allEqual(u8, &p.trace, '0'));
    try std.testing.expect(!std.mem.allEqual(u8, &p.span, 0));
}

test "fuzz: trace.parent takes only a well-formed traceparent" {
    try std.testing.fuzz({}, fuzzParent, .{ .corpus = &.{ "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x", "ff-" } });
}
