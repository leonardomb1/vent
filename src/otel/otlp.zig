//! OTLP's trace messages, as opentelemetry-proto v1 numbers their fields
//! (collector/trace/v1 ExportTraceServiceRequest, trace/v1, common/v1,
//! resource/v1). A request's spans are written as the `spans` entries of a
//! ScopeSpans, each whole on its own, while the strings they name are still
//! there; `head` writes what a request holds before any run of them, so a batch
//! is sent as it was queued, never decoded or copied into a larger message.

const std = @import("std");
const proto = @import("proto.zig");

pub const Kind = enum(u8) { internal = 1, server = 2 };

pub const Value = union(enum) { str: []const u8, int: i64, boolean: bool };

pub const Attr = struct { []const u8, Value };

/// Span.flags: the W3C sampled flag, and that the parent's remoteness is known.
const flag_sampled = 0x01;
const flag_has_is_remote = 0x100;
const flag_is_remote = 0x200;

pub const Ids = struct {
    trace: [16]u8,
    span: [8]u8,
    parent: ?[8]u8 = null,
    /// Whether the parent came from the caller's `traceparent`.
    remote_parent: bool = false,
};

/// One span being written as a ScopeSpans.spans entry; `end` closes it.
pub const Span = struct {
    w: *proto.Writer,
    at: usize,

    pub fn begin(w: *proto.Writer, ids: Ids, name: []const u8, kind: Kind, start_ns: u64, end_ns: u64) !Span {
        const at = try w.begin(2);
        try w.bytes(1, &ids.trace);
        try w.bytes(2, &ids.span);
        if (ids.parent) |p| try w.bytes(4, &p);
        try w.string(5, name);
        try w.uint(6, @intFromEnum(kind));
        try w.fixed64(7, start_ns);
        try w.fixed64(8, end_ns);
        try w.fixed32(16, flag_sampled | flag_has_is_remote | @as(u32, if (ids.remote_parent) flag_is_remote else 0));
        return .{ .w = w, .at = at };
    }

    pub fn attr(self: Span, key: []const u8, v: Value) !void {
        try keyValue(self.w, 9, key, v);
    }

    /// Status ERROR, with `msg`.
    pub fn fail(self: Span, msg: []const u8) !void {
        const s = try self.w.begin(15);
        try self.w.string(2, msg);
        try self.w.uint(3, 2);
        self.w.end(s);
    }

    pub fn end(self: Span) void {
        self.w.end(self.at);
    }
};

/// A KeyValue as `field`.
pub fn keyValue(w: *proto.Writer, field: u32, key: []const u8, v: Value) !void {
    const kv = try w.begin(field);
    try w.string(1, key);
    const any = try w.begin(2);
    switch (v) {
        .str => |s| try w.stringPresent(1, s),
        .boolean => |b| try w.uintPresent(2, @intFromBool(b)),
        .int => |i| try w.uintPresent(3, @bitCast(i)),
    }
    w.end(any);
    w.end(kv);
}

/// A Resource's body: its attributes.
pub fn resource(w: *proto.Writer, attrs: []const Attr) !void {
    for (attrs) |a| try keyValue(w, 1, a[0], a[1]);
}

/// An InstrumentationScope's body: its name and version.
pub fn scope(w: *proto.Writer, name: []const u8, version: []const u8) !void {
    try w.string(1, name);
    try w.string(2, version);
}

/// Everything an ExportTraceServiceRequest of one ResourceSpans, of one
/// ScopeSpans, holds before its spans, when `spans_len` bytes of `spans` entries
/// follow it as they are. `resource_body` and `scope_body` are what `resource`
/// and `scope` wrote.
pub fn head(w: *proto.Writer, resource_body: []const u8, scope_body: []const u8, spans_len: usize) !void {
    var tmp: [16]u8 = undefined;
    const res_part = proto.lenHeader(&tmp, 1, resource_body.len) + resource_body.len;
    const scope_part = proto.lenHeader(&tmp, 1, scope_body.len) + scope_body.len;
    const ss_len = scope_part + spans_len;
    const rs_len = res_part + proto.lenHeader(&tmp, 2, ss_len) + ss_len;
    try w.header(1, rs_len);
    try w.bytesPresent(1, resource_body);
    try w.header(2, ss_len);
    try w.bytesPresent(1, scope_body);
}

/// One field as a reader of the wire format sees it, for the tests.
const Field = struct { num: u32, wire: u3, int: u64 = 0, bytes: []const u8 = "" };

fn readVarint(b: []const u8, i: *usize) !u64 {
    var v: u64 = 0;
    var shift: u7 = 0;
    while (true) {
        if (i.* >= b.len or shift > 63) return error.TestTruncated;
        const c = b[i.*];
        i.* += 1;
        v |= @as(u64, c & 0x7f) << @intCast(shift);
        if (c & 0x80 == 0) return v;
        shift += 7;
    }
}

fn readFields(a: std.mem.Allocator, b: []const u8) ![]Field {
    var out: std.ArrayList(Field) = .empty;
    var i: usize = 0;
    while (i < b.len) {
        const t = try readVarint(b, &i);
        var f = Field{ .num = @intCast(t >> 3), .wire = @intCast(t & 7) };
        switch (f.wire) {
            0 => f.int = try readVarint(b, &i),
            1 => {
                if (b.len - i < 8) return error.TestTruncated;
                f.int = std.mem.readInt(u64, b[i..][0..8], .little);
                i += 8;
            },
            5 => {
                if (b.len - i < 4) return error.TestTruncated;
                f.int = std.mem.readInt(u32, b[i..][0..4], .little);
                i += 4;
            },
            2 => {
                const n = try readVarint(b, &i);
                if (n > b.len - i) return error.TestTruncated;
                f.bytes = b[i..][0..n];
                i += n;
            },
            else => return error.TestBadWire,
        }
        try out.append(a, f);
    }
    return out.items;
}

fn only(fs: []const Field, num: u32) !Field {
    var found: ?Field = null;
    for (fs) |f| if (f.num == num) {
        if (found != null) return error.TestRepeated;
        found = f;
    };
    return found orelse error.TestMissing;
}

test "otlp: a request's head and its spans read back as ExportTraceServiceRequest" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var rw = proto.Writer{ .gpa = a };
    try resource(&rw, &.{ .{ "service.name", .{ .str = "vent" } }, .{ "process.pid", .{ .int = 42 } } });
    var sw = proto.Writer{ .gpa = a };
    try scope(&sw, "vent", "0.0.0");
    var spans = proto.Writer{ .gpa = a };
    const ids = Ids{ .trace = [_]u8{0xab} ** 16, .span = [_]u8{1} ** 8, .parent = [_]u8{2} ** 8, .remote_parent = true };
    const root = try Span.begin(&spans, ids, "GET /v1/q/hello", .server, 1_000, 2_000);
    try root.attr("http.response.status_code", .{ .int = 500 });
    try root.attr("vent.cached", .{ .boolean = false });
    try root.attr("vent.caller", .{ .str = "" });
    try root.fail("500");
    root.end();
    const child = try Span.begin(&spans, .{ .trace = ids.trace, .span = [_]u8{3} ** 8, .parent = ids.span }, "kernel.run", .internal, 1_100, 1_900);
    child.end();

    var hw = proto.Writer{ .gpa = a };
    try head(&hw, rw.buf.items, sw.buf.items, spans.buf.items.len);
    const body = try std.mem.concat(a, u8, &.{ hw.buf.items, spans.buf.items });

    const req = try readFields(a, body);
    const rs = try readFields(a, (try only(req, 1)).bytes);
    const res = try readFields(a, (try only(rs, 1)).bytes);
    try std.testing.expectEqual(@as(usize, 2), res.len);
    const kv0 = try readFields(a, res[0].bytes);
    try std.testing.expectEqualStrings("service.name", (try only(kv0, 1)).bytes);
    try std.testing.expectEqualStrings("vent", (try only(try readFields(a, (try only(kv0, 2)).bytes), 1)).bytes);
    const ss = try readFields(a, (try only(rs, 2)).bytes);
    const sc = try readFields(a, (try only(ss, 1)).bytes);
    try std.testing.expectEqualStrings("vent", (try only(sc, 1)).bytes);
    try std.testing.expectEqualStrings("0.0.0", (try only(sc, 2)).bytes);
    var n_spans: usize = 0;
    for (ss) |f| if (f.num == 2) {
        n_spans += 1;
    };
    try std.testing.expectEqual(@as(usize, 2), n_spans);
    const s0 = try readFields(a, ss[1].bytes);
    try std.testing.expectEqualSlices(u8, &ids.trace, (try only(s0, 1)).bytes);
    try std.testing.expectEqualSlices(u8, &ids.span, (try only(s0, 2)).bytes);
    try std.testing.expectEqualSlices(u8, &ids.parent.?, (try only(s0, 4)).bytes);
    try std.testing.expectEqualStrings("GET /v1/q/hello", (try only(s0, 5)).bytes);
    try std.testing.expectEqual(@as(u64, 2), (try only(s0, 6)).int);
    try std.testing.expectEqual(@as(u64, 1_000), (try only(s0, 7)).int);
    try std.testing.expectEqual(@as(u64, 2_000), (try only(s0, 8)).int);
    try std.testing.expectEqual(@as(u64, 0x301), (try only(s0, 16)).int);
    const st = try readFields(a, (try only(s0, 15)).bytes);
    try std.testing.expectEqual(@as(u64, 2), (try only(st, 3)).int);
    var attrs: usize = 0;
    for (s0) |f| if (f.num == 9) {
        attrs += 1;
        const kv = try readFields(a, f.bytes);
        const any = try readFields(a, (try only(kv, 2)).bytes);
        try std.testing.expectEqual(@as(usize, 1), any.len);
        const key = (try only(kv, 1)).bytes;
        if (std.mem.eql(u8, key, "http.response.status_code")) try std.testing.expectEqual(@as(u64, 500), (try only(any, 3)).int);
        if (std.mem.eql(u8, key, "vent.cached")) try std.testing.expectEqual(@as(u64, 0), (try only(any, 2)).int);
        if (std.mem.eql(u8, key, "vent.caller")) try std.testing.expectEqualStrings("", (try only(any, 1)).bytes);
    };
    try std.testing.expectEqual(@as(usize, 3), attrs);
    const s1 = try readFields(a, ss[2].bytes);
    try std.testing.expectEqual(@as(u64, 0x101), (try only(s1, 16)).int);
    try std.testing.expectEqual(@as(u64, 1), (try only(s1, 6)).int);
}
