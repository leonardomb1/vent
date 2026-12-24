//! What vent reads in and writes to the kernel protocol (basalt's
//! `docs/tools/kernel.md`): the requests as NDJSON lines, and the header frames
//! decoded with unknown fields ignored, as the protocol asks of a frontend.

const std = @import("std");
const json = @import("../base/json.zig");

/// `thrown`: the error is a fired THROW, `msg` the script's own words.
pub const ErrorInfo = struct {
    msg: []const u8 = "",
    transient: bool = false,
    thrown: bool = false,
};

pub const Diagnostic = struct {
    level: []const u8 = "",
    msg: []const u8 = "",
    file: ?[]const u8 = null,
    line: ?u64 = null,
    col: ?u64 = null,
    class: ?[]const u8 = null,
};

pub const Item = struct {
    text: []const u8 = "",
    kind: []const u8 = "",
};

pub const Complete = struct {
    items: []const Item = &.{},
};

pub const Hover = struct {
    kind: ?[]const u8 = null,
    name: ?[]const u8 = null,
    signature: ?[]const u8 = null,
    type: ?[]const u8 = null,
    doc: ?[]const u8 = null,
    default: ?[]const u8 = null,
};

/// The frame types vent tells apart; the rest (`progress`, `load`) it skips.
pub const Kind = enum { result, status, other };

pub const Head = struct {
    type: []const u8 = "",
    id: ?[]const u8 = null,
};

/// One column of a result, its type as DESCRIBE names it.
pub const Column = struct {
    name: []const u8 = "",
    type: []const u8 = "",
};

pub const Result = struct {
    statement: u64 = 0,
    kind: []const u8 = "",
    rows: u64 = 0,
    truncated: bool = false,
    /// The result's columns in order; null from a basalt that does not tell them.
    columns: ?[]const Column = null,
};

/// What a kernel started with `--scan-cache` reports on each run: `hits` and
/// `misses` are this script's reads, `bytes` and `entries` what the cache holds
/// after it.
pub const ScanCache = struct {
    hits: u64 = 0,
    misses: u64 = 0,
    bytes: u64 = 0,
    entries: u64 = 0,
};

/// What a run cost (basalt 0.19 and newer): its CPU time, the bytes it read from
/// files, stores and URLs, the bytes of its results, and its Parquet row groups.
/// `bytes_read` is left out where the platform cannot tell it.
pub const Cost = struct {
    cpu_ms: u64 = 0,
    bytes_read: ?u64 = null,
    bytes_out: u64 = 0,
    row_groups_read: u64 = 0,
    row_groups_skipped: u64 = 0,
};

/// How many of a run's reads a store's copy served and how many the source, from a
/// kernel with `--store`.
pub const StoreReads = struct {
    copy: u64 = 0,
    source: u64 = 0,
};

pub const Status = struct {
    id: ?[]const u8 = null,
    ok: bool = false,
    cancelled: bool = false,
    /// The run limit that cancelled it (`timeout`, `max_scan_bytes`), none for a
    /// frontend's cancel.
    limit: ?[]const u8 = null,
    cost: ?Cost = null,
    truncated: bool = false,
    elapsed_ms: ?u64 = null,
    rows_read: ?u64 = null,
    /// A run's loads that committed and that failed (a FOR EACH ... ON ERROR
    /// CONTINUE goes on past one), and the rows they wrote.
    loads_ok: ?u64 = null,
    loads_failed: ?u64 = null,
    rows_loaded: ?u64 = null,
    /// The rows the run's DELETEs and UPDATEs changed (basalt newer than 0.17.4).
    rows_changed: ?u64 = null,
    @"error": ?ErrorInfo = null,
    diagnostics: ?[]const Diagnostic = null,
    complete: ?Complete = null,
    hover: ?Hover = null,
    scan_cache: ?ScanCache = null,
    store: ?StoreReads = null,
};

const opts: std.json.ParseOptions = .{ .ignore_unknown_fields = true };

pub fn kindOf(arena: std.mem.Allocator, line: []const u8) !Kind {
    const h = try std.json.parseFromSliceLeaky(Head, arena, line, opts);
    if (std.mem.eql(u8, h.type, "result")) return .result;
    if (std.mem.eql(u8, h.type, "status")) return .status;
    return .other;
}

/// Reads a header line, its strings copied into `arena`: `line` points into the
/// kernel's buffer, which the next frame, or the next request, writes over.
pub fn parse(comptime T: type, arena: std.mem.Allocator, line: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, arena, line, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
}

/// A `run` request: `script_json` is the script already as a JSON string, and
/// `params_json` the params object.
pub fn writeRun(w: *std.Io.Writer, id: u64, script_json: []const u8, params_json: []const u8, max_rows: u64, format: []const u8) !void {
    try writeRunLimited(w, id, script_json, params_json, max_rows, format, .{});
}

/// The limits a run request may carry beyond its rows (basalt 0.19 and newer);
/// null leaves the kernel's own.
pub const RunLimits = struct {
    timeout_ms: ?u64 = null,
    max_scan_bytes: ?u64 = null,
    op_memory: ?u64 = null,
};

/// `writeRun`, with the run cut off by `limits`.
pub fn writeRunLimited(w: *std.Io.Writer, id: u64, script_json: []const u8, params_json: []const u8, max_rows: u64, format: []const u8, limits: RunLimits) !void {
    try w.print("{{\"op\":\"run\",\"id\":\"{d}\",\"format\":\"{s}\",\"max_rows\":{d}", .{ id, format, max_rows });
    if (limits.timeout_ms) |t| try w.print(",\"timeout_ms\":{d}", .{t});
    if (limits.max_scan_bytes) |b| try w.print(",\"max_scan_bytes\":{d}", .{b});
    if (limits.op_memory) |m| try w.print(",\"op_memory\":{d}", .{m});
    try w.print(",\"params\":{s},\"script\":{s}}}\n", .{ params_json, script_json });
}

/// A `run` of a whole script with no params, in the kernel's own format and row
/// limit: what a feed sends, its rows (if it answers any) unread.
pub fn writeRunScript(w: *std.Io.Writer, id: u64, script_json: []const u8) !void {
    try w.print("{{\"op\":\"run\",\"id\":\"{d}\",\"script\":{s}}}\n", .{ id, script_json });
}

pub fn writeCancel(w: *std.Io.Writer, id: u64) !void {
    try w.print("{{\"op\":\"cancel\",\"id\":\"{d}\"}}\n", .{id});
}

/// A `check`, `complete` or `hover` request over `script`; `pos` for the last two.
pub fn writeAsk(w: *std.Io.Writer, op: []const u8, id: u64, script: []const u8, pos: ?usize) !void {
    try w.print("{{\"op\":\"{s}\",\"id\":\"{d}\"", .{ op, id });
    if (pos) |p| try w.print(",\"pos\":{d}", .{p});
    try w.writeAll(",\"script\":");
    try json.string(w, script);
    try w.writeAll("}\n");
}

test "protocol: requests are one JSON line each" {
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeRun(&w, 7, "\"SELECT 1;\"", "{\"a\":1}", 100, "csv");
    try writeCancel(&w, 7);
    try writeAsk(&w, "hover", 8, "SELECT \"x\";", 3);
    try writeRunScript(&w, 9, "\"LOAD INTO 't.csv' AS SELECT 1;\"");
    var lines = std.mem.splitScalar(u8, w.buffered(), '\n');
    var n: usize = 0;
    while (lines.next()) |l| {
        if (l.len == 0) continue;
        const v = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, l, .{});
        v.deinit();
        n += 1;
    }
    try std.testing.expectEqual(@as(usize, 4), n);
}

test "protocol: a run's status gives its loads and the rows they wrote" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const line = "{\"type\":\"status\",\"id\":\"9\",\"ok\":true,\"loads_ok\":2,\"loads_failed\":1,\"rows_read\":10,\"rows_loaded\":7,\"lanes\":1,\"changes\":[{\"kind\":\"delete\",\"target\":\"t\",\"line\":1,\"col\":1,\"rows\":3,\"elapsed_ms\":0}],\"rows_changed\":3}";
    const s = try parse(Status, ar.allocator(), line);
    try std.testing.expectEqual(@as(?u64, 2), s.loads_ok);
    try std.testing.expectEqual(@as(?u64, 1), s.loads_failed);
    try std.testing.expectEqual(@as(?u64, 7), s.rows_loaded);
    try std.testing.expectEqual(@as(?u64, 3), s.rows_changed);
}

test "protocol: a status frame decodes with its error, unknown fields ignored" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const line = "{\"type\":\"status\",\"id\":\"r1\",\"ok\":false,\"cancelled\":false,\"truncated\":false,\"elapsed_ms\":0,\"declared\":[{\"kind\":\"param\",\"name\":\"desde\"}],\"results\":[],\"error\":{\"msg\":\"boom\",\"transient\":true}}";
    try std.testing.expectEqual(Kind.status, try kindOf(ar.allocator(), line));
    const s = try parse(Status, ar.allocator(), line);
    try std.testing.expect(!s.ok);
    try std.testing.expectEqualStrings("boom", s.@"error".?.msg);
    try std.testing.expect(s.@"error".?.transient);
}

test "protocol: a hover with a null type and a default" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const s = try parse(Status, ar.allocator(), "{\"type\":\"status\",\"id\":\"h\",\"ok\":true,\"hover\":{\"start\":1,\"kind\":\"param\",\"name\":\"ate\",\"type\":\"date\",\"doc\":null,\"default\":\"'1999-01-01'\"}}");
    try std.testing.expectEqualStrings("ate", s.hover.?.name.?);
    try std.testing.expect(s.hover.?.doc == null);
    try std.testing.expectEqualStrings("'1999-01-01'", s.hover.?.default.?);
}

test "protocol: a status carries its cost and the limit that stopped it, and a run request its limits" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const line = "{\"type\":\"status\",\"id\":\"3\",\"ok\":false,\"cancelled\":true,\"limit\":\"max_scan_bytes\",\"cost\":{\"cpu_ms\":14,\"bytes_read\":2256,\"bytes_out\":7,\"row_groups_read\":1,\"row_groups_skipped\":2}}";
    const s = try parse(Status, ar.allocator(), line);
    try std.testing.expectEqualStrings("max_scan_bytes", s.limit.?);
    try std.testing.expectEqual(@as(u64, 14), s.cost.?.cpu_ms);
    try std.testing.expectEqual(@as(?u64, 2256), s.cost.?.bytes_read);
    try std.testing.expectEqual(@as(u64, 2), s.cost.?.row_groups_skipped);
    const old = try parse(Status, ar.allocator(), "{\"type\":\"status\",\"id\":\"4\",\"ok\":true}");
    try std.testing.expect(old.cost == null and old.limit == null);
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeRunLimited(&w, 5, "\"SELECT 1;\"", "{}", 10, "json", .{ .timeout_ms = 900, .max_scan_bytes = 1 << 30 });
    try std.testing.expectEqualStrings("{\"op\":\"run\",\"id\":\"5\",\"format\":\"json\",\"max_rows\":10,\"timeout_ms\":900,\"max_scan_bytes\":1073741824,\"params\":{},\"script\":\"SELECT 1;\"}\n", w.buffered());
}

test "protocol.parse: what it read stays when the kernel's buffer is written over" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    var line = "{\"type\":\"result\",\"kind\":\"select\",\"rows\":0,\"columns\":[{\"name\":\"d\",\"type\":\"decimal(10,2)\"}]}".*;
    const r = try parse(Result, ar.allocator(), &line);
    var bad = "{\"type\":\"status\",\"ok\":false,\"error\":{\"msg\":\"unknown column\"}}".*;
    const s = try parse(Status, ar.allocator(), &bad);
    @memset(&line, 'x');
    @memset(&bad, 'x');
    try std.testing.expectEqualStrings("d", r.columns.?[0].name);
    try std.testing.expectEqualStrings("decimal(10,2)", r.columns.?[0].type);
    try std.testing.expectEqualStrings("unknown column", s.@"error".?.msg);
}
