//! vent as a Model Context Protocol server: each endpoint is a tool an MCP client
//! (an AI assistant) may call, its input schema the endpoint's params and its
//! description the file's opening comment. Messages are JSON-RPC 2.0, one
//! request per message; vent keeps no session, so `tools/list` and `tools/call`
//! answer with or without an `initialize` before them, which every protocol
//! version from 2025-03-26 to 2026-07-28 accepts. Two transports carry them:
//! `POST /mcp` on `vent http` (Streamable HTTP, each reply a JSON body, behind
//! the same keys as the API) and `vent mcp`'s stdin and stdout (one message a
//! line). This file reads and writes the messages; the handler runs the tools.
//!
//! A tool's name is its endpoint's with `/` as `.` and a path param `[id]` as
//! `by_id` (`orders/[id]` is `orders.by_id`), as tool names take letters,
//! digits, `_`, `-` and `.`. An endpoint whose body is rows is no tool: a client
//! has no file to send. A tool answers vent's JSON answer, as text and as
//! structured content; a failed call answers `isError` with vent's error, which
//! says what to change.

const std = @import("std");
const json = @import("../base/json.zig");
const catalog = @import("catalog.zig");

/// The protocol versions vent speaks, newest first.
pub const versions = [_][]const u8{ "2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26" };

/// The version vent answers `initialize` with: the client's when vent speaks
/// it, else vent's newest, for the client to accept or close.
pub fn negotiate(asked: ?[]const u8) []const u8 {
    const v = asked orelse return versions[0];
    for (versions) |s| if (std.mem.eql(u8, s, v)) return s;
    return versions[0];
}

pub fn supported(v: []const u8) bool {
    for (versions) |s| if (std.mem.eql(u8, s, v)) return true;
    return false;
}

/// JSON-RPC error codes.
pub const parse_error = -32700;
pub const invalid_request = -32600;
pub const method_not_found = -32601;
pub const invalid_params = -32602;

pub const Request = struct {
    /// The request's id as its JSON text; null for a notification.
    id: ?[]const u8,
    method: []const u8,
    params: ?std.json.Value,
};

pub const Parsed = union(enum) {
    ok: Request,
    bad: struct { id: ?[]const u8, code: i32, msg: []const u8 },
};

/// One JSON-RPC message, in `a`. A batch (an array) is refused: no protocol
/// version vent speaks sends one.
pub fn parse(a: std.mem.Allocator, text: []const u8) !Parsed {
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, text, .{ .parse_numbers = false }) catch
        return .{ .bad = .{ .id = null, .code = parse_error, .msg = "the message is not JSON" } };
    if (v != .object) return .{ .bad = .{ .id = null, .code = invalid_request, .msg = "a message is one JSON-RPC object; batches are not taken" } };
    const o = v.object;
    const id: ?[]const u8 = if (o.get("id")) |i| switch (i) {
        .string => |s| blk: {
            var aw = std.Io.Writer.Allocating.init(a);
            try json.string(&aw.writer, s);
            break :blk aw.written();
        },
        .integer => |n| try std.fmt.allocPrint(a, "{d}", .{n}),
        .number_string => |n| try a.dupe(u8, n),
        .null => null,
        else => return .{ .bad = .{ .id = null, .code = invalid_request, .msg = "`id` is a string or a number" } },
    } else null;
    const ver = o.get("jsonrpc") orelse return .{ .bad = .{ .id = id, .code = invalid_request, .msg = "`jsonrpc` must be \"2.0\"" } };
    if (ver != .string or !std.mem.eql(u8, ver.string, "2.0")) return .{ .bad = .{ .id = id, .code = invalid_request, .msg = "`jsonrpc` must be \"2.0\"" } };
    const m = o.get("method") orelse return .{ .bad = .{ .id = id, .code = invalid_request, .msg = "a request names its `method`" } };
    if (m != .string) return .{ .bad = .{ .id = id, .code = invalid_request, .msg = "`method` is a string" } };
    return .{ .ok = .{ .id = id, .method = m.string, .params = o.get("params") } };
}

pub fn writeError(w: *std.Io.Writer, id: ?[]const u8, code: i32, msg: []const u8) !void {
    try w.print("{{\"jsonrpc\":\"2.0\",\"id\":{s},\"error\":{{\"code\":{d},\"message\":", .{ id orelse "null", code });
    try json.string(w, msg);
    try w.writeAll("}}");
}

/// The opening of a result; the caller writes the result object and `}`.
pub fn writeResultHead(w: *std.Io.Writer, id: ?[]const u8) !void {
    try w.print("{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":", .{id orelse "null"});
}

/// What `initialize` answers: the version, that vent has tools and no list
/// changes to announce, who it is and how to use it.
pub fn writeInitialize(w: *std.Io.Writer, id: ?[]const u8, version: []const u8, server_version: []const u8) !void {
    try writeResultHead(w, id);
    try w.writeAll("{\"protocolVersion\":");
    try json.string(w, version);
    try w.writeAll(",\"capabilities\":{\"tools\":{\"listChanged\":false}},\"serverInfo\":{\"name\":\"vent\",\"title\":\"vent\",\"version\":");
    try json.string(w, server_version);
    try w.writeAll("},\"instructions\":");
    try json.string(w, "Each tool runs one of this server's SQL endpoints over its data and answers its rows as JSON: {\"rows\":[...],\"stats\":{...}}. A tool's arguments are its endpoint's params; decimals come back as text, so no digit is lost. An error says what to change.");
    try w.writeAll("}}");
}

/// The tool name of endpoint `name`.
pub fn toolName(a: std.mem.Allocator, name: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.splitScalar(u8, name, '/');
    var first = true;
    while (it.next()) |seg| {
        if (!first) try out.append(a, '.');
        first = false;
        if (catalog.paramOf(seg)) |p| {
            try out.appendSlice(a, "by_");
            try out.appendSlice(a, p);
        } else try out.appendSlice(a, seg);
    }
    return out.items;
}

/// Whether endpoint `ep` is offered as a tool.
pub fn offered(ep: *const catalog.Endpoint) bool {
    return ep.route.body != .data;
}

/// The JSON Schema type of a basalt param type, with its format when JSON has
/// one; a decimal is a number in, its exact text out.
fn schemaType(type_name: []const u8) struct { type: []const u8, format: ?[]const u8 = null } {
    if (std.mem.eql(u8, type_name, "int") or std.mem.eql(u8, type_name, "bigint")) return .{ .type = "integer" };
    if (std.mem.eql(u8, type_name, "float") or std.mem.eql(u8, type_name, "double") or std.mem.startsWith(u8, type_name, "decimal")) return .{ .type = "number" };
    if (std.mem.eql(u8, type_name, "bool")) return .{ .type = "boolean" };
    if (std.mem.eql(u8, type_name, "date")) return .{ .type = "string", .format = "date" };
    if (std.mem.startsWith(u8, type_name, "timestamp")) return .{ .type = "string", .format = "date-time" };
    return .{ .type = "string" };
}

/// One tool of `tools/list`: its name, title, description, input schema and the
/// hints a client shows: a read does not change data and may be repeated, a
/// DELETE destroys.
pub fn writeTool(w: *std.Io.Writer, a: std.mem.Allocator, ep: *const catalog.Endpoint) !void {
    try w.writeAll("{\"name\":");
    try json.string(w, try toolName(a, ep.name));
    try w.writeAll(",\"title\":");
    try json.string(w, ep.name);
    try w.writeAll(",\"description\":");
    const method = if (ep.route.method) |m| @tagName(m) else "GET";
    const what = ep.doc orelse try std.fmt.allocPrint(a, "Runs the endpoint {s}.", .{ep.name});
    try json.string(w, try std.fmt.allocPrint(a, "{s} ({s} /v1/q/{s})", .{ what, method, ep.name }));
    try w.writeAll(",\"inputSchema\":{\"type\":\"object\",\"properties\":{");
    for (ep.params, 0..) |p, i| {
        if (i > 0) try w.writeByte(',');
        try json.string(w, p.name);
        const t = schemaType(p.type_name);
        try w.writeAll(":{\"type\":");
        try json.string(w, t.type);
        if (t.format) |f| {
            try w.writeAll(",\"format\":");
            try json.string(w, f);
        }
        try w.writeAll(",\"description\":");
        const doc = try std.fmt.allocPrint(a, "{s}{s}({s}{s}{s})", .{
            p.doc orelse "",
            if (p.doc != null) " " else "",
            p.type_name,
            if (p.default != null) ", default " else "",
            p.default orelse "",
        });
        try json.string(w, doc);
        try w.writeByte('}');
    }
    try w.writeAll("},\"required\":[");
    var n: usize = 0;
    for (ep.params) |p| if (p.required()) {
        if (n > 0) try w.writeByte(',');
        try json.string(w, p.name);
        n += 1;
    };
    const reads = ep.route.reads();
    const destroys = if (ep.route.method) |m| m == .DELETE else false;
    try w.print("],\"additionalProperties\":false}},\"annotations\":{{\"readOnlyHint\":{},\"destructiveHint\":{},\"idempotentHint\":{},\"openWorldHint\":false}}}}", .{ reads, destroys, reads });
}

/// The name of the tool that runs a caller's own SQL (`/v1/sql`).
pub const sql_tool = "sql";

/// The `sql` tool: `describe` is what it does and the tables it reads.
pub fn writeSqlTool(w: *std.Io.Writer, describe: []const u8) !void {
    try w.print("{{\"name\":\"{s}\",\"title\":\"SQL\",\"description\":", .{sql_tool});
    try json.string(w, describe);
    try w.writeAll(",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"sql\":{\"type\":\"string\",\"description\":\"One read-only query over the tables listed; values as $name.\"},\"params\":{\"type\":\"object\",\"description\":\"The values the query reads as $name: strings, numbers or bools.\",\"additionalProperties\":{\"type\":[\"string\",\"number\",\"boolean\"]}}},\"required\":[\"sql\"],\"additionalProperties\":false},\"annotations\":{\"readOnlyHint\":true,\"destructiveHint\":false,\"idempotentHint\":true,\"openWorldHint\":false}}");
}

/// The endpoint index a tool name calls, among `cat`'s offered endpoints.
pub fn findTool(a: std.mem.Allocator, cat: *const catalog.Catalog, name: []const u8) !?usize {
    for (cat.endpoints, 0..) |*ep, i| {
        if (!offered(ep)) continue;
        if (std.mem.eql(u8, try toolName(a, ep.name), name)) return i;
    }
    return null;
}

/// A tool's result: vent's answer as text and as structured content, or its
/// error with `isError`.
pub fn writeToolResult(w: *std.Io.Writer, id: ?[]const u8, answer_json: []const u8, failed: bool) !void {
    try writeResultHead(w, id);
    try w.writeAll("{\"content\":[{\"type\":\"text\",\"text\":");
    try json.string(w, answer_json);
    try w.writeAll("}],\"structuredContent\":");
    try w.writeAll(answer_json);
    try w.print(",\"isError\":{}}}}}", .{failed});
}

test "mcp.parse: requests, notifications, and what is refused" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const r = (try parse(a, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}")).ok;
    try std.testing.expectEqualStrings("7", r.id.?);
    try std.testing.expectEqualStrings("tools/list", r.method);
    try std.testing.expectEqualStrings("\"a\\\"b\"", (try parse(a, "{\"jsonrpc\":\"2.0\",\"id\":\"a\\\"b\",\"method\":\"ping\"}")).ok.id.?);
    try std.testing.expect((try parse(a, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")).ok.id == null);
    try std.testing.expectEqual(@as(i32, parse_error), (try parse(a, "{nope")).bad.code);
    try std.testing.expectEqual(@as(i32, invalid_request), (try parse(a, "[]")).bad.code);
    try std.testing.expectEqual(@as(i32, invalid_request), (try parse(a, "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"x\"}")).bad.code);
    try std.testing.expectEqualStrings("3", (try parse(a, "{\"jsonrpc\":\"2.0\",\"id\":3}")).bad.id.?);
}

test "mcp.negotiate and toolName" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expectEqualStrings("2025-06-18", negotiate("2025-06-18"));
    try std.testing.expectEqualStrings(versions[0], negotiate("2024-01-01"));
    try std.testing.expectEqualStrings(versions[0], negotiate(null));
    try std.testing.expectEqualStrings("finance.revenue", try toolName(a, "finance/revenue"));
    try std.testing.expectEqualStrings("orders.by_id.qty", try toolName(a, "orders/[id]/qty"));
}

test "mcp.writeTool: params as a JSON Schema, required ones listed, hints by method" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ps = [_]catalog.Param{
        .{ .name = "desde", .type_name = "date", .default = null, .doc = "First day." },
        .{ .name = "n", .type_name = "int", .default = "10", .doc = null },
    };
    const ep = catalog.Endpoint{ .name = "finance/revenue", .path = "", .dir = "", .script_json = "", .params = &ps, .doc = "Revenue by ship mode." };
    var aw = std.Io.Writer.Allocating.init(a);
    try writeTool(&aw.writer, a, &ep);
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, aw.written(), .{});
    try std.testing.expectEqualStrings("finance.revenue", v.object.get("name").?.string);
    try std.testing.expectEqualStrings("Revenue by ship mode. (GET /v1/q/finance/revenue)", v.object.get("description").?.string);
    const props = v.object.get("inputSchema").?.object.get("properties").?.object;
    try std.testing.expectEqualStrings("date", props.get("desde").?.object.get("format").?.string);
    try std.testing.expectEqualStrings("integer", props.get("n").?.object.get("type").?.string);
    try std.testing.expectEqualStrings("(int, default 10)", props.get("n").?.object.get("description").?.string);
    const req = v.object.get("inputSchema").?.object.get("required").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), req.len);
    try std.testing.expectEqualStrings("desde", req[0].string);
    try std.testing.expect(v.object.get("annotations").?.object.get("readOnlyHint").?.bool);
}
