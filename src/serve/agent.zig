//! What vent's MCP server shows an AI agent: few tools and compact answers, as
//! both take room in the agent's context.
//!
//! With `few` tools (the default) there are five, however many endpoints and
//! tables there are: `find` searches them by words, `describe` gives an
//! endpoint's params or a table's columns, `run` calls an endpoint, `sql` runs
//! the agent's own query and `syntax` says what that query may use (dialect.zig). With `each`, every endpoint is a tool of its own
//! (mcp.zig), its params typed in the tool's schema: for a small folder.
//!
//! Rows are answered as `{"columns":[...],"types":[...],"rows":[[...],...]}`: a
//! column's name is told once, and its type says that a decimal, kept as text so
//! no digit is lost, is a number. The types come from the kernel's
//! result frame; a basalt that does not tell them (0.19) leaves them out. `run` and `sql` answer
//! `default_rows` rows unless asked for more, and say when they cut.

const std = @import("std");
const json = @import("../base/json.zig");
const auth = @import("auth.zig");
const catalog = @import("catalog.zig");
const mcp = @import("mcp.zig");
const protocol = @import("../kernel/protocol.zig");
const sql = @import("sql.zig");
const dialect = @import("dialect.zig");

/// The tools the MCP server offers: the five above, or one per endpoint.
pub const Tools = enum { few, each };

pub const default_rows = 100;

/// The most endpoints, and the most tables, one search answers.
const max_found = 15;

/// What a caller may see: the endpoints its grants cover, and the SQL tables
/// when it may send SQL.
pub const View = struct {
    cat: *const catalog.Catalog,
    grants: ?[]const []const u8,
    tables: []const sql.Table = &.{},

    pub fn shows(self: View, ep: *const catalog.Endpoint) bool {
        return mcp.offered(ep) and auth.granted(self.grants, ep.name);
    }

    /// The endpoint `name` calls and the path params it gives: its name as `find`
    /// answers it, a filled path (`orders/42`), or its `each` tool name.
    pub fn endpoint(self: View, a: std.mem.Allocator, name: []const u8) !?catalog.Matched {
        const m = try self.cat.match(a, name) orelse catalog.Matched{ .index = try mcp.findTool(a, self.cat, name) orelse return null, .params = &.{} };
        return if (self.shows(&self.cat.endpoints[m.index])) m else null;
    }
};

/// The tools, `sql` and `syntax` only for a caller that may send SQL. `run` is marked
/// read-only when every endpoint the caller sees is.
pub fn writeTools(w: *std.Io.Writer, v: View, with_sql: bool) !void {
    var reads = true;
    var destroys = false;
    for (v.cat.endpoints) |*ep| if (v.shows(ep)) {
        reads = reads and ep.route.reads();
        if (ep.route.method) |m| destroys = destroys or m == .DELETE;
    };
    try w.writeAll("{\"name\":\"find\",\"title\":\"Find data\",\"description\":\"Searches this server's endpoints (ready-made queries)");
    if (with_sql) try w.writeAll(" and SQL tables (query those with the tool `sql`)");
    try w.writeAll(" by words, best match first. Without words it lists every name. Start here.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"words\":{\"type\":\"string\",\"description\":\"What to look for, such as `fund quotes`.\"}},\"additionalProperties\":false}," ++ read_hints);
    try w.writeAll(",{\"name\":\"describe\",\"title\":\"Describe\",\"description\":\"What endpoints take (params, types, defaults)");
    if (with_sql) try w.writeAll(" and what tables hold (columns, types)");
    try w.writeAll(".\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"names\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"Names as `find` gives them.\"}},\"required\":[\"names\"],\"additionalProperties\":false}," ++ read_hints);
    try w.print(",{{\"name\":\"run\",\"title\":\"Run an endpoint\",\"description\":\"Runs an endpoint with its params and answers its rows.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"name\":{{\"type\":\"string\",\"description\":\"The endpoint, as `find` gives it.\"}},\"params\":{s},\"limit\":{s}}},\"required\":[\"name\"],\"additionalProperties\":false}},\"annotations\":{{\"readOnlyHint\":{},\"destructiveHint\":{},\"idempotentHint\":{},\"openWorldHint\":false}}}}", .{ params_schema, limit_schema, reads, destroys, reads });
    if (with_sql) {
        try w.writeByte(',');
        try writeSqlTool(w, "Runs one read-only SQL query (basalt's dialect, close to DuckDB's: CTEs, joins, GROUP BY, window functions; CAST(x AS t), not x::t) over this server's tables. `find` names them, `describe` gives their columns, `syntax` the functions and what is particular to this dialect. Aggregate in the query rather than fetching rows.");
        try w.writeByte(',');
        try writeSyntaxTool(w);
    }
}

const read_hints = "\"annotations\":{\"readOnlyHint\":true,\"destructiveHint\":false,\"idempotentHint\":true,\"openWorldHint\":false}}";
const params_schema = "{\"type\":\"object\",\"description\":\"Values by param name.\",\"additionalProperties\":{\"type\":[\"string\",\"number\",\"boolean\"]}}";
const limit_schema = std.fmt.comptimePrint("{{\"type\":\"integer\",\"minimum\":1,\"description\":\"The most rows to answer; {d} when not given.\"}}", .{default_rows});

/// The name of the tool that says what the `sql` tool's query may use.
pub const syntax_tool = "syntax";

pub fn writeSyntaxTool(w: *std.Io.Writer) !void {
    try w.writeAll("{\"name\":\"" ++ syntax_tool ++ "\",\"title\":\"SQL syntax\",\"description\":\"What a `sql` query may use: every function, and a guide to the dialect with examples that run. With words, only the functions and topics they match, each function with its arguments and what it does.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"words\":{\"type\":\"string\",\"description\":\"What to look for, such as `date difference`, `median` or `regexp`.\"}},\"additionalProperties\":false}," ++ read_hints);
}

/// What `syntax` answers: with no words the guide and every function's name by
/// kind, else the functions and topics the words match, best first.
pub fn writeSyntax(w: *std.Io.Writer, a: std.mem.Allocator, functions: []const dialect.Function, words: []const u8) !void {
    const stems = try stemsOf(a, words);
    if (stems.len == 0) {
        try w.writeAll("{\"guide\":[");
        for (dialect.guide, 0..) |g, i| {
            if (i > 0) try w.writeByte(',');
            try writeTopic(w, g);
        }
        try w.writeAll("],\"functions\":{");
        for ([_][]const u8{ "scalar", "aggregate", "window", "table" }, 0..) |kind, i| {
            if (i > 0) try w.writeByte(',');
            try w.print("\"{s}\":[", .{kind});
            var n: usize = 0;
            for (functions) |f| if (std.mem.eql(u8, f.kind, kind)) {
                if (n > 0) try w.writeByte(',');
                try json.string(w, f.name);
                n += 1;
            };
            try w.writeByte(']');
        }
        return w.writeAll("},\"note\":\"`syntax` with words gives a function's arguments and what it does\"}");
    }
    var fns: std.ArrayList(Found) = .empty;
    for (functions) |f| {
        const known = if (f.aliases.len == 0) "" else try std.fmt.allocPrint(a, " Also {s}.", .{try std.mem.join(a, ", ", f.aliases)});
        try fns.append(a, .{ .name = f.signature, .doc = try std.fmt.allocPrint(a, "{s}{s}{s}{s}", .{ if (std.mem.eql(u8, f.kind, "scalar")) "" else f.kind, if (std.mem.eql(u8, f.kind, "scalar")) "" else ": ", f.doc, known }), .fields = f.name });
    }
    var topics: std.ArrayList(Found) = .empty;
    for (dialect.guide) |g| try topics.append(a, .{ .name = g.topic, .doc = try std.fmt.allocPrint(a, "{s} Example: {s}", .{ g.how, g.example }), .fields = "" });
    const best = rank(stems, &.{ fns.items, topics.items });
    try w.writeAll("{\"functions\":");
    var hits = try writeFound(w, fns.items, cutoff(fns.items, best));
    try w.writeAll(",\"guide\":");
    hits += try writeFound(w, topics.items, cutoff(topics.items, best));
    if (hits == 0) try w.writeAll(",\"note\":\"nothing matches; `syntax` without words gives everything\"");
    try w.writeByte('}');
}

fn writeTopic(w: *std.Io.Writer, g: dialect.Topic) !void {
    try w.writeAll("{\"topic\":");
    try json.string(w, g.topic);
    try w.writeAll(",\"how\":");
    try json.string(w, g.how);
    try w.writeAll(",\"example\":");
    try json.string(w, g.example);
    try w.writeByte('}');
}

/// The `sql` tool, described by `what`.
pub fn writeSqlTool(w: *std.Io.Writer, what: []const u8) !void {
    try w.print("{{\"name\":\"{s}\",\"title\":\"SQL\",\"description\":", .{mcp.sql_tool});
    try json.string(w, what);
    try w.writeAll(",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"sql\":{\"type\":\"string\",\"description\":\"One query; values as $name.\"},\"params\":" ++ params_schema ++ ",\"limit\":" ++ limit_schema ++ "},\"required\":[\"sql\"],\"additionalProperties\":false},\"annotations\":{\"readOnlyHint\":true,\"destructiveHint\":false,\"idempotentHint\":true,\"openWorldHint\":false}}");
}

/// How to use the server, for `initialize`.
pub fn instructions(tools: Tools) []const u8 {
    const answers = "Rows come as {\"columns\":[...],\"types\":[...],\"rows\":[[...]]}; a decimal is text, so no digit is lost. An error says what to change.";
    return switch (tools) {
        .few => "Data behind ready-made SQL endpoints and, for some keys, tables open to your own SQL. `find` searches both, `describe` gives params and columns, then `run` an endpoint or send `sql`. " ++ answers,
        .each => "Each tool runs one of this server's SQL endpoints, its arguments the endpoint's params. " ++ answers,
    };
}

const Found = struct {
    name: []const u8,
    doc: ?[]const u8,
    /// Its params' or columns' names.
    fields: []const u8,
    score: u32 = 0,

    /// What holding `stem` is worth: most in the name, then the doc, then a field.
    fn worth(self: Found, stem: []const u8) u32 {
        return @as(u32, 3) * @intFromBool(startsWord(self.name, stem)) + @as(u32, 2) * @intFromBool(startsWord(self.doc orelse "", stem)) + @intFromBool(startsWord(self.fields, stem));
    }

    fn better(_: void, x: Found, y: Found) bool {
        return x.score > y.score;
    }
};

/// What `find` answers: with no words every name, else the endpoints and tables
/// the words match, each with its doc, those far below the best match left out.
/// A word few of them hold counts for more: in `euro exchange rate`, `euro` does.
/// It says how a table is read, as a client may show an agent only the tools new
/// to it.
pub fn writeFind(w: *std.Io.Writer, a: std.mem.Allocator, v: View, words: []const u8) !void {
    const stems = try stemsOf(a, words);
    var eps: std.ArrayList(Found) = .empty;
    for (v.cat.endpoints) |*ep| {
        if (!v.shows(ep)) continue;
        var names = std.Io.Writer.Allocating.init(a);
        for (ep.params) |p| try names.writer.print("{s} ", .{p.name});
        try eps.append(a, .{ .name = ep.name, .doc = ep.doc, .fields = names.written() });
    }
    var tables: std.ArrayList(Found) = .empty;
    for (v.tables) |t| try tables.append(a, .{ .name = t.name, .doc = t.doc, .fields = t.columns orelse "" });
    const best = rank(stems, &.{ eps.items, tables.items });
    try w.writeAll("{\"endpoints\":");
    var hits = try writeFound(w, eps.items, if (stems.len == 0) null else cutoff(eps.items, best));
    if (v.tables.len > 0) {
        try w.writeAll(",\"tables\":");
        const n = try writeFound(w, tables.items, if (stems.len == 0) null else cutoff(tables.items, best));
        if (n > 0) try w.writeAll(",\"note\":\"`run` runs an endpoint; query a table with the tool `sql`\"");
        hits += n;
    }
    if (hits == 0) try w.writeAll(",\"note\":\"nothing matches; `find` without words lists every name\"");
    try w.writeByte('}');
}

/// Scores every entry of `lists` by the words it holds, a word few hold counting
/// for more; the best score of all.
fn rank(stems: []const []const u8, lists: []const []Found) u32 {
    var all: usize = 0;
    for (lists) |list| all += list.len;
    for (stems) |s| {
        var with: usize = 0;
        for (lists) |list| for (list) |f| {
            with += @intFromBool(f.worth(s) > 0);
        };
        if (with == 0) continue;
        const rarity: u32 = 1 + std.math.log2_int(usize, all / with);
        for (lists) |list| for (list) |*f| {
            f.score += rarity * f.worth(s);
        };
    }
    var best: u32 = 0;
    for (lists) |list| best = @max(best, top(list));
    return best;
}

fn top(all: []const Found) u32 {
    var n: u32 = 0;
    for (all) |f| n = @max(n, f.score);
    return n;
}

/// The least score answered of `all`: half its own best, as tables have shorter
/// docs than endpoints and score lower, and a quarter of the best of both.
fn cutoff(all: []const Found, best: u32) u32 {
    return @max(1, (top(all) + 1) / 2, (best + 3) / 4);
}

/// Writes `all`'s names, or the matches scored `least` or more, best first, with
/// their docs; how many it wrote.
fn writeFound(w: *std.Io.Writer, all: []Found, least: ?u32) !usize {
    try w.writeByte('[');
    var n: usize = 0;
    if (least == null) {
        for (all, 0..) |f, i| {
            if (i > 0) try w.writeByte(',');
            try json.string(w, f.name);
        }
        try w.writeByte(']');
        return all.len;
    }
    std.mem.sort(Found, all, {}, Found.better);
    for (all) |f| {
        if (f.score < least.? or n == max_found) break;
        if (n > 0) try w.writeByte(',');
        try w.writeAll("{\"name\":");
        try json.string(w, f.name);
        if (f.doc) |d| {
            try w.writeAll(",\"doc\":");
            try json.string(w, d);
        }
        try w.writeByte('}');
        n += 1;
    }
    try w.writeByte(']');
    return n;
}

/// The words of `text` cut so that a plural finds its singular and the reverse:
/// `companies` and `company` are `compan`, `quotes` is `quote`.
fn stemsOf(a: std.mem.Allocator, text: []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var i: usize = 0;
    while (i < text.len) {
        while (i < text.len and !wordByte(text[i])) i += 1;
        const start = i;
        while (i < text.len and wordByte(text[i])) i += 1;
        const word = text[start..i];
        if (word.len < 2) continue;
        const cut: usize = if (word.len > 4 and std.ascii.endsWithIgnoreCase(word, "ies")) 3 else if (word.len > 3 and (word[word.len - 1] | 0x20 == 's' or word[word.len - 1] | 0x20 == 'y')) 1 else 0;
        try out.append(a, word[0 .. word.len - cut]);
    }
    return out.items;
}

fn wordByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c >= 0x80;
}

/// Whether a word of `text` starts with `stem`, case ignored: `rate` is in
/// `exchange rate`, not in `generated`.
fn startsWord(text: []const u8, stem: []const u8) bool {
    var from: usize = 0;
    while (std.ascii.indexOfIgnoreCasePos(text, from, stem)) |at| {
        if (at == 0 or !wordByte(text[at - 1])) return true;
        from = at + 1;
    }
    return false;
}

/// What `describe` answers for `names`: `[{...},...]`, one entry an endpoint or
/// table, or an error for a name that is neither.
pub fn writeDescribe(w: *std.Io.Writer, a: std.mem.Allocator, v: View, names: []const []const u8) !void {
    try w.writeByte('[');
    var n: usize = 0;
    for (names) |name| {
        const before = n;
        if (try v.endpoint(a, name)) |m| {
            if (n > 0) try w.writeByte(',');
            try writeEndpoint(w, &v.cat.endpoints[m.index]);
            n += 1;
        }
        for (v.tables) |t| if (std.ascii.eqlIgnoreCase(t.name, name)) {
            if (n > 0) try w.writeByte(',');
            try writeTable(w, a, t);
            n += 1;
        };
        if (n > before) continue;
        if (n > 0) try w.writeByte(',');
        try w.writeAll("{\"name\":");
        try json.string(w, name[0..@min(name.len, 128)]);
        try w.writeAll(",\"error\":\"no such endpoint or table; `find` searches them\"}");
        n += 1;
    }
    try w.writeByte(']');
}

fn writeEndpoint(w: *std.Io.Writer, ep: *const catalog.Endpoint) !void {
    try w.writeAll("{\"endpoint\":");
    try json.string(w, ep.name);
    try writeDoc(w, ep.doc);
    if (!ep.route.reads()) try w.print(",\"writes\":\"{s}\"", .{@tagName(ep.route.method.?)});
    try w.writeAll(",\"params\":[");
    for (ep.params, 0..) |p, i| {
        if (i > 0) try w.writeByte(',');
        try w.writeAll("{\"name\":");
        try json.string(w, p.name);
        try w.writeAll(",\"type\":");
        try json.string(w, p.type_name);
        if (p.default) |d| {
            try w.writeAll(",\"default\":");
            try json.string(w, d);
        } else try w.writeAll(",\"required\":true");
        try writeDoc(w, p.doc);
        try w.writeByte('}');
    }
    try w.writeAll("]}");
}

fn writeTable(w: *std.Io.Writer, a: std.mem.Allocator, t: sql.Table) !void {
    try w.writeAll("{\"table\":");
    try json.string(w, t.name);
    try writeDoc(w, t.doc);
    if (t.kind == .function) try w.writeAll(",\"note\":\"a table function: call it with its arguments\"");
    if (t.columns) |c| {
        const cols = try std.json.parseFromSliceLeaky([]const struct { column: []const u8, type: []const u8 }, a, c, .{ .ignore_unknown_fields = true });
        try w.writeAll(",\"columns\":{");
        for (cols, 0..) |col, i| {
            if (i > 0) try w.writeByte(',');
            try json.string(w, col.column);
            try w.writeByte(':');
            try json.string(w, col.type);
        }
        try w.writeByte('}');
    }
    try w.writeByte('}');
}

fn writeDoc(w: *std.Io.Writer, doc: ?[]const u8) !void {
    const d = doc orelse return;
    try w.writeAll(",\"doc\":");
    try json.string(w, d);
}

/// Why `run` has no endpoint `name`: a table and the tool `sql` say how they are called.
pub fn noEndpoint(a: std.mem.Allocator, v: View, name: []const u8) ![]const u8 {
    const shown = name[0..@min(name.len, 128)];
    if (v.tables.len > 0) {
        if (std.ascii.eqlIgnoreCase(name, mcp.sql_tool)) return "`sql` is a tool of its own, not an endpoint: call the tool `sql` with {\"sql\":\"SELECT ...\"}";
        for (v.tables) |t| if (std.ascii.eqlIgnoreCase(t.name, name))
            return std.fmt.allocPrint(a, "`{s}` is a table, not an endpoint: query it with the tool `sql`", .{t.name});
    }
    return std.fmt.allocPrint(a, "no endpoint `{s}`; `find` searches them", .{shown});
}

/// `ep`'s params in one line, to end an error about them with.
pub fn signature(a: std.mem.Allocator, ep: *const catalog.Endpoint) ![]const u8 {
    if (ep.params.len == 0) return "It takes no params.";
    var aw = std.Io.Writer.Allocating.init(a);
    try aw.writer.writeAll("Its params:");
    for (ep.params, 0..) |p, i| {
        try aw.writer.print("{s} {s} {s}", .{ if (i == 0) "" else ",", p.name, p.type_name });
        if (p.default) |d| try aw.writer.print(" (default {s})", .{d}) else try aw.writer.writeAll(" (required)");
    }
    try aw.writer.writeByte('.');
    return aw.written();
}

/// `"columns":[...],"types":[...]` of the columns a kernel told, "" for none.
pub fn schemaText(a: std.mem.Allocator, columns: ?[]const protocol.Column) ![]const u8 {
    const cols = columns orelse return "";
    var aw = std.Io.Writer.Allocating.init(a);
    const w = &aw.writer;
    inline for (.{ "name", "type" }, .{ "\"columns\":[", "],\"types\":[" }) |field, open| {
        try w.writeAll(open);
        for (cols, 0..) |c, i| {
            if (i > 0) try w.writeByte(',');
            try json.string(w, @field(c, field));
        }
    }
    try w.writeByte(']');
    return aw.written();
}

/// The rows of `body` (objects as the kernel wrote them, joined by commas) as
/// arrays under their columns, each value's bytes as they were. `schema` is
/// `schemaText`'s; without it the names come from the first row. `cut` says why
/// rows are missing, when some are. Null when the rows do not all have the same
/// columns, to be answered as they are.
pub fn compactRows(a: std.mem.Allocator, schema: []const u8, body: []const u8, cut: ?[]const u8) !?[]const u8 {
    var aw = std.Io.Writer.Allocating.init(a);
    try aw.ensureTotalCapacity(body.len / 2 + schema.len + 128);
    const w = &aw.writer;
    var s = Scan{ .text = body };
    var keys: std.ArrayList([]const u8) = .empty;
    try w.writeByte('{');
    if (schema.len > 0) try w.print("{s},", .{schema}) else if (body.len > 0) {
        var first = Scan{ .text = body };
        try w.writeAll("\"columns\":[");
        if (!first.take('{')) return null;
        while (!first.take('}')) {
            if (keys.items.len > 0 and !first.take(',')) return null;
            const k = first.value() orelse return null;
            if (!first.take(':') or first.value() == null) return null;
            if (keys.items.len > 0) try w.writeByte(',');
            try w.writeAll(k);
            try keys.append(a, k);
        }
        try w.writeAll("],");
    }
    try w.writeAll("\"rows\":[");
    var n: usize = 0;
    while (s.i < body.len) : (n += 1) {
        if (n > 0) {
            if (!s.take(',')) return null;
            try w.writeByte(',');
        }
        if (!s.take('{')) return null;
        try w.writeByte('[');
        var j: usize = 0;
        while (!s.take('}')) : (j += 1) {
            if (j > 0) {
                if (!s.take(',')) return null;
                try w.writeByte(',');
            }
            const k = s.value() orelse return null;
            if (n == 0 and schema.len > 0) try keys.append(a, k);
            if (j >= keys.items.len or !std.mem.eql(u8, keys.items[j], k) or !s.take(':')) return null;
            try w.writeAll(s.value() orelse return null);
        }
        if (j != keys.items.len) return null;
        try w.writeByte(']');
    }
    try w.writeByte(']');
    if (cut) |why| {
        try w.writeAll(",\"truncated\":true,\"note\":");
        try json.string(w, why);
    }
    try w.writeByte('}');
    return aw.written();
}

/// Steps over JSON text a value at a time, without reading what is in it.
const Scan = struct {
    text: []const u8,
    i: usize = 0,

    fn take(self: *Scan, c: u8) bool {
        if (self.i >= self.text.len or self.text[self.i] != c) return false;
        self.i += 1;
        return true;
    }

    /// The bytes of the value here; null when the text ends inside it.
    fn value(self: *Scan) ?[]const u8 {
        const start = self.i;
        var depth: usize = 0;
        while (self.i < self.text.len) {
            switch (self.text[self.i]) {
                '"' => {
                    self.i += 1;
                    while (self.i < self.text.len and self.text[self.i] != '"') self.i += if (self.text[self.i] == '\\') 2 else 1;
                    if (self.i >= self.text.len) return null;
                    self.i += 1;
                    if (depth == 0) return self.text[start..self.i];
                },
                '{', '[' => {
                    depth += 1;
                    self.i += 1;
                },
                '}', ']' => {
                    if (depth == 0) break;
                    depth -= 1;
                    self.i += 1;
                    if (depth == 0) return self.text[start..self.i];
                },
                ',' => {
                    if (depth == 0) break;
                    self.i += 1;
                },
                else => self.i += 1,
            }
        }
        return if (depth == 0 and self.i > start) self.text[start..self.i] else null;
    }
};

test "agent.compactRows: names once, every value's bytes kept, nested and escaped ones too" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const body = "{\"a\":\"1.00\",\"b\":null,\"c\":[1,{\"x\":\"}],\"}]},{\"a\":\"q\\\"\\\\\",\"b\":-1.50e3,\"c\":{}}";
    try std.testing.expectEqualStrings("{\"columns\":[\"a\",\"b\",\"c\"],\"rows\":[[\"1.00\",null,[1,{\"x\":\"}],\"}]],[\"q\\\"\\\\\",-1.50e3,{}]]}", (try compactRows(a, "", body, null)).?);
    const cols = [_]protocol.Column{ .{ .name = "a", .type = "decimal(10,2)" }, .{ .name = "a", .type = "int" } };
    const schema = try schemaText(a, &cols);
    try std.testing.expectEqualStrings("{\"columns\":[\"a\",\"a\"],\"types\":[\"decimal(10,2)\",\"int\"],\"rows\":[[\"1.00\",2]],\"truncated\":true,\"note\":\"cut\"}", (try compactRows(a, schema, "{\"a\":\"1.00\",\"a\":2}", "cut")).?);
    try std.testing.expectEqualStrings("{\"columns\":[\"a\",\"a\"],\"types\":[\"decimal(10,2)\",\"int\"],\"rows\":[]}", (try compactRows(a, schema, "", null)).?);
    try std.testing.expectEqualStrings("{\"rows\":[]}", (try compactRows(a, "", "", null)).?);
    try std.testing.expect(try compactRows(a, "", "{\"a\":1},{\"b\":1}", null) == null);
    try std.testing.expect(try compactRows(a, "", "{\"a\":1},{\"a\":1,\"b\":2}", null) == null);
    try std.testing.expect(try compactRows(a, "", "{\"a\":\"cut", null) == null);
}

test "agent.writeFind: words match names, docs and columns, best first, plurals and singulars alike" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const eps = [_]catalog.Endpoint{
        .{ .name = "companies/search", .path = "", .dir = "", .script_json = "", .params = &.{}, .doc = "Listed companies by name." },
        .{ .name = "funds/[cnpj]/quotes", .path = "", .dir = "", .script_json = "", .params = &.{}, .doc = "A fund's daily quotes." },
        .{ .name = "funds/top", .path = "", .dir = "", .script_json = "", .params = &.{}, .doc = "The largest funds." },
    };
    var cat: catalog.Catalog = undefined;
    cat.endpoints = @constCast(&eps);
    const tables = [_]sql.Table{.{ .name = "fund_quotes", .kind = .view, .doc = "Quotes.", .columns = "[{\"column\":\"net_assets\",\"type\":\"decimal(20,2)\"}]" }};
    const v = View{ .cat = &cat, .grants = null, .tables = &tables };
    var aw = std.Io.Writer.Allocating.init(a);
    try writeFind(&aw.writer, a, v, "FUND quote");
    try std.testing.expectEqualStrings("{\"endpoints\":[{\"name\":\"funds/[cnpj]/quotes\",\"doc\":\"A fund's daily quotes.\"}],\"tables\":[{\"name\":\"fund_quotes\",\"doc\":\"Quotes.\"}],\"note\":\"`run` runs an endpoint; query a table with the tool `sql`\"}", aw.written());
    aw.clearRetainingCapacity();
    try writeFind(&aw.writer, a, v, "company");
    try std.testing.expect(std.mem.indexOf(u8, aw.written(), "companies/search") != null);
    aw.clearRetainingCapacity();
    try writeFind(&aw.writer, a, .{ .cat = &cat, .grants = &.{"companies/*"} }, "");
    try std.testing.expectEqualStrings("{\"endpoints\":[\"companies/search\"]}", aw.written());
    aw.clearRetainingCapacity();
    try writeFind(&aw.writer, a, v, "daily quotes of a fund by cnpj");
    try std.testing.expect(std.mem.indexOf(u8, aw.written(), "funds/[cnpj]/quotes") != null);
    try std.testing.expect(std.mem.indexOf(u8, aw.written(), "funds/top") == null);
    aw.clearRetainingCapacity();
    try writeFind(&aw.writer, a, v, "uotes");
    try std.testing.expect(std.mem.indexOf(u8, aw.written(), "nothing matches") != null);
    aw.clearRetainingCapacity();
    try writeFind(&aw.writer, a, v, "zebra");
    try std.testing.expect(std.mem.indexOf(u8, aw.written(), "nothing matches") != null);
    aw.clearRetainingCapacity();
    try writeDescribe(&aw.writer, a, v, &.{ "FUND_QUOTES", "nope" });
    try std.testing.expectEqualStrings("[{\"table\":\"fund_quotes\",\"doc\":\"Quotes.\",\"columns\":{\"net_assets\":\"decimal(20,2)\"}},{\"name\":\"nope\",\"error\":\"no such endpoint or table; `find` searches them\"}]", aw.written());
}

fn fuzzCompact(_: void, input: []const u8) anyerror!void {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    _ = try compactRows(ar.allocator(), "", input, null);
}

test "fuzz: agent.compactRows ends on any text, whole rows or not" {
    try std.testing.fuzz({}, fuzzCompact, .{ .corpus = &.{ "{\"a\":1},{\"a\":[2,\"x\\\"\"]}", "{\"a\":\"\\", "{},{}" } });
}
