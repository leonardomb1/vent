//! How an endpoint is called, from its file's first line:
//!
//!   -- @http POST body=params returns=json,csv status=201
//!
//! A bare word is the method (GET, POST, PUT, PATCH or DELETE). `body` is what
//! the body holds: `none` (the params come from the query string), `params`, a
//! JSON object of name: value (POST, PUT and PATCH default to it, GET and DELETE
//! to none, and a GET takes no body), or rows, in the types it lists (csv, json,
//! ndjson, parquet, arrow, avro, xml, xlsx: what basalt reads), the params then
//! from the query string. Rows reach the script as a file: `$body` its path and
//! `$body_format` the type it came in, read with
//! `FROM IDENTIFIER($body) WITH (format = $body_format)`. `body_max` caps the
//! body below --max-body. `returns` lists the answer formats, the first the default
//! when the caller's Accept names none (json, ndjson, csv, tsv, arrow, parquet,
//! xlsx: what a basalt kernel shows a result as; parquet and xlsx need basalt
//! newer than 0.17.4). `status` is the success status, 200 unless
//! given: 201, 202 or 204 for a method other than GET, and 204 answers no body.
//! `empty=404` answers a write that wrote, deleted and updated no row with 404
//! `not_found` instead.
//!
//! A file with no header, or one with no method, is a read: GET with the query
//! string, or POST with `{"params":{...}}`, cached, cancelled when the caller
//! hangs up. One with a method other than GET is a write: never cached, and run
//! to its end once it began, as a caller that hangs up cannot undo half a write.
//! The header is refused as a whole when any word in it does not read, so a typo
//! never serves a file on other terms than written.

const std = @import("std");
const header = @import("../base/header.zig");
const units = @import("../base/units.zig");
const response = @import("../http/response.zig");

pub const Method = enum { GET, POST, PUT, PATCH, DELETE };

pub const Body = enum { none, params, data };

/// A body's rows, in a type basalt reads.
pub const Input = enum {
    csv,
    json,
    ndjson,
    parquet,
    arrow,
    avro,
    xml,
    xlsx,

    /// The Content-Types a body of this type comes as.
    pub fn mimes(self: Input) []const []const u8 {
        return switch (self) {
            .csv => &.{"text/csv"},
            .json => &.{"application/json"},
            .ndjson => &.{ "application/x-ndjson", "application/jsonl" },
            .parquet => &.{"application/vnd.apache.parquet"},
            .arrow => &.{ "application/vnd.apache.arrow.stream", "application/vnd.apache.arrow.file" },
            .avro => &.{ "application/avro", "avro/binary" },
            .xml => &.{ "application/xml", "text/xml" },
            .xlsx => &.{"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
        };
    }

    /// Whether basalt reads it through a .gz or .zst: a format that compresses
    /// its own pages (Parquet, Arrow, Excel) is never sent so.
    pub fn compressible(self: Input) bool {
        return switch (self) {
            .csv, .json, .ndjson, .avro, .xml => true,
            .parquet, .arrow, .xlsx => false,
        };
    }
};

const n_inputs = std.meta.fields(Input).len;
const input_names = "none, params, or types among csv, json, ndjson, parquet, arrow, avro, xml and xlsx";

pub const Format = enum {
    json,
    ndjson,
    csv,
    tsv,
    arrow,
    parquet,
    xlsx,

    pub fn mime(self: Format) []const u8 {
        return switch (self) {
            .json => "application/json",
            .ndjson => "application/x-ndjson",
            .csv => "text/csv; charset=utf-8",
            .tsv => "text/tab-separated-values; charset=utf-8",
            .arrow => "application/vnd.apache.arrow.stream",
            .parquet => "application/vnd.apache.parquet",
            .xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        };
    }

    /// The `format` a kernel's run is asked for.
    pub fn kernel(self: Format) []const u8 {
        return switch (self) {
            .json, .ndjson => "json",
            else => @tagName(self),
        };
    }

    /// Whether the answer is a file to save: sent with a Content-Disposition.
    pub fn download(self: Format) bool {
        return self == .parquet or self == .xlsx;
    }
};

const n_formats = std.meta.fields(Format).len;
const format_names = "json, ndjson, csv, tsv, arrow, parquet or xlsx";

pub const Route = struct {
    method: ?Method = null,
    body: Body = .none,
    returns_buf: [n_formats]Format = .{.json} ** n_formats,
    returns_len: u8 = 1,
    status: u16 = 200,
    /// The status of a write that touched no row; null answers it as any other.
    empty: ?u16 = null,
    inputs_buf: [n_inputs]Input = undefined,
    inputs_len: u8 = 0,
    /// The largest body, below the server's --max-body; null for that alone.
    body_max: ?u64 = null,

    /// The types a `data` body comes in.
    pub fn inputs(self: *const Route) []const Input {
        return self.inputs_buf[0..self.inputs_len];
    }

    /// The type of a body sent as `content_type`, among `inputs`; null if none.
    pub fn inputOf(self: *const Route, content_type: []const u8) ?Input {
        const bare = std.mem.trim(u8, content_type[0 .. std.mem.indexOfScalar(u8, content_type, ';') orelse content_type.len], " \t");
        for (self.inputs()) |in| for (in.mimes()) |m| if (std.ascii.eqlIgnoreCase(bare, m)) return in;
        return null;
    }

    pub fn returns(self: *const Route) []const Format {
        return self.returns_buf[0..self.returns_len];
    }

    /// Whether a call only reads: cached, and cancelled when its caller hangs up.
    pub fn reads(self: *const Route) bool {
        return self.method == null or self.method.? == .GET;
    }
};

pub const Parsed = union(enum) { ok: Route, bad: []const u8 };

/// The route of `sql`, or why its header is refused, in `a`.
pub fn parse(a: std.mem.Allocator, sql: []const u8) !Parsed {
    const words = switch (try header.read(a, sql, "http")) {
        .none => return .{ .ok = .{} },
        .bad => |m| return .{ .bad = m },
        .ok => |ws| ws,
    };
    var r = Route{};
    var body: ?Body = null;
    var status: ?u16 = null;
    for (words) |w| {
        const value = w.value orelse {
            const m = std.meta.stringToEnum(Method, w.key) orelse
                return .{ .bad = try std.fmt.allocPrint(a, "\"{s}\" is no method or setting; the method is GET, POST, PUT, PATCH or DELETE, a setting key=value", .{w.key}) };
            if (r.method != null) return .{ .bad = "the header names two methods; an endpoint takes one" };
            r.method = m;
            continue;
        };
        if (std.mem.eql(u8, w.key, "body")) {
            if (std.mem.eql(u8, value, "none") or std.mem.eql(u8, value, "params")) {
                body = std.meta.stringToEnum(Body, value).?;
            } else {
                if (try inputList(a, value, &r)) |m| return .{ .bad = m };
                body = .data;
            }
        } else if (std.mem.eql(u8, w.key, "body_max")) {
            r.body_max = units.size(value) orelse return .{ .bad = try std.fmt.allocPrint(a, "\"{s}\" is no size, such as 64MiB", .{value}) };
            if (r.body_max.? == 0) return .{ .bad = "body_max is 0: a body of no bytes holds no rows" };
        } else if (std.mem.eql(u8, w.key, "returns")) {
            if (try formats(a, value, &r)) |m| return .{ .bad = m };
        } else if (std.mem.eql(u8, w.key, "empty")) {
            if (!std.mem.eql(u8, value, "404")) return .{ .bad = try std.fmt.allocPrint(a, "\"{s}\" is no empty status; empty takes 404", .{value}) };
            r.empty = 404;
        } else if (std.mem.eql(u8, w.key, "status")) {
            status = std.fmt.parseInt(u16, value, 10) catch 0;
            if (status.? != 200 and status.? != 201 and status.? != 202 and status.? != 204)
                return .{ .bad = try std.fmt.allocPrint(a, "\"{s}\" is no success status; status takes 200, 201, 202 or 204", .{value}) };
        } else return .{ .bad = try std.fmt.allocPrint(a, "unknown setting \"{s}\"; the header takes a method, body, body_max, returns, status and empty", .{w.key}) };
    }
    const m = r.method orelse {
        if (body != null or status != null or r.empty != null or r.body_max != null) return .{ .bad = "body, body_max, status and empty need a method, as in `-- @http POST body=params status=201`" };
        return .{ .ok = r };
    };
    r.body = body orelse switch (m) {
        .POST, .PUT, .PATCH => .params,
        .GET, .DELETE => .none,
    };
    if (m == .GET and r.body != .none) return .{ .bad = "a GET takes no body; its params come from the query string" };
    if (r.body_max != null and r.body == .none) return .{ .bad = "body_max is for an endpoint that takes a body" };
    r.status = status orelse 200;
    if (m == .GET and r.status != 200) return .{ .bad = "a GET answers 200" };
    if (m == .GET and r.empty != null) return .{ .bad = "empty is for writes; a GET that finds nothing can THROW '404 not_found: ...'" };
    if (r.status == 204 and hasReturns(words)) return .{ .bad = "status 204 answers no body; leave returns out" };
    return .{ .ok = r };
}

fn hasReturns(words: []const header.Word) bool {
    for (words) |w| if (std.mem.eql(u8, w.key, "returns")) return true;
    return false;
}

/// Reads `list` into `r.inputs`; why it does not read, or null.
fn inputList(a: std.mem.Allocator, list: []const u8, r: *Route) !?[]const u8 {
    var n: u8 = 0;
    var it = std.mem.splitScalar(u8, list, ',');
    while (it.next()) |name| {
        const f = std.meta.stringToEnum(Input, name) orelse
            return try std.fmt.allocPrint(a, "\"{s}\" is no body; body takes {s}", .{ name, input_names });
        for (r.inputs_buf[0..n]) |g| if (g == f) return try std.fmt.allocPrint(a, "\"{s}\" is listed twice in body", .{name});
        r.inputs_buf[n] = f;
        n += 1;
    }
    r.inputs_len = n;
    return null;
}

/// Reads `list` into `r.returns`; why it does not read, or null.
fn formats(a: std.mem.Allocator, list: []const u8, r: *Route) !?[]const u8 {
    var n: u8 = 0;
    var it = std.mem.splitScalar(u8, list, ',');
    while (it.next()) |name| {
        const f = std.meta.stringToEnum(Format, name) orelse
            return try std.fmt.allocPrint(a, "\"{s}\" is no answer format; returns takes {s}", .{ name, format_names });
        for (r.returns_buf[0..n]) |g| if (g == f) return try std.fmt.allocPrint(a, "\"{s}\" is listed twice in returns", .{name});
        r.returns_buf[n] = f;
        n += 1;
    }
    r.returns_len = n;
    return null;
}

/// The format to answer in: the one of `offered` the caller's Accept rates
/// highest, ties going to the order of `offered`; the first with no Accept.
/// Null when Accept rules out every one (406). A range's own rating is that of
/// the most specific range matching the type (`text/csv` before `text/*`
/// before `*/*`), as RFC 9110 has it.
pub fn pick(offered: []const Format, accept: ?[]const u8) ?Format {
    const text = accept orelse return offered[0];
    if (std.mem.trim(u8, text, " \t").len == 0) return offered[0];
    var best: ?Format = null;
    var best_q: u16 = 0;
    for (offered) |f| {
        const q = rating(text, f.mime());
        if (q > best_q) {
            best = f;
            best_q = q;
        }
    }
    return best;
}

/// The thousandths `accept` rates the type of `mime` with: 0 when no range
/// matches or the most specific match has q=0.
fn rating(accept: []const u8, mime: []const u8) u16 {
    const want = std.mem.trim(u8, mime[0 .. std.mem.indexOfScalar(u8, mime, ';') orelse mime.len], " ");
    const slash = std.mem.indexOfScalar(u8, want, '/') orelse return 0;
    var best_spec: u8 = 0;
    var best_q: u16 = 0;
    var ranges = std.mem.splitScalar(u8, accept, ',');
    while (ranges.next()) |range| {
        var parts = std.mem.splitScalar(u8, range, ';');
        const kind = std.mem.trim(u8, parts.first(), " \t");
        var q: u16 = 1000;
        while (parts.next()) |p| {
            const kv = std.mem.trim(u8, p, " \t");
            if (kv.len >= 2 and (kv[0] == 'q' or kv[0] == 'Q') and kv[1] == '=') q = quality(kv[2..]) orelse 0;
        }
        const spec: u8 = if (std.ascii.eqlIgnoreCase(kind, want))
            3
        else if (kind.len == slash + 2 and std.ascii.eqlIgnoreCase(kind[0..slash], want[0..slash]) and std.mem.eql(u8, kind[slash..], "/*"))
            2
        else if (std.mem.eql(u8, kind, "*/*"))
            1
        else
            0;
        if (spec > best_spec) {
            best_spec = spec;
            best_q = q;
        }
    }
    return best_q;
}

/// An Accept weight (`0`, `0.5`, `1.000`) in thousandths; null when it does not read.
fn quality(text: []const u8) ?u16 {
    if (text.len == 0 or text.len > 5) return null;
    if (text[0] == '1') {
        for (text[1..], 0..) |c, i| if (!((i == 0 and c == '.') or (i > 0 and c == '0'))) return null;
        return 1000;
    }
    if (text[0] != '0') return null;
    if (text.len == 1) return 0;
    if (text[1] != '.') return null;
    var v: u16 = 0;
    var scale: u16 = 100;
    for (text[2..]) |c| {
        if (!std.ascii.isDigit(c)) return null;
        v += (c - '0') * scale;
        scale /= 10;
    }
    return v;
}

/// A fired THROW's message when it reads `<4xx> <code>: <text>`, the status one
/// HTTP names: the status, the code and the text a caller is told. Null for any
/// other message, which stays in the log.
pub const Thrown = struct { status: u16, code: []const u8, msg: []const u8 };

pub fn thrown(msg: []const u8) ?Thrown {
    if (msg.len < 6 or msg[3] != ' ') return null;
    const status = std.fmt.parseInt(u16, msg[0..3], 10) catch return null;
    if (status < 400 or status > 499 or std.mem.eql(u8, response.reason(status), "Unknown")) return null;
    const colon = std.mem.indexOfScalarPos(u8, msg, 4, ':') orelse return null;
    const code = msg[4..colon];
    if (code.len == 0 or code.len > 40) return null;
    for (code) |c| if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '_')) return null;
    return .{ .status = status, .code = code, .msg = std.mem.trimLeft(u8, msg[colon + 1 ..], " ") };
}

fn expectOk(sql: []const u8) !Route {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    return switch (try parse(ar.allocator(), sql)) {
        .ok => |r| r,
        .bad => |m| {
            std.debug.print("refused: {s}\n", .{m});
            return error.TestUnexpectedRefusal;
        },
    };
}

fn expectBad(sql: []const u8, want: []const u8) !void {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    switch (try parse(ar.allocator(), sql)) {
        .ok => return error.TestExpectedRefusal,
        .bad => |m| try std.testing.expectEqualStrings(want, m),
    }
}

test "route.parse: no header is a read answering json" {
    const r = try expectOk("SELECT 1;");
    try std.testing.expect(r.method == null and r.reads() and r.status == 200);
    try std.testing.expectEqualSlices(Format, &.{.json}, r.returns());
    const csv = try expectOk("-- @http returns=csv,json\nSELECT 1;");
    try std.testing.expect(csv.method == null);
    try std.testing.expectEqualSlices(Format, &.{ .csv, .json }, csv.returns());
}

test "route.parse: methods, their default bodies, and statuses" {
    const post = try expectOk("-- @http POST status=201");
    try std.testing.expect(post.method.? == .POST and post.body == .params and post.status == 201 and !post.reads());
    try std.testing.expect((try expectOk("-- @http PUT")).body == .params);
    try std.testing.expect((try expectOk("-- @http PATCH")).body == .params);
    const del = try expectOk("-- @http DELETE status=204 empty=404");
    try std.testing.expect(del.body == .none and del.status == 204 and del.empty.? == 404);
    try std.testing.expect((try expectOk("-- @http POST")).empty == null);
    const get = try expectOk("-- @http GET returns=arrow");
    try std.testing.expect(get.reads() and get.body == .none);
    try std.testing.expect((try expectOk("-- @http POST body=none")).body == .none);
}

test "route.parse: refusals say what is wrong" {
    try expectBad("-- @http post", "\"post\" is no method or setting; the method is GET, POST, PUT, PATCH or DELETE, a setting key=value");
    try expectBad("-- @http GET POST", "the header names two methods; an endpoint takes one");
    try expectBad("-- @http POST body=rows", "\"rows\" is no body; body takes none, params, or types among csv, json, ndjson, parquet, arrow, avro, xml and xlsx");
    try expectBad("-- @http POST body=csv,csv", "\"csv\" is listed twice in body");
    try expectBad("-- @http POST body=csv,params", "\"params\" is no body; body takes none, params, or types among csv, json, ndjson, parquet, arrow, avro, xml and xlsx");
    try expectBad("-- @http POST body_max=big", "\"big\" is no size, such as 64MiB");
    try expectBad("-- @http POST body_max=0", "body_max is 0: a body of no bytes holds no rows");
    try expectBad("-- @http DELETE body_max=1MiB", "body_max is for an endpoint that takes a body");
    try expectBad("-- @http GET body=csv", "a GET takes no body; its params come from the query string");
    try expectBad("-- @http GET returns=avro", "\"avro\" is no answer format; returns takes json, ndjson, csv, tsv, arrow, parquet or xlsx");
    try std.testing.expectEqualSlices(Format, &.{ .json, .parquet, .xlsx }, (try expectOk("-- @http GET returns=json,parquet,xlsx")).returns());
    try expectBad("-- @http GET returns=csv,csv", "\"csv\" is listed twice in returns");
    try expectBad("-- @http GET returns=", "\"\" is no answer format; returns takes json, ndjson, csv, tsv, arrow, parquet or xlsx");
    try expectBad("-- @http POST status=404", "\"404\" is no success status; status takes 200, 201, 202 or 204");
    try expectBad("-- @http POST status=x", "\"x\" is no success status; status takes 200, 201, 202 or 204");
    try expectBad("-- @http POST cache=1", "unknown setting \"cache\"; the header takes a method, body, body_max, returns, status and empty");
    try expectBad("-- @http status=201", "body, body_max, status and empty need a method, as in `-- @http POST body=params status=201`");
    try expectBad("-- @http empty=404", "body, body_max, status and empty need a method, as in `-- @http POST body=params status=201`");
    try expectBad("-- @http DELETE empty=410", "\"410\" is no empty status; empty takes 404");
    try expectBad("-- @http GET empty=404", "empty is for writes; a GET that finds nothing can THROW '404 not_found: ...'");
    try expectBad("-- @http GET body=params", "a GET takes no body; its params come from the query string");
    try expectBad("-- @http GET status=201", "a GET answers 200");
    try expectBad("-- @http DELETE status=204 returns=json", "status 204 answers no body; leave returns out");
    try expectBad("-- @cdc every=1s", "unknown header \"@cdc\", expected \"@http\"");
}

test "route.pick: Accept chooses among what is offered, the first by default" {
    const all = [_]Format{ .json, .csv, .arrow };
    try std.testing.expectEqual(Format.json, pick(&all, null).?);
    try std.testing.expectEqual(Format.json, pick(&all, "*/*").?);
    try std.testing.expectEqual(Format.json, pick(&all, "").?);
    try std.testing.expectEqual(Format.csv, pick(&all, "text/csv").?);
    try std.testing.expectEqual(Format.csv, pick(&all, "text/*").?);
    try std.testing.expectEqual(Format.arrow, pick(&all, "text/csv;q=0.5, application/vnd.apache.arrow.stream").?);
    try std.testing.expectEqual(Format.csv, pick(&all, "application/json;q=0.1, text/csv;q=0.9, */*;q=0.2").?);
    try std.testing.expectEqual(Format.json, pick(&all, "text/html, */*;q=0.8").?);
    try std.testing.expectEqual(Format.csv, pick(&all, "*/*;q=0.5, application/*;q=0").?);
    try std.testing.expect(pick(&all, "text/html") == null);
    try std.testing.expect(pick(&all, "text/csv;q=0") == null);
    try std.testing.expectEqual(Format.ndjson, pick(&.{ .json, .ndjson }, "application/x-ndjson").?);
}

test "route.quality: weights in thousandths, a malformed one rules out" {
    try std.testing.expectEqual(@as(?u16, 1000), quality("1"));
    try std.testing.expectEqual(@as(?u16, 1000), quality("1.000"));
    try std.testing.expectEqual(@as(?u16, 500), quality("0.5"));
    try std.testing.expectEqual(@as(?u16, 125), quality("0.125"));
    try std.testing.expectEqual(@as(?u16, 0), quality("0"));
    try std.testing.expect(quality("1.5") == null);
    try std.testing.expect(quality("2") == null);
    try std.testing.expect(quality("0.1234") == null);
    try std.testing.expect(quality("") == null);
}

test "route.thrown: `<4xx> <code>: <text>` only" {
    const t = thrown("404 not_found: no order 7").?;
    try std.testing.expectEqual(@as(u16, 404), t.status);
    try std.testing.expectEqualStrings("not_found", t.code);
    try std.testing.expectEqualStrings("no order 7", t.msg);
    try std.testing.expectEqual(@as(u16, 409), thrown("409 conflict:shipped").?.status);
    try std.testing.expect(thrown("500 boom: no") == null);
    try std.testing.expect(thrown("tbl is required") == null);
    try std.testing.expect(thrown("404 Not Found: no") == null);
    try std.testing.expect(thrown("404 : no") == null);
    try std.testing.expect(thrown("4040 x: no") == null);
    try std.testing.expect(thrown("499 closed: no") == null);
}

test "route.parse: a body of rows, its types and cap; inputOf reads a Content-Type" {
    const r = try expectOk("-- @http POST body=csv,ndjson,parquet body_max=8MiB status=201");
    try std.testing.expect(r.body == .data and r.body_max.? == 8 << 20);
    try std.testing.expectEqualSlices(Input, &.{ .csv, .ndjson, .parquet }, r.inputs());
    try std.testing.expectEqual(Input.csv, r.inputOf("text/csv; charset=utf-8").?);
    try std.testing.expectEqual(Input.ndjson, r.inputOf("Application/JSONL").?);
    try std.testing.expectEqual(Input.parquet, r.inputOf("application/vnd.apache.parquet").?);
    try std.testing.expect(r.inputOf("application/json") == null);
    try std.testing.expect(r.inputOf("") == null);
    try std.testing.expect((try expectOk("-- @http PUT body=params body_max=4KiB")).body_max.? == 4096);
}
