//! The admin API of `vent http`, on `--admin-listen`, in plain HTTP: the callers
//! of the keys file and what they used, for a dashboard or an operator's tool.
//!
//!   GET    /healthz                    `{"ok":true}`
//!   GET    /v1/callers                 every caller, its grants and options, and
//!                                      what it used this month on every vent
//!   POST   /v1/callers                 a new caller: `{"name","grants":[...],
//!                                      "options":{...},"cert":false}`; answers
//!                                      its key, once
//!   PATCH  /v1/callers/<name>          `{"grants":[...],"options":{...}}`: the
//!                                      grants given replace its own, each option
//!                                      given is set, null takes one off
//!   DELETE /v1/callers/<name>          revokes it
//!   GET    /v1/usage?caller=&from=&to= its use by UTC day (YYYY-MM-DD; this
//!                                      month when not given), every caller's
//!                                      when none is named
//!
//! An option's value is a string or a number as the keys file writes it
//! (`"rate":"60/m"`, `"budget":500`, `"sql":"yes"`, `"attr.role":"analyst"`). A change goes through
//! keyfile.zig, the keys file locked, rewritten whole and renamed, and this vent
//! reloads it at once (`reload`); the other vents read it within a second.
//!
//! Whoever reaches the API may make keys, so it is served on loopback, or on
//! another address only with `--admin-token-file`: a bearer token whose SHA-256
//! vent keeps and checks in constant time. An answer is JSON; an error is
//! `{"error":"..."}` saying what to do instead.

const std = @import("std");
const json = @import("../base/json.zig");
const server = @import("../http/server.zig");
const request = @import("../http/request.zig");
const url = @import("../http/url.zig");
const auth = @import("auth.zig");
const keyfile = @import("keyfile.zig");
const ledger = @import("ledger.zig");

pub const Admin = struct {
    gpa: std.mem.Allocator,
    keys_path: []const u8,
    ledger: *ledger.Ledger,
    /// The SHA-256 of the bearer token a request must send; null takes none.
    token: ?[32]u8 = null,
    /// Set to have the main loop reload the keys file at once.
    reload: *std.atomic.Value(bool),

    const json_type = "application/json";

    pub fn serve(self: *Admin, ex: *server.Exchange) void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const h = ex.head.?;
        if (std.mem.eql(u8, h.path, "/healthz")) return ex.respond(200, json_type, &.{}, "{\"ok\":true}");
        if (self.token) |want| {
            const got = if (h.header("authorization")) |v| bearer(v) else null;
            var hash: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(got orelse "", &hash, .{});
            if (got == null or !std.crypto.timing_safe.eql([32]u8, hash, want))
                return fail(ex, 401, "the admin API takes `Authorization: Bearer <token>`, the token in --admin-token-file");
        }
        self.route(a, ex, h) catch |e| fail(ex, 500, @errorName(e));
    }

    pub fn refuse(_: *Admin, ex: *server.Exchange, p: request.Problem) void {
        fail(ex, p.status, p.msg);
    }

    fn route(self: *Admin, a: std.mem.Allocator, ex: *server.Exchange, h: *const request.Head) !void {
        if (std.mem.eql(u8, h.path, "/v1/callers")) return switch (h.method) {
            .GET => self.list(a, ex),
            .POST => self.create(a, ex),
            else => refuseMethod(ex, "GET, POST"),
        };
        const prefix = "/v1/callers/";
        if (std.mem.startsWith(u8, h.path, prefix)) {
            const name = h.path[prefix.len..];
            if (!auth.validName(name)) return fail(ex, 404, "no such caller; GET /v1/callers lists them");
            return switch (h.method) {
                .PATCH => self.change(a, ex, name),
                .DELETE => self.revoke(a, ex, name),
                else => refuseMethod(ex, "PATCH, DELETE"),
            };
        }
        if (std.mem.eql(u8, h.path, "/v1/usage")) {
            if (h.method != .GET) return refuseMethod(ex, "GET");
            return self.usage(a, ex, h.query);
        }
        fail(ex, 404, "no such path; GET /v1/callers, POST /v1/callers, PATCH or DELETE /v1/callers/<name>, GET /v1/usage");
    }

    fn list(self: *Admin, a: std.mem.Allocator, ex: *server.Exchange) !void {
        var why = keyfile.Refusal{};
        var kf = keyfile.open(a, self.keys_path, &why) catch |e| return refused(ex, e, &why);
        defer kf.close();
        const text = kf.read(a, &why) catch |e| return refused(ex, e, &why);
        const callers = try auth.parse(a, text, self.keys_path, &why);
        const today = ledger.dayOf(std.time.timestamp());
        var aw = std.Io.Writer.Allocating.init(a);
        const w = &aw.writer;
        var buf: [10]u8 = undefined;
        try w.print("{{\"month\":\"{s}\",\"callers\":[", .{ledger.isoDay(today, &buf)[0..7]});
        for (callers, 0..) |*c, i| {
            if (i > 0) try w.writeByte(',');
            try self.writeCaller(w, c, today);
        }
        try w.writeAll("]}");
        ex.respond(200, json_type, &.{}, aw.written());
    }

    fn writeCaller(self: *Admin, w: *std.Io.Writer, c: *const auth.Caller, today: ledger.Day) !void {
        try w.writeAll("{\"name\":");
        try json.string(w, c.name);
        try w.print(",\"kind\":\"{s}\",\"grants\":[", .{@tagName(c.kind)});
        for (c.grants, 0..) |g, j| {
            if (j > 0) try w.writeByte(',');
            try json.string(w, g);
        }
        try w.writeAll("],\"options\":{");
        var opts = std.Io.Writer.Allocating.init(self.gpa);
        defer opts.deinit();
        try auth.writeOptions(&opts.writer, c);
        var it = std.mem.tokenizeScalar(u8, opts.written(), ' ');
        var n: usize = 0;
        while (it.next()) |kv| : (n += 1) {
            const eq = std.mem.indexOfScalar(u8, kv, '=').?;
            if (n > 0) try w.writeByte(',');
            try json.string(w, kv[0..eq]);
            try w.writeByte(':');
            try json.string(w, kv[eq + 1 ..]);
        }
        const u = self.ledger.month(c.name, today);
        try w.writeAll("},\"month\":");
        try writeUsage(w, u, self.ledger.weights);
        try w.writeByte('}');
    }

    const Body = struct {
        name: ?[]const u8 = null,
        grants: ?[]const []const u8 = null,
        cert: bool = false,
        options: ?std.json.Value = null,
    };

    fn body(a: std.mem.Allocator, ex: *server.Exchange) !?Body {
        return std.json.parseFromSliceLeaky(Body, a, ex.body, .{ .ignore_unknown_fields = false }) catch {
            fail(ex, 400, "the body is a JSON object: name, grants (strings), cert (bool), options (an object of option: value, null to take one off)");
            return null;
        };
    }

    fn create(self: *Admin, a: std.mem.Allocator, ex: *server.Exchange) !void {
        const b = try body(a, ex) orelse return;
        const name = b.name orelse return fail(ex, 400, "a new caller takes a `name`");
        const grants = b.grants orelse return fail(ex, 400, "a new caller takes `grants`, such as [\"funds/*\"]");
        var why = keyfile.Refusal{};
        var limits = auth.Limits{};
        var attrs: []const auth.Attr = &.{};
        keyfile.apply(a, &limits, &attrs, try settings(a, ex, b.options) orelse return, &why) catch |e| return refused(ex, e, &why);
        var kf = keyfile.open(a, self.keys_path, &why) catch |e| return refused(ex, e, &why);
        defer kf.close();
        const text = kf.read(a, &why) catch |e| return refused(ex, e, &why);
        var key: [auth.key_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        var hash: ?[32]u8 = null;
        if (!b.cert) {
            key = auth.newKey();
            var h: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(&key, &h, .{});
            hash = h;
        }
        const next = keyfile.add(a, text, self.keys_path, .{ .name = name, .hash = hash, .grants = grants, .limits = limits, .attrs = attrs }, &why) catch |e| return refused(ex, e, &why);
        kf.replace(next, &why) catch |e| return refused(ex, e, &why);
        self.reload.store(true, .release);
        var aw = std.Io.Writer.Allocating.init(a);
        try aw.writer.writeAll("{\"name\":");
        try json.string(&aw.writer, name);
        if (!b.cert) try aw.writer.print(",\"key\":\"{s}\"", .{&key});
        try aw.writer.writeByte('}');
        ex.respond(201, json_type, &.{}, aw.written());
    }

    fn change(self: *Admin, a: std.mem.Allocator, ex: *server.Exchange, name: []const u8) !void {
        const b = try body(a, ex) orelse return;
        if (b.name != null or b.cert) return fail(ex, 400, "a caller's name and kind stay; revoke it and make a new one to change them");
        var why = keyfile.Refusal{};
        var kf = keyfile.open(a, self.keys_path, &why) catch |e| return refused(ex, e, &why);
        defer kf.close();
        const text = kf.read(a, &why) catch |e| return refused(ex, e, &why);
        var c = keyfile.find(a, text, self.keys_path, name, &why) catch |e| return refusedAs(ex, 404, e, &why);
        if (b.grants) |g| c.grants = g;
        keyfile.apply(a, &c.limits, &c.attrs, try settings(a, ex, b.options) orelse return, &why) catch |e| return refused(ex, e, &why);
        const next = keyfile.change(a, text, self.keys_path, &c, &why) catch |e| return refused(ex, e, &why);
        kf.replace(next, &why) catch |e| return refused(ex, e, &why);
        self.reload.store(true, .release);
        var aw = std.Io.Writer.Allocating.init(a);
        try self.writeCaller(&aw.writer, &c, ledger.dayOf(std.time.timestamp()));
        ex.respond(200, json_type, &.{}, aw.written());
    }

    fn revoke(self: *Admin, a: std.mem.Allocator, ex: *server.Exchange, name: []const u8) !void {
        var why = keyfile.Refusal{};
        var kf = keyfile.open(a, self.keys_path, &why) catch |e| return refused(ex, e, &why);
        defer kf.close();
        const text = kf.read(a, &why) catch |e| return refused(ex, e, &why);
        const next = keyfile.revoke(a, text, self.keys_path, name, &why) catch |e| return refusedAs(ex, 404, e, &why);
        kf.replace(next, &why) catch |e| return refused(ex, e, &why);
        self.reload.store(true, .release);
        ex.respond(200, json_type, &.{}, "{\"ok\":true}");
    }

    fn usage(self: *Admin, a: std.mem.Allocator, ex: *server.Exchange, query: []const u8) !void {
        const ps = try url.pairs(a, query) orelse return fail(ex, 400, "the query string has a bad escape");
        const today = ledger.dayOf(std.time.timestamp());
        var from: ledger.Day = today - (ledger.dayOfMonth(today) - 1);
        var to: ledger.Day = today;
        var caller: ?[]const u8 = null;
        for (ps) |p| {
            if (std.mem.eql(u8, p.key, "caller")) {
                caller = p.value;
            } else if (std.mem.eql(u8, p.key, "from")) {
                from = ledger.parseDay(p.value) orelse return fail(ex, 400, "`from` is a day, YYYY-MM-DD");
            } else if (std.mem.eql(u8, p.key, "to")) {
                to = ledger.parseDay(p.value) orelse return fail(ex, 400, "`to` is a day, YYYY-MM-DD");
            } else return fail(ex, 400, "/v1/usage takes caller, from and to");
        }
        if (to < from) return fail(ex, 400, "`to` comes before `from`");
        const rows = try self.ledger.history(a, caller, from, to);
        var aw = std.Io.Writer.Allocating.init(a);
        const w = &aw.writer;
        try w.writeAll("{\"days\":[");
        for (rows, 0..) |r, i| {
            if (i > 0) try w.writeByte(',');
            var buf: [10]u8 = undefined;
            try w.print("{{\"day\":\"{s}\",\"caller\":", .{ledger.isoDay(r.day, &buf)});
            try json.string(w, r.caller);
            try w.writeAll(",\"usage\":");
            try writeUsage(w, r.usage, self.ledger.weights);
            try w.writeByte('}');
        }
        try w.writeAll("]}");
        ex.respond(200, json_type, &.{}, aw.written());
    }
};

/// The `options` object as `k=v` settings, a null value as `k=`; null once a
/// refusal was answered.
fn settings(a: std.mem.Allocator, ex: *server.Exchange, options: ?std.json.Value) !?[]const []const u8 {
    const o = options orelse return &.{};
    if (o != .object) {
        fail(ex, 400, "`options` is an object of option: value");
        return null;
    }
    var out: std.ArrayList([]const u8) = .empty;
    var it = o.object.iterator();
    while (it.next()) |e| {
        const k = e.key_ptr.*;
        const v: []const u8 = switch (e.value_ptr.*) {
            .null => "",
            .string => |s| s,
            .integer => |n| try std.fmt.allocPrint(a, "{d}", .{n}),
            .bool => |x| if (x) "yes" else "no",
            else => {
                fail(ex, 400, "an option's value is a string, a whole number, a bool, or null to take it off");
                return null;
            },
        };
        try out.append(a, try std.fmt.allocPrint(a, "{s}={s}", .{ k, v }));
    }
    return out.items;
}

fn writeUsage(w: *std.Io.Writer, u: ledger.Usage, weights: ledger.Weights) !void {
    try w.print("{{\"requests\":{d},\"refused\":{d},\"cpu_ms\":{d},\"read_bytes\":{d},\"out_bytes\":{d},\"rows\":{d},\"credits\":{d:.6}}}", .{ u.requests, u.refused, u.cpu_ms, u.read_bytes, u.out_bytes, u.rows, weights.credits(u) });
}

fn bearer(value: []const u8) ?[]const u8 {
    const v = std.mem.trim(u8, value, " ");
    if (v.len < 7 or !std.ascii.eqlIgnoreCase(v[0..7], "bearer ")) return null;
    const t = std.mem.trim(u8, v[7..], " ");
    return if (t.len == 0) null else t;
}

fn refused(ex: *server.Exchange, e: anyerror, why: *const keyfile.Refusal) void {
    refusedAs(ex, 400, e, why);
}

fn refusedAs(ex: *server.Exchange, status: u16, e: anyerror, why: *const keyfile.Refusal) void {
    if (e != error.Refused) return fail(ex, 500, @errorName(e));
    const code: u16 = if (std.mem.indexOf(u8, why.msg, "cannot ") != null) 500 else status;
    fail(ex, code, why.msg);
}

fn fail(ex: *server.Exchange, status: u16, msg: []const u8) void {
    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    w.writeAll("{\"error\":") catch {};
    json.string(&w, msg[0..@min(msg.len, 800)]) catch {};
    w.writeByte('}') catch {};
    ex.respond(status, "application/json", &.{}, w.buffered());
}

fn refuseMethod(ex: *server.Exchange, allow: []const u8) void {
    var buf: [128]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "{{\"error\":\"this path takes {s}\"}}", .{allow}) catch "{}";
    ex.respond(405, "application/json", &.{.{ .name = "Allow", .value = allow }}, msg);
}
