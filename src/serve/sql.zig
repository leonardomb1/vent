//! `/v1/sql`: a caller's own SQL, run in kernels sandboxed with `--sql-prelude`
//! (basalt's `kernel --sandbox`, 0.19 and newer). The prelude, the operator's,
//! declares the tables (views, table functions, table LETs) and the connections
//! behind them; a request reads those tables and nothing else, and writes
//! nothing. basalt holds that line: vent passes the SQL through as it came, its
//! values as `$name` params.
//!
//! The tables served are read from the prelude: each `CREATE VIEW`,
//! `CREATE FUNCTION ... RETURNS TABLE` and `LET <name> = TABLE`, with the `--`
//! comment lines right above it as its doc. A view's columns are asked of a
//! sandboxed kernel at start (`DESCRIBE SELECT * FROM <view>`), which also proves
//! the prelude loads: one basalt refuses stops vent before it serves. The listing
//! is `GET /v1/sql/tables`, and the description of the MCP `sql` tool.
//!
//! A changed prelude is served after a restart: the kernels hold it from their
//! start, and basalt confines a sandboxed kernel to the files it named then.

const std = @import("std");
const json = @import("../base/json.zig");
const clock = @import("../base/clock.zig");
const kernel = @import("../kernel/kernel.zig");
const protocol = @import("../kernel/protocol.zig");
const pool = @import("pool.zig");
const dialect = @import("dialect.zig");

pub const Kind = enum { view, function, let };

pub const Table = struct {
    name: []const u8,
    kind: Kind,
    doc: ?[]const u8 = null,
    /// `[{"column":...,"type":...,"nullable":...}]` as the kernel answered it;
    /// null for a table function, whose columns depend on its arguments.
    columns: ?[]const u8 = null,
};

pub const Sql = struct {
    arena: std.heap.ArenaAllocator,
    pool: *pool.Pool,
    /// The prelude's text hashed, for the response cache's keys.
    hash: u64,
    tables: []Table,
    /// `{"tables":[...]}`, as GET /v1/sql/tables answers.
    listing: []const u8,
    /// The MCP tool's description: what it does and the tables, in prose.
    describe: []const u8,
    /// The functions a request may call, for the MCP `syntax` tool.
    functions: []const dialect.Function,

    pub fn deinit(self: *Sql) void {
        self.arena.deinit();
    }
};

/// The tables `text` declares, with their docs.
pub fn tablesOf(a: std.mem.Allocator, text: []const u8) ![]Table {
    var out: std.ArrayList(Table) = .empty;
    var doc: std.ArrayList(u8) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (std.mem.startsWith(u8, line, "--")) {
            if (doc.items.len > 0) try doc.append(a, ' ');
            try doc.appendSlice(a, std.mem.trim(u8, line[2..], " \t"));
            continue;
        }
        if (line.len == 0) {
            doc.clearRetainingCapacity();
            continue;
        }
        var words = std.mem.tokenizeAny(u8, line, " \t(");
        const w1 = words.next() orelse "";
        const w2 = words.next() orelse "";
        var found: ?Table = null;
        if (std.ascii.eqlIgnoreCase(w1, "CREATE")) {
            var kind_word = w2;
            if (std.ascii.eqlIgnoreCase(kind_word, "OR")) {
                _ = words.next();
                kind_word = words.next() orelse "";
            }
            const name = words.next() orelse "";
            if (std.ascii.eqlIgnoreCase(kind_word, "VIEW")) {
                found = .{ .name = name, .kind = .view };
            } else if (std.ascii.eqlIgnoreCase(kind_word, "FUNCTION") and std.ascii.indexOfIgnoreCase(line, "RETURNS TABLE") != null) {
                found = .{ .name = name, .kind = .function };
            }
        } else if (std.ascii.eqlIgnoreCase(w1, "LET")) {
            const rest = std.mem.trim(u8, line[3..], " \t");
            if (std.mem.indexOfScalar(u8, rest, '=')) |eq| {
                const after = std.mem.trim(u8, rest[eq + 1 ..], " \t");
                if (after.len >= 5 and std.ascii.eqlIgnoreCase(after[0..5], "TABLE")) found = .{ .name = std.mem.trim(u8, rest[0..eq], " \t"), .kind = .let };
            }
        }
        if (found) |f| if (validName(f.name)) {
            var t = f;
            t.name = try a.dupe(u8, f.name);
            if (doc.items.len > 0) t.doc = try a.dupe(u8, doc.items);
            try out.append(a, t);
        };
        doc.clearRetainingCapacity();
    }
    return out.items;
}

fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > 128 or !(std.ascii.isAlphabetic(s[0]) or s[0] == '_')) return false;
    for (s) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_')) return false;
    return true;
}

pub const Refusal = struct {
    buf: [1024]u8 = undefined,
    msg: []const u8 = "",
};

fn refuse(why: *Refusal, comptime fmt: []const u8, args: anytype) error{Refused} {
    why.msg = std.fmt.bufPrint(&why.buf, fmt, args) catch "the SQL prelude was refused";
    return error.Refused;
}

/// Opens the sandboxed pool for the prelude at `path` in `pools` and learns its
/// tables, asking a kernel for each view's columns within `timeout_ms`.
pub fn open(gpa: std.mem.Allocator, pools: *pool.Pools, path: []const u8, timeout_ms: u64, why: *Refusal) !Sql {
    var s = Sql{ .arena = .init(gpa), .pool = undefined, .hash = 0, .tables = &.{}, .listing = "", .describe = "", .functions = &.{} };
    errdefer s.deinit();
    const a = s.arena.allocator();
    const real = std.fs.cwd().realpathAlloc(a, path) catch |e| return refuse(why, "cannot find the SQL prelude `{s}`: {s}", .{ path, @errorName(e) });
    const text = std.fs.cwd().readFileAlloc(a, real, 4 << 20) catch |e| return refuse(why, "cannot read the SQL prelude `{s}`: {s}", .{ path, @errorName(e) });
    s.hash = std.hash.Wyhash.hash(0, text);
    s.tables = try tablesOf(a, text);
    if (s.tables.len == 0) return refuse(why, "the SQL prelude `{s}` declares no table: give it CREATE VIEW <name> AS SELECT ...", .{path});
    s.pool = try pools.openSandbox(std.fs.path.dirname(real) orelse ".", real);
    const k = pools.acquire(s.pool, clock.ms() + @as(i64, @intCast(timeout_ms))) catch |e| return refuse(why, "cannot start a sandboxed kernel: {s}", .{@errorName(e)});
    var healthy = true;
    defer pools.release(s.pool, k, healthy);
    for (s.tables) |*t| {
        if (t.kind == .function) continue;
        const script = try std.fmt.allocPrint(a, "DESCRIBE SELECT * FROM {s};", .{t.name});
        const got = ask(a, k, script, timeout_ms) catch |e| {
            healthy = false;
            if (e == error.Exited) return refuse(why, "basalt refused the SQL prelude `{s}` (its reason is above on stderr), or is older than 0.19, which `--sandbox` needs", .{path});
            return refuse(why, "the SQL prelude's table `{s}` gave no columns in time: {s}", .{ t.name, @errorName(e) });
        };
        if (got.err) |m| return refuse(why, "the SQL prelude's table `{s}` cannot be read: {s}", .{ t.name, m[0..@min(m.len, 600)] });
        t.columns = got.rows;
    }
    s.functions = dialect.functions(a, k, timeout_ms) catch |e| {
        healthy = false;
        return refuse(why, "the sandboxed kernel did not tell its functions: {s}", .{@errorName(e)});
    };
    s.listing = try writeListing(a, s.tables);
    s.describe = try writeDescribe(a, s.tables);
    return s;
}

const Asked = struct { rows: []const u8, err: ?[]const u8 };

/// Runs `script` in `k` and gathers its NDJSON rows as a JSON array.
fn ask(a: std.mem.Allocator, k: *kernel.Kernel, script: []const u8, timeout_ms: u64) !Asked {
    const id = k.nextId();
    var req = std.Io.Writer.Allocating.init(a);
    var sj = std.Io.Writer.Allocating.init(a);
    try json.string(&sj.writer, script);
    try protocol.writeRun(&req.writer, id, sj.written(), "{}", 10_000, "json");
    if (!k.send(req.written())) return error.Exited;
    var idbuf: [24]u8 = undefined;
    const want = try std.fmt.bufPrint(&idbuf, "{d}", .{id});
    var rows: std.ArrayList(u8) = .empty;
    try rows.append(a, '[');
    const deadline = clock.ms() + @as(i64, @intCast(timeout_ms));
    while (true) switch (k.wait(deadline, null)) {
        .data => |d| {
            var it = std.mem.splitScalar(u8, d, '\n');
            while (it.next()) |line| {
                if (line.len == 0) continue;
                if (rows.items.len > 1) try rows.append(a, ',');
                try rows.appendSlice(a, line);
            }
        },
        .header => |h| if ((protocol.kindOf(a, h) catch .other) == .status) {
            const st = try protocol.parse(protocol.Status, a, h);
            if (st.id == null or !std.mem.eql(u8, st.id.?, want)) continue;
            try rows.append(a, ']');
            if (!st.ok) return .{ .rows = "", .err = if (st.@"error") |e| e.msg else "no message" };
            return .{ .rows = rows.items, .err = null };
        },
        .timeout => return error.Timeout,
        .exited => return error.Exited,
        .client_gone => {},
    };
}

fn writeListing(a: std.mem.Allocator, tables: []const Table) ![]const u8 {
    var aw = std.Io.Writer.Allocating.init(a);
    const w = &aw.writer;
    try w.writeAll("{\"tables\":[");
    for (tables, 0..) |t, i| {
        if (i > 0) try w.writeByte(',');
        try w.writeAll("{\"name\":");
        try json.string(w, t.name);
        try w.print(",\"kind\":\"{s}\",\"doc\":", .{@tagName(t.kind)});
        if (t.doc) |d| try json.string(w, d) else try w.writeAll("null");
        try w.writeAll(",\"columns\":");
        try w.writeAll(t.columns orelse "null");
        try w.writeByte('}');
    }
    try w.writeAll("]}");
    return aw.written();
}

fn writeDescribe(a: std.mem.Allocator, tables: []const Table) ![]const u8 {
    var aw = std.Io.Writer.Allocating.init(a);
    const w = &aw.writer;
    try w.writeAll("Runs one read-only SQL query (basalt's dialect, close to DuckDB's: CTEs, joins, GROUP BY, window functions) over the tables below, and answers its rows. Give values as `params` and read them as $name. The tables:");
    for (tables) |t| {
        try w.print("\n- {s}", .{t.name});
        if (t.kind == .function) try w.writeAll(" (a table function: call it with its arguments)");
        if (t.doc) |d| try w.print(": {s}", .{d});
        if (t.columns) |c| {
            const cols = std.json.parseFromSliceLeaky([]const struct { column: []const u8 = "", type: []const u8 = "" }, a, c, .{ .ignore_unknown_fields = true }) catch continue;
            try w.writeAll(" Columns:");
            for (cols, 0..) |col, j| try w.print("{s} {s} {s}", .{ if (j == 0) "" else ",", col.column, col.type });
            try w.writeByte('.');
        }
    }
    return aw.written();
}

/// `msg` with every file path and URL in it written as `<source>`: what a
/// caller's failed query is answered with, as the prelude's sources are the
/// operator's to know.
pub fn scrub(a: std.mem.Allocator, msg: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < msg.len) {
        const rest = msg[i..];
        const at_word = i == 0 or msg[i - 1] == ' ' or msg[i - 1] == '\'' or msg[i - 1] == '`' or msg[i - 1] == '"' or msg[i - 1] == '(';
        const schemes = [_][]const u8{ "s3://", "http://", "https://", "file://", "gs://", "az://", "abfss://" };
        var hit = false;
        if (at_word) {
            for (schemes) |sc| if (std.mem.startsWith(u8, rest, sc)) {
                hit = true;
            };
            if (!hit and rest[0] == '/' and rest.len > 1 and rest[1] != ' ') hit = true;
        }
        if (hit) {
            try out.appendSlice(a, "<source>");
            while (i < msg.len and msg[i] != ' ' and msg[i] != '\'' and msg[i] != '`' and msg[i] != '"' and msg[i] != ')' and msg[i] != ',') i += 1;
            continue;
        }
        try out.append(a, msg[i]);
        i += 1;
    }
    return out.items;
}

test "sql.tablesOf: views, table functions and table LETs, each with the comment above it" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const text =
        \\CREATE CONNECTION db TYPE postgres OPTIONS (host = 'x');
        \\
        \\-- Daily quotes of each fund.
        \\-- One row a fund and day.
        \\CREATE VIEW fund_quotes AS SELECT * FROM 's3://b/q.parquet';
        \\create or replace view Fuel(a) as select 1;
        \\
        \\-- A fund's quotes.
        \\CREATE FUNCTION quotes_of(f STRING) RETURNS TABLE AS SELECT * FROM fund_quotes WHERE cnpj = $f;
        \\CREATE FUNCTION tax(x DOUBLE) RETURNS DOUBLE AS $x * 2;
        \\LET classes = TABLE (SELECT 1);
        \\LET n = 3;
    ;
    const ts = try tablesOf(ar.allocator(), text);
    try std.testing.expectEqual(@as(usize, 4), ts.len);
    try std.testing.expectEqualStrings("fund_quotes", ts[0].name);
    try std.testing.expectEqualStrings("Daily quotes of each fund. One row a fund and day.", ts[0].doc.?);
    try std.testing.expectEqualStrings("Fuel", ts[1].name);
    try std.testing.expect(ts[1].doc == null);
    try std.testing.expectEqual(Kind.function, ts[2].kind);
    try std.testing.expectEqualStrings("A fund's quotes.", ts[2].doc.?);
    try std.testing.expectEqual(Kind.let, ts[3].kind);
    try std.testing.expectEqualStrings("classes", ts[3].name);
}

test "sql.scrub: paths and URLs in a message become <source>" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const got = try scrub(ar.allocator(), "cannot read 's3://vent-data/serve/x.parquet': 403, nor /srv/data/a.csv, at 1/2");
    try std.testing.expectEqualStrings("cannot read '<source>': 403, nor <source>, at 1/2", got);
}
