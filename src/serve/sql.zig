//! `/v1/sql`: a caller's own SQL, run in kernels sandboxed with `--sql-prelude`
//! (basalt's `kernel --sandbox`, 0.19 and newer). The prelude, the operator's,
//! declares the tables (views, table functions, table LETs) and the connections
//! behind them; a request reads those tables and nothing else, and writes
//! nothing. basalt holds that line: vent passes the SQL through as it came, its
//! values as `$name` params.
//!
//! The tables served are read from the prelude: each `CREATE VIEW` or
//! `CREATE MATERIALIZED VIEW ... REFRESH EVERY <n> <unit>`,
//! `CREATE FUNCTION ... RETURNS TABLE` and `LET <name> = TABLE`, with the `--`
//! comment lines right above it as its doc. A view's columns are asked of a
//! sandboxed kernel at start (`DESCRIBE SELECT * FROM <view>`), which also proves
//! the prelude loads: one basalt refuses stops vent before it serves. The listing
//! is `GET /v1/sql/tables`, and the description of the MCP `sql` tool.
//!
//! With a rules file each profile of callers has a prelude and kernels of its own
//! (`Served`). A changed prelude is served after a restart: the kernels hold it from their
//! start, and basalt confines a sandboxed kernel to the files it named then.

const std = @import("std");
const json = @import("../base/json.zig");
const clock = @import("../base/clock.zig");
const kernel = @import("../kernel/kernel.zig");
const protocol = @import("../kernel/protocol.zig");
const pool = @import("pool.zig");
const dialect = @import("dialect.zig");
const auth = @import("auth.zig");
const log = @import("log.zig");
const rules_mod = @import("rules.zig");

pub const Kind = enum { view, function, let };

pub const Table = struct {
    name: []const u8,
    kind: Kind,
    doc: ?[]const u8 = null,
    /// `[{"column":...,"type":...,"nullable":...}]` as the kernel answered it;
    /// null for a table function, whose columns depend on its arguments.
    columns: ?[]const u8 = null,
    /// How often a materialized view is brought up to date; null for any other table.
    every_ms: ?u64 = null,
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
            const materialized = std.ascii.eqlIgnoreCase(kind_word, "MATERIALIZED");
            if (materialized) kind_word = words.next() orelse "";
            const name = words.next() orelse "";
            if (std.ascii.eqlIgnoreCase(kind_word, "VIEW")) {
                found = .{ .name = name, .kind = .view };
                if (materialized) found.?.every_ms = rules_mod.refreshOf(text[@intFromPtr(raw.ptr) - @intFromPtr(text.ptr) ..]);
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

/// The SQL served: the prelude's tables, and with rules (rules.zig) what each
/// profile sees of them, its own prelude and kernels, opened when a caller of the
/// profile first asks.
pub const Served = struct {
    gpa: std.mem.Allocator,
    pools: *pool.Pools,
    timeout_ms: u64,
    base: Sql,
    rules: ?rules_mod.Rules = null,
    /// The views' columns, in `base`'s arena.
    columns: []const rules_mod.Columns = &.{},
    /// The prelude's folder, where its kernels run, and the private one that holds
    /// the preludes vent writes.
    dir: []const u8 = "",
    folder: []const u8 = "",
    log: ?*log.Log = null,
    mu: std.Thread.Mutex = .{},
    profiles: std.AutoHashMapUnmanaged(auth.Profile, *Sql) = .empty,

    /// The most profiles served at once: each keeps its prelude and kernels.
    const max_profiles = 1024;

    /// Opens the prelude at `path`; with `rules_path`, under its rules, the preludes
    /// written for them kept in `folder`.
    pub fn open(gpa: std.mem.Allocator, pools: *pool.Pools, path: []const u8, rules_path: ?[]const u8, folder: []const u8, timeout_ms: u64, lg: ?*log.Log, why: *Refusal) !Served {
        const rp = rules_path orelse return .{ .gpa = gpa, .pools = pools, .timeout_ms = timeout_ms, .base = try openSql(gpa, pools, path, null, timeout_ms, why), .log = lg };
        var ar = std.heap.ArenaAllocator.init(gpa);
        defer ar.deinit();
        const a = ar.allocator();
        const prelude = std.fs.cwd().readFileAlloc(a, path, 4 << 20) catch |e| return refuse(why, "cannot read the SQL prelude `{s}`: {s}", .{ path, @errorName(e) });
        const text = std.fs.cwd().readFileAlloc(a, rp, 4 << 20) catch |e| return refuse(why, "cannot read the SQL rules `{s}`: {s}", .{ rp, @errorName(e) });
        var rw = rules_mod.Refusal{};
        var rs = rules_mod.Rules.parse(gpa, prelude, text, rp, &rw) catch |e| return if (e == error.Refused) refuse(why, "{s}", .{rw.msg}) else e;
        errdefer rs.deinit();
        const file = try write(a, folder, "check", (try rs.generate(a, .{}, null)).text);
        var base = openSql(gpa, pools, path, file, timeout_ms, why) catch |e| {
            if (e != error.Refused) return e;
            var said: Refusal = undefined;
            said = why.*;
            said.msg = said.buf[0..why.msg.len];
            return refuse(why, "with the rules of `{s}`: {s}", .{ rp, said.msg[0..@min(said.msg.len, 900)] });
        };
        errdefer base.deinit();
        const ba = base.arena.allocator();
        const real = try std.fs.cwd().realpathAlloc(ba, path);
        const columns = try ba.alloc(rules_mod.Columns, base.tables.len);
        for (base.tables, columns) |t, *c| c.* = .{ .table = t.name, .names = try namesOf(ba, t.columns orelse "[]") };
        if (lg) |l| {
            const seen = try rs.open(a);
            var ln = l.line(gpa, .info);
            _ = ln.str("msg", "SQL rules loaded").str("rules", rp).int("ruled_tables", rs.ruled.len).int("open_tables", seen.tables.len).str("open", try std.mem.join(a, ",", seen.tables));
            ln.done();
            if (seen.beside.len > 0) {
                var w = l.line(gpa, .warn);
                _ = w.str("msg", "tables with no rule read what a ruled table reads: every caller sees them").str("tables", try std.mem.join(a, ",", seen.beside));
                w.done();
            }
        }
        return .{ .gpa = gpa, .pools = pools, .timeout_ms = timeout_ms, .base = base, .rules = rs, .columns = columns, .dir = std.fs.path.dirname(real) orelse ".", .folder = try ba.dupe(u8, folder), .log = lg };
    }

    pub fn deinit(self: *Served) void {
        var it = self.profiles.valueIterator();
        while (it.next()) |s| {
            s.*.deinit();
            self.gpa.destroy(s.*);
        }
        self.profiles.deinit(self.gpa);
        if (self.rules) |*r| r.deinit();
        self.base.deinit();
    }

    /// What the caller `who`, of profile `profile`, is served.
    pub fn of(self: *Served, profile: auth.Profile, who: rules_mod.Who) !*Sql {
        const rs = if (self.rules) |*r| r else return &self.base;
        self.mu.lock();
        defer self.mu.unlock();
        if (self.profiles.get(profile)) |s| return s;
        if (self.profiles.count() >= max_profiles) return error.TooManyProfiles;
        const s = try self.gpa.create(Sql);
        errdefer self.gpa.destroy(s);
        s.* = .{ .arena = .init(self.gpa), .pool = undefined, .hash = 0, .tables = &.{}, .listing = "", .describe = "", .functions = self.base.functions };
        errdefer s.deinit();
        const a = s.arena.allocator();
        const got = try rs.generate(a, who, self.columns);
        s.hash = std.hash.Wyhash.hash(0, got.text);
        var tables: std.ArrayList(Table) = .empty;
        next: for (self.base.tables) |t| {
            for (got.hidden) |h| if (std.ascii.eqlIgnoreCase(h, t.name)) continue :next;
            try tables.append(a, t);
        }
        s.tables = tables.items;
        s.listing = try writeListing(a, s.tables);
        s.describe = try writeDescribe(a, s.tables);
        const file = try write(a, self.folder, &std.fmt.bytesToHex(profile, .lower), got.text);
        s.pool = try self.pools.openSandbox(self.dir, file);
        try self.profiles.put(self.gpa, profile, s);
        const missing = try rs.lacks(a, who.attrs);
        if (missing.len > 0 and !rs.exempt(who.attrs)) if (self.log) |l| {
            var ln = l.line(self.gpa, .warn);
            _ = ln.str("msg", "a caller lacks attributes the SQL rules read: they are NULL to it, which meets no condition").str("caller", who.name orelse "").str("attributes", try std.mem.join(a, ",", missing));
            ln.done();
        };
        return s;
    }

    /// The column names in `json_columns`, a view's as `Table.columns` holds them.
    fn namesOf(a: std.mem.Allocator, json_columns: []const u8) ![]const []const u8 {
        const cols = try std.json.parseFromSliceLeaky([]const struct { column: []const u8 }, a, json_columns, .{ .ignore_unknown_fields = true });
        const out = try a.alloc([]const u8, cols.len);
        for (cols, out) |c, *o| o.* = c.column;
        return out;
    }

    /// Writes `text` as `<folder>/sql-<name>.sql`, for vent's user alone.
    fn write(a: std.mem.Allocator, folder: []const u8, name: []const u8, text: []const u8) ![]const u8 {
        const path = try std.fmt.allocPrint(a, "{s}/sql-{s}.sql", .{ folder, name });
        const f = try std.fs.cwd().createFile(path, .{ .mode = 0o600 });
        defer f.close();
        try f.writeAll(text);
        return std.fs.cwd().realpathAlloc(a, path);
    }
};

/// Opens the sandboxed pool for the prelude at `path` in `pools`, its kernels given
/// the file `written` in its place when there is one, and learns its tables, asking a
/// kernel for each view's columns within `timeout_ms`.
fn openSql(gpa: std.mem.Allocator, pools: *pool.Pools, path: []const u8, written: ?[]const u8, timeout_ms: u64, why: *Refusal) !Sql {
    var s = Sql{ .arena = .init(gpa), .pool = undefined, .hash = 0, .tables = &.{}, .listing = "", .describe = "", .functions = &.{} };
    errdefer s.deinit();
    const a = s.arena.allocator();
    const real = std.fs.cwd().realpathAlloc(a, path) catch |e| return refuse(why, "cannot find the SQL prelude `{s}`: {s}", .{ path, @errorName(e) });
    const text = std.fs.cwd().readFileAlloc(a, real, 4 << 20) catch |e| return refuse(why, "cannot read the SQL prelude `{s}`: {s}", .{ path, @errorName(e) });
    s.hash = std.hash.Wyhash.hash(0, text);
    s.tables = try tablesOf(a, text);
    if (s.tables.len == 0) return refuse(why, "the SQL prelude `{s}` declares no table: give it CREATE VIEW <name> AS SELECT ...", .{path});
    s.pool = try pools.openSandbox(std.fs.path.dirname(real) orelse ".", written orelse real);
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

test "sql.tablesOf: a materialized view is a view that says how often it is refreshed" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const text =
        \\-- Jobs by city.
        \\CREATE MATERIALIZED VIEW jobs REFRESH EVERY 1 MINUTE AS SELECT * FROM 's3://b/jobs.parquet';
        \\create or replace materialized view trade
        \\  refresh every 90 seconds -- soon
        \\  as SELECT * FROM 's3://b/trade/';
        \\CREATE VIEW plain AS SELECT 'REFRESH EVERY 5 MINUTES' AS t;
    ;
    const ts = try tablesOf(ar.allocator(), text);
    try std.testing.expectEqual(@as(usize, 3), ts.len);
    try std.testing.expectEqualStrings("jobs", ts[0].name);
    try std.testing.expectEqualStrings("Jobs by city.", ts[0].doc.?);
    try std.testing.expectEqual(Kind.view, ts[0].kind);
    try std.testing.expectEqual(@as(?u64, 60_000), ts[0].every_ms);
    try std.testing.expectEqualStrings("trade", ts[1].name);
    try std.testing.expectEqual(@as(?u64, 90_000), ts[1].every_ms);
    try std.testing.expectEqual(@as(?u64, null), ts[2].every_ms);
}

test "sql.scrub: paths and URLs in a message become <source>" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const got = try scrub(ar.allocator(), "cannot read 's3://vent-data/serve/x.parquet': 403, nor /srv/data/a.csv, at 1/2");
    try std.testing.expectEqualStrings("cannot read '<source>': 403, nor <source>, at 1/2", got);
}
