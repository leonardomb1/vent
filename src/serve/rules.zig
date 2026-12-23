//! What each caller may see of the tables `/v1/sql` serves: the rules file
//! (`--sql-rules`), one rule a line, over the prelude's tables.
//!
//!     exempt role=admin
//!     salaries only role=hr,finance
//!     people rows sees_state(uf)
//!     people mask cpf = hide_cpf(cpf)
//!
//! `only` keeps a table to the callers one of whose attributes (auth.zig) has one of
//! the values; to any other it does not exist, nor does what the prelude builds on
//! it. `rows` is a condition a row meets to be seen, `mask` what a column shows
//! instead; both are SQL over the table's own columns, usually a call of a function
//! the prelude declares. A caller `exempt` names sees every table whole. Rules of one
//! table add up. A table with no rule is open.
//!
//! In the prelude and the rules, `$caller_<attribute>` is the caller's attribute and
//! `$caller_name` its name; one it does not have is NULL, which meets no condition.
//!
//! vent decides and basalt enforces: `generate` writes a profile's own prelude, the
//! attributes as LETs, which no request can bind or declare again, and each ruled
//! view wrapped in its rules. The kernels of the profile are sandboxed with it, so a
//! request has no other way to the table. A mask reads the column itself and a
//! caller's filter reads the mask.
//!
//! The endpoints are the operator's SQL and read files as they are, so rules do not
//! reach into them: one whose text, or a module's, names what a ruled table reads is
//! refused to every caller not exempt (`blocks`).

const std = @import("std");
const auth = @import("auth.zig");
const catalog = @import("catalog.zig");

pub const Refusal = struct {
    buf: [1024]u8 = undefined,
    msg: []const u8 = "",
};

fn refuse(why: *Refusal, comptime fmt: []const u8, args: anytype) error{Refused} {
    why.msg = std.fmt.bufPrint(&why.buf, fmt, args) catch "the SQL rules were refused";
    return error.Refused;
}

/// `role=hr,finance`: an attribute and the values that match.
const Match = struct {
    attr: []const u8,
    values: []const []const u8,

    fn meets(self: Match, attrs: []const auth.Attr) bool {
        for (attrs) |t| if (std.mem.eql(u8, t.name, self.attr)) {
            for (self.values) |v| if (std.mem.eql(u8, v, t.value)) return true;
        };
        return false;
    }
};

const Mask = struct { column: []const u8, expr: []const u8 };

const Ruled = struct {
    name: []const u8,
    only: std.ArrayList(Match) = .empty,
    rows: std.ArrayList([]const u8) = .empty,
    masks: std.ArrayList(Mask) = .empty,

    fn shapes(self: *const Ruled) bool {
        return self.rows.items.len + self.masks.items.len > 0;
    }
};

/// One statement of the prelude: its text without the `;`, and what it declares.
const Stmt = struct {
    text: []const u8,
    kind: enum { view, function, let, other } = .other,
    name: []const u8 = "",
    /// Where the declared name ends in `text`.
    after_name: usize = 0,
};

/// The caller a prelude is written for.
pub const Who = struct { name: ?[]const u8 = null, attrs: []const auth.Attr = &.{} };

/// A view's columns, in order.
pub const Columns = struct { table: []const u8, names: []const []const u8 };

pub const caller_prefix = "$caller_";

pub const Rules = struct {
    arena: std.heap.ArenaAllocator,
    stmts: []const Stmt,
    ruled: []Ruled,
    exempts: []const Match,
    /// The `$caller_<x>` read anywhere, each once.
    reads: []const []const u8,
    /// Text that names what a ruled table reads, for `blocks`.
    sources: []const []const u8,

    pub fn deinit(self: *Rules) void {
        self.arena.deinit();
    }

    /// Reads the rules `text` of the file shown as `path` over the prelude `prelude`.
    pub fn parse(gpa: std.mem.Allocator, prelude: []const u8, text: []const u8, path: []const u8, why: *Refusal) !Rules {
        var self = Rules{ .arena = .init(gpa), .stmts = &.{}, .ruled = &.{}, .exempts = &.{}, .reads = &.{}, .sources = &.{} };
        errdefer self.deinit();
        const a = self.arena.allocator();
        self.stmts = try statements(a, try a.dupe(u8, prelude));
        var ruled: std.ArrayList(Ruled) = .empty;
        var exempts: std.ArrayList(Match) = .empty;
        var lines = std.mem.splitScalar(u8, try a.dupe(u8, text), '\n');
        var n: usize = 0;
        while (lines.next()) |raw| {
            n += 1;
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            const name, const rest = word(line);
            if (std.mem.eql(u8, name, "exempt")) {
                try exempts.append(a, try match(a, rest, path, n, why));
                continue;
            }
            const verb, const what = word(rest);
            const kind = std.meta.stringToEnum(enum { only, rows, mask }, verb) orelse
                return refuse(why, "{s}:{d}: a rule is `<table> only <attribute>=<value>,...`, `<table> rows <condition>`, `<table> mask <column> = <expression>` or `exempt <attribute>=<value>,...`", .{ path, n });
            const st = self.declared(name) orelse return refuse(why, "{s}:{d}: the prelude declares no table `{s}`", .{ path, n, clip(name) });
            const r = for (ruled.items) |*x| {
                if (std.ascii.eqlIgnoreCase(x.name, name)) break x;
            } else blk: {
                try ruled.append(a, .{ .name = st.name });
                break :blk &ruled.items[ruled.items.len - 1];
            };
            if (kind != .only and st.kind != .view) return refuse(why, "{s}:{d}: `{s}` is no view, and only a view's rows and columns can be ruled; make it one, or keep it with `only`", .{ path, n, clip(name) });
            switch (kind) {
                .only => try r.only.append(a, try match(a, what, path, n, why)),
                .rows => {
                    if (!whole(what)) return refuse(why, "{s}:{d}: `{s}` is not one SQL condition", .{ path, n, clip(what) });
                    try r.rows.append(a, what);
                },
                .mask => {
                    const eq = std.mem.indexOfScalar(u8, what, '=') orelse return refuse(why, "{s}:{d}: a mask is `mask <column> = <expression>`", .{ path, n });
                    const column = std.mem.trim(u8, what[0..eq], " \t");
                    const expr = std.mem.trim(u8, what[eq + 1 ..], " \t");
                    if (!identifier(column)) return refuse(why, "{s}:{d}: `{s}` is not a column's name", .{ path, n, clip(column) });
                    if (!whole(expr)) return refuse(why, "{s}:{d}: `{s}` is not one SQL expression", .{ path, n, clip(expr) });
                    for (r.masks.items) |m| if (std.ascii.eqlIgnoreCase(m.column, column)) return refuse(why, "{s}:{d}: `{s}` of `{s}` is masked twice", .{ path, n, clip(column), clip(name) });
                    try r.masks.append(a, .{ .column = column, .expr = expr });
                },
            }
        }
        self.ruled = ruled.items;
        self.exempts = exempts.items;
        var reads: std.ArrayList([]const u8) = .empty;
        try readsOf(a, &reads, prelude);
        try readsOf(a, &reads, text);
        self.reads = reads.items;
        var sources: std.ArrayList([]const u8) = .empty;
        for (self.ruled) |r| {
            const before = sources.items.len;
            for (self.stmts) |*st| if (st.kind != .other and std.ascii.eqlIgnoreCase(st.name, r.name)) try self.sourcesOf(a, &sources, st, 0);
            if (sources.items.len == before) return refuse(why, "{s}: cannot tell what `{s}` reads from its declaration, so vent could not keep endpoints that read it from the callers it is ruled for; name its file or table in a FROM", .{ path, clip(r.name) });
        }
        self.sources = sources.items;
        return self;
    }

    fn declared(self: *const Rules, name: []const u8) ?*const Stmt {
        for (self.stmts) |*st| if (st.kind != .other and std.ascii.eqlIgnoreCase(st.name, name)) return st;
        return null;
    }

    fn ruleOf(self: *const Rules, name: []const u8) ?*const Ruled {
        for (self.ruled) |*r| if (std.ascii.eqlIgnoreCase(r.name, name)) return r;
        return null;
    }

    pub fn exempt(self: *const Rules, attrs: []const auth.Attr) bool {
        for (self.exempts) |m| if (m.meets(attrs)) return true;
        return false;
    }

    /// Whether what a caller is answered depends on its name.
    pub fn readsName(self: *const Rules) bool {
        return self.missing("name", &.{}) == false;
    }

    /// Whether `attrs` lack `name`; null when nothing reads it.
    fn missing(self: *const Rules, name: []const u8, attrs: []const auth.Attr) ?bool {
        for (self.reads) |r| if (std.mem.eql(u8, r, name)) {
            for (attrs) |t| if (std.mem.eql(u8, t.name, name)) return false;
            return !std.mem.eql(u8, name, "name");
        };
        return null;
    }

    /// The attributes read that `attrs` do not have.
    pub fn lacks(self: *const Rules, a: std.mem.Allocator, attrs: []const auth.Attr) ![]const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        for (self.reads) |r| if (self.missing(r, attrs) orelse false) try out.append(a, r);
        return out.items;
    }

    pub const Written = struct {
        text: []const u8,
        /// The declared names it leaves out.
        hidden: []const []const u8,
    };

    /// The prelude for `who`, the `known` columns of a masked view written out, so one
    /// its source gains later is not seen before a rule can be made for it. Without
    /// `known`, one that holds every rule and hides no table, to try them all and learn
    /// the columns.
    pub fn generate(self: *const Rules, a: std.mem.Allocator, who: Who, known: ?[]const Columns) !Written {
        const check = known == null;
        const free = !check and self.exempt(who.attrs);
        var hidden: std.ArrayList([]const u8) = .empty;
        if (!check and !free) for (self.ruled) |r| for (r.only.items) |m| if (!m.meets(who.attrs)) {
            if (!listed(hidden.items, r.name)) try hidden.append(a, r.name);
        };
        var grew = hidden.items.len > 0;
        while (grew) {
            grew = false;
            for (self.stmts) |*st| {
                if (st.name.len == 0 or listed(hidden.items, st.name)) continue;
                if (try mentions(st.text[st.after_name..], hidden.items)) {
                    try hidden.append(a, st.name);
                    grew = true;
                }
            }
        }
        var aw = std.Io.Writer.Allocating.init(a);
        const w = &aw.writer;
        for (self.reads) |r| {
            try w.print("LET {s}{s} = ", .{ caller_prefix[1..], r });
            const value: ?[]const u8 = if (std.mem.eql(u8, r, "name")) who.name else for (who.attrs) |t| {
                if (std.mem.eql(u8, t.name, r)) break t.value;
            } else null;
            if (value) |v| try quote(w, v) else try w.writeAll("CAST(NULL AS STRING)");
            try w.writeAll(";\n");
        }
        for (self.stmts) |*st| {
            if (st.name.len > 0 and listed(hidden.items, st.name)) continue;
            const r = if (st.kind == .view and !free) self.ruleOf(st.name) else null;
            if (r == null or !r.?.shapes()) {
                try w.print("{s};\n", .{st.text});
                continue;
            }
            const query = st.text[afterAs(st).?..];
            try w.print("CREATE OR REPLACE VIEW {s} AS SELECT ", .{st.name});
            const masks = r.?.masks.items;
            if (masks.len == 0) {
                try w.writeByte('*');
            } else if (known) |all| {
                const names = for (all) |c| {
                    if (std.ascii.eqlIgnoreCase(c.table, st.name)) break c.names;
                } else return error.ColumnsUnknown;
                for (names, 0..) |c, i| {
                    if (i > 0) try w.writeAll(", ");
                    for (masks) |m| {
                        if (std.ascii.eqlIgnoreCase(m.column, c)) break try w.print("({s}) AS ", .{m.expr});
                    }
                    try w.writeByte('"');
                    for (c) |ch| try w.writeAll(if (ch == '"') "\"\"" else &.{ch});
                    try w.writeByte('"');
                }
            } else {
                for (masks, 0..) |m, i| try w.print("{s}({s}) AS {s}", .{ if (i == 0) "* REPLACE (" else ", ", m.expr, m.column });
                try w.writeByte(')');
            }
            try w.print(" FROM (\n{s}\n) AS {s}", .{ query, st.name });
            for (r.?.rows.items, 0..) |c, i| try w.print("{s}({s})", .{ if (i == 0) " WHERE " else " AND ", c });
            try w.writeAll(";\n");
        }
        return .{ .text = aw.written(), .hidden = hidden.items };
    }

    /// Whether the endpoint `ep` is kept from a caller with `attrs`: it reads what a
    /// ruled table reads, and no rule holds there.
    pub fn blocks(self: *const Rules, attrs: []const auth.Attr, ep: *const catalog.Endpoint) bool {
        if (self.ruled.len == 0 or self.exempt(attrs)) return false;
        const includes = std.ascii.indexOfIgnoreCase(ep.text, "@include") != null;
        if (includes and std.mem.indexOf(u8, ep.text, "..") != null) return true;
        for (self.sources) |s| {
            if (std.ascii.indexOfIgnoreCase(ep.text, s) != null) return true;
            if (includes and std.ascii.indexOfIgnoreCase(ep.modules, s) != null) return true;
        }
        return false;
    }

    /// Declared tables with no rule, and those of them that read what a ruled one does.
    pub fn open(self: *const Rules, a: std.mem.Allocator) !struct { tables: []const []const u8, beside: []const []const u8 } {
        var tables: std.ArrayList([]const u8) = .empty;
        var beside: std.ArrayList([]const u8) = .empty;
        for (self.stmts) |*st| {
            if (st.kind == .other or self.ruleOf(st.name) != null) continue;
            try tables.append(a, st.name);
            for (self.sources) |s| if (std.ascii.indexOfIgnoreCase(st.text, s) != null) {
                try beside.append(a, st.name);
                break;
            };
        }
        return .{ .tables = tables.items, .beside = beside.items };
    }

    /// What `st` reads: each path as text that a query reading it holds, each
    /// connection's table, and those of the declared tables it reads itself.
    fn sourcesOf(self: *const Rules, a: std.mem.Allocator, out: *std.ArrayList([]const u8), st: *const Stmt, depth: usize) !void {
        if (depth > 16) return;
        var lx = Lexer{ .s = st.text, .i = st.after_name };
        while (lx.next()) |t| switch (t.kind) {
            .string => if (std.mem.indexOf(u8, t.text, "://") != null) if (stem(t.text[1 .. t.text.len - 1])) |s| try addOnce(a, out, s),
            .name => {
                if (self.declared(t.text)) |d| {
                    if (d != st) try self.sourcesOf(a, out, d, depth + 1);
                    continue;
                }
                if (!std.ascii.eqlIgnoreCase(t.text, "from") and !std.ascii.eqlIgnoreCase(t.text, "join")) continue;
                var look = lx;
                const first = look.next() orelse continue;
                if (first.kind == .string) {
                    if (stem(first.text[1 .. first.text.len - 1])) |s| try addOnce(a, out, s);
                    continue;
                }
                if (first.kind != .name or self.declared(first.text) != null) continue;
                var end = look.i;
                const in_call = look;
                if (look.next()) |p| if (p.kind == .mark and p.text[0] == '(') {
                    const arg = look.next() orelse continue;
                    if (arg.kind == .string) if (stem(arg.text[1 .. arg.text.len - 1])) |s| try addOnce(a, out, s);
                    continue;
                };
                look = in_call;
                while (look.next()) |d| {
                    if (d.kind != .mark or d.text[0] != '.') break;
                    const part = look.next() orelse break;
                    end = look.i;
                    if (part.kind != .name) break;
                }
                const start = first.at;
                if (std.mem.indexOfScalar(u8, st.text[start..end], '.')) |_| try addOnce(a, out, st.text[start..end]);
            },
            .mark => {},
        };
    }
};

fn addOnce(a: std.mem.Allocator, out: *std.ArrayList([]const u8), s: []const u8) !void {
    for (out.items) |x| if (std.mem.eql(u8, x, s)) return;
    try out.append(a, s);
}

/// The part of the path `p` any query of the same data holds: up to its first
/// wildcard or placeholder, without its extension; a local path's last name, as
/// where it is read from changes the rest. Null for text that is no path.
fn stem(p: []const u8) ?[]const u8 {
    const remote = std.mem.indexOf(u8, p, "://") != null;
    const cut = std.mem.indexOfAny(u8, p, "*?{$") orelse p.len;
    if (!remote and std.mem.indexOfAny(u8, p, "/.") == null) return null;
    var s = std.mem.trimRight(u8, p[0..cut], "/");
    if (cut < p.len and !std.mem.endsWith(u8, p[0..cut], "/")) if (std.mem.lastIndexOfScalar(u8, s, '/')) |sl| {
        s = s[0..sl];
    };
    const base = if (std.mem.lastIndexOfScalar(u8, s, '/')) |sl| sl + 1 else 0;
    if (std.mem.lastIndexOfScalar(u8, s[base..], '.')) |dot| if (dot > 0) {
        s = s[0 .. base + dot];
    };
    if (!remote) s = s[base..];
    return if (s.len == 0) null else s;
}

fn listed(names: []const []const u8, name: []const u8) bool {
    for (names) |x| if (std.ascii.eqlIgnoreCase(x, name)) return true;
    return false;
}

/// Whether `text` names one of `names`, strings and comments aside.
fn mentions(text: []const u8, names: []const []const u8) !bool {
    var lx = Lexer{ .s = text };
    while (lx.next()) |t| if (t.kind == .name and listed(names, t.text)) return true;
    return false;
}

fn readsOf(a: std.mem.Allocator, out: *std.ArrayList([]const u8), text: []const u8) !void {
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, text, i, caller_prefix)) |at| {
        var end = at + caller_prefix.len;
        while (end < text.len and wordy(text[end])) end += 1;
        i = end;
        const name = text[at + caller_prefix.len .. end];
        if (name.len > 0) try addOnce(a, out, try a.dupe(u8, name));
    }
}

/// Writes `v` as a SQL string. A `$` is written on its own, so nothing in it reads
/// as a placeholder.
fn quote(w: *std.Io.Writer, v: []const u8) !void {
    try w.writeByte('\'');
    for (v) |c| switch (c) {
        '\'' => try w.writeAll("''"),
        '$' => try w.writeAll("$' || '"),
        else => try w.writeByte(c),
    };
    try w.writeByte('\'');
}

fn match(a: std.mem.Allocator, s: []const u8, path: []const u8, n: usize, why: *Refusal) !Match {
    const eq = std.mem.indexOfScalar(u8, s, '=') orelse return refuse(why, "{s}:{d}: `{s}` is not `<attribute>=<value>,...`", .{ path, n, clip(s) });
    const attr = std.mem.trim(u8, s[0..eq], " \t");
    var values: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, s[eq + 1 ..], ',');
    while (it.next()) |v| {
        const t = auth.Attr{ .name = attr, .value = std.mem.trim(u8, v, " \t") };
        if (!auth.validAttr(t)) return refuse(why, "{s}:{d}: `{s}` is not `<attribute>=<value>,...`, as a key's attr.<name>=<value> is written", .{ path, n, clip(s) });
        try values.append(a, t.value);
    }
    return .{ .attr = attr, .values = values.items };
}

fn clip(s: []const u8) []const u8 {
    return s[0..@min(s.len, 80)];
}

fn wordy(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

fn identifier(s: []const u8) bool {
    if (s.len == 0 or std.ascii.isDigit(s[0])) return false;
    for (s) |c| if (!wordy(c)) return false;
    return true;
}

/// The first word of `s` and what follows it.
fn word(s: []const u8) struct { []const u8, []const u8 } {
    const end = std.mem.indexOfAny(u8, s, " \t") orelse s.len;
    return .{ s[0..end], std.mem.trim(u8, s[end..], " \t") };
}

/// Whether `s` is one expression: something, its parentheses its own, no `;` and no
/// comment, so it stays inside the parentheses it is written in.
fn whole(s: []const u8) bool {
    var lx = Lexer{ .s = s };
    var depth: usize = 0;
    var n: usize = 0;
    while (lx.next()) |t| : (n += 1) if (t.kind == .mark) switch (t.text[0]) {
        '(' => depth += 1,
        ')' => {
            if (depth == 0) return false;
            depth -= 1;
        },
        ';' => return false,
        else => {},
    };
    return n > 0 and depth == 0 and !lx.commented and !lx.torn;
}

/// SQL as names, strings and single marks, comments passed over.
const Lexer = struct {
    s: []const u8,
    i: usize = 0,
    commented: bool = false,
    /// A string or comment that never ended.
    torn: bool = false,

    const Token = struct { kind: enum { name, string, mark }, text: []const u8, at: usize };

    fn next(self: *Lexer) ?Token {
        const s = self.s;
        while (self.i < s.len) {
            const at = self.i;
            const c = s[at];
            if (std.ascii.isWhitespace(c)) {
                self.i += 1;
            } else if (std.mem.startsWith(u8, s[at..], "--")) {
                self.commented = true;
                self.i = std.mem.indexOfScalarPos(u8, s, at, '\n') orelse s.len;
            } else if (std.mem.startsWith(u8, s[at..], "/*")) {
                self.commented = true;
                self.i = if (std.mem.indexOfPos(u8, s, at + 2, "*/")) |e| e + 2 else blk: {
                    self.torn = true;
                    break :blk s.len;
                };
            } else if (c == '\'' or c == '"') {
                var e = at + 1;
                while (true) : (e += 1) {
                    if (e >= s.len) {
                        self.torn = true;
                        self.i = s.len;
                        return null;
                    }
                    if (s[e] != c) continue;
                    if (e + 1 < s.len and s[e + 1] == c) e += 1 else break;
                }
                self.i = e + 1;
                return .{ .kind = if (c == '"') .name else .string, .text = if (c == '"') s[at + 1 .. e] else s[at .. e + 1], .at = at };
            } else if (wordy(c) or c >= 0x80) {
                while (self.i < s.len and (wordy(s[self.i]) or s[self.i] >= 0x80)) self.i += 1;
                return .{ .kind = .name, .text = s[at..self.i], .at = at };
            } else {
                self.i += 1;
                return .{ .kind = .mark, .text = s[at .. at + 1], .at = at };
            }
        }
        return null;
    }
};

/// `text` cut at its top-level `;`s, each statement with the name it declares.
fn statements(a: std.mem.Allocator, text: []const u8) ![]const Stmt {
    var out: std.ArrayList(Stmt) = .empty;
    var lx = Lexer{ .s = text };
    var from: usize = 0;
    var any = false;
    while (true) {
        const t = lx.next();
        if (t) |x| if (x.kind != .mark or x.text[0] != ';') {
            any = true;
            continue;
        };
        const end = if (t) |x| x.at else text.len;
        if (any) try out.append(a, statement(text[from..end]));
        if (t == null) return out.items;
        from = lx.i;
        any = false;
    }
}

fn statement(text: []const u8) Stmt {
    var st = Stmt{ .text = text };
    var lx = Lexer{ .s = text };
    const first = lx.next() orelse return st;
    if (std.ascii.eqlIgnoreCase(first.text, "let")) {
        const name = lx.next() orelse return st;
        st.kind = .let;
        st.name = name.text;
        st.after_name = lx.i;
        return st;
    }
    if (!std.ascii.eqlIgnoreCase(first.text, "create")) return st;
    var kind = lx.next() orelse return st;
    if (std.ascii.eqlIgnoreCase(kind.text, "or")) {
        _ = lx.next();
        kind = lx.next() orelse return st;
    }
    const name = lx.next() orelse return st;
    if (std.ascii.eqlIgnoreCase(kind.text, "view")) {
        st.after_name = lx.i;
        if (afterAs(&st) == null) return st;
        st.kind = .view;
    } else if (std.ascii.eqlIgnoreCase(kind.text, "function")) {
        st.kind = .function;
    } else return st;
    st.name = name.text;
    st.after_name = lx.i;
    return st;
}

/// Where a view's query starts, past its `AS`.
fn afterAs(st: *const Stmt) ?usize {
    var lx = Lexer{ .s = st.text, .i = st.after_name };
    const as = lx.next() orelse return null;
    return if (std.ascii.eqlIgnoreCase(as.text, "as")) lx.i else null;
}

const test_prelude =
    \\CREATE CONNECTION pg TYPE postgres OPTIONS (host = 'db;1');
    \\CREATE FUNCTION sees_state(uf) AS $uf = $caller_state;
    \\CREATE FUNCTION hide(v) AS '***' || right($v, 2);
    \\-- People; one row each.
    \\CREATE VIEW people AS SELECT * FROM 's3://b/serve/people/*.parquet' -- it's all
    \\;
    \\create or replace view Salaries as (SELECT * FROM pg.public.pay);
    \\/* on it; */ CREATE VIEW pay_by_year AS SELECT year, sum(pay) AS pay FROM salaries GROUP BY year;
    \\CREATE VIEW cities AS SELECT id, 'salaries' AS note, replace(x, 'N/A', 'a.b') AS x FROM 'data/cities.csv';
    \\CREATE FUNCTION pay_of(y INT) RETURNS TABLE AS SELECT * FROM pay_by_year WHERE year = $y;
    \\LET top = TABLE (SELECT * FROM cities)
;

fn attrs2(role: []const u8, state: []const u8) [2]auth.Attr {
    return .{ .{ .name = "role", .value = role }, .{ .name = "state", .value = state } };
}

test "rules.generate: rows and masks wrap the view, `only` takes the table and what is built on it, exempt sees all" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var why = Refusal{};
    var r = try Rules.parse(std.testing.allocator, test_prelude, "# who sees what\nexempt role=admin,root\npeople rows sees_state(uf)\nPEOPLE rows age > 17\npeople mask cpf = hide(cpf)\npeople mask phone = NULL\nsalaries only role=hr\n", "r", &why);
    defer r.deinit();
    const an = attrs2("analyst", "S'P$x");
    const cols = [_]Columns{.{ .table = "people", .names = &.{ "id", "cpf", "od\"d", "phone" } }};
    const got = try r.generate(a, .{ .attrs = &an }, &cols);
    try std.testing.expect(std.mem.startsWith(u8, got.text, "LET caller_state = 'S''P$' || 'x';\n"));
    try std.testing.expect(std.mem.indexOf(u8, got.text, "CREATE OR REPLACE VIEW people AS SELECT \"id\", (hide(cpf)) AS \"cpf\", \"od\"\"d\", (NULL) AS \"phone\" FROM (\n SELECT * FROM 's3://b/serve/people/*.parquet' -- it's all\n\n) AS people WHERE (sees_state(uf)) AND (age > 17);") != null);
    try std.testing.expectEqual(@as(usize, 3), got.hidden.len);
    for ([_][]const u8{ "public.pay", "pay_by_year", "pay_of" }) |gone| try std.testing.expect(std.mem.indexOf(u8, got.text, gone) == null);
    for ([_][]const u8{ "CREATE CONNECTION pg", "VIEW cities", "LET top" }) |kept| try std.testing.expect(std.mem.indexOf(u8, got.text, kept) != null);
    const hr = attrs2("hr", "SP");
    try std.testing.expectEqual(@as(usize, 0), (try r.generate(a, .{ .attrs = &hr }, &cols)).hidden.len);
    const root = attrs2("root", "SP");
    const all = try r.generate(a, .{ .attrs = &root }, &cols);
    try std.testing.expect(std.mem.indexOf(u8, all.text, "(hide(") == null and all.hidden.len == 0);
    const nobody = try r.generate(a, .{}, &cols);
    try std.testing.expect(std.mem.startsWith(u8, nobody.text, "LET caller_state = CAST(NULL AS STRING);\n"));
    try std.testing.expectEqual(@as(usize, 0), (try r.generate(a, .{}, null)).hidden.len);
    try std.testing.expectEqual(@as(usize, 1), (try r.lacks(a, &.{})).len);
    const seen = try r.open(a);
    try std.testing.expectEqual(@as(usize, 0), seen.beside.len);
    try std.testing.expect(listed(seen.tables, "cities") and !listed(seen.tables, "people"));
}

test "rules.blocks: an endpoint that reads what a ruled table reads is kept from callers not exempt" {
    var why = Refusal{};
    var r = try Rules.parse(std.testing.allocator, test_prelude, "exempt role=admin\npeople rows sees_state(uf)\nsalaries only role=hr\ncities only role=hr\n", "r", &why);
    defer r.deinit();
    const Case = struct { []const u8, []const u8, bool };
    try std.testing.expectEqual(@as(usize, 3), r.sources.len);
    const an = attrs2("analyst", "SP");
    const admin = attrs2("admin", "SP");
    for ([_]Case{
        .{ "SELECT * FROM 's3://b/serve/people/${year}.parquet'", "", true },
        .{ "SELECT * FROM 's3://b/serve/people.parquet'", "", true },
        .{ "SELECT * FROM PG.public.pay", "", true },
        .{ "SELECT * FROM '../../x/cities.csv'", "", true },
        .{ "SELECT * FROM 's3://b/serve/fuel.parquet'", "FROM 's3://b/serve/people/1.parquet'", false },
        .{ "@include '_lib/p.sql'\nSELECT * FROM p", "FROM 's3://b/serve/people/1.parquet'", true },
        .{ "@include '../p.sql'\nSELECT 1", "", true },
    }) |c| {
        const ep = catalog.Endpoint{ .name = "e", .path = "", .dir = "", .script_json = "", .params = &.{}, .text = c[0], .modules = c[1] };
        try std.testing.expectEqual(c[2], r.blocks(&an, &ep));
        try std.testing.expectEqual(c[2], r.blocks(&.{}, &ep));
        try std.testing.expect(!r.blocks(&admin, &ep));
    }
}

test "rules.parse: the refusals name the line and what is wrong" {
    var why = Refusal{};
    const Bad = struct { []const u8, []const u8 };
    for ([_]Bad{
        .{ "nope rows a", "r:1: the prelude declares no table `nope`" },
        .{ "\npeople hide cpf", "r:2: a rule is `<table> only" },
        .{ "people rows a) OR (true", "r:1: `a) OR (true` is not one SQL condition" },
        .{ "people rows true -- all", "r:1: `true -- all` is not one" },
        .{ "people rows a = 'x", "r:1: `a = 'x` is not one" },
        .{ "people rows a; b", "r:1: `a; b` is not one" },
        .{ "people rows", "r:1: `` is not one" },
        .{ "people mask cpf", "r:1: a mask is" },
        .{ "people mask a b = 1", "r:1: `a b` is not a column's name" },
        .{ "people mask a = 1\npeople mask A = 2", "r:2: `A` of `people` is masked twice" },
        .{ "pay_of rows year = 1", "r:1: `pay_of` is no view" },
        .{ "people only role", "r:1: `role` is not `<attribute>=" },
        .{ "exempt Role=x", "r:1: `Role=x` is not `<attribute>=" },
    }) |b| {
        try std.testing.expectError(error.Refused, Rules.parse(std.testing.allocator, test_prelude, b[0], "r", &why));
        if (!std.mem.startsWith(u8, why.msg, b[1])) {
            std.debug.print("got: {s}\n", .{why.msg});
            return error.TestWrongRefusal;
        }
    }
    try std.testing.expectError(error.Refused, Rules.parse(std.testing.allocator, "CREATE VIEW v AS SELECT 1 AS a;", "v rows a = 1", "r", &why));
    try std.testing.expect(std.mem.startsWith(u8, why.msg, "r: cannot tell what `v` reads"));
}

fn fuzzRules(_: void, input: []const u8) anyerror!void {
    const cut = std.mem.indexOfScalar(u8, input, 0) orelse return;
    var why = Refusal{};
    var r = Rules.parse(std.testing.allocator, input[0..cut], input[cut + 1 ..], "r", &why) catch return;
    defer r.deinit();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    _ = try r.generate(ar.allocator(), .{}, null);
}

test "fuzz: rules.parse takes any prelude and rules, or refuses them" {
    try std.testing.fuzz({}, fuzzRules, .{ .corpus = &.{ test_prelude ++ "\x00people rows sees_state(uf)\n", "CREATE VIEW a AS SELECT 'x\x00a rows 1" } });
}
