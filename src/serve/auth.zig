//! Who may call what: the keys file (`--keys`), one caller per line.
//!
//!     <name> <sha256 of its key, hex> <glob>[,<glob>...] [<option>=<value> ...]
//!     <name> cert <glob>[,<glob>...] [<option>=<value> ...]
//!
//! The first form is an API key, sent as `Authorization: Bearer <key>`. vent keeps
//! only its SHA-256, so the file holds no secret, and a key is random enough (32
//! bytes) that a fast hash is the right one. The second is a client certificate
//! whose common name is <name>, with `--tls-client-ca`. A glob is an endpoint name
//! in which `*` matches any run of characters, `/` included: `finance/*` is every
//! endpoint under finance/, `*` every endpoint. A line starting with `#` is a
//! comment. `vent key` and the admin API write the lines; nothing else need
//! touch the file.
//!
//! Options limit a caller, each at most once, in any order:
//!
//!     budget=<credits>    credits it may spend a calendar month (UTC), counted
//!                         from what its runs cost (ledger.zig)
//!     rate=<n>/<s|m|h|d>  requests it may make in that time, on each vent
//!     timeout=<duration>  how long one run may take, below --timeout
//!     scan=<size>         bytes one run may read from files, stores and URLs
//!     rows=<n>            rows one answer may hold, below --max-rows
//!     sql=yes             it may send its own SQL to /v1/sql
//!     cost=<yes|no>       whether its answers say what their run cost; when not
//!                         given, a caller with attributes is not told
//!
//! `attr.<name>=<value>` options say who the caller is, for rules on what it may
//! see: `attr.role=analyst attr.state=SP`. Callers with the same attributes are of
//! one profile, and an answer cached for one profile is never another's. What a run
//! read can tell of rows its caller may not see, a value that is there costing more
//! to look for than one that is not, hence `cost`.
//!
//! A key is checked against every key line in constant time, so the time an
//! answer takes says nothing about which keys exist.

const std = @import("std");
const units = @import("../base/units.zig");

pub const Kind = enum { key, cert };

/// Requests a caller may make in `window_ms`.
pub const Rate = struct { n: u32, window_ms: u64 };

/// What the options of a caller's line limit; null leaves the server's own.
pub const Limits = struct {
    budget: ?u64 = null,
    rate: ?Rate = null,
    timeout_ms: ?u64 = null,
    scan: ?u64 = null,
    rows: ?u64 = null,
    sql: bool = false,
    /// Whether answers tell what they cost; null tells a caller with no attributes.
    cost: ?bool = null,
};

/// One thing known of a caller: `role` is `analyst`.
pub const Attr = struct { name: []const u8, value: []const u8 };

/// The attributes a caller may have.
pub const max_attrs = 32;

/// What stands for a set of attributes in the response cache's keys; all zeros for none.
pub const Profile = [32]u8;

pub const no_profile: Profile = @splat(0);

/// The profile of `attrs`, which are sorted by name, and of the caller's `name` when
/// what it is answered depends on it.
pub fn profileOf(attrs: []const Attr, name: ?[]const u8) Profile {
    if (attrs.len == 0 and name == null) return no_profile;
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    for (attrs) |t| {
        h.update(t.name);
        h.update("=");
        h.update(t.value);
        h.update("\x00");
    }
    if (name) |n| {
        h.update("name=");
        h.update(n);
    }
    return h.finalResult();
}

pub const Caller = struct {
    name: []const u8,
    kind: Kind,
    hash: [32]u8 = [_]u8{0} ** 32,
    grants: []const []const u8,
    limits: Limits = .{},
    /// Sorted by name, each name once.
    attrs: []const Attr = &.{},

    /// Whether this caller's answers tell what their run cost.
    pub fn toldCost(self: *const Caller) bool {
        return self.limits.cost orelse (self.attrs.len == 0);
    }

    /// Whether this caller may call the endpoint `endpoint`.
    pub fn allows(self: *const Caller, endpoint: []const u8) bool {
        for (self.grants) |g| if (glob(g, endpoint)) return true;
        return false;
    }
};

pub const Keys = struct {
    arena: std.heap.ArenaAllocator,
    callers: []Caller,

    pub fn deinit(self: *Keys) void {
        self.arena.deinit();
    }

    /// The caller the key `presented` belongs to.
    pub fn byKey(self: *const Keys, presented: []const u8) ?*const Caller {
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(presented, &h, .{});
        var found: ?*const Caller = null;
        for (self.callers) |*c| {
            if (c.kind != .key) continue;
            if (std.crypto.timing_safe.eql([32]u8, c.hash, h)) found = c;
        }
        return found;
    }

    /// The caller a client certificate named `cn` is.
    pub fn byCert(self: *const Keys, cn: []const u8) ?*const Caller {
        for (self.callers) |*c| if (c.kind == .cert and std.mem.eql(u8, c.name, cn)) return c;
        return null;
    }

    pub fn named(self: *const Keys, name: []const u8) ?*const Caller {
        for (self.callers) |*c| if (std.mem.eql(u8, c.name, name)) return c;
        return null;
    }
};

pub const Refusal = struct {
    buf: [512]u8 = undefined,
    msg: []const u8 = "",
};

fn refuse(why: *Refusal, comptime fmt: []const u8, args: anytype) error{Refused} {
    why.msg = std.fmt.bufPrint(&why.buf, fmt, args) catch "the keys file was refused";
    return error.Refused;
}

/// Loads the keys file at `path`.
pub fn load(gpa: std.mem.Allocator, path: []const u8, why: *Refusal) !Keys {
    var keys = Keys{ .arena = .init(gpa), .callers = &.{} };
    errdefer keys.deinit();
    const a = keys.arena.allocator();
    const text = std.fs.cwd().readFileAlloc(a, path, 4 << 20) catch |e| return refuse(why, "cannot read the keys file `{s}`: {s}", .{ path, @errorName(e) });
    keys.callers = try parse(a, text, path, why);
    return keys;
}

pub fn parse(a: std.mem.Allocator, text: []const u8, path: []const u8, why: *Refusal) ![]Caller {
    var callers: std.ArrayList(Caller) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    var n: usize = 0;
    while (lines.next()) |raw| {
        n += 1;
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const name = fields.next().?;
        const secret = fields.next() orelse return refuse(why, "{s}:{d}: a line is `<name> <sha256> <globs>` or `<name> cert <globs>`", .{ path, n });
        const globs = fields.next() orelse return refuse(why, "{s}:{d}: `{s}` grants no endpoint; add globs such as `finance/*`", .{ path, n, clip(name) });
        if (!validName(name)) return refuse(why, "{s}:{d}: the name `{s}` takes letters, digits, `.`, `_`, `-` and `@`", .{ path, n, clip(name) });
        for (callers.items) |c| if (std.mem.eql(u8, c.name, name)) return refuse(why, "{s}:{d}: `{s}` is listed twice", .{ path, n, clip(name) });
        var c = Caller{ .name = name, .kind = .key, .grants = &.{} };
        if (std.mem.eql(u8, secret, "cert")) {
            c.kind = .cert;
        } else {
            if (secret.len != 64) return refuse(why, "{s}:{d}: `{s}`'s key hash is not 64 hex digits (the file keeps SHA-256 hashes, not keys)", .{ path, n, clip(name) });
            _ = std.fmt.hexToBytes(&c.hash, secret) catch return refuse(why, "{s}:{d}: `{s}`'s key hash is not hex", .{ path, n, clip(name) });
        }
        var gl: std.ArrayList([]const u8) = .empty;
        var it = std.mem.splitScalar(u8, globs, ',');
        while (it.next()) |g| {
            if (!validGlob(g)) return refuse(why, "{s}:{d}: `{s}` is not an endpoint glob (letters, digits, `-`, `_`, `/`, `*`, and `[` `]` of a path param)", .{ path, n, clip(g) });
            try gl.append(a, g);
        }
        c.grants = gl.items;
        var seen: std.EnumSet(Option) = .initEmpty();
        while (fields.next()) |f| {
            const eq = std.mem.indexOfScalar(u8, f, '=') orelse return refuse(why, "{s}:{d}: `{s}` is not an option; separate globs with `,` and no space, and give options as name=value ({s})", .{ path, n, clip(f), option_names });
            if (std.mem.startsWith(u8, f, attr_prefix)) {
                const t = Attr{ .name = f[attr_prefix.len..eq], .value = f[eq + 1 ..] };
                if (attrNamed(c.attrs, t.name) != null) return refuse(why, "{s}:{d}: `{s}` is given twice for `{s}`", .{ path, n, clip(f[0..eq]), clip(name) });
                c.attrs = setAttr(a, c.attrs, t) catch |e| return if (e == error.Bad) refuse(why, "{s}:{d}: `{s}`: {s}", .{ path, n, clip(f), attr_help }) else e;
                continue;
            }
            const opt = std.meta.stringToEnum(Option, f[0..eq]) orelse return refuse(why, "{s}:{d}: `{s}` is not an option; the options are {s}", .{ path, n, clip(f[0..eq]), option_names });
            if (seen.contains(opt)) return refuse(why, "{s}:{d}: `{s}` is given twice for `{s}`", .{ path, n, @tagName(opt), clip(name) });
            seen.insert(opt);
            setOption(&c.limits, opt, f[eq + 1 ..]) catch return refuse(why, "{s}:{d}: `{s}`: {s}", .{ path, n, clip(f), optionHelp(opt) });
        }
        try callers.append(a, c);
    }
    return callers.items;
}

pub const Option = enum { budget, rate, timeout, scan, rows, sql, cost };

pub const option_names = "budget, rate, timeout, scan, rows, sql, cost and attr.<name>";

pub const attr_prefix = "attr.";

/// What `$caller_<attribute>_list` ends in (rules.zig), so no attribute's name may.
pub const list_suffix = "_list";

pub const attr_help = "an attribute is attr.<name>=<value>: the name lower-case letters, digits and `_`, not starting with a digit, not ending in `_list`, and not `name`, which is the caller's own; the value up to 256 bytes with no space or control character; at most 32 of them";

pub fn validAttr(t: Attr) bool {
    if (std.mem.eql(u8, t.name, "name") or std.mem.endsWith(u8, t.name, list_suffix)) return false;
    if (t.name.len == 0 or t.name.len > 64 or std.ascii.isDigit(t.name[0])) return false;
    for (t.name) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '_')) return false;
    if (t.value.len == 0 or t.value.len > 256 or !std.unicode.utf8ValidateSlice(t.value)) return false;
    for (t.value) |ch| if (ch <= ' ' or ch == 0x7f) return false;
    return true;
}

fn attrNamed(attrs: []const Attr, name: []const u8) ?usize {
    for (attrs, 0..) |t, i| if (std.mem.eql(u8, t.name, name)) return i;
    return null;
}

/// `attrs` with `t` in its place by name, over one of that name; error.Bad when
/// `t` is no attribute or there are too many.
pub fn setAttr(a: std.mem.Allocator, attrs: []const Attr, t: Attr) error{ Bad, OutOfMemory }![]const Attr {
    if (!validAttr(t)) return error.Bad;
    const rest = try dropAttr(a, attrs, t.name);
    if (rest.len == max_attrs) return error.Bad;
    const out = try a.alloc(Attr, rest.len + 1);
    var i: usize = 0;
    while (i < rest.len and std.mem.lessThan(u8, rest[i].name, t.name)) : (i += 1) out[i] = rest[i];
    out[i] = t;
    @memcpy(out[i + 1 ..], rest[i..]);
    return out;
}

/// `attrs` without the one named `name`.
pub fn dropAttr(a: std.mem.Allocator, attrs: []const Attr, name: []const u8) error{OutOfMemory}![]const Attr {
    const at = attrNamed(attrs, name) orelse return attrs;
    return std.mem.concat(a, Attr, &.{ attrs[0..at], attrs[at + 1 ..] });
}

fn optionHelp(o: Option) []const u8 {
    return switch (o) {
        .budget => "budget takes the credits a month, a whole number",
        .rate => "rate takes requests per time, such as 60/m (s, m, h or d)",
        .timeout => "timeout takes a duration, such as 30s",
        .scan => "scan takes a size, such as 10GB",
        .rows => "rows takes a whole number above 0",
        .sql => "sql takes yes or no",
        .cost => "cost takes yes or no",
    };
}

/// Sets option `o` of `l` from its text; error.Bad when the text is not one.
pub fn setOption(l: *Limits, o: Option, v: []const u8) error{Bad}!void {
    switch (o) {
        .budget => l.budget = std.fmt.parseInt(u64, v, 10) catch return error.Bad,
        .rate => {
            const slash = std.mem.indexOfScalar(u8, v, '/') orelse return error.Bad;
            const count = std.fmt.parseInt(u32, v[0..slash], 10) catch return error.Bad;
            if (count == 0) return error.Bad;
            const per = v[slash + 1 ..];
            const window: u64 = if (std.mem.eql(u8, per, "s")) 1000 else if (std.mem.eql(u8, per, "m")) 60_000 else if (std.mem.eql(u8, per, "h")) 3_600_000 else if (std.mem.eql(u8, per, "d")) 86_400_000 else return error.Bad;
            l.rate = .{ .n = count, .window_ms = window };
        },
        .timeout => l.timeout_ms = (units.duration(v) orelse return error.Bad),
        .scan => l.scan = units.size(v) orelse return error.Bad,
        .rows => {
            const r = std.fmt.parseInt(u64, v, 10) catch return error.Bad;
            if (r == 0) return error.Bad;
            l.rows = r;
        },
        .sql => l.sql = try yesNo(v),
        .cost => l.cost = try yesNo(v),
    }
    if (l.timeout_ms) |ms| if (ms == 0) return error.Bad;
}

fn yesNo(v: []const u8) error{Bad}!bool {
    return if (std.mem.eql(u8, v, "yes")) true else if (std.mem.eql(u8, v, "no")) false else error.Bad;
}

/// Writes `c` as its keys file line, without the newline, options in a fixed order.
pub fn writeLine(w: *std.Io.Writer, c: *const Caller) !void {
    try w.writeAll(c.name);
    if (c.kind == .cert) try w.writeAll(" cert ") else try w.print(" {s} ", .{&std.fmt.bytesToHex(c.hash, .lower)});
    for (c.grants, 0..) |g, j| {
        if (j > 0) try w.writeByte(',');
        try w.writeAll(g);
    }
    try writeOptions(w, c);
}

/// The options of `c` that differ from the defaults, its attributes last, each with
/// a space before it.
pub fn writeOptions(w: *std.Io.Writer, c: *const Caller) !void {
    const l = c.limits;
    if (l.budget) |b| try w.print(" budget={d}", .{b});
    if (l.rate) |r| try w.print(" rate={d}/{s}", .{ r.n, switch (r.window_ms) {
        1000 => "s",
        60_000 => "m",
        3_600_000 => "h",
        else => "d",
    } });
    if (l.timeout_ms) |ms| if (ms % 1000 == 0) try w.print(" timeout={d}s", .{ms / 1000}) else try w.print(" timeout={d}ms", .{ms});
    if (l.scan) |s| try w.print(" scan={d}", .{s});
    if (l.rows) |r| try w.print(" rows={d}", .{r});
    if (l.sql) try w.writeAll(" sql=yes");
    if (l.cost) |x| try w.print(" cost={s}", .{if (x) "yes" else "no"});
    for (c.attrs) |t| try w.print(" " ++ attr_prefix ++ "{s}={s}", .{ t.name, t.value });
}

fn clip(s: []const u8) []const u8 {
    return s[0..@min(s.len, 64)];
}

pub fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > 128) return false;
    for (s) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '_' or ch == '-' or ch == '@')) return false;
    return true;
}

pub fn validGlob(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '/' or ch == '*' or ch == '[' or ch == ']')) return false;
    return true;
}

/// Whether `grants` cover endpoint `name`; null grants cover every one.
pub fn granted(grants: ?[]const []const u8, name: []const u8) bool {
    const gs = grants orelse return true;
    for (gs) |g| if (glob(g, name)) return true;
    return false;
}

/// Whether `pattern` matches `name`, `*` standing for any run of characters.
pub fn glob(pattern: []const u8, name: []const u8) bool {
    var p: usize = 0;
    var n: usize = 0;
    var star: ?usize = null;
    var mark: usize = 0;
    while (n < name.len) {
        if (p < pattern.len and pattern[p] == '*') {
            star = p;
            p += 1;
            mark = n;
        } else if (p < pattern.len and pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if (star) |s| {
            p = s + 1;
            mark += 1;
            n = mark;
        } else return false;
    }
    while (p < pattern.len and pattern[p] == '*') p += 1;
    return p == pattern.len;
}

pub const key_prefix = "vent_";
pub const key_len = key_prefix.len + 43;

/// A new random key: `vent_` and 32 random bytes in URL-safe base64.
pub fn newKey() [key_len]u8 {
    var raw: [32]u8 = undefined;
    std.crypto.random.bytes(&raw);
    defer std.crypto.secureZero(u8, &raw);
    var out: [key_len]u8 = undefined;
    @memcpy(out[0..key_prefix.len], key_prefix);
    _ = std.base64.url_safe_no_pad.Encoder.encode(out[key_prefix.len..], &raw);
    return out;
}

/// The hex SHA-256 the keys file holds for `key`.
pub fn hashHex(key: []const u8) [64]u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(key, &h, .{});
    return std.fmt.bytesToHex(h, .lower);
}

test "auth.glob: stars span any run, slashes included" {
    try std.testing.expect(glob("*", "a/b/c"));
    try std.testing.expect(glob("finance/*", "finance/revenue"));
    try std.testing.expect(glob("finance/*", "finance/eu/revenue"));
    try std.testing.expect(glob("orders/[id]", "orders/[id]") and glob("orders/*", "orders/[id]/items"));
    try std.testing.expect(!glob("orders/[id]", "orders/42"));
    try std.testing.expect(validGlob("orders/[id]") and !validGlob("orders/{id}"));
    try std.testing.expect(!glob("finance/*", "financed/x"));
    try std.testing.expect(!glob("finance/*", "hr/pay"));
    try std.testing.expect(glob("*/revenue", "finance/revenue"));
    try std.testing.expect(glob("a*b*c", "axxbyyc"));
    try std.testing.expect(!glob("a*b*c", "axxbyy"));
    try std.testing.expect(glob("hello", "hello"));
    try std.testing.expect(!glob("hello", "hello2"));
}

test "auth.parse: keys, certs, comments, and refusals with a line number" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const key = newKey();
    const text = try std.fmt.allocPrint(a, "# callers\nops {s} *\nalice cert finance/*,hello\n\n", .{hashHex(&key)});
    var why = Refusal{};
    const callers = try parse(a, text, "keys.txt", &why);
    try std.testing.expectEqual(@as(usize, 2), callers.len);
    const keys = Keys{ .arena = undefined, .callers = callers };
    try std.testing.expectEqualStrings("ops", keys.byKey(&key).?.name);
    try std.testing.expect(keys.byKey("vent_wrong") == null);
    try std.testing.expect(keys.byCert("alice").?.allows("finance/revenue"));
    try std.testing.expect(!keys.byCert("alice").?.allows("hr/pay"));
    try std.testing.expect(keys.byCert("ops") == null);
    const bad = [_]struct { []const u8, []const u8 }{
        .{ "ops abc *\n", "keys.txt:1: `ops`'s key hash is not 64 hex digits" },
        .{ "ops cert\n", "keys.txt:1: `ops` grants no endpoint" },
        .{ "a cert x\na cert y\n", "keys.txt:2: `a` is listed twice" },
        .{ "a cert x y\n", "keys.txt:1: `y` is not an option" },
        .{ "a cert x nope=1\n", "keys.txt:1: `nope` is not an option; the options are" },
        .{ "a cert x rate=5\n", "keys.txt:1: `rate=5`: rate takes requests per time" },
        .{ "a cert x budget=9 budget=9\n", "keys.txt:1: `budget` is given twice" },
        .{ "a cert x timeout=0\n", "keys.txt:1: `timeout=0`: timeout takes a duration" },
        .{ "a cert ../etc\n", "keys.txt:1: `../etc` is not an endpoint glob" },
        .{ "a b\n", "keys.txt:1: `a` grants no endpoint" },
    };
    for (bad) |b| {
        try std.testing.expectError(error.Refused, parse(a, b[0], "keys.txt", &why));
        if (!std.mem.startsWith(u8, why.msg, b[1])) {
            std.debug.print("got: {s}\n", .{why.msg});
            return error.TestWrongRefusal;
        }
    }
}

test "auth.newKey: prefixed, URL-safe, distinct" {
    const a = newKey();
    const b = newKey();
    try std.testing.expect(std.mem.startsWith(u8, &a, key_prefix));
    for (a[key_prefix.len..]) |ch| try std.testing.expect(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_');
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
}

fn fuzzKeys(_: void, input: []const u8) anyerror!void {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    var why = Refusal{};
    const callers = parse(ar.allocator(), input, "keys.txt", &why) catch return;
    for (callers) |c| try std.testing.expect(validName(c.name));
}

test "fuzz: auth.parse takes a keys file or refuses it, never a bad name" {
    try std.testing.fuzz({}, fuzzKeys, .{ .corpus = &.{ "ops 3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c *\nalice cert finance/*,hr/x\n# c\n", "a cert x\na cert y\n" } });
}

test "auth.parse: options limit a caller, and a line written back reads the same" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var why = Refusal{};
    const line = "bob cert funds/*,sql budget=500 rate=60/m timeout=20s scan=1073741824 rows=500 sql=yes";
    const callers = try parse(a, line, "keys.txt", &why);
    const l = callers[0].limits;
    try std.testing.expectEqual(@as(?u64, 500), l.budget);
    try std.testing.expectEqual(@as(u32, 60), l.rate.?.n);
    try std.testing.expectEqual(@as(u64, 60_000), l.rate.?.window_ms);
    try std.testing.expectEqual(@as(?u64, 20_000), l.timeout_ms);
    try std.testing.expectEqual(@as(?u64, 1 << 30), l.scan);
    try std.testing.expect(l.sql);
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeLine(&w, &callers[0]);
    try std.testing.expectEqualStrings(line, w.buffered());
    const plain = try parse(a, "ops cert *", "keys.txt", &why);
    try std.testing.expectEqual(Limits{}, plain[0].limits);
}

test "auth.parse: attributes make a profile, whatever their order" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var why = Refusal{};
    const callers = try parse(a, "a cert * attr.role=analyst attr.state=SP\nb cert * attr.state=SP sql=yes attr.role=analyst\nc cert * attr.role=analyst attr.state=RJ\nd cert *\ne cert * attr.city=São_Paulo cost=yes\nf cert * cost=no\n", "keys.txt", &why);
    const p = struct {
        fn of(c: Caller) Profile {
            return profileOf(c.attrs, null);
        }
    }.of;
    try std.testing.expectEqual(p(callers[0]), p(callers[1]));
    try std.testing.expect(!std.mem.eql(u8, &p(callers[0]), &p(callers[2])));
    try std.testing.expectEqual(no_profile, p(callers[3]));
    try std.testing.expect(!callers[0].toldCost() and callers[3].toldCost() and callers[4].toldCost() and !callers[5].toldCost());
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeLine(&w, &callers[1]);
    try std.testing.expectEqualStrings("b cert * sql=yes attr.role=analyst attr.state=SP", w.buffered());
    try std.testing.expect(!std.mem.eql(u8, &profileOf(&.{ .{ .name = "a", .value = "1" }, .{ .name = "b", .value = "2" } }, null), &profileOf(&.{.{ .name = "a", .value = "1b=2" }}, null)));
    const bad = [_][]const u8{ "attr.=x", "attr.Role=x", "attr.1a=x", "attr.a-b=x", "attr.a_list=x", "attr.name=x", "attr.role=", "attr.role=a\x07b", "attr.role=\xff", "attr.role=a attr.role=b" };
    for (bad) |b| try std.testing.expectError(error.Refused, parse(a, try std.fmt.allocPrint(a, "z cert * {s}\n", .{b}), "keys.txt", &why));
}
