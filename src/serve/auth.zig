//! Who may call what: the keys file (`--keys`), one caller per line.
//!
//!     <name> <sha256 of its key, hex> <glob>[,<glob>...]
//!     <name> cert <glob>[,<glob>...]
//!
//! The first form is an API key, sent as `Authorization: Bearer <key>`. vent keeps
//! only its SHA-256, so the file holds no secret, and a key is random enough (32
//! bytes) that a fast hash is the right one. The second is a client certificate
//! whose common name is <name>, with `--tls-client-ca`. A glob is an endpoint name
//! in which `*` matches any run of characters, `/` included: `finance/*` is every
//! endpoint under finance/, `*` every endpoint. A line starting with `#` is a
//! comment. `vent key new` writes the lines; nothing else need touch the file.
//!
//! A key is checked against every key line in constant time, so the time an
//! answer takes says nothing about which keys exist.

const std = @import("std");

pub const Kind = enum { key, cert };

pub const Caller = struct {
    name: []const u8,
    kind: Kind,
    hash: [32]u8 = [_]u8{0} ** 32,
    grants: []const []const u8,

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
        if (fields.next() != null) return refuse(why, "{s}:{d}: a line has three fields; separate globs with `,` and no space", .{ path, n });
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
        try callers.append(a, c);
    }
    return callers.items;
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
        .{ "a cert x y\n", "keys.txt:1: a line has three fields" },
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
