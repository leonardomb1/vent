//! Changes to the keys file (auth.zig), for `vent key` and the admin API.
//!
//! A keys file reached by a symlink is changed where it points. Each change holds
//! a lock on the file's directory from the read to the rename, so two writers
//! never lose each other's change, and writes the whole file anew: a temporary
//! file beside it, under a random name and created exclusively, so nothing planted
//! there is followed, with the file's mode and owner, synced, then renamed over
//! it, so a reader sees the old file or the new one whole. A missing file is
//! created readable by its owner only. An owner that cannot be kept refuses the
//! change: the file would be the writer's, which vent may not read. A caller's
//! line is changed in place and every other line, comments included, is kept.

const std = @import("std");
const auth = @import("auth.zig");

pub const Refusal = auth.Refusal;

fn refuse(why: *Refusal, comptime fmt: []const u8, args: anytype) error{Refused} {
    why.msg = std.fmt.bufPrint(&why.buf, fmt, args) catch "the keys file change was refused";
    return error.Refused;
}

/// The keys file: the directory holding it, locked, and its name there.
pub const File = struct {
    dir: std.fs.Dir,
    base: []const u8,
    shown: []const u8,

    /// Lets go of the lock.
    pub fn close(self: *File) void {
        self.dir.close();
    }

    /// The file's text, "" when it does not exist yet, refused when it does not parse.
    pub fn read(self: *const File, a: std.mem.Allocator, why: *Refusal) ![]const u8 {
        const text = self.dir.readFileAlloc(a, self.base, 4 << 20) catch |e| switch (e) {
            error.FileNotFound => return "",
            else => return refuse(why, "cannot read `{s}`: {s}", .{ self.shown, @errorName(e) }),
        };
        _ = try auth.parse(a, text, self.shown, why);
        return text;
    }

    /// Puts `text` in place of the file, as the header says.
    pub fn replace(self: *const File, text: []const u8, why: *Refusal) !void {
        replaceFile(self.*, text) catch |e| {
            if (e == error.OwnerNotKept) return refuse(why, "cannot keep the owner of `{s}`: change it as its owner or as root; nothing was changed", .{self.shown});
            return refuse(why, "cannot write `{s}`: {s}", .{ self.shown, @errorName(e) });
        };
    }
};

/// The symlinks a keys file may be behind, as many as Linux follows.
const max_links = 40;

/// Where `path` points, its symlinks read by name. realpath asks for the open
/// file's own path, which is `<path> (deleted)` once another change has renamed
/// a new file over it, and that would be written instead.
fn target(a: std.mem.Allocator, path: []const u8, why: *Refusal) ![]const u8 {
    var at = path;
    for (0..max_links) |hop| {
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const to = std.fs.cwd().readLink(at, &buf) catch |e| switch (e) {
            error.NotLink => return at,
            error.FileNotFound => if (hop == 0) return at else return refuse(why, "`{s}` is a symlink to a file that does not exist; create it, or point --keys at it", .{path}),
            else => return refuse(why, "cannot resolve `{s}`: {s}", .{ path, @errorName(e) }),
        };
        at = if (std.fs.path.isAbsolute(to)) try a.dupe(u8, to) else try std.fs.path.join(a, &.{ std.fs.path.dirname(at) orelse ".", to });
    }
    return refuse(why, "cannot resolve `{s}`: too many symlinks", .{path});
}

/// Opens and locks the keys file at `path`, which need not exist yet.
pub fn open(a: std.mem.Allocator, path: []const u8, why: *Refusal) !File {
    const real = try target(a, path, why);
    var dir = std.fs.cwd().openDir(std.fs.path.dirname(real) orelse ".", .{ .iterate = true }) catch |e|
        return refuse(why, "cannot open the directory of `{s}`: {s}", .{ path, @errorName(e) });
    errdefer dir.close();
    std.posix.flock(dir.fd, std.posix.LOCK.EX) catch |e| return refuse(why, "cannot lock the directory of `{s}`: {s}", .{ path, @errorName(e) });
    return .{ .dir = dir, .base = std.fs.path.basename(real), .shown = path };
}

/// What a new caller is: an API key (its hash), or a certificate name.
pub const New = struct {
    name: []const u8,
    hash: ?[32]u8,
    grants: []const []const u8,
    limits: auth.Limits = .{},
    attrs: []const auth.Attr = &.{},
};

/// `text` with the caller `n` added at the end; refused when its name is taken.
pub fn add(a: std.mem.Allocator, text: []const u8, shown: []const u8, n: New, why: *Refusal) ![]const u8 {
    if (n.grants.len == 0) return refuse(why, "a new caller needs a grant, such as `finance/*` or `*`", .{});
    for (n.grants) |g| if (!auth.validGlob(g)) return refuse(why, "`{s}` is not an endpoint glob (letters, digits, `-`, `_`, `/`, `*`, and `[` `]` of a path param)", .{g[0..@min(g.len, 64)]});
    if (!auth.validName(n.name)) return refuse(why, "the name `{s}` takes letters, digits, `.`, `_`, `-` and `@`", .{n.name[0..@min(n.name.len, 64)]});
    const callers = try auth.parse(a, text, shown, why);
    for (callers) |c| if (std.mem.eql(u8, c.name, n.name)) return refuse(why, "`{s}` is already in `{s}`; revoke it first to replace it", .{ n.name, shown });
    const c = auth.Caller{ .name = n.name, .kind = if (n.hash == null) .cert else .key, .hash = n.hash orelse [_]u8{0} ** 32, .grants = n.grants, .limits = n.limits, .attrs = n.attrs };
    var out: std.Io.Writer.Allocating = .init(a);
    try out.writer.writeAll(text);
    if (text.len > 0 and text[text.len - 1] != '\n') try out.writer.writeByte('\n');
    try auth.writeLine(&out.writer, &c);
    try out.writer.writeByte('\n');
    return out.written();
}

/// `text` without the caller `name`; refused when it is not there.
pub fn revoke(a: std.mem.Allocator, text: []const u8, shown: []const u8, name: []const u8, why: *Refusal) ![]const u8 {
    return edit(a, text, shown, name, null, why);
}

/// `text` with the caller `name`'s line written from `c` (same name).
pub fn change(a: std.mem.Allocator, text: []const u8, shown: []const u8, c: *const auth.Caller, why: *Refusal) ![]const u8 {
    for (c.grants) |g| if (!auth.validGlob(g)) return refuse(why, "`{s}` is not an endpoint glob (letters, digits, `-`, `_`, `/`, `*`, and `[` `]` of a path param)", .{g[0..@min(g.len, 64)]});
    if (c.grants.len == 0) return refuse(why, "`{s}` needs a grant; revoke it to take every one away", .{c.name});
    return edit(a, text, shown, c.name, c, why);
}

/// The caller `name` as `text` lists it; refused when it is not there.
pub fn find(a: std.mem.Allocator, text: []const u8, shown: []const u8, name: []const u8, why: *Refusal) !auth.Caller {
    const callers = try auth.parse(a, text, shown, why);
    for (callers) |c| if (std.mem.eql(u8, c.name, name)) return c;
    return refuse(why, "`{s}` is not in `{s}`", .{ name[0..@min(name.len, 64)], shown });
}

/// Applies `k=v` settings to a caller's options and attributes, the attributes made
/// in `a`; an empty value takes one off.
pub fn apply(a: std.mem.Allocator, l: *auth.Limits, attrs: *[]const auth.Attr, settings: []const []const u8, why: *Refusal) !void {
    for (settings) |s| {
        const eq = std.mem.indexOfScalar(u8, s, '=') orelse return refuse(why, "`{s}` is not a setting; give name=value, or name= to take it off", .{s[0..@min(s.len, 64)]});
        const v = s[eq + 1 ..];
        if (std.mem.startsWith(u8, s[0..eq], auth.attr_prefix)) {
            const name = s[auth.attr_prefix.len..eq];
            attrs.* = if (v.len == 0) try auth.dropAttr(a, attrs.*, name) else auth.setAttr(a, attrs.*, .{ .name = name, .value = v }) catch |e|
                return if (e == error.Bad) refuse(why, "`{s}`: {s}", .{ s[0..@min(s.len, 64)], auth.attr_help }) else e;
            continue;
        }
        const opt = std.meta.stringToEnum(auth.Option, s[0..eq]) orelse return refuse(why, "`{s}` is not an option; the options are {s}", .{ s[0..@min(eq, 64)], auth.option_names });
        if (v.len == 0) {
            switch (opt) {
                .budget => l.budget = null,
                .rate => l.rate = null,
                .timeout => l.timeout_ms = null,
                .scan => l.scan = null,
                .rows => l.rows = null,
                .sql => l.sql = false,
                .cost => l.cost = null,
            }
            continue;
        }
        auth.setOption(l, opt, v) catch return refuse(why, "`{s}` is not a value for {s}", .{ s[0..@min(s.len, 64)], @tagName(opt) });
    }
}

fn edit(a: std.mem.Allocator, text: []const u8, shown: []const u8, name: []const u8, with: ?*const auth.Caller, why: *Refusal) ![]const u8 {
    var kept: std.Io.Writer.Allocating = .init(a);
    var found = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const first = fields.next() orelse "";
        if (line.len > 0 and line[0] != '#' and std.mem.eql(u8, first, name)) {
            found = true;
            if (with) |c| {
                try auth.writeLine(&kept.writer, c);
                try kept.writer.writeByte('\n');
            }
            continue;
        }
        if (raw.len == 0 and lines.peek() == null) break;
        try kept.writer.print("{s}\n", .{raw});
    }
    if (!found) return refuse(why, "`{s}` is not in `{s}`", .{ name[0..@min(name.len, 64)], shown });
    _ = try auth.parse(a, kept.written(), shown, why);
    return kept.written();
}

/// Gives `f` the owner `o` (uid, gid). fchown changes both or neither, so one
/// that fails leaves the file as the writer's, which vent may not read: the
/// change is refused rather than written.
pub fn keepOwner(f: std.fs.File, o: [2]u32) !void {
    std.posix.fchown(f.handle, o[0], o[1]) catch return error.OwnerNotKept;
}

fn replaceFile(at: File, text: []const u8) !void {
    var mode: std.fs.File.Mode = 0o600;
    var owner: ?[2]u32 = null;
    if (std.posix.fstatat(at.dir.fd, at.base, 0)) |st| {
        mode = st.mode & 0o777;
        owner = .{ st.uid, st.gid };
    } else |e| if (e != error.FileNotFound) return e;
    var rnd: [8]u8 = undefined;
    std.crypto.random.bytes(&rnd);
    var name_buf: [std.fs.max_name_bytes]u8 = undefined;
    const tmp = try std.fmt.bufPrint(&name_buf, ".{s}.{x}.tmp", .{ at.base[0..@min(at.base.len, 200)], &rnd });
    const f = try at.dir.createFile(tmp, .{ .exclusive = true, .mode = 0o600 });
    errdefer at.dir.deleteFile(tmp) catch {};
    {
        defer f.close();
        if (owner) |o| try keepOwner(f, o);
        try f.writeAll(text);
        try f.chmod(mode);
        try f.sync();
    }
    try at.dir.rename(tmp, at.base);
    std.posix.fsync(at.dir.fd) catch {};
}

test "keyfile: a change rewrites one caller's line, keeps comments, and refuses what would not load" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var why = Refusal{};
    var text: []const u8 = "# who\nops cert *\n";
    text = try add(a, text, "k", .{ .name = "bob", .hash = null, .grants = &.{"funds/*"}, .limits = .{ .budget = 10 } }, &why);
    try std.testing.expectEqualStrings("# who\nops cert *\nbob cert funds/* budget=10\n", text);
    var bob = try find(a, text, "k", "bob", &why);
    try apply(a, &bob.limits, &bob.attrs, &.{ "budget=", "rate=5/s", "sql=yes", "attr.state=SP", "attr.role=x", "attr.role=analyst", "attr.gone=1", "attr.gone=" }, &why);
    text = try change(a, text, "k", &bob, &why);
    try std.testing.expectEqualStrings("# who\nops cert *\nbob cert funds/* rate=5/s sql=yes attr.role=analyst attr.state=SP\n", text);
    try std.testing.expectError(error.Refused, apply(a, &bob.limits, &bob.attrs, &.{"rate=fast"}, &why));
    try std.testing.expectError(error.Refused, add(a, text, "k", .{ .name = "bob", .hash = null, .grants = &.{"*"} }, &why));
    text = try revoke(a, text, "k", "ops", &why);
    try std.testing.expectEqualStrings("# who\nbob cert funds/* rate=5/s sql=yes attr.role=analyst attr.state=SP\n", text);
    try std.testing.expectError(error.Refused, revoke(a, text, "k", "ops", &why));
}

test "keyfile: an owner that cannot be kept is refused, not dropped" {
    if (std.os.linux.geteuid() == 0) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const f = try tmp.dir.createFile("k", .{});
    defer f.close();
    try keepOwner(f, .{ std.os.linux.geteuid(), std.os.linux.getegid() });
    try std.testing.expectError(error.OwnerNotKept, keepOwner(f, .{ 0, 0 }));
}

test "keyfile: a file replaced while it is being resolved keeps its name" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    (try tmp.dir.createFile("keys.txt", .{})).close();
    const path = try std.fs.path.join(a, &.{ try tmp.dir.realpathAlloc(a, "."), "keys.txt" });
    const Swap = struct {
        fn run(dir: std.fs.Dir, done: *std.atomic.Value(bool)) void {
            while (!done.load(.acquire)) {
                (dir.createFile("next", .{}) catch return).close();
                dir.rename("next", "keys.txt") catch return;
            }
        }
    };
    var done = std.atomic.Value(bool).init(false);
    const t = try std.Thread.spawn(.{}, Swap.run, .{ tmp.dir, &done });
    defer t.join();
    defer done.store(true, .release);
    var why = Refusal{};
    for (0..20_000) |_| {
        var f = try open(a, path, &why);
        defer f.close();
        try std.testing.expectEqualStrings("keys.txt", f.base);
    }
}
