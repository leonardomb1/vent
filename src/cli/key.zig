//! `vent key`: the keys file's lines, written so no one handles hashes by hand.
//!
//!   vent key new <name> --keys FILE --grant GLOB [--grant GLOB ...]
//!       a new API key, printed once on stdout; FILE keeps only its SHA-256.
//!       A --grant may also list globs separated by `,`.
//!   vent key new <name> --keys FILE --grant GLOB ... --cert
//!       a client certificate whose common name is <name> (with --tls-client-ca)
//!   vent key revoke <name> --keys FILE
//!
//! FILE is created readable by its owner only when missing; a FILE that is a
//! symlink is changed where it points. Each change holds a lock on FILE's
//! directory from the read to the rename, so two `vent key` runs never lose each
//! other's change, and writes the whole file anew: a temporary file beside it,
//! under a random name and created exclusively, so nothing planted there is
//! followed, with FILE's mode and owner, synced, then renamed over it, so a reader
//! sees the old file or the new one whole. An owner that cannot be kept refuses
//! the change: the file would be the caller's, which vent may not read. A running
//! vent takes the change on SIGHUP.

const std = @import("std");
const auth = @import("../serve/auth.zig");

const usage = "usage: vent key new <name> --keys FILE --grant GLOB [--grant GLOB ...] [--cert]\n       vent key revoke <name> --keys FILE\n";

pub fn run(gpa: std.mem.Allocator, args: []const []const u8, out: *std.Io.Writer, err: *std.Io.Writer) !u8 {
    if (args.len < 2) {
        try err.writeAll(usage);
        return 2;
    }
    const sub = args[0];
    const name = args[1];
    var path: ?[]const u8 = null;
    var cert = false;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var grants: std.ArrayList([]const u8) = .empty;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const f = args[i];
        if (std.mem.eql(u8, f, "--cert")) {
            cert = true;
            continue;
        }
        if (!std.mem.eql(u8, f, "--keys") and !std.mem.eql(u8, f, "--grant")) {
            try err.print("error: unknown option `{s}` for `vent key`\n{s}", .{ f, usage });
            return 2;
        }
        i += 1;
        if (i == args.len) {
            try err.print("error: {s} takes a value\n", .{f});
            return 2;
        }
        if (std.mem.eql(u8, f, "--keys")) {
            path = args[i];
        } else {
            var it = std.mem.splitScalar(u8, args[i], ',');
            while (it.next()) |g| try grants.append(a, g);
        }
    }
    const file = path orelse {
        try err.writeAll("error: `vent key` takes --keys FILE\n");
        return 2;
    };
    if (!auth.validName(name)) {
        try err.print("error: the name `{s}` takes letters, digits, `.`, `_`, `-` and `@`\n", .{name});
        return 2;
    }
    const new = std.mem.eql(u8, sub, "new");
    if (!new and !std.mem.eql(u8, sub, "revoke")) {
        try err.print("error: `vent key {s}`: the subcommands are new and revoke\n", .{sub});
        return 2;
    }
    const real = std.fs.cwd().realpathAlloc(a, file) catch |e| switch (e) {
        error.FileNotFound => if (std.posix.fstatat(std.fs.cwd().fd, file, std.posix.AT.SYMLINK_NOFOLLOW)) |_| {
            try err.print("error: `{s}` is a symlink to a file that does not exist; create it, or point --keys at it\n", .{file});
            return 1;
        } else |_| file,
        else => {
            try err.print("error: cannot resolve `{s}`: {s}\n", .{ file, @errorName(e) });
            return 1;
        },
    };
    var dir = std.fs.cwd().openDir(std.fs.path.dirname(real) orelse ".", .{ .iterate = true }) catch |e| {
        try err.print("error: cannot open the directory of `{s}`: {s}\n", .{ file, @errorName(e) });
        return 1;
    };
    defer dir.close();
    std.posix.flock(dir.fd, std.posix.LOCK.EX) catch |e| {
        try err.print("error: cannot lock the directory of `{s}`: {s}\n", .{ file, @errorName(e) });
        return 1;
    };
    const at = Place{ .dir = dir, .base = std.fs.path.basename(real), .shown = file };
    return if (new) add(a, at, name, grants.items, cert, out, err) else revoke(a, at, name, err);
}

/// The keys file: the directory holding it, locked, and its name there.
const Place = struct { dir: std.fs.Dir, base: []const u8, shown: []const u8 };

fn existing(a: std.mem.Allocator, at: Place, err: *std.Io.Writer) !?[]const u8 {
    const text = at.dir.readFileAlloc(a, at.base, 4 << 20) catch |e| switch (e) {
        error.FileNotFound => return "",
        else => {
            try err.print("error: cannot read `{s}`: {s}\n", .{ at.shown, @errorName(e) });
            return null;
        },
    };
    var why = auth.Refusal{};
    _ = auth.parse(a, text, at.shown, &why) catch {
        try err.print("error: {s}\n", .{why.msg});
        return null;
    };
    return text;
}

fn add(a: std.mem.Allocator, at: Place, name: []const u8, grants: []const []const u8, cert: bool, out: *std.Io.Writer, err: *std.Io.Writer) !u8 {
    if (grants.len == 0) {
        try err.writeAll("error: a new key needs --grant GLOB, such as `finance/*` or `*`\n");
        return 2;
    }
    for (grants) |g| if (!auth.validGlob(g)) {
        try err.print("error: `{s}` is not an endpoint glob (letters, digits, `-`, `_`, `/`, `*`, and `[` `]` of a path param)\n", .{g});
        return 2;
    };
    const text = try existing(a, at, err) orelse return 1;
    var why = auth.Refusal{};
    const callers = auth.parse(a, text, at.shown, &why) catch unreachable;
    for (callers) |c| if (std.mem.eql(u8, c.name, name)) {
        try err.print("error: `{s}` is already in `{s}`; revoke it first to replace it\n", .{ name, at.shown });
        return 1;
    };
    var key: [auth.key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    var line: std.Io.Writer.Allocating = .init(a);
    try line.writer.writeAll(text);
    if (text.len > 0 and text[text.len - 1] != '\n') try line.writer.writeByte('\n');
    if (cert) {
        try line.writer.print("{s} cert ", .{name});
    } else {
        key = auth.newKey();
        try line.writer.print("{s} {s} ", .{ name, &auth.hashHex(&key) });
    }
    for (grants, 0..) |g, j| {
        if (j > 0) try line.writer.writeByte(',');
        try line.writer.writeAll(g);
    }
    try line.writer.writeByte('\n');
    if (!try replace(at, line.written(), err)) return 1;
    if (cert) {
        try err.print("added the certificate name `{s}` to `{s}`; a running vent takes it on SIGHUP\n", .{ name, at.shown });
    } else {
        try out.print("{s}\n", .{&key});
        try err.print("`{s}` keeps only this key's SHA-256: store the key now, it is not shown again; a running vent takes it on SIGHUP\n", .{at.shown});
    }
    return 0;
}

fn revoke(a: std.mem.Allocator, at: Place, name: []const u8, err: *std.Io.Writer) !u8 {
    const text = try existing(a, at, err) orelse return 1;
    var kept: std.Io.Writer.Allocating = .init(a);
    var found = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const first = fields.next() orelse "";
        if (line.len > 0 and line[0] != '#' and std.mem.eql(u8, first, name)) {
            found = true;
            continue;
        }
        if (raw.len == 0 and lines.peek() == null) break;
        try kept.writer.print("{s}\n", .{raw});
    }
    if (!found) {
        try err.print("error: `{s}` is not in `{s}`\n", .{ name, at.shown });
        return 1;
    }
    if (!try replace(at, kept.written(), err)) return 1;
    try err.print("revoked `{s}` in `{s}`; a running vent drops it on SIGHUP\n", .{ name, at.shown });
    return 0;
}

/// Puts `text` in place of the keys file, as the header says; false once the
/// reason it could not is on `err`, the file left as it was.
fn replace(at: Place, text: []const u8, err: *std.Io.Writer) !bool {
    replaceFile(at, text) catch |e| {
        if (e == error.OwnerNotKept) {
            try err.print("error: cannot keep the owner of `{s}`: run `vent key` as its owner or as root; nothing was changed\n", .{at.shown});
        } else try err.print("error: cannot write `{s}`: {s}\n", .{ at.shown, @errorName(e) });
        return false;
    };
    return true;
}

/// Gives `f` the owner `o` (uid, gid). fchown changes both or neither, so one
/// that fails leaves the file as the caller's, which vent may not read: the
/// change is refused rather than written.
fn keepOwner(f: std.fs.File, o: [2]u32) !void {
    std.posix.fchown(f.handle, o[0], o[1]) catch return error.OwnerNotKept;
}

fn replaceFile(at: Place, text: []const u8) !void {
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

test "key: new, a duplicate refused, revoke" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const dir = try tmp.dir.realpathAlloc(a, ".");
    const file = try std.fs.path.join(a, &.{ dir, "keys.txt" });
    var obuf: [256]u8 = undefined;
    var ebuf: [4096]u8 = undefined;
    var o = std.Io.Writer.fixed(&obuf);
    var e = std.Io.Writer.fixed(&ebuf);
    try std.testing.expectEqual(@as(u8, 0), try run(std.testing.allocator, &.{ "new", "ops", "--keys", file, "--grant", "*" }, &o, &e));
    const key = std.mem.trimRight(u8, o.buffered(), "\n");
    try std.testing.expect(std.mem.startsWith(u8, key, auth.key_prefix));
    try std.testing.expectEqual(@as(u8, 0), try run(std.testing.allocator, &.{ "new", "alice", "--keys", file, "--grant", "finance/*,hello", "--cert" }, &o, &e));
    try std.testing.expectEqual(@as(u8, 1), try run(std.testing.allocator, &.{ "new", "ops", "--keys", file, "--grant", "*" }, &o, &e));
    var why = auth.Refusal{};
    var keys = try auth.load(std.testing.allocator, file, &why);
    try std.testing.expectEqualStrings("ops", keys.byKey(key).?.name);
    try std.testing.expect(keys.byCert("alice").?.allows("hello"));
    keys.deinit();
    const stat = try std.fs.cwd().statFile(file);
    try std.testing.expectEqual(@as(std.fs.File.Mode, 0o600), stat.mode & 0o777);
    try std.testing.expectEqual(@as(u8, 0), try run(std.testing.allocator, &.{ "revoke", "ops", "--keys", file }, &o, &e));
    keys = try auth.load(std.testing.allocator, file, &why);
    defer keys.deinit();
    try std.testing.expect(keys.byKey(key) == null);
    try std.testing.expect(keys.byCert("alice") != null);
    try std.testing.expectEqual(@as(u8, 1), try run(std.testing.allocator, &.{ "revoke", "ops", "--keys", file }, &o, &e));
}

test "key: concurrent changes all land, the mode stays, no temporary file is left" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const dir = try tmp.dir.realpathAlloc(a, ".");
    const file = try std.fs.path.join(a, &.{ dir, "keys.txt" });
    const Add = struct {
        fn call(path: []const u8, name: []const u8, code: *u8) void {
            var obuf: [256]u8 = undefined;
            var ebuf: [1024]u8 = undefined;
            var o = std.Io.Writer.fixed(&obuf);
            var e = std.Io.Writer.fixed(&ebuf);
            code.* = run(std.testing.allocator, &.{ "new", name, "--keys", path, "--grant", "*" }, &o, &e) catch 99;
        }
    };
    var obuf: [256]u8 = undefined;
    var ebuf: [1024]u8 = undefined;
    var o = std.Io.Writer.fixed(&obuf);
    var e = std.Io.Writer.fixed(&ebuf);
    try std.testing.expectEqual(@as(u8, 0), try run(std.testing.allocator, &.{ "new", "first", "--keys", file, "--grant", "*" }, &o, &e));
    {
        const f = try std.fs.cwd().openFile(file, .{});
        defer f.close();
        try f.chmod(0o640);
    }
    const n = 16;
    var names: [n][]const u8 = undefined;
    var codes = [_]u8{0} ** n;
    var threads: [n]std.Thread = undefined;
    for (0..n) |i| {
        names[i] = try std.fmt.allocPrint(a, "c{d}", .{i});
        threads[i] = try std.Thread.spawn(.{}, Add.call, .{ file, names[i], &codes[i] });
    }
    for (threads) |t| t.join();
    for (codes) |c| try std.testing.expectEqual(@as(u8, 0), c);
    o = std.Io.Writer.fixed(&obuf);
    try std.testing.expectEqual(@as(u8, 0), try run(std.testing.allocator, &.{ "revoke", "first", "--keys", file }, &o, &e));
    var why = auth.Refusal{};
    var keys = try auth.load(std.testing.allocator, file, &why);
    defer keys.deinit();
    try std.testing.expectEqual(@as(usize, n), keys.callers.len);
    const stat = try std.fs.cwd().statFile(file);
    try std.testing.expectEqual(@as(std.fs.File.Mode, 0o640), stat.mode & 0o777);
    var it = tmp.dir.iterate();
    var entries: usize = 0;
    while (try it.next()) |_| entries += 1;
    try std.testing.expectEqual(@as(usize, 1), entries);
}

test "key: a keys file reached by a symlink is changed where it lives" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try tmp.dir.makeDir("data");
    try tmp.dir.symLink("data/keys.txt", "keys.txt", .{});
    const dir = try tmp.dir.realpathAlloc(a, ".");
    const link = try std.fs.path.join(a, &.{ dir, "keys.txt" });
    var obuf: [256]u8 = undefined;
    var ebuf: [1024]u8 = undefined;
    var o = std.Io.Writer.fixed(&obuf);
    var e = std.Io.Writer.fixed(&ebuf);
    try std.testing.expectEqual(@as(u8, 1), try run(std.testing.allocator, &.{ "new", "a", "--keys", link, "--grant", "*" }, &o, &e));
    try std.testing.expect(std.mem.indexOf(u8, e.buffered(), "symlink to a file that does not exist") != null);
    (try tmp.dir.createFile("data/keys.txt", .{})).close();
    try std.testing.expectEqual(@as(u8, 0), try run(std.testing.allocator, &.{ "new", "a", "--keys", link, "--grant", "*" }, &o, &e));
    try std.testing.expectEqual(@as(u8, 0), try run(std.testing.allocator, &.{ "new", "b", "--keys", link, "--grant", "*", "--cert" }, &o, &e));
    try std.testing.expectEqual(@as(u8, 0), try run(std.testing.allocator, &.{ "revoke", "a", "--keys", link }, &o, &e));
    var target: [64]u8 = undefined;
    try std.testing.expectEqualStrings("data/keys.txt", try tmp.dir.readLink("keys.txt", &target));
    const text = try tmp.dir.readFileAlloc(a, "data/keys.txt", 1 << 16);
    try std.testing.expectEqualStrings("b cert *\n", text);
}

test "key: an owner that cannot be kept is refused, not dropped" {
    if (std.os.linux.geteuid() == 0) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const f = try tmp.dir.createFile("k", .{});
    defer f.close();
    try keepOwner(f, .{ std.os.linux.geteuid(), std.os.linux.getegid() });
    try std.testing.expectError(error.OwnerNotKept, keepOwner(f, .{ 0, 0 }));
}
