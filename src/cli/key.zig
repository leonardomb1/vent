//! `vent key`: the keys file's lines, written so no one handles hashes by hand.
//!
//!   vent key new <name> --keys FILE --grant GLOB [--grant GLOB ...] [--set K=V ...]
//!       a new API key, printed once on stdout; FILE keeps only its SHA-256.
//!       A --grant may also list globs separated by `,`; --set gives an option
//!       (auth.zig: budget, rate, timeout, scan, rows, sql, cost) or an
//!       attribute (`attr.role=analyst`).
//!   vent key new <name> --keys FILE --grant GLOB ... --cert
//!       a client certificate whose common name is <name> (with --tls-client-ca)
//!   vent key set <name> --keys FILE [--grant GLOB ...] [--set K=V ...]
//!       changes a caller's grants (--grant replaces them all) or options
//!       (`K=` takes one off)
//!   vent key revoke <name> --keys FILE
//!
//! The file is changed as serve/keyfile.zig says: locked, written whole and
//! renamed into place. A running vent takes the change within a second.

const std = @import("std");
const auth = @import("../serve/auth.zig");
const keyfile = @import("../serve/keyfile.zig");

const usage = "usage: vent key new <name> --keys FILE --grant GLOB [--grant GLOB ...] [--set K=V ...] [--cert]\n       vent key set <name> --keys FILE [--grant GLOB ...] [--set K=V ...]\n       vent key revoke <name> --keys FILE\n";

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
    var sets: std.ArrayList([]const u8) = .empty;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const f = args[i];
        if (std.mem.eql(u8, f, "--cert")) {
            cert = true;
            continue;
        }
        if (!std.mem.eql(u8, f, "--keys") and !std.mem.eql(u8, f, "--grant") and !std.mem.eql(u8, f, "--set")) {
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
        } else if (std.mem.eql(u8, f, "--set")) {
            try sets.append(a, args[i]);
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
    const Sub = enum { new, set, revoke };
    const which = std.meta.stringToEnum(Sub, sub) orelse {
        try err.print("error: `vent key {s}`: the subcommands are new, set and revoke\n", .{sub});
        return 2;
    };
    if (which == .new and grants.items.len == 0) {
        try err.writeAll("error: a new key needs --grant GLOB, such as `finance/*` or `*`\n");
        return 2;
    }
    var why = keyfile.Refusal{};
    var kf = keyfile.open(a, file, &why) catch |e| return fail(e, &why, err);
    defer kf.close();
    const text = kf.read(a, &why) catch |e| return fail(e, &why, err);
    var key: [auth.key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    const next = switch (which) {
        .new => blk: {
            var limits = auth.Limits{};
            var attrs: []const auth.Attr = &.{};
            keyfile.apply(a, &limits, &attrs, sets.items, &why) catch |e| return fail(e, &why, err);
            var hash: ?[32]u8 = null;
            if (!cert) {
                key = auth.newKey();
                var h: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(&key, &h, .{});
                hash = h;
            }
            break :blk keyfile.add(a, text, file, .{ .name = name, .hash = hash, .grants = grants.items, .limits = limits, .attrs = attrs }, &why) catch |e| return fail(e, &why, err);
        },
        .set => blk: {
            var c = keyfile.find(a, text, file, name, &why) catch |e| return fail(e, &why, err);
            if (grants.items.len > 0) c.grants = grants.items;
            keyfile.apply(a, &c.limits, &c.attrs, sets.items, &why) catch |e| return fail(e, &why, err);
            break :blk keyfile.change(a, text, file, &c, &why) catch |e| return fail(e, &why, err);
        },
        .revoke => keyfile.revoke(a, text, file, name, &why) catch |e| return fail(e, &why, err),
    };
    kf.replace(next, &why) catch |e| return fail(e, &why, err);
    switch (which) {
        .new => if (cert) {
            try err.print("added the certificate name `{s}` to `{s}`; a running vent takes it within a second\n", .{ name, file });
        } else {
            try out.print("{s}\n", .{&key});
            try err.print("`{s}` keeps only this key's SHA-256: store the key now, it is not shown again; a running vent takes it within a second\n", .{file});
        },
        .set => try err.print("changed `{s}` in `{s}`; a running vent takes it within a second\n", .{ name, file }),
        .revoke => try err.print("revoked `{s}` in `{s}`; a running vent drops it within a second\n", .{ name, file }),
    }
    return 0;
}

fn fail(e: anyerror, why: *const keyfile.Refusal, err: *std.Io.Writer) !u8 {
    if (e != error.Refused) return e;
    try err.print("error: {s}\n", .{why.msg});
    return 1;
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

test "key: set changes a caller's options and grants, and refuses a bad value" {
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
    try std.testing.expectEqual(@as(u8, 0), try run(std.testing.allocator, &.{ "new", "bob", "--keys", file, "--grant", "funds/*", "--set", "budget=100", "--cert" }, &o, &e));
    try std.testing.expectEqual(@as(u8, 0), try run(std.testing.allocator, &.{ "set", "bob", "--keys", file, "--set", "rate=10/s", "--set", "budget=", "--grant", "*" }, &o, &e));
    try std.testing.expectEqualStrings("bob cert * rate=10/s\n", try tmp.dir.readFileAlloc(a, "keys.txt", 1 << 16));
    try std.testing.expectEqual(@as(u8, 1), try run(std.testing.allocator, &.{ "set", "bob", "--keys", file, "--set", "rows=many" }, &o, &e));
    try std.testing.expectEqual(@as(u8, 1), try run(std.testing.allocator, &.{ "set", "nobody", "--keys", file, "--set", "rows=5" }, &o, &e));
}
