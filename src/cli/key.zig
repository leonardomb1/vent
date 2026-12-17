//! `vent key`: the keys file's lines, written so no one handles hashes by hand.
//!
//!   vent key new <name> --keys FILE --grant GLOB [--grant GLOB ...]
//!       a new API key, printed once on stdout; FILE keeps only its SHA-256.
//!       A --grant may also list globs separated by `,`.
//!   vent key new <name> --keys FILE --grant GLOB ... --cert
//!       a client certificate whose common name is <name> (with --tls-client-ca)
//!   vent key revoke <name> --keys FILE
//!
//! FILE is created readable by its owner only when missing; a revoke rewrites it
//! through a temporary file renamed over it, so a reader never sees half of it. A
//! running vent takes the change on SIGHUP.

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
    if (std.mem.eql(u8, sub, "new")) return add(a, file, name, grants.items, cert, out, err);
    if (std.mem.eql(u8, sub, "revoke")) return revoke(a, file, name, err);
    try err.print("error: `vent key {s}`: the subcommands are new and revoke\n", .{sub});
    return 2;
}

fn existing(a: std.mem.Allocator, file: []const u8, err: *std.Io.Writer) !?[]const u8 {
    const text = std.fs.cwd().readFileAlloc(a, file, 4 << 20) catch |e| switch (e) {
        error.FileNotFound => return "",
        else => {
            try err.print("error: cannot read `{s}`: {s}\n", .{ file, @errorName(e) });
            return null;
        },
    };
    var why = auth.Refusal{};
    _ = auth.parse(a, text, file, &why) catch {
        try err.print("error: {s}\n", .{why.msg});
        return null;
    };
    return text;
}

fn add(a: std.mem.Allocator, file: []const u8, name: []const u8, grants: []const []const u8, cert: bool, out: *std.Io.Writer, err: *std.Io.Writer) !u8 {
    if (grants.len == 0) {
        try err.writeAll("error: a new key needs --grant GLOB, such as `finance/*` or `*`\n");
        return 2;
    }
    for (grants) |g| if (!auth.validGlob(g)) {
        try err.print("error: `{s}` is not an endpoint glob (letters, digits, `-`, `_`, `/` and `*`)\n", .{g});
        return 2;
    };
    const text = try existing(a, file, err) orelse return 1;
    var why = auth.Refusal{};
    const callers = auth.parse(a, text, file, &why) catch unreachable;
    for (callers) |c| if (std.mem.eql(u8, c.name, name)) {
        try err.print("error: `{s}` is already in `{s}`; revoke it first to replace it\n", .{ name, file });
        return 1;
    };
    var key: [auth.key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    var line: std.Io.Writer.Allocating = .init(a);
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
    const f = std.fs.cwd().createFile(file, .{ .truncate = false, .mode = 0o600 }) catch |e| {
        try err.print("error: cannot write `{s}`: {s}\n", .{ file, @errorName(e) });
        return 1;
    };
    defer f.close();
    try f.seekFromEnd(0);
    try f.writeAll(line.written());
    if (cert) {
        try err.print("added the certificate name `{s}` to `{s}`; a running vent takes it on SIGHUP\n", .{ name, file });
    } else {
        try out.print("{s}\n", .{&key});
        try err.print("`{s}` keeps only this key's SHA-256: store the key now, it is not shown again; a running vent takes it on SIGHUP\n", .{file});
    }
    return 0;
}

fn revoke(a: std.mem.Allocator, file: []const u8, name: []const u8, err: *std.Io.Writer) !u8 {
    const text = try existing(a, file, err) orelse return 1;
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
        try err.print("error: `{s}` is not in `{s}`\n", .{ name, file });
        return 1;
    }
    const tmp = try std.fmt.allocPrint(a, "{s}.tmp", .{file});
    {
        const f = try std.fs.cwd().createFile(tmp, .{ .mode = 0o600 });
        defer f.close();
        try f.writeAll(kept.written());
    }
    try std.fs.cwd().rename(tmp, file);
    try err.print("revoked `{s}` in `{s}`; a running vent drops it on SIGHUP\n", .{ name, file });
    return 0;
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
