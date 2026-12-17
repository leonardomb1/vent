//! The layer order of src/, held by a test: base → tls, http, kernel and otel (peers
//! of one another) → serve and cdc (peers) → cli. A file imports only from its own layer or one below
//! it; tests are exempt, as a test may check a lower layer against a higher one.
//! testing/ holds test support any layer may name. root.zig and main.zig sit at
//! the top and import freely. The same rule as basalt's src/testing/layers.zig,
//! over vent's layers.

const std = @import("std");

const Layer = enum(u8) { base, io, serve, cli, testing, top };

fn layerOf(path: []const u8) Layer {
    const head = if (std.mem.indexOfScalar(u8, path, '/')) |i| path[0..i] else return .top;
    const names = .{
        .{ "base", Layer.base },   .{ "http", Layer.io },   .{ "kernel", Layer.io }, .{ "tls", Layer.io },          .{ "otel", Layer.io },
        .{ "serve", Layer.serve }, .{ "cdc", Layer.serve }, .{ "cli", Layer.cli },   .{ "testing", Layer.testing },
    };
    inline for (names) |n| if (std.mem.eql(u8, head, n[0])) return n[1];
    return .top;
}

pub const Breach = struct { from: []const u8, line: usize, to: []const u8 };

/// Every import in `text` (the file at src-relative `from`) that reaches a higher
/// layer, outside a `test` block.
pub fn breaches(arena: std.mem.Allocator, from: []const u8, text: []const u8, out: *std.ArrayList(Breach)) !void {
    const own = layerOf(from);
    if (own == .top or own == .testing) return;
    var in_test = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    var n: usize = 0;
    while (lines.next()) |line| {
        n += 1;
        if (std.mem.startsWith(u8, line, "test ") and std.mem.endsWith(u8, line, "{")) in_test = true;
        if (in_test) {
            if (std.mem.eql(u8, line, "}")) in_test = false;
            continue;
        }
        var rest = line;
        while (std.mem.indexOf(u8, rest, "@import(\"")) |at| {
            rest = rest[at + 9 ..];
            const end = std.mem.indexOfScalar(u8, rest, '"') orelse break;
            const rel = rest[0..end];
            rest = rest[end..];
            if (!std.mem.endsWith(u8, rel, ".zig")) continue;
            const dir = std.fs.path.dirnamePosix(from) orelse "";
            const to = try std.fs.path.resolvePosix(arena, &.{ dir, rel });
            const target = layerOf(to);
            if (target != .testing and @intFromEnum(target) > @intFromEnum(own)) try out.append(arena, .{ .from = from, .line = n, .to = to });
        }
    }
}

test "layers: no file imports from a layer above its own" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var src = try std.fs.cwd().openDir("src", .{ .iterate = true });
    defer src.close();
    var found: std.ArrayList(Breach) = .empty;
    var walker = try src.walk(a);
    defer walker.deinit();
    while (try walker.next()) |entry| {
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.path, ".zig")) continue;
        const path = try a.dupe(u8, entry.path);
        std.mem.replaceScalar(u8, path, std.fs.path.sep, '/');
        const text = try src.readFileAlloc(a, path, 16 << 20);
        try breaches(a, path, text, &found);
    }
    for (found.items) |b| std.debug.print("layers: {s}:{d} imports {s}\n", .{ b.from, b.line, b.to });
    try std.testing.expectEqual(@as(usize, 0), found.items.len);
}

test "layers: a test block may reach up, a declaration may not, and peers meet" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var found: std.ArrayList(Breach) = .empty;
    const text =
        \\const json = @import("../base/json.zig");
        \\const pool = @import("../serve/pool.zig");
        \\test "x" {
        \\    const cli = @import("../cli/cli.zig");
        \\}
    ;
    try breaches(a, "kernel/kernel.zig", text, &found);
    try std.testing.expectEqual(@as(usize, 1), found.items.len);
    try std.testing.expectEqualStrings("serve/pool.zig", found.items[0].to);
    found.clearRetainingCapacity();
    try breaches(a, "http/server.zig", "const k = @import(\"../kernel/frame.zig\");", &found);
    try std.testing.expectEqual(@as(usize, 0), found.items.len);
}
