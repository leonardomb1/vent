//! The response cache: the rows an endpoint answered for one set of params, kept
//! `ttl_ms` within `max_bytes`, the least recently used evicted first. It is off
//! unless a TTL is set, since a hit may hold rows up to a TTL old. The key is the
//! endpoint's name, the version of its file (catalog.zig's hash, so a reload that
//! changes the file never answers with the old file's rows, and one that does not
//! keeps them) and its bound params (params.zig keeps their text canonical);
//! what is kept is the rows' JSON, their count and whether they were cut, so each
//! hit is still answered with its own trace id and stats. An entry larger than an
//! eighth of the cache is not kept, so one big answer cannot flush the rest.

const std = @import("std");

pub const Hit = struct {
    rows_json: []const u8,
    rows: u64,
    truncated: bool,
    age_ms: u64,
};

const Entry = struct {
    node: std.DoublyLinkedList.Node = .{},
    key: []u8,
    rows_json: []u8,
    rows: u64,
    truncated: bool,
    at_ms: i64,

    fn size(self: *const Entry) usize {
        return self.key.len + self.rows_json.len + @sizeOf(Entry);
    }
};

pub const Cache = struct {
    gpa: std.mem.Allocator,
    ttl_ms: u64,
    max_bytes: usize,
    mu: std.Thread.Mutex = .{},
    used: usize = 0,
    map: std.StringHashMapUnmanaged(*Entry) = .empty,
    /// Most recently used first.
    lru: std.DoublyLinkedList = .{},
    hits: u64 = 0,
    misses: u64 = 0,

    pub fn init(gpa: std.mem.Allocator, ttl_ms: u64, max_bytes: usize) Cache {
        return .{ .gpa = gpa, .ttl_ms = ttl_ms, .max_bytes = max_bytes };
    }

    pub fn deinit(self: *Cache) void {
        while (self.lru.popFirst()) |n| self.free(@fieldParentPtr("node", n));
        self.map.deinit(self.gpa);
    }

    /// The fresh entry for `key`, its rows copied into `arena`.
    pub fn get(self: *Cache, arena: std.mem.Allocator, key: []const u8, now_ms: i64) !?Hit {
        self.mu.lock();
        defer self.mu.unlock();
        const e = self.map.get(key) orelse {
            self.misses += 1;
            return null;
        };
        const age: u64 = @intCast(@max(now_ms - e.at_ms, 0));
        if (age >= self.ttl_ms) {
            self.drop(e);
            self.misses += 1;
            return null;
        }
        self.lru.remove(&e.node);
        self.lru.prepend(&e.node);
        self.hits += 1;
        return .{ .rows_json = try arena.dupe(u8, e.rows_json), .rows = e.rows, .truncated = e.truncated, .age_ms = age };
    }

    /// Keeps the rows answered for `key`; a failed allocation only skips it.
    pub fn put(self: *Cache, key: []const u8, rows_json: []const u8, rows: u64, truncated: bool, now_ms: i64) void {
        const need = key.len + rows_json.len + @sizeOf(Entry);
        if (need > self.max_bytes / 8) return;
        const e = self.gpa.create(Entry) catch return;
        e.* = .{
            .key = self.gpa.dupe(u8, key) catch {
                self.gpa.destroy(e);
                return;
            },
            .rows_json = self.gpa.dupe(u8, rows_json) catch {
                self.gpa.free(e.key);
                self.gpa.destroy(e);
                return;
            },
            .rows = rows,
            .truncated = truncated,
            .at_ms = now_ms,
        };
        self.mu.lock();
        defer self.mu.unlock();
        if (self.map.get(key)) |old| self.drop(old);
        while (self.used + need > self.max_bytes) {
            const last = self.lru.last orelse break;
            self.drop(@fieldParentPtr("node", last));
        }
        self.map.put(self.gpa, e.key, e) catch {
            self.free(e);
            return;
        };
        self.lru.prepend(&e.node);
        self.used += need;
    }

    fn drop(self: *Cache, e: *Entry) void {
        _ = self.map.remove(e.key);
        self.lru.remove(&e.node);
        self.used -= e.size();
        self.free(e);
    }

    fn free(self: *Cache, e: *Entry) void {
        self.gpa.free(e.key);
        self.gpa.free(e.rows_json);
        self.gpa.destroy(e);
    }
};

test "cache: a hit within the TTL, a miss after it" {
    var c = Cache.init(std.testing.allocator, 1000, 1 << 20);
    defer c.deinit();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    c.put("a\x00{}", "{\"v\":1}", 1, false, 0);
    const h = (try c.get(ar.allocator(), "a\x00{}", 500)).?;
    try std.testing.expectEqualStrings("{\"v\":1}", h.rows_json);
    try std.testing.expectEqual(@as(u64, 500), h.age_ms);
    try std.testing.expect((try c.get(ar.allocator(), "a\x00{}", 1000)) == null);
    try std.testing.expectEqual(@as(usize, 0), c.used);
}

test "cache: the least recently used goes first when full" {
    const each = 1 + 100 + @sizeOf(Entry);
    var c = Cache.init(std.testing.allocator, 60_000, each * 8);
    defer c.deinit();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const rows = "x" ** 100;
    for ("abcdefgh") |k| c.put(&.{k}, rows, 1, false, 0);
    _ = try c.get(ar.allocator(), "a", 1);
    c.put("i", rows, 1, false, 2);
    try std.testing.expect((try c.get(ar.allocator(), "b", 3)) == null);
    try std.testing.expect((try c.get(ar.allocator(), "a", 3)) != null);
    try std.testing.expect((try c.get(ar.allocator(), "i", 3)) != null);
}

test "cache: an entry over an eighth of the cache is not kept" {
    var c = Cache.init(std.testing.allocator, 60_000, 8 << 10);
    defer c.deinit();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    c.put("big", "y" ** 2000, 1, false, 0);
    try std.testing.expect((try c.get(ar.allocator(), "big", 1)) == null);
}
