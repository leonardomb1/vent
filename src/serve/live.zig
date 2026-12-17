//! The served folder as one value a reload replaces whole: a generation holds the
//! catalog, each endpoint's kernel pool and its counters. A request holds the
//! generation it began on (`hold`) until it is answered (`drop`), so it runs the
//! file it was admitted to, in a kernel of that file's version, even while a
//! reload swaps another generation in (`swap`). A generation swapped out is freed
//! by `collect`, which the main loop calls, once no request holds it; its pools
//! that no newer generation shares close their idle kernels then.
//!
//! An endpoint keeps its pool across a swap while its file, its folder and the
//! modules beside it are as they were (catalog.zig's hash): its warm kernels and
//! their scan caches go on serving. Any other endpoint gets a new pool, so no
//! kernel that ran one version of a file runs another.

const std = @import("std");
const catalog = @import("catalog.zig");
const pool = @import("pool.zig");
const metrics = @import("metrics.zig");

pub const Gen = struct {
    cat: catalog.Catalog,
    /// Per endpoint, in catalog order.
    pools: []*pool.Pool,
    /// Per endpoint, in catalog order; null without metrics.
    stats: []?*metrics.PerEndpoint,
    /// Requests holding it; under `Live.mu`.
    refs: usize = 0,
};

/// What a swap changed, by endpoint name.
pub const Change = struct { endpoints: usize, added: usize, changed: usize, removed: usize };

pub const Live = struct {
    gpa: std.mem.Allocator,
    pools: *pool.Pools,
    metrics: ?*metrics.Metrics,
    mu: std.Thread.Mutex = .{},
    cur: *Gen,
    /// Generations swapped out, which requests may still hold.
    old: std.ArrayList(*Gen) = .empty,

    /// Serves `cat`, which it owns from here on, failure included.
    pub fn init(gpa: std.mem.Allocator, pools: *pool.Pools, mets: ?*metrics.Metrics, cat: catalog.Catalog) !Live {
        var live = Live{ .gpa = gpa, .pools = pools, .metrics = mets, .cur = undefined };
        live.cur = try live.build(cat, null);
        errdefer live.free(live.cur);
        try live.show(live.cur);
        return live;
    }

    /// Frees every generation; call once no request runs.
    pub fn deinit(self: *Live) void {
        for (self.old.items) |g| self.free(g);
        self.old.deinit(self.gpa);
        self.free(self.cur);
    }

    pub fn hold(self: *Live) *Gen {
        self.mu.lock();
        defer self.mu.unlock();
        self.cur.refs += 1;
        return self.cur;
    }

    pub fn drop(self: *Live, g: *Gen) void {
        self.mu.lock();
        defer self.mu.unlock();
        g.refs -= 1;
    }

    /// Serves `cat` from the next request on, owning it from here on, failure
    /// included; the requests already in go on with the generation they hold.
    /// Only one thread swaps.
    pub fn swap(self: *Live, cat: catalog.Catalog) !Change {
        const prev = self.cur;
        const g = try self.build(cat, prev);
        errdefer self.free(g);
        try self.old.ensureUnusedCapacity(self.gpa, 1);
        self.show(g) catch |e| {
            self.show(prev) catch {};
            return e;
        };
        self.mu.lock();
        self.cur = g;
        self.mu.unlock();
        self.old.appendAssumeCapacity(prev);
        return diff(prev, g);
    }

    /// Frees the generations swapped out that no request holds; the main loop's.
    pub fn collect(self: *Live) void {
        var i: usize = 0;
        while (i < self.old.items.len) {
            const g = self.old.items[i];
            self.mu.lock();
            const held = g.refs > 0;
            self.mu.unlock();
            if (held) {
                i += 1;
                continue;
            }
            _ = self.old.swapRemove(i);
            self.free(g);
        }
    }

    fn build(self: *Live, cat_in: catalog.Catalog, prev: ?*const Gen) !*Gen {
        var cat = cat_in;
        errdefer cat.deinit();
        const n = cat.endpoints.len;
        const pools = try self.gpa.alloc(*pool.Pool, n);
        errdefer self.gpa.free(pools);
        const stats = try self.gpa.alloc(?*metrics.PerEndpoint, n);
        errdefer self.gpa.free(stats);
        var held: usize = 0;
        errdefer for (pools[0..held]) |p| self.pools.unuse(p);
        for (cat.endpoints, pools, stats) |ep, *p, *s| {
            if (kept(prev, ep)) |same| {
                self.pools.share(same);
                p.* = same;
            } else p.* = try self.pools.open(ep.dir);
            held += 1;
            s.* = if (self.metrics) |m| try m.counters(ep.name) else null;
        }
        const g = try self.gpa.create(Gen);
        g.* = .{ .cat = cat, .pools = pools, .stats = stats };
        return g;
    }

    fn show(self: *Live, g: *const Gen) !void {
        const m = self.metrics orelse return;
        const names = try self.gpa.alloc([]const u8, g.cat.endpoints.len);
        defer self.gpa.free(names);
        for (g.cat.endpoints, names) |ep, *n| n.* = ep.name;
        try m.show(names, g.pools);
    }

    fn free(self: *Live, g: *Gen) void {
        for (g.pools) |p| self.pools.unuse(p);
        self.gpa.free(g.pools);
        self.gpa.free(g.stats);
        g.cat.deinit();
        self.gpa.destroy(g);
    }
};

/// The pool `prev` serves `ep`'s name with, while the file and its folder are
/// as they were there.
fn kept(prev: ?*const Gen, ep: catalog.Endpoint) ?*pool.Pool {
    const g = prev orelse return null;
    const j = g.cat.find(ep.name) orelse return null;
    const was = g.cat.endpoints[j];
    if (was.hash != ep.hash or !std.mem.eql(u8, was.dir, ep.dir)) return null;
    return g.pools[j];
}

fn diff(prev: *const Gen, next: *const Gen) Change {
    var c = Change{ .endpoints = next.cat.endpoints.len, .added = 0, .changed = 0, .removed = 0 };
    for (next.cat.endpoints, next.pools) |ep, p| {
        const j = prev.cat.find(ep.name) orelse {
            c.added += 1;
            continue;
        };
        if (prev.pools[j] != p) c.changed += 1;
    }
    for (prev.cat.endpoints) |ep| {
        if (next.cat.find(ep.name) == null) c.removed += 1;
    }
    return c;
}
