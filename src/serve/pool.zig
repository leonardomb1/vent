//! Kernels per endpoint. Each SQL file has its own pool, so a kernel only ever
//! runs one file: what a run leaves declared (basalt keeps a session's PARAMs and
//! LETs, by design) is declared anew by the same file's next run before that run
//! reads it, and never meets another file. Under `request` isolation each request
//! gets a fresh kernel, closed after it.
//!
//! `max_total` bounds the kernels of every pool together, `per_endpoint` those of
//! one. A request that finds none idle starts one when both bounds allow, else
//! waits for one until its deadline, then is told the server is busy. When the
//! total is spent, the kernel idle longest in another pool is closed to make
//! room. The reaper closes kernels idle past `idle_ms`. Idle kernels are reused
//! newest first, so the warmest serves next and the coldest is reaped. An idle
//! kernel that died meanwhile (a crash, the OOM killer, a kill from outside) is
//! found when it would be handed out, reaped, and replaced.
//!
//! Waiting is first come, first served: a released kernel goes straight to the
//! oldest waiting request, a newcomer never passes one that waits, and only the
//! oldest may start a kernel when room appears. Under load every request then
//! waits about as long as the queue ahead of it, and none starves.
//!
//! A pool belongs to the generations of the served folder (live.zig) that hold
//! its file at the same version: a reload that leaves a file as it was hands the
//! new generation the same pool, warm kernels and all, and one that changes it
//! opens a new pool. A pool is freed when no generation holds it any more
//! (`unuse`), which is after the last request that could reach it ended: a
//! request gives its kernel back before it lets go of its generation. The budget
//! is one for every pool, open or on its way out. `list_mu` guards the list of
//! pools and is never taken while a pool's `mu` is held.

const std = @import("std");
const clock = @import("../base/clock.zig");
const kernel = @import("../kernel/kernel.zig");

pub const Isolation = enum { query, request };

pub const Limits = struct {
    max_total: usize,
    per_endpoint: usize,
    idle_ms: u64,
    isolation: Isolation,
    basalt: []const u8,
    threads: ?u32 = null,
    scan_cache: ?u64 = null,
    /// The store of materialized views' copies every kernel reads from.
    store: ?[]const u8 = null,
};

/// How long a waiting request sleeps before looking at the total again.
const wait_slice_ns = 20 * std.time.ns_per_ms;
const close_grace_ms = 2000;

pub const Pool = struct {
    mu: std.Thread.Mutex = .{},
    idle: std.ArrayList(*kernel.Kernel) = .empty,
    live: usize = 0,
    /// The endpoint's folder, the pool's own copy.
    dir: []const u8,
    /// The prelude its kernels are sandboxed with, the pool's own copy; null for
    /// an endpoint's kernels.
    sandbox: ?[]const u8 = null,
    /// Generations holding the pool; under `Pools.list_mu`.
    gens: usize = 1,
    /// Requests waiting for a kernel, oldest first.
    waiters: std.DoublyLinkedList = .{},
    /// Kernels started, and kernels lost: found dead, or killed after a run
    /// that broke them.
    started: std.atomic.Value(u64) = .init(0),
    lost: std.atomic.Value(u64) = .init(0),

    /// Wakes the oldest waiter, so it may take room that appeared; under `mu`.
    fn nudge(self: *Pool) void {
        if (self.waiters.first) |n| @as(*Waiter, @fieldParentPtr("node", n)).cond.signal();
    }
};

/// One waiting request, on its own stack.
const Waiter = struct {
    node: std.DoublyLinkedList.Node = .{},
    cond: std.Thread.Condition = .{},
    got: ?*kernel.Kernel = null,
    queued: bool = true,
};

pub const Pools = struct {
    gpa: std.mem.Allocator,
    limits: Limits,
    list: std.ArrayList(*Pool) = .empty,
    list_mu: std.Thread.Mutex = .{},
    mu: std.Thread.Mutex = .{},
    total: usize = 0,

    pub fn init(gpa: std.mem.Allocator, limits: Limits) Pools {
        return .{ .gpa = gpa, .limits = limits };
    }

    /// Closes every idle kernel and frees every pool; call once no request runs.
    pub fn deinit(self: *Pools) void {
        for (self.list.items) |p| self.free(p);
        self.list.deinit(self.gpa);
    }

    /// A new pool for the endpoint folder `dir`, held by one generation.
    pub fn open(self: *Pools, dir: []const u8) !*Pool {
        return self.openWith(dir, null);
    }

    /// A pool whose kernels run in `dir` sandboxed with the prelude `sandbox`.
    pub fn openSandbox(self: *Pools, dir: []const u8, sandbox: []const u8) !*Pool {
        return self.openWith(dir, sandbox);
    }

    fn openWith(self: *Pools, dir: []const u8, sandbox: ?[]const u8) !*Pool {
        const p = try self.gpa.create(Pool);
        errdefer self.gpa.destroy(p);
        p.* = .{ .dir = try self.gpa.dupe(u8, dir) };
        errdefer self.gpa.free(p.dir);
        if (sandbox) |s| p.sandbox = try self.gpa.dupe(u8, s);
        errdefer if (p.sandbox) |s| self.gpa.free(s);
        try p.idle.ensureTotalCapacity(self.gpa, self.limits.per_endpoint);
        errdefer p.idle.deinit(self.gpa);
        self.list_mu.lock();
        defer self.list_mu.unlock();
        try self.list.append(self.gpa, p);
        return p;
    }

    /// One more generation holds `p`.
    pub fn share(self: *Pools, p: *Pool) void {
        self.list_mu.lock();
        defer self.list_mu.unlock();
        p.gens += 1;
    }

    /// A generation let go of `p`; the last one to do so closes its idle kernels
    /// and frees it.
    pub fn unuse(self: *Pools, p: *Pool) void {
        self.list_mu.lock();
        p.gens -= 1;
        if (p.gens > 0) {
            self.list_mu.unlock();
            return;
        }
        for (self.list.items, 0..) |q, j| if (q == p) {
            _ = self.list.swapRemove(j);
            break;
        };
        self.list_mu.unlock();
        const n = p.idle.items.len;
        self.free(p);
        if (n > 0) self.unreserve(n);
    }

    fn free(self: *Pools, p: *Pool) void {
        for (p.idle.items) |k| k.close(close_grace_ms);
        p.idle.deinit(self.gpa);
        self.gpa.free(p.dir);
        if (p.sandbox) |s| self.gpa.free(s);
        self.gpa.destroy(p);
    }

    pub const AcquireError = error{Busy} || anyerror;

    /// A kernel of pool `p`, before `deadline_ms`.
    pub fn acquire(self: *Pools, p: *Pool, deadline_ms: i64) AcquireError!*kernel.Kernel {
        p.mu.lock();
        if (p.waiters.first == null) {
            while (p.idle.pop()) |k| {
                if (k.alive()) {
                    p.mu.unlock();
                    return k;
                }
                self.dispose(p, k);
            }
            if (p.live < self.limits.per_endpoint and self.reserve()) return self.start(p);
        }
        var w = Waiter{};
        p.waiters.append(&w.node);
        while (true) {
            if (w.got) |k| {
                if (k.alive()) {
                    p.mu.unlock();
                    return k;
                }
                self.dispose(p, k);
                w.got = null;
                w.queued = true;
                p.waiters.prepend(&w.node);
            }
            if (p.waiters.first == &w.node) {
                while (p.idle.pop()) |k| {
                    if (k.alive()) {
                        self.dequeue(p, &w);
                        p.mu.unlock();
                        return k;
                    }
                    self.dispose(p, k);
                }
                if (p.live < self.limits.per_endpoint) {
                    if (self.reserve()) {
                        self.dequeue(p, &w);
                        return self.start(p);
                    }
                    p.mu.unlock();
                    const evicted = self.evictIdle(p);
                    p.mu.lock();
                    if (evicted) continue;
                }
            }
            const left = deadline_ms - clock.ms();
            if (left <= 0) {
                if (w.got != null) continue;
                self.dequeue(p, &w);
                p.nudge();
                p.mu.unlock();
                return error.Busy;
            }
            w.cond.timedWait(&p.mu, @min(@as(u64, @intCast(left)) * std.time.ns_per_ms, wait_slice_ns)) catch {};
        }
    }

    /// Starts a kernel in the room just reserved; called under `p.mu`, which it
    /// releases.
    fn start(self: *Pools, p: *Pool) AcquireError!*kernel.Kernel {
        p.live += 1;
        p.mu.unlock();
        const k = kernel.Kernel.spawn(self.gpa, .{ .basalt = self.limits.basalt, .cwd = p.dir, .threads = self.limits.threads, .scan_cache = self.limits.scan_cache, .sandbox = p.sandbox, .store = self.limits.store }) catch |e| {
            p.mu.lock();
            p.live -= 1;
            p.nudge();
            p.mu.unlock();
            self.unreserve(1);
            return e;
        };
        _ = p.started.fetchAdd(1, .monotonic);
        return k;
    }

    /// Reaps a kernel found dead; called under `p.mu`, which it keeps.
    fn dispose(self: *Pools, p: *Pool, k: *kernel.Kernel) void {
        _ = p.lost.fetchAdd(1, .monotonic);
        p.live -= 1;
        p.mu.unlock();
        k.kill();
        self.unreserve(1);
        p.mu.lock();
    }

    fn dequeue(_: *Pools, p: *Pool, w: *Waiter) void {
        if (!w.queued) return;
        p.waiters.remove(&w.node);
        w.queued = false;
    }

    /// Gives back a kernel of pool `p`: to the oldest waiting request when there
    /// is one, else to the idle list. One that failed or broke is killed.
    pub fn release(self: *Pools, p: *Pool, k: *kernel.Kernel, healthy: bool) void {
        if (healthy and !k.exited and self.limits.isolation == .query) {
            k.idle_since_ms = clock.ms();
            p.mu.lock();
            defer p.mu.unlock();
            if (p.waiters.popFirst()) |n| {
                const w: *Waiter = @fieldParentPtr("node", n);
                w.queued = false;
                w.got = k;
                w.cond.signal();
                return;
            }
            p.idle.appendAssumeCapacity(k);
            return;
        }
        p.mu.lock();
        p.live -= 1;
        p.nudge();
        p.mu.unlock();
        if (healthy and !k.exited) {
            k.close(close_grace_ms);
        } else {
            _ = p.lost.fetchAdd(1, .monotonic);
            k.kill();
        }
        self.unreserve(1);
    }

    /// What pool `p` holds now, for /metrics.
    pub const Snapshot = struct { live: usize, idle: usize, waiting: usize, started: u64, lost: u64 };

    pub fn snapshot(_: *Pools, p: *Pool) Snapshot {
        p.mu.lock();
        defer p.mu.unlock();
        return .{ .live = p.live, .idle = p.idle.items.len, .waiting = p.waiters.len(), .started = p.started.load(.monotonic), .lost = p.lost.load(.monotonic) };
    }

    /// Closes the kernels idle since before `now_ms - idle_ms`, at most a batch a
    /// call; the rest go on the next.
    pub fn reap(self: *Pools, now_ms: i64) void {
        const cutoff = now_ms - @as(i64, @intCast(self.limits.idle_ms));
        var old: [64]*kernel.Kernel = undefined;
        var n: usize = 0;
        self.list_mu.lock();
        for (self.list.items) |p| {
            p.mu.lock();
            while (n < old.len and p.idle.items.len > 0 and p.idle.items[0].idle_since_ms < cutoff) {
                old[n] = p.idle.orderedRemove(0);
                n += 1;
                p.live -= 1;
            }
            p.mu.unlock();
            if (n == old.len) break;
        }
        self.list_mu.unlock();
        for (old[0..n]) |k| k.close(close_grace_ms);
        if (n > 0) self.unreserve(n);
    }

    /// Live kernels across every pool.
    pub fn live(self: *Pools) usize {
        self.mu.lock();
        defer self.mu.unlock();
        return self.total;
    }

    fn reserve(self: *Pools) bool {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.total >= self.limits.max_total) return false;
        self.total += 1;
        return true;
    }

    fn unreserve(self: *Pools, n: usize) void {
        self.mu.lock();
        self.total -= n;
        self.mu.unlock();
        self.list_mu.lock();
        defer self.list_mu.unlock();
        for (self.list.items) |p| {
            p.mu.lock();
            p.nudge();
            p.mu.unlock();
        }
    }

    /// Closes the kernel idle longest across the pools other than `except` (each
    /// pool's idle list starts with its oldest); false when none is idle, or when
    /// the pool it was found in was emptied meanwhile, as the caller tries again.
    fn evictIdle(self: *Pools, except: *Pool) bool {
        var oldest: ?*Pool = null;
        var since: i64 = std.math.maxInt(i64);
        self.list_mu.lock();
        for (self.list.items) |p| {
            if (p == except) continue;
            p.mu.lock();
            if (p.idle.items.len > 0 and p.idle.items[0].idle_since_ms < since) {
                since = p.idle.items[0].idle_since_ms;
                oldest = p;
            }
            p.mu.unlock();
        }
        var victim: ?*kernel.Kernel = null;
        if (oldest) |p| {
            p.mu.lock();
            if (p.idle.items.len > 0) {
                victim = p.idle.orderedRemove(0);
                p.live -= 1;
            }
            p.mu.unlock();
        }
        self.list_mu.unlock();
        const k = victim orelse return false;
        k.close(close_grace_ms);
        self.unreserve(1);
        return true;
    }
};
