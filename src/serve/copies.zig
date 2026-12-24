//! The copies of materialized views (`--store`): which are due, and the one kernel
//! that brings them up to date.
//!
//! The prelude declares a view `CREATE MATERIALIZED VIEW ... REFRESH EVERY <n> <unit>`
//! and basalt keeps its copy in the store, a folder every kernel may read: a query of
//! the view, or of the path it reads, is answered from the copy while the last good
//! check of the source is recent enough (`limitOf`), else from the source. basalt has
//! no process that stays up, so vent runs the clock: a `Keeper` starts a kernel that
//! alone may write the store, gives it the prelude, and sends `REFRESH MATERIALIZED
//! VIEW a, b, ...` with the views that are due. basalt answers a row a view, saying
//! what came of it; one that fails keeps its last copy and is asked again when next
//! due.
//!
//! Several vents over one store each run a keeper; basalt lets one of them write and
//! answers `busy` to the others, which ask again when due and so take over when it is
//! gone. A kernel that dies is started again, after a delay that grows to a minute.

const std = @import("std");
const clock = @import("../base/clock.zig");
const json = @import("../base/json.zig");
const kernel = @import("../kernel/kernel.zig");
const protocol = @import("../kernel/protocol.zig");
const ledger = @import("ledger.zig");
const log = @import("log.zig");
const sql = @import("sql.zig");

pub const Outcome = enum { unchanged, copied, skipped, failed, @"unreachable", busy };

pub const View = struct {
    name: []const u8,
    every_ms: u64,
    due_ms: i64 = 0,
    /// What the last refresh came to; null before the first.
    last: ?Outcome = null,
    /// When the source was last found, or made, the same as the copy: Unix seconds.
    checked_s: ?i64 = null,
};

/// How long after its last good check a copy still answers: twice what the view is
/// refreshed every, and five minutes at least. basalt holds queries to it; vent only
/// tells it, for an alert.
pub fn limitOf(every_ms: u64) u64 {
    return @max(every_ms *| 2, 5 * 60_000);
}

/// A row of REFRESH's answer.
const Row = struct {
    name: []const u8,
    outcome: []const u8,
    bytes: ?u64 = null,
    files: ?u64 = null,
    seconds: ?f64 = null,
    checked_at: ?[]const u8 = null,
    reason: ?[]const u8 = null,
};

pub const Options = struct {
    basalt: []const u8,
    /// The prelude, whose folder the kernel runs in.
    prelude: []const u8,
    store: []const u8,
    /// The bytes a copy must leave free on the store's disk.
    keep_free: u64,
    log: ?*log.Log = null,
    /// The first delay before a kernel that died is started again.
    retry_ms: u64 = 1000,
};

pub const Keeper = struct {
    arena: std.heap.ArenaAllocator,
    gpa: std.mem.Allocator,
    opts: Options,
    text: []const u8,
    dir: []const u8,
    views: []View,
    /// Guards `views`, which the metrics read.
    mu: std.Thread.Mutex = .{},
    stopping: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    outcomes: std.EnumArray(Outcome, std.atomic.Value(u64)) = .initFill(.init(0)),
    copied_bytes: std.atomic.Value(u64) = .init(0),
    restarts: std.atomic.Value(u64) = .init(0),

    const max_retry_ms = 60_000;
    /// A kernel that lived this long is started again at once, not after a growing delay.
    const steady_ms = 60_000;
    /// A refresh that says nothing this long is taken for hung.
    const patience_ms = 2 * 3600_000;

    /// A keeper of the materialized views among `tables`; null when there is none.
    pub fn init(gpa: std.mem.Allocator, tables: []const sql.Table, opts: Options) !?Keeper {
        var self = Keeper{ .arena = .init(gpa), .gpa = gpa, .opts = opts, .text = "", .dir = "", .views = &.{} };
        errdefer self.arena.deinit();
        const a = self.arena.allocator();
        var views: std.ArrayList(View) = .empty;
        for (tables) |t| if (t.every_ms) |ms| try views.append(a, .{ .name = try a.dupe(u8, t.name), .every_ms = ms });
        if (views.items.len == 0) {
            self.arena.deinit();
            return null;
        }
        self.views = views.items;
        const real = try std.fs.cwd().realpathAlloc(a, opts.prelude);
        self.text = try std.fs.cwd().readFileAlloc(a, real, 4 << 20);
        self.dir = std.fs.path.dirname(real) orelse ".";
        return self;
    }

    pub fn start(self: *Keeper) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    /// Ends the refresh under way, which leaves its views with the copies they had.
    pub fn deinit(self: *Keeper) void {
        self.stopping.store(true, .release);
        if (self.thread) |t| t.join();
        self.arena.deinit();
    }

    fn stopped(self: *Keeper) bool {
        return self.stopping.load(.acquire);
    }

    fn run(self: *Keeper) void {
        var fails: u6 = 0;
        while (!self.stopped()) {
            const from = clock.ms();
            self.keep() catch |e| if (!self.stopped()) self.say(.@"error", "the materialized views' kernel ended; starting it again", @errorName(e));
            if (self.stopped()) return;
            fails = if (clock.ms() - from >= steady_ms) 0 else @min(fails + 1, 16);
            _ = self.restarts.fetchAdd(1, .monotonic);
            self.sleep(@min(self.opts.retry_ms << (fails -| 1), max_retry_ms));
        }
    }

    fn sleep(self: *Keeper, ms: u64) void {
        const until = clock.ms() + @as(i64, @intCast(ms));
        while (!self.stopped() and clock.ms() < until) std.Thread.sleep(50 * std.time.ns_per_ms);
    }

    /// Runs one kernel until vent stops or something ends it.
    fn keep(self: *Keeper) !void {
        const k = try kernel.Kernel.spawn(self.gpa, .{ .basalt = self.opts.basalt, .cwd = self.dir, .store = self.opts.store, .store_write = self.opts.keep_free });
        defer k.close(2000);
        {
            var ar = std.heap.ArenaAllocator.init(self.gpa);
            defer ar.deinit();
            const got = try self.ask(ar.allocator(), k, self.text);
            if (got.err) |m| {
                self.say(.@"error", "basalt refused the prelude in the materialized views' kernel", m);
                return error.PreludeRefused;
            }
        }
        while (!self.stopped()) {
            var ar = std.heap.ArenaAllocator.init(self.gpa);
            defer ar.deinit();
            const a = ar.allocator();
            const now = clock.ms();
            var names: std.ArrayList(u8) = .empty;
            self.mu.lock();
            for (self.views) |*v| if (v.due_ms <= now) {
                try names.appendSlice(a, if (names.items.len == 0) "REFRESH MATERIALIZED VIEW " else ", ");
                try names.appendSlice(a, v.name);
                v.due_ms = now + @as(i64, @intCast(v.every_ms));
            };
            self.mu.unlock();
            if (names.items.len == 0) {
                self.sleep(200);
                if (!k.alive()) return error.Exited;
                continue;
            }
            try names.append(a, ';');
            const got = self.ask(a, k, names.items) catch |e| {
                self.dueSoon();
                return e;
            };
            if (got.err) |m| {
                self.dueSoon();
                self.say(.@"error", "a refresh of the materialized views failed whole", m);
                return error.RefreshRefused;
            }
            if (std.mem.trim(u8, got.rows, " \n").len == 0) self.say(.warn, "a refresh of the materialized views answered no row", names.items[0..@min(names.items.len, 200)]);
            try self.note(a, got.rows);
        }
    }

    /// Every view is asked about again once there is a kernel to ask.
    fn dueSoon(self: *Keeper) void {
        self.mu.lock();
        defer self.mu.unlock();
        for (self.views) |*v| v.due_ms = 0;
    }

    /// Takes in REFRESH's `rows`, NDJSON.
    fn note(self: *Keeper, a: std.mem.Allocator, rows: []const u8) !void {
        var it = std.mem.tokenizeScalar(u8, rows, '\n');
        while (it.next()) |line| {
            const r = std.json.parseFromSliceLeaky(Row, a, line, .{ .ignore_unknown_fields = true }) catch {
                self.say(.warn, "a refresh's row could not be read", line[0..@min(line.len, 300)]);
                continue;
            };
            const o = std.meta.stringToEnum(Outcome, r.outcome) orelse .failed;
            _ = self.outcomes.getPtr(o).fetchAdd(1, .monotonic);
            if (o == .copied) _ = self.copied_bytes.fetchAdd(r.bytes orelse 0, .monotonic);
            var news = false;
            {
                self.mu.lock();
                defer self.mu.unlock();
                const v = for (self.views) |*v| {
                    if (std.ascii.eqlIgnoreCase(v.name, r.name)) break v;
                } else continue;
                news = v.last == null or v.last.? != o;
                v.last = o;
                if (r.checked_at) |t| if (unixOf(t)) |s| {
                    v.checked_s = s;
                };
            }
            const bad = switch (o) {
                .skipped, .failed, .@"unreachable" => true,
                .unchanged, .copied, .busy => false,
            };
            if (!(o == .copied or (bad and news))) continue;
            const lg = self.opts.log orelse continue;
            var l = lg.line(self.gpa, if (bad) .warn else .info);
            _ = l.str("msg", if (bad) "a materialized view was not refreshed" else "materialized view copied").str("view", r.name).str("outcome", r.outcome);
            if (r.bytes) |b| _ = l.int("bytes", b);
            if (r.files) |f| _ = l.int("files", f);
            if (r.seconds) |s| _ = l.int("ms", @as(u64, @intFromFloat(@max(s, 0) * 1000)));
            if (r.reason) |m| _ = l.str("reason", m);
            l.done();
        }
    }

    fn say(self: *Keeper, level: log.Level, msg: []const u8, why: []const u8) void {
        const lg = self.opts.log orelse return;
        var l = lg.line(self.gpa, level);
        _ = l.str("msg", msg).str("error", why);
        l.done();
    }

    const Answer = struct { rows: []const u8, err: ?[]const u8 };

    /// Runs `script` in `k` and gathers its rows as NDJSON, until vent stops.
    fn ask(self: *Keeper, a: std.mem.Allocator, k: *kernel.Kernel, script: []const u8) !Answer {
        const id = k.nextId();
        var req = std.Io.Writer.Allocating.init(a);
        var sj = std.Io.Writer.Allocating.init(a);
        try json.string(&sj.writer, script);
        try protocol.writeRun(&req.writer, id, sj.written(), "{}", 100_000, "json");
        if (!k.send(req.written())) return error.Exited;
        var idbuf: [24]u8 = undefined;
        const want = try std.fmt.bufPrint(&idbuf, "{d}", .{id});
        var rows: std.ArrayList(u8) = .empty;
        const last = clock.ms() + patience_ms;
        while (true) switch (k.wait(clock.ms() + 250, null)) {
            .data => |d| try rows.appendSlice(a, d),
            .header => |h| if ((protocol.kindOf(a, h) catch .other) == .status) {
                const st = try protocol.parse(protocol.Status, a, h);
                if (st.id == null or !std.mem.eql(u8, st.id.?, want)) continue;
                return .{ .rows = rows.items, .err = if (st.ok) null else if (st.@"error") |e| e.msg else "no message" };
            },
            .timeout => {
                if (self.stopped()) {
                    var cbuf: [64]u8 = undefined;
                    var cw = std.Io.Writer.fixed(&cbuf);
                    try protocol.writeCancel(&cw, id);
                    _ = k.send(cw.buffered());
                    return error.Stopped;
                }
                if (clock.ms() > last) return error.Hung;
            },
            .exited => return error.Exited,
            .client_gone => {},
        };
    }
};

/// The Unix seconds of a UTC timestamp `YYYY-MM-DD HH:MM:SS[.f]`, `T` and `Z` as well.
fn unixOf(t: []const u8) ?i64 {
    if (t.len < 19 or t[13] != ':' or t[16] != ':') return null;
    const day = ledger.parseDay(t[0..10]) orelse return null;
    const h = std.fmt.parseInt(u8, t[11..13], 10) catch return null;
    const m = std.fmt.parseInt(u8, t[14..16], 10) catch return null;
    const s = std.fmt.parseInt(u8, t[17..19], 10) catch return null;
    if (h > 23 or m > 59 or s > 60) return null;
    return @as(i64, day) * 86400 + @as(i64, h) * 3600 + @as(i64, m) * 60 + s;
}

test "copies.limitOf: twice the interval, five minutes at least" {
    try std.testing.expectEqual(@as(u64, 300_000), limitOf(60_000));
    try std.testing.expectEqual(@as(u64, 172_800_000), limitOf(86_400_000));
}

test "copies.unixOf: UTC timestamps as basalt writes them" {
    try std.testing.expectEqual(@as(?i64, 1798146363), unixOf("2026-12-24 21:06:03.120000"));
    try std.testing.expectEqual(@as(?i64, 1798146363), unixOf("2026-12-24T21:06:03Z"));
    for ([_][]const u8{ "", "2026-12-24", "2026-13-24 21:06:03", "2026-12-24 25:06:03" }) |b| try std.testing.expectEqual(@as(?i64, null), unixOf(b));
}
