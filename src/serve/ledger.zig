//! What each caller used, by UTC day, and whether it may go on: its credits this
//! calendar month against its budget, and its requests against its rate.
//!
//! A request's use is what its run cost (CPU, bytes read, result bytes, as the
//! kernel reports them), its rows and the request itself; an answer from the
//! response cache costs nothing but counts as a request. Credits are worked out
//! from those raw sums with `Weights`, when asked, so changing the weights
//! re-prices the month already spent and nothing need be rewritten.
//!
//! Several vents behind one proxy share a budget through `--usage-dir`: each
//! writes its own days to `<dir>/<instance>.json` (whole, through a temporary
//! file and a rename) at most every `flush_ms`, and reads the others' files when
//! they change. A caller's month is its use on this vent plus what the others
//! last wrote, so a budget can be overrun by what the other vents served in the
//! last couple of seconds, which the per-run limits keep small. A vent that
//! restarts reads its own file back and goes on from there. Days older than
//! `keep_days` are dropped. Without a folder the days live in memory only.
//!
//! The rate is a token bucket per caller on each vent: `n` requests a window,
//! refilled evenly, so a burst of `n` passes and the rest wait their share.

const std = @import("std");
const auth = @import("auth.zig");

pub const flush_ms = 2000;
pub const keep_days = 400;

/// What a caller used: requests answered, requests refused (budget or rate),
/// and what its runs cost.
pub const Usage = struct {
    requests: u64 = 0,
    refused: u64 = 0,
    cpu_ms: u64 = 0,
    read_bytes: u64 = 0,
    out_bytes: u64 = 0,
    rows: u64 = 0,

    pub fn add(self: *Usage, o: Usage) void {
        inline for (std.meta.fields(Usage)) |f| @field(self, f.name) +|= @field(o, f.name);
    }
};

/// Credits one CPU second, one GiB read and one GiB answered cost.
pub const Weights = struct {
    cpu_s: f64 = 1,
    read_gib: f64 = 1,
    out_gib: f64 = 1,

    pub fn credits(self: Weights, u: Usage) f64 {
        const gib: f64 = 1 << 30;
        return @as(f64, @floatFromInt(u.cpu_ms)) / 1000 * self.cpu_s +
            @as(f64, @floatFromInt(u.read_bytes)) / gib * self.read_gib +
            @as(f64, @floatFromInt(u.out_bytes)) / gib * self.out_gib;
    }

    /// Reads `cpu_s=1,read_gib=0.5,out_gib=2`; any left out keeps its default.
    pub fn parse(text: []const u8) ?Weights {
        var w = Weights{};
        var it = std.mem.splitScalar(u8, text, ',');
        while (it.next()) |part| {
            const eq = std.mem.indexOfScalar(u8, part, '=') orelse return null;
            const v = std.fmt.parseFloat(f64, part[eq + 1 ..]) catch return null;
            if (!(v >= 0) or std.math.isInf(v)) return null;
            const k = part[0..eq];
            if (std.mem.eql(u8, k, "cpu_s")) w.cpu_s = v else if (std.mem.eql(u8, k, "read_gib")) w.read_gib = v else if (std.mem.eql(u8, k, "out_gib")) w.out_gib = v else return null;
        }
        return w;
    }
};

/// A UTC day as days since 1970-01-01.
pub const Day = i32;

pub fn dayOf(unix_s: i64) Day {
    return @intCast(@divFloor(unix_s, std.time.s_per_day));
}

/// The calendar month a day falls in, as year * 12 + month - 1.
pub fn monthOf(d: Day) i32 {
    const c = civil(d);
    return c.y * 12 + c.m - 1;
}

/// The day of the month `d` is, from 1.
pub fn dayOfMonth(d: Day) i32 {
    return civil(d).d;
}

/// The first day of the month after `d`'s.
pub fn nextMonth(d: Day) Day {
    const c = civil(d);
    return if (c.m == 12) fromCivil(c.y + 1, 1, 1) else fromCivil(c.y, c.m + 1, 1);
}

const Civil = struct { y: i32, m: i32, d: i32 };

/// Howard Hinnant's days-to-civil, for the proleptic Gregorian calendar.
fn civil(days: Day) Civil {
    const z: i64 = @as(i64, days) + 719468;
    const era = @divFloor(z, 146097);
    const doe = z - era * 146097;
    const yoe = @divFloor(doe - @divFloor(doe, 1460) + @divFloor(doe, 36524) - @divFloor(doe, 146096), 365);
    const doy = doe - (365 * yoe + @divFloor(yoe, 4) - @divFloor(yoe, 100));
    const mp = @divFloor(5 * doy + 2, 153);
    const d = doy - @divFloor(153 * mp + 2, 5) + 1;
    const m = if (mp < 10) mp + 3 else mp - 9;
    const y = yoe + era * 400 + @as(i64, if (m <= 2) 1 else 0);
    return .{ .y = @intCast(y), .m = @intCast(m), .d = @intCast(d) };
}

fn fromCivil(y_: i32, m: i32, d: i32) Day {
    const y: i64 = @as(i64, y_) - @as(i64, if (m <= 2) 1 else 0);
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const mi: i64 = m;
    const doy = @divFloor(153 * (if (mi > 2) mi - 3 else mi + 9) + 2, 5) + d - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return @intCast(era * 146097 + doe - 719468);
}

/// `d` as YYYY-MM-DD.
pub fn isoDay(d: Day, buf: *[10]u8) []const u8 {
    const c = civil(d);
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(c.y)), @as(u32, @intCast(c.m)), @as(u32, @intCast(c.d)) }) catch unreachable;
}

pub fn parseDay(text: []const u8) ?Day {
    if (text.len != 10 or text[4] != '-' or text[7] != '-') return null;
    const y = std.fmt.parseInt(i32, text[0..4], 10) catch return null;
    const m = std.fmt.parseInt(i32, text[5..7], 10) catch return null;
    const d = std.fmt.parseInt(i32, text[8..10], 10) catch return null;
    if (m < 1 or m > 12 or d < 1 or d > 31) return null;
    const day = fromCivil(y, m, d);
    if (civil(day).d != d) return null;
    return day;
}

/// One caller's days, oldest first.
const Days = std.AutoArrayHashMapUnmanaged(Day, Usage);

/// The callers' days of one vent.
const Book = std.StringArrayHashMapUnmanaged(Days);

const Bucket = struct { tokens: f64, at_ms: i64 };

pub const Ledger = struct {
    gpa: std.mem.Allocator,
    mu: std.Thread.Mutex = .{},
    weights: Weights = .{},
    /// The shared folder and this vent's name in it; null keeps the days in memory.
    dir: ?[]const u8 = null,
    instance: []const u8 = "",
    own: Book = .{},
    /// The other vents' callers' days, as they last wrote them, by instance.
    others: std.StringArrayHashMapUnmanaged(Book) = .{},
    seen: std.StringArrayHashMapUnmanaged(i128) = .{},
    /// What each caller used on this vent since it started, for /metrics.
    since_start: std.StringArrayHashMapUnmanaged(Usage) = .{},
    budgets: std.StringArrayHashMapUnmanaged(u64) = .{},
    buckets: std.StringArrayHashMapUnmanaged(Bucket) = .{},
    dirty: bool = false,
    last_flush_ms: i64 = 0,

    /// A ledger sharing `dir` as `instance`, its own file read back; or, with
    /// no dir, one in memory.
    pub fn init(gpa: std.mem.Allocator, dir: ?[]const u8, instance: []const u8, weights: Weights) !Ledger {
        var l = Ledger{ .gpa = gpa, .weights = weights, .instance = try gpa.dupe(u8, instance) };
        errdefer gpa.free(l.instance);
        if (dir) |d| {
            l.dir = try gpa.dupe(u8, d);
            if (try readFile(gpa, d, instance)) |book| l.own = book;
            l.readOthers();
        }
        return l;
    }

    pub fn deinit(self: *Ledger) void {
        freeBook(self.gpa, &self.own);
        for (self.others.keys(), self.others.values()) |k, *b| {
            self.gpa.free(k);
            freeBook(self.gpa, b);
        }
        self.others.deinit(self.gpa);
        for (self.seen.keys()) |k| self.gpa.free(k);
        self.seen.deinit(self.gpa);
        freeNames(self.gpa, &self.since_start);
        freeNames(self.gpa, &self.budgets);
        freeNames(self.gpa, &self.buckets);
        if (self.dir) |d| self.gpa.free(d);
        self.gpa.free(self.instance);
    }

    /// Takes the budgets of `keys`, the callers gauged on /metrics.
    pub fn setBudgets(self: *Ledger, keys: *const auth.Keys) void {
        self.mu.lock();
        defer self.mu.unlock();
        freeNames(self.gpa, &self.budgets);
        for (keys.callers) |c| if (c.limits.budget) |b| {
            const k = self.gpa.dupe(u8, c.name) catch continue;
            self.budgets.put(self.gpa, k, b) catch self.gpa.free(k);
        };
    }

    /// Adds `u` to `caller`'s day `day`.
    pub fn charge(self: *Ledger, caller: []const u8, day: Day, u: Usage) void {
        self.mu.lock();
        defer self.mu.unlock();
        const days = self.daysOf(&self.own, caller) orelse return;
        const slot = days.getOrPut(self.gpa, day) catch return;
        if (!slot.found_existing) slot.value_ptr.* = .{};
        slot.value_ptr.add(u);
        if (self.since_start.getPtr(caller)) |s| s.add(u) else if (self.gpa.dupe(u8, caller)) |k| {
            self.since_start.put(self.gpa, k, u) catch self.gpa.free(k);
        } else |_| {}
        self.dirty = true;
    }

    /// What `caller` used in `day`'s month, on every vent.
    pub fn month(self: *Ledger, caller: []const u8, day: Day) Usage {
        self.mu.lock();
        defer self.mu.unlock();
        return self.monthLocked(caller, day);
    }

    fn monthLocked(self: *Ledger, caller: []const u8, day: Day) Usage {
        const m = monthOf(day);
        var total = Usage{};
        sumMonth(&self.own, caller, m, &total);
        for (self.others.values()) |*b| sumMonth(b, caller, m, &total);
        return total;
    }

    /// The credits `caller` spent in `day`'s month, on every vent.
    pub fn credits(self: *Ledger, caller: []const u8, day: Day) f64 {
        return self.weights.credits(self.month(caller, day));
    }

    /// Whether `caller` may make one more request at `now_ms` under `rate`; the
    /// milliseconds until it may when not.
    pub fn take(self: *Ledger, caller: []const u8, rate: auth.Rate, now_ms: i64) ?u64 {
        self.mu.lock();
        defer self.mu.unlock();
        const cap: f64 = @floatFromInt(rate.n);
        const per_ms = cap / @as(f64, @floatFromInt(rate.window_ms));
        const b = self.buckets.getPtr(caller) orelse blk: {
            const k = self.gpa.dupe(u8, caller) catch return null;
            self.buckets.put(self.gpa, k, .{ .tokens = cap, .at_ms = now_ms }) catch {
                self.gpa.free(k);
                return null;
            };
            break :blk self.buckets.getPtr(caller).?;
        };
        b.tokens = @min(cap, b.tokens + @as(f64, @floatFromInt(@max(now_ms - b.at_ms, 0))) * per_ms);
        b.at_ms = now_ms;
        if (b.tokens >= 1) {
            b.tokens -= 1;
            return null;
        }
        return @intFromFloat(@ceil((1 - b.tokens) / per_ms));
    }

    /// Writes this vent's days when they changed and reads the other vents'
    /// files that changed; at most every `flush_ms`. Called from the main loop.
    pub fn tick(self: *Ledger, now_ms: i64) void {
        if (self.dir == null or now_ms - self.last_flush_ms < flush_ms) return;
        self.last_flush_ms = now_ms;
        self.flush(dayOf(@divFloor(now_ms, 1000)));
        self.readOthers();
    }

    /// Writes this vent's days now, dropping those past `keep_days`.
    pub fn flush(self: *Ledger, today: Day) void {
        const dir = self.dir orelse return;
        var aw = std.Io.Writer.Allocating.init(self.gpa);
        defer aw.deinit();
        {
            self.mu.lock();
            defer self.mu.unlock();
            if (!self.dirty) return;
            prune(&self.own, today - keep_days);
            writeBook(&aw.writer, self.instance, &self.own) catch return;
            self.dirty = false;
        }
        writeAtomic(dir, self.instance, aw.written()) catch {
            self.mu.lock();
            self.dirty = true;
            self.mu.unlock();
        };
    }

    fn readOthers(self: *Ledger) void {
        const dir_path = self.dir orelse return;
        var dir = std.fs.cwd().openDir(dir_path, .{ .iterate = true }) catch return;
        defer dir.close();
        var it = dir.iterate();
        while (it.next() catch null) |e| {
            if (e.kind != .file or !std.mem.endsWith(u8, e.name, ".json")) continue;
            const inst = e.name[0 .. e.name.len - ".json".len];
            if (std.mem.eql(u8, inst, self.instance)) continue;
            const st = dir.statFile(e.name) catch continue;
            if (self.seen.get(inst)) |m| if (m == st.mtime) continue;
            const book = (readFile(self.gpa, dir_path, inst) catch null) orelse continue;
            self.mu.lock();
            defer self.mu.unlock();
            if (self.others.getPtr(inst)) |old| {
                freeBook(self.gpa, old);
                old.* = book;
            } else {
                const k = self.gpa.dupe(u8, inst) catch {
                    var b = book;
                    freeBook(self.gpa, &b);
                    continue;
                };
                self.others.put(self.gpa, k, book) catch {
                    self.gpa.free(k);
                    var b = book;
                    freeBook(self.gpa, &b);
                    continue;
                };
            }
            if (self.seen.getPtr(inst)) |m| m.* = st.mtime else if (self.gpa.dupe(u8, inst)) |k| {
                self.seen.put(self.gpa, k, st.mtime) catch self.gpa.free(k);
            } else |_| {}
        }
    }

    /// Every caller's use by day from `from` to `to` (inclusive), summed over the
    /// vents, `caller` alone when given: for the admin API.
    pub fn history(self: *Ledger, a: std.mem.Allocator, caller: ?[]const u8, from: Day, to: Day) ![]Row {
        self.mu.lock();
        defer self.mu.unlock();
        var rows: std.ArrayList(Row) = .empty;
        try collect(a, &rows, &self.own, caller, from, to);
        for (self.others.values()) |*b| try collect(a, &rows, b, caller, from, to);
        std.mem.sort(Row, rows.items, {}, Row.before);
        return rows.items;
    }

    /// Calls `f` with each caller this vent served since it started and what it used.
    pub fn eachSinceStart(self: *Ledger, ctx: anytype, comptime f: fn (@TypeOf(ctx), []const u8, Usage) anyerror!void) !void {
        self.mu.lock();
        defer self.mu.unlock();
        for (self.since_start.keys(), self.since_start.values()) |k, v| try f(ctx, k, v);
    }

    /// Calls `f` with each caller that has a budget, the budget, and the credits
    /// it spent this month on every vent.
    pub fn eachBudget(self: *Ledger, today: Day, ctx: anytype, comptime f: fn (@TypeOf(ctx), []const u8, u64, f64) anyerror!void) !void {
        self.mu.lock();
        defer self.mu.unlock();
        for (self.budgets.keys(), self.budgets.values()) |k, b| try f(ctx, k, b, self.weights.credits(self.monthLocked(k, today)));
    }

    fn daysOf(self: *Ledger, book: *Book, caller: []const u8) ?*Days {
        if (book.getPtr(caller)) |d| return d;
        const k = self.gpa.dupe(u8, caller) catch return null;
        book.put(self.gpa, k, .{}) catch {
            self.gpa.free(k);
            return null;
        };
        return book.getPtr(caller).?;
    }
};

/// One caller's use on one day, summed over the vents.
pub const Row = struct {
    caller: []const u8,
    day: Day,
    usage: Usage,

    fn before(_: void, x: Row, y: Row) bool {
        if (x.day != y.day) return x.day < y.day;
        return std.mem.lessThan(u8, x.caller, y.caller);
    }
};

fn collect(a: std.mem.Allocator, rows: *std.ArrayList(Row), book: *const Book, caller: ?[]const u8, from: Day, to: Day) !void {
    for (book.keys(), book.values()) |name, days| {
        if (caller) |c| if (!std.mem.eql(u8, c, name)) continue;
        for (days.keys(), days.values()) |d, u| {
            if (d < from or d > to) continue;
            const have = for (rows.items) |*r| {
                if (r.day == d and std.mem.eql(u8, r.caller, name)) break r;
            } else null;
            if (have) |r| r.usage.add(u) else try rows.append(a, .{ .caller = try a.dupe(u8, name), .day = d, .usage = u });
        }
    }
}

fn sumMonth(book: *const Book, caller: []const u8, m: i32, total: *Usage) void {
    const days = book.getPtr(caller) orelse return;
    for (days.keys(), days.values()) |d, u| if (monthOf(d) == m) total.add(u);
}

fn prune(book: *Book, before: Day) void {
    for (book.values()) |*days| {
        var i: usize = 0;
        while (i < days.count()) {
            if (days.keys()[i] < before) days.orderedRemoveAt(i) else i += 1;
        }
    }
}

fn freeBook(gpa: std.mem.Allocator, book: *Book) void {
    for (book.keys(), book.values()) |k, *v| {
        gpa.free(k);
        v.deinit(gpa);
    }
    book.deinit(gpa);
}

/// Frees a name map's keys and the map, leaving it empty.
fn freeNames(gpa: std.mem.Allocator, map: anytype) void {
    for (map.keys()) |k| gpa.free(k);
    map.deinit(gpa);
    map.* = .{};
}

/// `{"instance":"...","callers":{"<name>":{"<YYYY-MM-DD>":[requests,refused,cpu_ms,read_bytes,out_bytes,rows],...}}}`
fn writeBook(w: *std.Io.Writer, instance: []const u8, book: *const Book) !void {
    const json = @import("../base/json.zig");
    try w.writeAll("{\"instance\":");
    try json.string(w, instance);
    try w.writeAll(",\"callers\":{");
    for (book.keys(), book.values(), 0..) |name, days, i| {
        if (i > 0) try w.writeByte(',');
        try json.string(w, name);
        try w.writeAll(":{");
        for (days.keys(), days.values(), 0..) |d, u, j| {
            if (j > 0) try w.writeByte(',');
            var buf: [10]u8 = undefined;
            try w.print("\"{s}\":[{d},{d},{d},{d},{d},{d}]", .{ isoDay(d, &buf), u.requests, u.refused, u.cpu_ms, u.read_bytes, u.out_bytes, u.rows });
        }
        try w.writeByte('}');
    }
    try w.writeAll("}}\n");
}

/// Reads `<dir>/<instance>.json`; null when there is none or it does not parse.
fn readFile(gpa: std.mem.Allocator, dir: []const u8, instance: []const u8) !?Book {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const path = try std.fmt.allocPrint(a, "{s}/{s}.json", .{ dir, instance });
    const text = std.fs.cwd().readFileAlloc(a, path, 64 << 20) catch return null;
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, text, .{}) catch return null;
    if (v != .object) return null;
    const callers = v.object.get("callers") orelse return null;
    if (callers != .object) return null;
    var book: Book = .{};
    errdefer freeBook(gpa, &book);
    var it = callers.object.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.* != .object) continue;
        var days: Days = .{};
        errdefer days.deinit(gpa);
        var dit = e.value_ptr.object.iterator();
        while (dit.next()) |de| {
            const d = parseDay(de.key_ptr.*) orelse continue;
            if (de.value_ptr.* != .array or de.value_ptr.array.items.len != 6) continue;
            var n: [6]u64 = undefined;
            for (de.value_ptr.array.items, &n) |x, *y| y.* = if (x == .integer and x.integer >= 0) @intCast(x.integer) else 0;
            try days.put(gpa, d, .{ .requests = n[0], .refused = n[1], .cpu_ms = n[2], .read_bytes = n[3], .out_bytes = n[4], .rows = n[5] });
        }
        const k = try gpa.dupe(u8, e.key_ptr.*);
        errdefer gpa.free(k);
        try book.put(gpa, k, days);
    }
    return book;
}

fn writeAtomic(dir_path: []const u8, instance: []const u8, text: []const u8) !void {
    var dir = try std.fs.cwd().openDir(dir_path, .{});
    defer dir.close();
    var rnd: [8]u8 = undefined;
    std.crypto.random.bytes(&rnd);
    var tbuf: [std.fs.max_name_bytes]u8 = undefined;
    const tmp = try std.fmt.bufPrint(&tbuf, ".{s}.{x}.tmp", .{ instance[0..@min(instance.len, 200)], &rnd });
    var nbuf: [std.fs.max_name_bytes]u8 = undefined;
    const name = try std.fmt.bufPrint(&nbuf, "{s}.json", .{instance[0..@min(instance.len, 200)]});
    const f = try dir.createFile(tmp, .{ .exclusive = true, .mode = 0o600 });
    errdefer dir.deleteFile(tmp) catch {};
    {
        defer f.close();
        try f.writeAll(text);
        try f.sync();
    }
    try dir.rename(tmp, name);
}

/// Whether `s` may name an instance: its file's name in the folder.
pub fn validInstance(s: []const u8) bool {
    if (s.len == 0 or s.len > 128 or s[0] == '.') return false;
    for (s) |c| if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-')) return false;
    return true;
}

test "ledger: days and months as UTC calendars count them" {
    var buf: [10]u8 = undefined;
    const d = parseDay("2026-12-21").?;
    try std.testing.expectEqualStrings("2026-12-21", isoDay(d, &buf));
    try std.testing.expectEqual(dayOf(1797811200), d);
    try std.testing.expectEqualStrings("2027-01-01", isoDay(nextMonth(d), &buf));
    try std.testing.expectEqualStrings("2024-03-01", isoDay(nextMonth(parseDay("2024-02-29").?), &buf));
    try std.testing.expect(parseDay("2026-02-30") == null);
    try std.testing.expect(parseDay("2026-13-01") == null);
    try std.testing.expect(monthOf(parseDay("2026-12-31").?) != monthOf(parseDay("2027-01-01").?));
    try std.testing.expectEqualStrings("1970-01-01", isoDay(0, &buf));
}

test "ledger: credits from the raw sums, weights read from a flag" {
    const w = Weights.parse("cpu_s=2,out_gib=0").?;
    try std.testing.expectEqual(@as(f64, 2), w.read_gib * 2);
    const u = Usage{ .cpu_ms = 1500, .read_bytes = 1 << 30, .out_bytes = 1 << 40 };
    try std.testing.expectApproxEqAbs(@as(f64, 4), w.credits(u), 1e-9);
    try std.testing.expect(Weights.parse("cpu_s=-1") == null);
    try std.testing.expect(Weights.parse("disk=1") == null);
}

test "ledger: the rate lets a burst through, then one request per share of the window" {
    var l = try Ledger.init(std.testing.allocator, null, "t", .{});
    defer l.deinit();
    const r = auth.Rate{ .n = 2, .window_ms = 1000 };
    try std.testing.expect(l.take("bob", r, 0) == null);
    try std.testing.expect(l.take("bob", r, 0) == null);
    try std.testing.expectEqual(@as(?u64, 500), l.take("bob", r, 0));
    try std.testing.expect(l.take("bob", r, 500) == null);
    try std.testing.expect(l.take("ann", r, 500) == null);
}

test "ledger: two vents share a month through the folder, a restart reads its days back" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const dir = try tmp.dir.realpathAlloc(ar.allocator(), ".");
    const today = parseDay("2026-12-21").?;
    var a = try Ledger.init(std.testing.allocator, dir, "a", .{});
    var a_live = true;
    defer if (a_live) a.deinit();
    var b = try Ledger.init(std.testing.allocator, dir, "b", .{});
    defer b.deinit();
    a.charge("bob", today, .{ .requests = 1, .cpu_ms = 1000 });
    a.charge("bob", parseDay("2026-11-30").?, .{ .requests = 1, .cpu_ms = 9000 });
    b.charge("bob", today, .{ .requests = 1, .cpu_ms = 500 });
    a.flush(today);
    b.flush(today);
    a.readOthers();
    b.readOthers();
    try std.testing.expectEqual(@as(u64, 1500), a.month("bob", today).cpu_ms);
    try std.testing.expectEqual(@as(u64, 1500), b.month("bob", today).cpu_ms);
    try std.testing.expectApproxEqAbs(@as(f64, 1.5), b.credits("bob", today), 1e-9);
    const rows = try a.history(ar.allocator(), "bob", parseDay("2026-11-01").?, today);
    try std.testing.expectEqual(@as(usize, 2), rows.len);
    try std.testing.expectEqual(@as(u64, 2), rows[1].usage.requests);
    a.deinit();
    a_live = false;
    var again = try Ledger.init(std.testing.allocator, dir, "a", .{});
    defer again.deinit();
    try std.testing.expectEqual(@as(u64, 1500), again.month("bob", today).cpu_ms);
    try std.testing.expectEqual(@as(u64, 9000), again.month("bob", parseDay("2026-11-02").?).cpu_ms);
}
