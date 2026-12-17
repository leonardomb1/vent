//! The feeds at run, as basalt-cdc runs them: each feed waits, runs its file in
//! its own kernel, and settles its next run from the outcome (state.zig).
//! `poll_slots` worker threads run the feeds past their first load and
//! `heavy_slots` those still on it, each worker taking the due feed whose run is
//! due earliest, so a first load (often a long backfill) never holds up the feeds
//! caught up, nor they it.
//!
//! A feed keeps its kernel from run to run while its file, its folder and its
//! secrets are as they were; a run that ends in anything but rows or quiet
//! closes it, so the next one starts clean. A kernel runs in the feed's folder
//! with vent's environment, GITHUB_TOKEN taken out and the files of
//! `--secrets-dir` added: one variable a file, named by it, its text without the
//! trailing whitespace, read before each run so a rotated secret reaches the next
//! kernel. A file or link starting with `.` is skipped (a Kubernetes secret's
//! own `..data`).
//!
//! What a kernel logs (basalt's JSON lines on its stderr) goes to vent's log,
//! each line at basalt's level, under `from: basalt` with the feed and the
//! version its kernel runs, basalt's own fields kept; a line that is no JSON is
//! logged whole as a warning.
//!
//! A run past its timeout, and every run when vent stops, is cancelled in its
//! kernel, and the kernel killed if the run has not stopped within the grace: a
//! load basalt commits whole, so a cut one is not half written.
//!
//! The admin commands (admin.zig) act through `run`, `pause` and `resume`: a
//! pause given so holds until `resume` or vent's next start, through reloads,
//! and is dropped if the feed leaves the folder; `resume` lifts a timeout's halt
//! too; `run` makes a feed due at once. `writeStatus` is what `vent cdc status`
//! shows.
//!
//! `apply` hands a new set of feeds in: a feed whose file or modules changed
//! starts afresh (its state reset, due at once, a new kernel); one whose hash
//! stayed keeps its state and schedule, and moves to a new kernel only if its
//! folder moved; one that left is no longer run, and its kernel closes.

const std = @import("std");
const clock = @import("../base/clock.zig");
const trace = @import("../base/trace.zig");
const server = @import("../http/server.zig");
const request = @import("../http/request.zig");
const kernel = @import("../kernel/kernel.zig");
const protocol = @import("../kernel/protocol.zig");
const json = @import("../base/json.zig");
const log = @import("../serve/log.zig");
const metrics = @import("../serve/metrics.zig");
const proto = @import("../otel/proto.zig");
const otlp = @import("../otel/otlp.zig");
const exporter = @import("../otel/exporter.zig");
const feeds = @import("feeds.zig");
const settings = @import("settings.zig");
const state = @import("state.zig");

pub const Config = struct {
    basalt: []const u8,
    /// `-j` for each kernel; null keeps basalt's default.
    threads: ?u32 = 1,
    poll_slots: usize = 4,
    heavy_slots: usize = 1,
    secrets_dir: ?[]const u8 = null,
    /// How long a cancelled run has to stop before its kernel is killed.
    grace_ms: u64 = 5_000,
};

/// How often a waiting run looks at the stop flag.
const stop_slice_ms = 200;
const close_grace_ms = 2_000;

/// One version of a feed's file, shared by the feed and the run using it; under
/// `Scheduler.mu`.
const Script = struct {
    arena: std.heap.ArenaAllocator,
    dir: []const u8,
    script_json: []const u8,
    hash: u64,
    settings: settings.Settings,
    refs: usize = 1,
};

const Feed = struct {
    sched: *Scheduler,
    name: []const u8,
    /// Null once the feed left the folder.
    script: ?*Script = null,
    st: state.State = .{},
    due_ms: i64 = 0,
    running: bool = false,
    /// The worker running the feed owns it; otherwise it is under `Scheduler.mu`.
    kernel: ?*kernel.Kernel = null,
    /// The file, folder and secrets the kernel was started with, hashed.
    kernel_key: u64 = 0,
    /// The version the kernel was started on, for its log lines.
    kernel_commit: [64]u8 = undefined,
    kernel_commit_len: usize = 0,
    runs: std.EnumArray(state.Kind, u64) = .initFill(0),
    rows: u64 = 0,
    loads_failed: u64 = 0,
    last_success_ms: i64 = 0,
    /// Paused by an admin command, until `resume` or vent's next start.
    cmd_paused: bool = false,
    /// The last run: how it ended, when (wall clock), how long it took, and what
    /// basalt said when it failed.
    last_kind: ?state.Kind = null,
    last_end_ms: i64 = 0,
    last_took_ms: u64 = 0,
    last_error: [256]u8 = undefined,
    last_error_len: usize = 0,

    fn runnable(self: *const Feed) bool {
        const s = self.script orelse return false;
        return !self.st.halted and !s.settings.paused and !self.cmd_paused;
    }
};

pub const Scheduler = struct {
    gpa: std.mem.Allocator,
    cfg: Config,
    log: *log.Log,
    tracer: ?*exporter.Exporter = null,
    sample: f64 = 1,
    mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    list: std.ArrayList(*Feed) = .empty,
    /// Every script a feed or a run still holds; under `mu`.
    scripts: std.ArrayList(*Script) = .empty,
    stopping: std.atomic.Value(bool) = .init(false),
    workers: std.ArrayList(std.Thread) = .empty,
    /// The version in use, as /readyz and `cdc_version_info` name it; under `mu`.
    commit_buf: [64]u8 = undefined,
    commit_len: usize = 0,
    /// Whether the newest version seen was refused, and when the source was last
    /// read whole; under `mu`.
    rejected_newest: bool = false,
    last_sync_ms: i64 = 0,
    started_s: i64,

    pub fn init(gpa: std.mem.Allocator, cfg: Config, lg: *log.Log) Scheduler {
        return .{ .gpa = gpa, .cfg = cfg, .log = lg, .started_s = std.time.timestamp() };
    }

    /// Starts the workers; the scheduler must not move from here on.
    pub fn start(self: *Scheduler) !void {
        errdefer self.stop();
        for (0..self.cfg.heavy_slots + self.cfg.poll_slots) |i| {
            try self.workers.ensureUnusedCapacity(self.gpa, 1);
            self.workers.appendAssumeCapacity(try std.Thread.spawn(.{}, work, .{ self, i < self.cfg.heavy_slots }));
        }
    }

    /// Cancels the runs in flight, waits for the workers and closes every kernel.
    pub fn stop(self: *Scheduler) void {
        self.mu.lock();
        self.stopping.store(true, .release);
        self.cond.broadcast();
        self.mu.unlock();
        for (self.workers.items) |t| t.join();
        self.workers.clearRetainingCapacity();
        for (self.list.items) |f| if (f.kernel) |k| {
            k.close(close_grace_ms);
            f.kernel = null;
        };
    }

    pub fn deinit(self: *Scheduler) void {
        for (self.list.items) |f| {
            if (f.kernel) |k| k.close(close_grace_ms);
            if (f.script) |s| s.arena.deinit();
            self.gpa.free(f.name);
            self.gpa.destroy(f);
        }
        self.list.deinit(self.gpa);
        self.scripts.deinit(self.gpa);
        self.workers.deinit(self.gpa);
    }

    /// Runs `set` from now on, as version `version`; the caller keeps and frees `set`.
    pub fn apply(self: *Scheduler, set: *const feeds.Set, version: []const u8) !void {
        var closing: std.ArrayList(*kernel.Kernel) = .empty;
        defer closing.deinit(self.gpa);
        {
            self.mu.lock();
            defer self.mu.unlock();
            if (self.stopping.load(.acquire)) return error.Stopped;
            const now = clock.ms();
            for (set.feeds) |sf| {
                const f = try self.feedNamed(sf.name);
                if (f.script) |old| if (old.hash == sf.hash and std.mem.eql(u8, old.dir, sf.dir)) continue;
                try self.scripts.ensureUnusedCapacity(self.gpa, 1);
                const s = try newScript(self.gpa, sf);
                self.scripts.appendAssumeCapacity(s);
                const changed = if (f.script) |old| old.hash != sf.hash else true;
                if (f.script) |old| self.release(old);
                f.script = s;
                if (changed) {
                    f.st = .{};
                    f.due_ms = now;
                }
            }
            for (self.list.items) |f| {
                const kept = for (set.feeds) |sf| {
                    if (std.mem.eql(u8, sf.name, f.name)) break true;
                } else false;
                if (!kept) if (f.script) |old| {
                    self.release(old);
                    f.script = null;
                    f.cmd_paused = false;
                };
                if (!f.running and !f.runnable()) if (f.kernel) |k| {
                    try closing.append(self.gpa, k);
                    f.kernel = null;
                };
            }
            const n = @min(version.len, self.commit_buf.len);
            @memcpy(self.commit_buf[0..n], version[0..n]);
            self.commit_len = n;
            self.rejected_newest = false;
            self.last_sync_ms = std.time.milliTimestamp();
            self.cond.broadcast();
        }
        for (closing.items) |k| k.close(close_grace_ms);
    }

    /// Records a read of the source: whether its newest version was refused, the
    /// one in use running on.
    pub fn synced(self: *Scheduler, rejected_newest: bool) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.rejected_newest = rejected_newest;
        self.last_sync_ms = std.time.milliTimestamp();
    }

    pub const Refusal = error{ NoSuchFeed, Paused, Halted, Running };

    /// Makes feed `name` due at once.
    pub fn run(self: *Scheduler, name: []const u8) Refusal!void {
        self.mu.lock();
        defer self.mu.unlock();
        const f = self.find(name) orelse return error.NoSuchFeed;
        if (f.running) return error.Running;
        if (f.st.halted) return error.Halted;
        if (!f.runnable()) return error.Paused;
        f.due_ms = clock.ms();
        self.cond.broadcast();
    }

    /// Pauses feed `name` until `resume` or vent's next start; a run in flight
    /// goes on to its end.
    pub fn pause(self: *Scheduler, name: []const u8) Refusal!void {
        self.mu.lock();
        defer self.mu.unlock();
        const f = self.find(name) orelse return error.NoSuchFeed;
        f.cmd_paused = true;
    }

    /// Lifts a pause given by command and a timeout's halt; the feed is due at
    /// once. A `paused=true` header still holds.
    pub fn @"resume"(self: *Scheduler, name: []const u8) Refusal!void {
        self.mu.lock();
        defer self.mu.unlock();
        const f = self.find(name) orelse return error.NoSuchFeed;
        f.cmd_paused = false;
        f.st.halted = false;
        f.due_ms = clock.ms();
        self.cond.broadcast();
    }

    fn find(self: *Scheduler, name: []const u8) ?*Feed {
        for (self.list.items) |f| if (f.script != null and std.mem.eql(u8, f.name, name)) return f;
        return null;
    }

    /// Every feed in use and how it stands, as JSON: what `vent cdc status` reads.
    pub fn writeStatus(self: *Scheduler, w: *std.Io.Writer) !void {
        self.mu.lock();
        defer self.mu.unlock();
        const now = clock.ms();
        try w.writeAll("{\"version\":");
        if (self.commit_len > 0) try json.string(w, self.commit_buf[0..self.commit_len]) else try w.writeAll("null");
        try w.print(",\"rejected_newest\":{},\"feeds\":[", .{self.rejected_newest});
        var first = true;
        for (self.list.items) |f| {
            const s = f.script orelse continue;
            if (!first) try w.writeByte(',');
            first = false;
            const st: []const u8 = if (f.running) "running" else if (f.st.halted) "halted" else if (f.cmd_paused) "paused_by_command" else if (s.settings.paused) "paused" else "waiting";
            try w.writeAll("{\"name\":");
            try json.string(w, f.name);
            try w.print(",\"state\":\"{s}\",\"first_load\":{}", .{ st, f.st.first });
            if (!f.running and f.runnable()) try w.print(",\"next_in_ms\":{d}", .{@max(f.due_ms - now, 0)});
            if (f.last_kind) |k| {
                try w.print(",\"last\":{{\"result\":\"{s}\",\"ended_ms\":{d},\"took_ms\":{d}", .{ @tagName(k), f.last_end_ms, f.last_took_ms });
                if (f.last_error_len > 0) {
                    try w.writeAll(",\"error\":");
                    try json.string(w, f.last_error[0..f.last_error_len]);
                }
                try w.writeByte('}');
            }
            if (f.last_success_ms > 0) try w.print(",\"last_success_ms\":{d}", .{f.last_success_ms});
            try w.print(",\"rows\":{d},\"failures_in_a_row\":{d},\"runs\":{{", .{ f.rows, f.st.failures });
            for (std.enums.values(state.Kind), 0..) |k, i| try w.print("{s}\"{s}\":{d}", .{ if (i == 0) "" else ",", @tagName(k), f.runs.get(k) });
            try w.print("}},\"every_ms\":{d},\"idle_ms\":{d},\"timeout_ms\":{d}}}", .{ s.settings.every_ms, s.settings.idle_ms, s.settings.timeout_ms });
        }
        try w.writeAll("]}");
    }

    /// Whether a feed or a run still holds a script from under the folder `dir`.
    pub fn uses(self: *Scheduler, dir: []const u8) bool {
        self.mu.lock();
        defer self.mu.unlock();
        for (self.scripts.items) |s| if (std.mem.startsWith(u8, s.dir, dir) and (s.dir.len == dir.len or s.dir[dir.len] == '/')) return true;
        return false;
    }

    /// The version in use, copied into `buf`; null before any.
    pub fn commit(self: *Scheduler, buf: []u8) ?[]const u8 {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.commit_len == 0) return null;
        const n = @min(buf.len, self.commit_len);
        @memcpy(buf[0..n], self.commit_buf[0..n]);
        return buf[0..n];
    }

    fn feedNamed(self: *Scheduler, name: []const u8) !*Feed {
        for (self.list.items) |f| if (std.mem.eql(u8, f.name, name)) return f;
        const f = try self.gpa.create(Feed);
        errdefer self.gpa.destroy(f);
        f.* = .{ .sched = self, .name = try self.gpa.dupe(u8, name) };
        errdefer self.gpa.free(f.name);
        try self.list.append(self.gpa, f);
        return f;
    }

    /// Lets go of `s`; under `mu`.
    fn release(self: *Scheduler, s: *Script) void {
        s.refs -= 1;
        if (s.refs > 0) return;
        for (self.scripts.items, 0..) |x, i| if (x == s) {
            _ = self.scripts.swapRemove(i);
            break;
        };
        s.arena.deinit();
    }

    fn work(self: *Scheduler, heavy: bool) void {
        self.mu.lock();
        defer self.mu.unlock();
        while (!self.stopping.load(.acquire)) {
            const now = clock.ms();
            var pick: ?*Feed = null;
            var wake: i64 = std.math.maxInt(i64);
            for (self.list.items) |f| {
                if (f.running or !f.runnable() or f.st.first != heavy) continue;
                if (f.due_ms <= now) {
                    if (pick == null or f.due_ms < pick.?.due_ms) pick = f;
                } else wake = @min(wake, f.due_ms);
            }
            const f = pick orelse {
                if (wake == std.math.maxInt(i64)) self.cond.wait(&self.mu) else self.cond.timedWait(&self.mu, @as(u64, @intCast(wake - now)) * std.time.ns_per_ms) catch {};
                continue;
            };
            const s = f.script.?;
            s.refs += 1;
            f.running = true;
            self.mu.unlock();
            var arena = std.heap.ArenaAllocator.init(self.gpa);
            defer arena.deinit();
            const wall0: u64 = @intCast(@max(std.time.nanoTimestamp(), 0));
            const t0 = clock.ms();
            const ran = self.runOnce(arena.allocator(), f, s);
            const ms: u64 = @intCast(@max(clock.ms() - t0, 0));
            self.mu.lock();
            f.running = false;
            const kind = std.meta.activeTag(ran.outcome);
            f.runs.getPtr(kind).* += 1;
            switch (ran.outcome) {
                .loaded => |rows| f.rows += rows,
                else => {},
            }
            if (kind == .loaded or kind == .quiet) {
                f.loads_failed += ran.loads_failed;
                f.last_success_ms = std.time.milliTimestamp();
            }
            f.last_kind = kind;
            f.last_end_ms = std.time.milliTimestamp();
            f.last_took_ms = ms;
            const why: []const u8 = switch (ran.outcome) {
                .failed => |x| x.msg,
                .timeout => "the run passed its timeout",
                else => "",
            };
            f.last_error_len = @min(why.len, f.last_error.len);
            @memcpy(f.last_error[0..f.last_error_len], why[0..f.last_error_len]);
            var wait_ms: u64 = 0;
            if (f.script) |cur| if (cur.hash == s.hash) {
                const r = state.next(f.st, ran.outcome, s.settings);
                f.st = r.state;
                wait_ms = r.wait_ms;
                f.due_ms = clock.ms() + @as(i64, @intCast(wait_ms));
            };
            self.report(f.name, ran, ms, wait_ms);
            self.span(f.name, ran, wall0, ms);
            self.release(s);
            if (!f.runnable()) if (f.kernel) |k| {
                f.kernel = null;
                self.mu.unlock();
                k.close(close_grace_ms);
                self.mu.lock();
            };
            self.cond.broadcast();
        }
    }

    const Ran = struct { outcome: state.Outcome, loads_failed: u64 = 0 };

    /// Runs `s` for `f` in its kernel; outside `mu`, the feed's kernel its own.
    fn runOnce(self: *Scheduler, a: std.mem.Allocator, f: *Feed, s: *const Script) Ran {
        var env = self.environment(a) catch |e| return failed(a, false, "--secrets-dir could not be read: {s}", .{@errorName(e)});
        var kh = std.hash.Wyhash.init(s.hash);
        kh.update(s.dir);
        kh.update(std.mem.asBytes(&env.hash));
        const key = kh.final();
        if (f.kernel) |k| if (f.kernel_key != key or !k.alive()) {
            k.close(close_grace_ms);
            f.kernel = null;
        };
        const k = f.kernel orelse blk: {
            f.kernel_commit_len = (self.commit(&f.kernel_commit) orelse "").len;
            const nk = kernel.Kernel.spawn(self.gpa, .{ .basalt = self.cfg.basalt, .cwd = s.dir, .threads = self.cfg.threads, .env = &env.map, .stderr = .{ .ctx = f, .f = kernelLine } }) catch |e|
                return failed(a, false, "cannot start `basalt kernel`: {s}", .{@errorName(e)});
            f.kernel = nk;
            f.kernel_key = key;
            break :blk nk;
        };
        const id = k.nextId();
        var aw = std.Io.Writer.Allocating.init(a);
        protocol.writeRunScript(&aw.writer, id, s.script_json) catch return failed(a, false, "the run could not be written", .{});
        if (!k.send(aw.written())) {
            self.drop(f);
            return failed(a, false, "basalt ended before the run", .{});
        }
        var idbuf: [24]u8 = undefined;
        const want = std.fmt.bufPrint(&idbuf, "{d}", .{id}) catch unreachable;
        const deadline = clock.ms() + @as(i64, @intCast(s.settings.timeout_ms));
        while (true) switch (k.wait(@min(deadline, clock.ms() + stop_slice_ms), null)) {
            .header => |h| {
                if ((protocol.kindOf(a, h) catch continue) != .status) continue;
                const st = protocol.parse(protocol.Status, a, h) catch continue;
                if (st.id == null or !std.mem.eql(u8, st.id.?, want)) continue;
                const ran = outcomeOf(a, st);
                switch (ran.outcome) {
                    .loaded, .quiet => {},
                    else => self.drop(f),
                }
                return ran;
            },
            .data => {},
            .timeout => {
                if (clock.ms() >= deadline) {
                    self.cancel(a, f, id, want);
                    return .{ .outcome = .timeout };
                }
                if (self.stopping.load(.acquire)) {
                    self.cancel(a, f, id, want);
                    return .{ .outcome = .stopped };
                }
            },
            .exited => {
                self.drop(f);
                return failed(a, false, "basalt ended during the run", .{});
            },
            .client_gone => {},
        };
    }

    /// Cancels run `id` of `f`'s kernel, waits the grace for it to stop, and
    /// closes the kernel, killed if the run went on.
    fn cancel(self: *Scheduler, a: std.mem.Allocator, f: *Feed, id: u64, want: []const u8) void {
        const k = f.kernel orelse return;
        var aw = std.Io.Writer.Allocating.init(a);
        protocol.writeCancel(&aw.writer, id) catch {};
        const sent = k.send(aw.written());
        const deadline = clock.ms() + @as(i64, @intCast(self.cfg.grace_ms));
        const stopped = sent and blk: {
            while (true) switch (k.wait(deadline, null)) {
                .header => |h| {
                    const st = protocol.parse(protocol.Status, a, h) catch continue;
                    if (st.id != null and std.mem.eql(u8, st.id.?, want)) break :blk true;
                },
                .data, .client_gone => {},
                .timeout, .exited => break :blk false,
            };
        };
        f.kernel = null;
        if (stopped) k.close(close_grace_ms) else k.kill();
    }

    /// Closes `f`'s kernel; its run ended badly or the process is gone.
    fn drop(_: *Scheduler, f: *Feed) void {
        const k = f.kernel orelse return;
        f.kernel = null;
        if (k.exited) k.kill() else k.close(close_grace_ms);
    }

    const Env = struct { map: std.process.EnvMap, hash: u64 };

    fn environment(self: *Scheduler, a: std.mem.Allocator) !Env {
        var map = try std.process.getEnvMap(a);
        map.remove("GITHUB_TOKEN");
        var h = std.hash.Wyhash.init(0);
        const path = self.cfg.secrets_dir orelse return .{ .map = map, .hash = h.final() };
        var dir = try std.fs.cwd().openDir(path, .{ .iterate = true });
        defer dir.close();
        var names: std.ArrayList([]const u8) = .empty;
        var it = dir.iterate();
        while (try it.next()) |e| {
            if (e.name.len == 0 or e.name[0] == '.') continue;
            if (e.kind != .file and e.kind != .sym_link) continue;
            try names.append(a, try a.dupe(u8, e.name));
        }
        std.mem.sort([]const u8, names.items, {}, struct {
            fn less(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.less);
        for (names.items) |name| {
            const text = dir.readFileAlloc(a, name, 1 << 20) catch |e| switch (e) {
                error.IsDir => continue,
                else => return e,
            };
            const value = std.mem.trimRight(u8, text, " \t\r\n");
            try map.put(name, value);
            h.update(name);
            h.update("\x00");
            h.update(value);
            h.update("\x00");
        }
        return .{ .map = map, .hash = h.final() };
    }

    /// The log line of a run: loads and failures (with what basalt said) are
    /// written, a quiet run is not; under `mu`.
    fn report(self: *Scheduler, name: []const u8, ran: Ran, ms: u64, wait_ms: u64) void {
        switch (ran.outcome) {
            .quiet, .stopped => return,
            else => {},
        }
        var l = self.log.line(self.gpa, if (ran.outcome == .loaded) .info else .@"error");
        _ = l.str("msg", @tagName(ran.outcome)).str("feed", name);
        if (self.commit_len > 0) _ = l.str("commit", self.commit_buf[0..self.commit_len]);
        _ = l.int("ms", ms);
        switch (ran.outcome) {
            .loaded => |rows| _ = l.int("rows", rows),
            .failed => |f| _ = l.str("error", f.msg).flag("transient", f.transient),
            else => {},
        }
        if (ran.loads_failed > 0) _ = l.int("loads_failed", ran.loads_failed);
        _ = l.int("wait_ms", wait_ms);
        l.done();
    }

    /// One span for the run, when traces are sent and the run is sampled; under `mu`.
    fn span(self: *Scheduler, name: []const u8, ran: Ran, wall0: u64, ms: u64) void {
        const tr = self.tracer orelse return;
        const id = trace.new();
        if (!trace.sampled(&id, self.sample)) return;
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        var w = proto.Writer{ .gpa = arena.allocator() };
        var tid: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&tid, &id) catch return;
        const span_name = std.fmt.allocPrint(arena.allocator(), "cdc.run {s}", .{name}) catch return;
        const s = otlp.Span.begin(&w, .{ .trace = tid, .span = trace.spanId() }, span_name, .internal, wall0, wall0 + ms * std.time.ns_per_ms) catch return;
        s.attr("vent.feed", .{ .str = name }) catch return;
        s.attr("vent.result", .{ .str = @tagName(ran.outcome) }) catch return;
        switch (ran.outcome) {
            .loaded => |rows| s.attr("vent.rows", .{ .int = @intCast(rows) }) catch return,
            .failed => |f| s.fail(f.msg) catch return,
            .timeout => s.fail("the run passed its timeout") catch return,
            else => {},
        }
        s.end();
        tr.push(w.buf.items, 1);
    }

    /// The exposition of /metrics: basalt-cdc's series, under its names, then
    /// vent's own.
    pub fn writeMetrics(self: *Scheduler, w: *std.Io.Writer) !void {
        self.mu.lock();
        defer self.mu.unlock();
        try head(w, "cdc_runs_total", "counter", "Runs of each feed, by result");
        for (self.list.items) |f| if (f.script != null) for (std.enums.values(state.Kind)) |k| {
            try w.print("cdc_runs_total{{feed=\"{s}\",result=\"{s}\"}} {d}\n", .{ f.name, @tagName(k), f.runs.get(k) });
        };
        try head(w, "cdc_rows_total", "counter", "Rows each feed loaded");
        for (self.list.items) |f| if (f.script != null) try w.print("cdc_rows_total{{feed=\"{s}\"}} {d}\n", .{ f.name, f.rows });
        try head(w, "cdc_loads_failed_total", "counter", "Loads a run went on past (FOR EACH ... ON ERROR CONTINUE), by feed");
        for (self.list.items) |f| if (f.script != null) try w.print("cdc_loads_failed_total{{feed=\"{s}\"}} {d}\n", .{ f.name, f.loads_failed });
        try head(w, "cdc_last_success_timestamp_seconds", "gauge", "When each feed last ran to its end, loaded or quiet");
        for (self.list.items) |f| if (f.script != null) try w.print("cdc_last_success_timestamp_seconds{{feed=\"{s}\"}} {d}.{d:0>3}\n", .{ f.name, @divTrunc(f.last_success_ms, 1000), @as(u64, @intCast(@mod(f.last_success_ms, 1000))) });
        try head(w, "cdc_halted", "gauge", "Whether a feed halted after a run past its timeout, until its SQL changes");
        for (self.list.items) |f| if (f.script != null) try w.print("cdc_halted{{feed=\"{s}\"}} {d}\n", .{ f.name, @intFromBool(f.st.halted) });
        try head(w, "cdc_paused", "gauge", "Whether a feed is paused, by its header or by a command");
        for (self.list.items) |f| if (f.script) |s| try w.print("cdc_paused{{feed=\"{s}\"}} {d}\n", .{ f.name, @intFromBool(s.settings.paused or f.cmd_paused) });
        if (self.commit_len > 0) {
            try head(w, "cdc_version_info", "gauge", "The version of the feeds in use, as a label");
            try w.print("cdc_version_info{{commit=\"{s}\"}} 1\n", .{self.commit_buf[0..self.commit_len]});
        }
        try head(w, "cdc_commit_rejected", "gauge", "Whether the newest version of the feeds was refused, the one before it running on");
        try w.print("cdc_commit_rejected {d}\n", .{@intFromBool(self.rejected_newest)});
        try head(w, "cdc_last_sync_timestamp_seconds", "gauge", "When the feeds were last read from their source");
        try w.print("cdc_last_sync_timestamp_seconds {d}.{d:0>3}\n", .{ @divTrunc(self.last_sync_ms, 1000), @as(u64, @intCast(@mod(self.last_sync_ms, 1000))) });
        try metrics.writeProcess(w, self.started_s);
        if (self.tracer) |e| {
            try head(w, "vent_otlp_spans_total", "counter", "Trace spans sent to the OTLP collector, or dropped when it could not take them");
            try w.print("vent_otlp_spans_total{{result=\"exported\"}} {d}\nvent_otlp_spans_total{{result=\"dropped\"}} {d}\n", .{ e.exported.load(.monotonic), e.dropped.load(.monotonic) });
        }
    }
};

/// One line a feed's kernel logged, into vent's log.
fn kernelLine(ctx: *anyopaque, line: []const u8) void {
    const f: *Feed = @ptrCast(@alignCast(ctx));
    const sched = f.sched;
    var arena = std.heap.ArenaAllocator.init(sched.gpa);
    defer arena.deinit();
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), line, .{}) catch null;
    const obj = if (parsed) |v| switch (v) {
        .object => |o| o,
        else => null,
    } else null;
    const o = obj orelse {
        var l = sched.log.line(sched.gpa, .warn);
        _ = l.str("msg", line).str("from", "basalt").str("feed", f.name);
        if (f.kernel_commit_len > 0) _ = l.str("commit", f.kernel_commit[0..f.kernel_commit_len]);
        l.done();
        return;
    };
    const level: log.Level = if (o.get("level")) |lv| switch (lv) {
        .string => |t| std.meta.stringToEnum(log.Level, t) orelse .warn,
        else => .warn,
    } else .warn;
    var l = sched.log.line(sched.gpa, level);
    const msg = if (o.get("msg")) |m| switch (m) {
        .string => |t| t,
        else => line,
    } else line;
    _ = l.str("msg", msg).str("from", "basalt").str("feed", f.name);
    if (f.kernel_commit_len > 0) _ = l.str("commit", f.kernel_commit[0..f.kernel_commit_len]);
    var it = o.iterator();
    while (it.next()) |e| {
        const key = e.key_ptr.*;
        if (std.mem.eql(u8, key, "ts") or std.mem.eql(u8, key, "level") or std.mem.eql(u8, key, "msg") or std.mem.eql(u8, key, "from") or std.mem.eql(u8, key, "feed") or std.mem.eql(u8, key, "commit")) continue;
        switch (e.value_ptr.*) {
            .string => |t| _ = l.str(key, t),
            .integer => |n| if (n >= 0) {
                _ = l.int(key, @intCast(n));
            } else {
                _ = l.str(key, std.fmt.allocPrint(arena.allocator(), "{d}", .{n}) catch continue);
            },
            .bool => |b| _ = l.flag(key, b),
            else => |v| _ = l.str(key, std.json.Stringify.valueAlloc(arena.allocator(), v, .{}) catch continue),
        }
    }
    l.done();
}

fn head(w: *std.Io.Writer, name: []const u8, kind: []const u8, text: []const u8) !void {
    try w.print("# HELP {s} {s}.\n# TYPE {s} {s}\n", .{ name, text, name, kind });
}

fn newScript(gpa: std.mem.Allocator, sf: feeds.Feed) !*Script {
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    const s = try a.create(Script);
    s.* = .{ .arena = undefined, .dir = try a.dupe(u8, sf.dir), .script_json = try a.dupe(u8, sf.script_json), .hash = sf.hash, .settings = sf.settings };
    s.arena = arena;
    return s;
}

fn failed(a: std.mem.Allocator, transient: bool, comptime fmt: []const u8, args: anytype) Scheduler.Ran {
    const msg = std.fmt.allocPrint(a, fmt, args) catch "out of memory";
    return .{ .outcome = .{ .failed = .{ .transient = transient, .msg = msg } } };
}

fn outcomeOf(a: std.mem.Allocator, st: protocol.Status) Scheduler.Ran {
    const loads_failed = st.loads_failed orelse 0;
    if (st.ok) {
        const rows = st.rows_loaded orelse 0;
        return .{ .outcome = if (rows > 0) .{ .loaded = rows } else .quiet, .loads_failed = loads_failed };
    }
    if (st.cancelled) return .{ .outcome = .stopped, .loads_failed = loads_failed };
    const e = st.@"error" orelse protocol.ErrorInfo{ .msg = "the run failed and basalt gave no reason" };
    return .{ .outcome = .{ .failed = .{ .transient = e.transient, .msg = a.dupe(u8, e.msg) catch "out of memory" } }, .loads_failed = loads_failed };
}

/// The handler of the `--listen` address: /healthz while vent runs, /readyz once
/// a version of the feeds is in use (its name the answer), /metrics.
pub const Http = struct {
    gpa: std.mem.Allocator,
    sched: *Scheduler,

    const text_type = "text/plain; version=0.0.4; charset=utf-8";

    pub fn serve(self: *Http, ex: *server.Exchange) void {
        const h = ex.head.?;
        const known = std.mem.eql(u8, h.path, "/healthz") or std.mem.eql(u8, h.path, "/readyz") or std.mem.eql(u8, h.path, "/metrics");
        if (!known) return ex.respond(404, text_type, &.{}, "not found: /healthz, /readyz and /metrics are served\n");
        if (h.method != .GET) return ex.respond(405, text_type, &.{.{ .name = "Allow", .value = "GET" }}, "this path takes GET\n");
        if (std.mem.eql(u8, h.path, "/healthz")) return ex.respond(200, text_type, &.{}, "ok\n");
        if (std.mem.eql(u8, h.path, "/readyz")) {
            var buf: [80]u8 = undefined;
            const c = self.sched.commit(buf[0..64]) orelse return ex.respond(503, text_type, &.{}, "no feeds yet\n");
            buf[c.len] = '\n';
            return ex.respond(200, text_type, &.{}, buf[0 .. c.len + 1]);
        }
        var aw = std.Io.Writer.Allocating.init(self.gpa);
        defer aw.deinit();
        self.sched.writeMetrics(&aw.writer) catch return ex.respond(500, text_type, &.{}, "the metrics could not be written\n");
        ex.respond(200, text_type, &.{}, aw.written());
    }

    pub fn refuse(_: *Http, ex: *server.Exchange, p: request.Problem) void {
        ex.respond(p.status, text_type, &.{}, p.msg);
    }
};

test "scheduler.kernelLine: basalt's level, fields and message, under the feed and its version" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile("log", .{ .read = true });
    defer file.close();
    var lg = log.Log{ .fd = file.handle, .min = .debug };
    var sched = Scheduler.init(std.testing.allocator, .{ .basalt = "basalt" }, &lg);
    var f = Feed{ .sched = &sched, .name = "orders" };
    @memcpy(f.kernel_commit[0..2], "v7");
    f.kernel_commit_len = 2;
    kernelLine(&f, "{\"ts\":1,\"level\":\"error\",\"msg\":\"connect failed\",\"host\":\"db\",\"attempt\":2,\"retry\":true,\"delta\":-1,\"ctx\":{\"a\":1}}");
    kernelLine(&f, "not json at all");
    var buf: [2048]u8 = undefined;
    const n = try file.preadAll(&buf, 0);
    var lines = std.mem.splitScalar(u8, buf[0..n], '\n');
    const one = lines.next().?;
    const two = lines.next().?;
    for ([_][]const u8{ "\"level\":\"error\"", "\"msg\":\"connect failed\"", "\"from\":\"basalt\"", "\"feed\":\"orders\"", "\"commit\":\"v7\"", "\"host\":\"db\"", "\"attempt\":2", "\"retry\":true", "\"delta\":\"-1\"", "\"ctx\":\"{\\\"a\\\":1}\"" }) |want| {
        if (std.mem.indexOf(u8, one, want) == null) {
            std.debug.print("missing {s} in {s}\n", .{ want, one });
            return error.TestUnexpectedResult;
        }
    }
    try std.testing.expect(std.mem.indexOf(u8, one, "\"ts\":1") == null);
    try std.testing.expect(std.mem.indexOf(u8, two, "\"level\":\"warn\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, two, "\"msg\":\"not json at all\"") != null);
}
