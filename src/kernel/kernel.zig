//! One `basalt kernel` process. Its stdin and stdout are pipes vent holds, and it
//! runs in the folder of the SQL file it serves, so the file's relative paths and
//! `@include`s resolve as they do for `basalt run` from that folder. Its stderr,
//! where the kernel logs JSON lines, is vent's own; or, with a `LineSink`, a pipe
//! whose lines go to the sink: `wait` reads it alongside stdout, and `close`
//! takes the rest once the process ended, so a kernel never blocks on it while
//! vent waits on the kernel.
//!
//! `wait` returns the next frame, or why none came: the deadline passed, the
//! client a run serves went away (its socket is watched for RDHUP alongside),
//! or the kernel's stdout closed, which means the process is gone.
//!
//! A write to a dead kernel's stdin would raise SIGPIPE and end vent, so
//! `spawn` ignores SIGPIPE for the process; the write then fails with EPIPE and
//! marks the kernel exited.

const std = @import("std");
const clock = @import("../base/clock.zig");
const posix = std.posix;
const frame = @import("frame.zig");
const protocol = @import("protocol.zig");
const sys = @import("../base/sys.zig");

pub const Spawn = struct {
    basalt: []const u8,
    cwd: []const u8,
    /// `-j` for the kernel; null keeps basalt's default.
    threads: ?u32 = null,
    /// `--scan-cache`: the bytes the kernel keeps of the sources it read; null leaves it off.
    scan_cache: ?u64 = null,
    /// `--sandbox`: the prelude whose tables alone the kernel serves to untrusted
    /// requests (basalt 0.19 and newer); null runs it as a plain kernel.
    sandbox: ?[]const u8 = null,
    /// `--store`: the folder of materialized views' copies its reads may be served from.
    store: ?[]const u8 = null,
    /// `--store-write`: the kernel may write the store, a copy leaving this many bytes
    /// free on its disk.
    store_write: ?u64 = null,
    /// The kernel's environment; null passes vent's own.
    env: ?*const std.process.EnvMap = null,
    /// Where the kernel's log lines go; null leaves them on vent's stderr.
    stderr: ?LineSink = null,
};

/// Takes each line a kernel logs, without its newline; called from the thread
/// waiting on the kernel or closing it.
pub const LineSink = struct {
    ctx: *anyopaque,
    f: *const fn (ctx: *anyopaque, line: []const u8) void,
};

/// The longest log line kept whole; a longer one is cut there.
const max_log_line = 64 << 10;

pub const Event = union(enum) {
    header: []const u8,
    data: []const u8,
    timeout,
    client_gone,
    exited,
};

pub const Kernel = struct {
    gpa: std.mem.Allocator,
    child: std.process.Child,
    dec: frame.Decoder = .{},
    seq: u64 = 0,
    exited: bool = false,
    /// When the kernel last went idle, for the reaper.
    idle_since_ms: i64 = 0,
    sink: ?LineSink = null,
    /// The log line read in part, with a sink.
    err_line: std.ArrayList(u8) = .empty,

    pub fn spawn(gpa: std.mem.Allocator, opts: Spawn) !*Kernel {
        const ign = posix.Sigaction{ .handler = .{ .handler = posix.SIG.IGN }, .mask = posix.sigemptyset(), .flags = 0 };
        posix.sigaction(posix.SIG.PIPE, &ign, null);
        var argv_buf: [20][]const u8 = undefined;
        var argv: std.ArrayList([]const u8) = .initBuffer(&argv_buf);
        argv.appendSliceAssumeCapacity(&.{ opts.basalt, "kernel", "--format", "json", "--log-format", "json", "--log-level", "warn" });
        var jbuf: [16]u8 = undefined;
        if (opts.threads) |t| argv.appendSliceAssumeCapacity(&.{ "-j", try std.fmt.bufPrint(&jbuf, "{d}", .{t}) });
        var cbuf: [24]u8 = undefined;
        if (opts.scan_cache) |b| argv.appendSliceAssumeCapacity(&.{ "--scan-cache", try std.fmt.bufPrint(&cbuf, "{d}", .{b}) });
        if (opts.sandbox) |s| argv.appendSliceAssumeCapacity(&.{ "--sandbox", s });
        var fbuf: [24]u8 = undefined;
        if (opts.store) |s| argv.appendSliceAssumeCapacity(&.{ "--store", s });
        if (opts.store_write) |b| argv.appendSliceAssumeCapacity(&.{ "--store-write", "--store-keep-free", try std.fmt.bufPrint(&fbuf, "{d}", .{b}) });
        const k = try gpa.create(Kernel);
        errdefer gpa.destroy(k);
        k.* = .{ .gpa = gpa, .child = std.process.Child.init(argv.items, gpa), .sink = opts.stderr };
        k.child.stdin_behavior = .Pipe;
        k.child.stdout_behavior = .Pipe;
        k.child.stderr_behavior = if (opts.stderr != null) .Pipe else .Inherit;
        k.child.cwd = opts.cwd;
        k.child.env_map = opts.env;
        try k.child.spawn();
        k.idle_since_ms = clock.ms();
        return k;
    }

    pub fn pid(self: *const Kernel) posix.pid_t {
        return self.child.id;
    }

    /// Whether an idle kernel is still there: its stdout closes when the process
    /// ends (a crash, the OOM killer, a kill from outside), and an idle kernel
    /// writes nothing, so a hang-up or an end of stream means it is gone.
    pub fn alive(self: *Kernel) bool {
        if (self.exited) return false;
        var fds = [_]posix.pollfd{.{ .fd = self.child.stdout.?.handle, .events = posix.POLL.IN, .revents = 0 }};
        const n = posix.poll(&fds, 0) catch return false;
        if (n == 0) return true;
        if (fds[0].revents & posix.POLL.IN != 0) {
            var buf: [4096]u8 = undefined;
            const got = posix.read(self.child.stdout.?.handle, &buf) catch 0;
            if (got > 0) {
                self.dec.feed(self.gpa, buf[0..got]) catch {};
                return true;
            }
        }
        self.exited = true;
        return false;
    }

    pub fn nextId(self: *Kernel) u64 {
        self.seq += 1;
        return self.seq;
    }

    /// Writes one request line; a closed pipe marks the kernel exited.
    pub fn send(self: *Kernel, line: []const u8) bool {
        if (self.exited) return false;
        const fd = self.child.stdin.?.handle;
        var off: usize = 0;
        while (off < line.len) {
            const n = posix.write(fd, line[off..]) catch {
                self.exited = true;
                return false;
            };
            off += n;
        }
        return true;
    }

    /// The next frame before `deadline_ms`, watching `client` for a hang-up when given.
    pub fn wait(self: *Kernel, deadline_ms: i64, client: ?posix.fd_t) Event {
        while (true) {
            if (self.dec.next() catch {
                self.exited = true;
                return .exited;
            }) |f| return switch (f) {
                .header => |h| .{ .header = h },
                .data => |d| .{ .data = d },
            };
            if (self.exited) return .exited;
            const left = deadline_ms - clock.ms();
            if (left <= 0) return .timeout;
            var fds = [3]posix.pollfd{
                .{ .fd = self.child.stdout.?.handle, .events = posix.POLL.IN, .revents = 0 },
                .{ .fd = client orelse -1, .events = sys.POLLRDHUP, .revents = 0 },
                .{ .fd = if (self.child.stderr) |e| e.handle else -1, .events = posix.POLL.IN, .revents = 0 },
            };
            const n = posix.poll(&fds, @intCast(@min(left, std.math.maxInt(i32)))) catch 0;
            if (n == 0) continue;
            if (fds[2].revents != 0) self.drainErr();
            if (fds[1].revents & (sys.POLLRDHUP | posix.POLL.HUP | posix.POLL.ERR) != 0) return .client_gone;
            if (fds[0].revents != 0) {
                var buf: [64 << 10]u8 = undefined;
                const got = posix.read(self.child.stdout.?.handle, &buf) catch 0;
                if (got == 0) {
                    self.exited = true;
                    return .exited;
                }
                self.dec.feed(self.gpa, buf[0..got]) catch {
                    self.exited = true;
                    return .exited;
                };
            }
        }
    }

    /// Sends a `check`, `complete` or `hover` and returns its status line, in
    /// `arena`; null when the kernel exited or did not answer in time.
    pub fn ask(self: *Kernel, arena: std.mem.Allocator, op: []const u8, script: []const u8, pos: ?usize, timeout_ms: u32) !?[]const u8 {
        const id = self.nextId();
        var aw = std.Io.Writer.Allocating.init(arena);
        try protocol.writeAsk(&aw.writer, op, id, script, pos);
        if (!self.send(aw.written())) return null;
        var idbuf: [24]u8 = undefined;
        const want = try std.fmt.bufPrint(&idbuf, "{d}", .{id});
        const deadline = clock.ms() + timeout_ms;
        while (true) switch (self.wait(deadline, null)) {
            .header => |h| {
                if ((try protocol.kindOf(arena, h)) != .status) continue;
                const s = try protocol.parse(protocol.Head, arena, h);
                if (s.id != null and std.mem.eql(u8, s.id.?, want)) return try arena.dupe(u8, h);
            },
            .data => {},
            .timeout, .exited, .client_gone => return null,
        };
    }

    /// Ends the process: a `close` request, then SIGKILL if it has not exited
    /// within `grace_ms`; reaps it and frees the kernel.
    pub fn close(self: *Kernel, grace_ms: u32) void {
        if (!self.exited) _ = self.send("{\"op\":\"close\"}\n");
        if (self.child.stdin) |f| {
            f.close();
            self.child.stdin = null;
        }
        const deadline = clock.ms() + grace_ms;
        while (!self.reaped()) {
            if (clock.ms() >= deadline) {
                posix.kill(self.child.id, posix.SIG.KILL) catch {};
                _ = posix.waitpid(self.child.id, 0);
                break;
            }
            std.Thread.sleep(2 * std.time.ns_per_ms);
        }
        if (self.child.stdout) |f| f.close();
        while (self.child.stderr != null) self.drainErr();
        self.err_line.deinit(self.gpa);
        self.dec.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    /// Reads what stderr holds into the sink, line by line; at its end, the
    /// unfinished line too, and the pipe is closed.
    fn drainErr(self: *Kernel) void {
        const f = self.child.stderr orelse return;
        var buf: [4096]u8 = undefined;
        const got = posix.read(f.handle, &buf) catch 0;
        if (got == 0) {
            if (self.err_line.items.len > 0) self.emitErr(self.err_line.items);
            self.err_line.clearRetainingCapacity();
            f.close();
            self.child.stderr = null;
            return;
        }
        var rest = buf[0..got];
        while (std.mem.indexOfScalar(u8, rest, '\n')) |nl| {
            if (self.err_line.items.len == 0) {
                self.emitErr(rest[0..nl]);
            } else {
                self.keepErr(rest[0..nl]);
                self.emitErr(self.err_line.items);
                self.err_line.clearRetainingCapacity();
            }
            rest = rest[nl + 1 ..];
        }
        self.keepErr(rest);
    }

    fn keepErr(self: *Kernel, part: []const u8) void {
        const room = max_log_line -| self.err_line.items.len;
        self.err_line.appendSlice(self.gpa, part[0..@min(part.len, room)]) catch {};
    }

    fn emitErr(self: *Kernel, line: []const u8) void {
        const s = self.sink orelse return;
        const l = std.mem.trimRight(u8, line, "\r");
        if (l.len > 0) s.f(s.ctx, l);
    }

    /// Kills the process at once: for a kernel that would not stop.
    pub fn kill(self: *Kernel) void {
        posix.kill(self.child.id, posix.SIG.KILL) catch {};
        self.exited = true;
        self.close(1000);
    }

    fn reaped(self: *Kernel) bool {
        const r = posix.waitpid(self.child.id, posix.W.NOHANG);
        return r.pid == self.child.id;
    }
};

test "kernel: a sink gets each line the kernel logs, the last one unfinished too, by the time it is closed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(.{ .sub_path = "basalt", .data = "#!/bin/sh\nprintf '{\"level\":\"warn\",\"msg\":\"hello\"}\\nplain line\\r\\ntail without newline' >&2\ncat > /dev/null\n", .flags = .{ .mode = 0o755 } });
    const dir = try tmp.dir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(dir);
    const exe = try std.fs.path.join(std.testing.allocator, &.{ dir, "basalt" });
    defer std.testing.allocator.free(exe);
    const Got = struct {
        lines: std.ArrayList([]u8) = .empty,
        fn take(ctx: *anyopaque, line: []const u8) void {
            const g: *@This() = @ptrCast(@alignCast(ctx));
            g.lines.append(std.testing.allocator, std.testing.allocator.dupe(u8, line) catch return) catch {};
        }
    };
    var got = Got{};
    defer {
        for (got.lines.items) |l| std.testing.allocator.free(l);
        got.lines.deinit(std.testing.allocator);
    }
    const k = try Kernel.spawn(std.testing.allocator, .{ .basalt = exe, .cwd = dir, .stderr = .{ .ctx = &got, .f = Got.take } });
    k.close(5000);
    try std.testing.expectEqual(@as(usize, 3), got.lines.items.len);
    try std.testing.expectEqualStrings("{\"level\":\"warn\",\"msg\":\"hello\"}", got.lines.items[0]);
    try std.testing.expectEqualStrings("plain line", got.lines.items[1]);
    try std.testing.expectEqualStrings("tail without newline", got.lines.items[2]);
}
