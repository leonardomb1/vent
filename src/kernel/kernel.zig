//! One `basalt kernel` process. Its stdin and stdout are pipes vent holds, its
//! stderr is vent's own (the kernel logs JSON lines there), and it runs in the
//! folder of the SQL file it serves, so the file's relative paths and
//! `@include`s resolve as they do for `basalt run` from that folder.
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
    /// The kernel's environment; null passes vent's own.
    env: ?*const std.process.EnvMap = null,
};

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

    pub fn spawn(gpa: std.mem.Allocator, opts: Spawn) !*Kernel {
        const ign = posix.Sigaction{ .handler = .{ .handler = posix.SIG.IGN }, .mask = posix.sigemptyset(), .flags = 0 };
        posix.sigaction(posix.SIG.PIPE, &ign, null);
        var argv_buf: [12][]const u8 = undefined;
        var argv: std.ArrayList([]const u8) = .initBuffer(&argv_buf);
        argv.appendSliceAssumeCapacity(&.{ opts.basalt, "kernel", "--format", "json", "--log-format", "json", "--log-level", "warn" });
        var jbuf: [16]u8 = undefined;
        if (opts.threads) |t| argv.appendSliceAssumeCapacity(&.{ "-j", try std.fmt.bufPrint(&jbuf, "{d}", .{t}) });
        var cbuf: [24]u8 = undefined;
        if (opts.scan_cache) |b| argv.appendSliceAssumeCapacity(&.{ "--scan-cache", try std.fmt.bufPrint(&cbuf, "{d}", .{b}) });
        const k = try gpa.create(Kernel);
        errdefer gpa.destroy(k);
        k.* = .{ .gpa = gpa, .child = std.process.Child.init(argv.items, gpa) };
        k.child.stdin_behavior = .Pipe;
        k.child.stdout_behavior = .Pipe;
        k.child.stderr_behavior = .Inherit;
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
            var fds = [2]posix.pollfd{
                .{ .fd = self.child.stdout.?.handle, .events = posix.POLL.IN, .revents = 0 },
                .{ .fd = client orelse -1, .events = sys.POLLRDHUP, .revents = 0 },
            };
            const n = posix.poll(&fds, @intCast(@min(left, std.math.maxInt(i32)))) catch 0;
            if (n == 0) continue;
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
        self.dec.deinit(self.gpa);
        self.gpa.destroy(self);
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
