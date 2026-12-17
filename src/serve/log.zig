//! The log: one JSON object per line on stderr, which journald, Docker or a
//! collector take as is. Each request writes one access line, and events (start,
//! endpoint problems, kernel failures) their own. A line is built whole and
//! written in one call under a lock, so lines of different threads never mix.
//! Param values are never logged: a line names what ran, not with what.
//!
//! `openFile` writes to a file instead, appended to and readable by its owner and
//! group. Past `max_size` bytes it is rotated as logrotate does: PATH.1 is the
//! newest old file, at most `keep` are kept, and a line is never split across
//! two. A `max_size` of 0 leaves rotation to `reopen`, which SIGHUP calls: after an
//! outside tool moved the file away, the next line goes to a new file at PATH. A
//! rotation that finds PATH gone (moved away, or a reopen that failed before)
//! makes it anew. PATH is never opened through a symlink: one planted there is
//! refused and the file in use kept, so the caller resolves the operator's own
//! symlink once, before `openFile`. A write cut short (a full disk) leaves its
//! line unended; the next line starts on a line of its own.

const std = @import("std");
const json = @import("../base/json.zig");

pub const Level = enum { debug, info, warn, @"error" };

pub const Log = struct {
    fd: std.posix.fd_t = std.posix.STDERR_FILENO,
    mu: std.Thread.Mutex = .{},
    min: Level = .info,
    file: ?File = null,
    /// Whether the last write stopped inside its line.
    cut: bool = false,

    const File = struct { path: []const u8, max_size: u64, keep: u32, size: u64 };

    /// Writes from now on to `path`, which must outlive the log.
    pub fn openFile(self: *Log, path: []const u8, max_size: u64, keep: u32) !void {
        const fd = try openAppend(path);
        const st = std.posix.fstat(fd) catch |e| {
            std.posix.close(fd);
            return e;
        };
        self.mu.lock();
        defer self.mu.unlock();
        if (self.file != null) std.posix.close(self.fd);
        self.fd = fd;
        self.cut = false;
        self.file = .{ .path = path, .max_size = max_size, .keep = keep, .size = @intCast(st.size) };
    }

    /// Opens the file's path again; a path that no longer opens keeps the file
    /// in use, and says so in it.
    pub fn reopen(self: *Log) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.reopenLocked();
    }

    pub fn close(self: *Log) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.file == null) return;
        std.posix.close(self.fd);
        self.fd = std.posix.STDERR_FILENO;
        self.cut = false;
        self.file = null;
    }

    fn reopenLocked(self: *Log) void {
        const f = &(self.file orelse return);
        const fd = openAppend(f.path) catch {
            _ = self.put("{\"level\":\"error\",\"msg\":\"the log file cannot be opened again; this one stays\"}\n");
            return;
        };
        const st = std.posix.fstat(fd) catch {
            std.posix.close(fd);
            return;
        };
        std.posix.close(self.fd);
        self.fd = fd;
        self.cut = false;
        f.size = @intCast(st.size);
    }

    /// Shifts PATH.k to PATH.k+1 for the files kept, PATH to PATH.1, and opens
    /// PATH anew. A rename that fails leaves the file in use, tried again after
    /// another `max_size` bytes.
    fn rotate(self: *Log) void {
        const f = &self.file.?;
        f.size = 0;
        var from_buf: [std.fs.max_path_bytes + 16]u8 = undefined;
        var to_buf: [std.fs.max_path_bytes + 16]u8 = undefined;
        var k = f.keep;
        while (k > 1) : (k -= 1) {
            const from = std.fmt.bufPrint(&from_buf, "{s}.{d}", .{ f.path, k - 1 }) catch return;
            const to = std.fmt.bufPrint(&to_buf, "{s}.{d}", .{ f.path, k }) catch return;
            std.posix.rename(from, to) catch |e| if (e != error.FileNotFound) return self.rotateFailed();
        }
        if (f.keep == 0) {
            std.posix.unlink(f.path) catch |e| if (e != error.FileNotFound) return self.rotateFailed();
        } else {
            const to = std.fmt.bufPrint(&to_buf, "{s}.1", .{f.path}) catch return;
            std.posix.rename(f.path, to) catch |e| if (e != error.FileNotFound) return self.rotateFailed();
        }
        self.reopenLocked();
    }

    fn rotateFailed(self: *Log) void {
        _ = self.put("{\"level\":\"error\",\"msg\":\"the log file cannot be rotated; writing on to it\"}\n");
    }

    pub fn line(self: *Log, gpa: std.mem.Allocator, level: Level) Line {
        var l = Line{ .log = self, .aw = .init(gpa), .on = @intFromEnum(level) >= @intFromEnum(self.min) };
        if (l.on) {
            l.aw.writer.writeAll("{\"ts\":\"") catch {};
            rfc3339(&l.aw.writer, std.time.milliTimestamp()) catch {};
            l.aw.writer.print("\",\"level\":\"{s}\"", .{@tagName(level)}) catch {};
        }
        return l;
    }

    fn emit(self: *Log, bytes: []const u8) void {
        self.mu.lock();
        defer self.mu.unlock();
        const n = self.put(bytes);
        if (self.file) |*f| {
            f.size += n;
            if (f.max_size > 0 and f.size >= f.max_size) self.rotate();
        }
    }

    /// Writes one whole line, first ending a line a failed write left unended;
    /// the bytes written. Under `mu`.
    fn put(self: *Log, text: []const u8) usize {
        var n: usize = 0;
        if (self.cut) {
            if (self.writeAll("\n") != 1) return 0;
            self.cut = false;
            n = 1;
        }
        const w = self.writeAll(text);
        if (w > 0 and w < text.len) self.cut = true;
        return n + w;
    }

    /// The bytes of `bytes` written before the first failure.
    fn writeAll(self: *Log, bytes: []const u8) usize {
        var off: usize = 0;
        while (off < bytes.len) {
            const n = std.posix.write(self.fd, bytes[off..]) catch return off;
            if (n == 0) return off;
            off += n;
        }
        return off;
    }
};

fn openAppend(path: []const u8) !std.posix.fd_t {
    return std.posix.open(path, .{ .ACCMODE = .WRONLY, .APPEND = true, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o640);
}

/// One log line under construction; `done` writes it.
pub const Line = struct {
    log: *Log,
    aw: std.Io.Writer.Allocating,
    on: bool,

    pub fn str(self: *Line, key: []const u8, value: []const u8) *Line {
        if (!self.on) return self;
        self.aw.writer.print(",\"{s}\":", .{key}) catch {};
        json.string(&self.aw.writer, value[0..@min(value.len, 2048)]) catch {};
        return self;
    }

    pub fn int(self: *Line, key: []const u8, value: u64) *Line {
        if (!self.on) return self;
        self.aw.writer.print(",\"{s}\":{d}", .{ key, value }) catch {};
        return self;
    }

    pub fn flag(self: *Line, key: []const u8, value: bool) *Line {
        if (!self.on) return self;
        self.aw.writer.print(",\"{s}\":{}", .{ key, value }) catch {};
        return self;
    }

    pub fn done(self: *Line) void {
        defer self.aw.deinit();
        if (!self.on) return;
        self.aw.writer.writeAll("}\n") catch return;
        self.log.emit(self.aw.written());
    }
};

/// `ms` since the epoch as `2026-12-17T10:20:30.123Z`.
pub fn rfc3339(w: *std.Io.Writer, ms: i64) !void {
    const secs: u64 = @intCast(@divFloor(@max(ms, 0), 1000));
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    try w.print("{d}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{
        yd.year,
        md.month.numeric(),
        md.day_index + 1,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
        @as(u64, @intCast(@mod(@max(ms, 0), 1000))),
    });
}

test "log.rfc3339: milliseconds, UTC" {
    var buf: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try rfc3339(&w, 784111777123);
    try std.testing.expectEqualStrings("1994-11-06T08:49:37.123Z", w.buffered());
}

test "log.Line: one JSON object per line, fields escaped" {
    var fds: [2]std.posix.fd_t = undefined;
    fds = try std.posix.pipe();
    defer std.posix.close(fds[0]);
    var log = Log{ .fd = fds[1] };
    var l = log.line(std.testing.allocator, .info);
    _ = l.str("msg", "a \"q\"\n").int("status", 200).flag("cached", true);
    l.done();
    var skipped = log.line(std.testing.allocator, .debug);
    skipped.done();
    std.posix.close(fds[1]);
    var buf: [512]u8 = undefined;
    const n = try std.posix.read(fds[0], &buf);
    const text = buf[0..n];
    try std.testing.expect(std.mem.endsWith(u8, text, ",\"level\":\"info\",\"msg\":\"a \\\"q\\\"\\n\",\"status\":200,\"cached\":true}\n"));
    const v = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, text, .{});
    v.deinit();
}

fn countLines(dir: std.fs.Dir, name: []const u8, buf: []u8) !usize {
    const text = dir.readFile(name, buf) catch |e| switch (e) {
        error.FileNotFound => return 0,
        else => return e,
    };
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const v = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, line, .{});
        v.deinit();
        n += 1;
    }
    return n;
}

test "log.openFile: rotates by size, newest first, keeping `keep` old files of whole lines" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const path = try std.fs.path.join(a, &.{ try tmp.dir.realpathAlloc(a, "."), "vent.log" });
    var log = Log{};
    try log.openFile(path, 300, 2);
    defer log.close();
    for (0..40) |i| {
        var l = log.line(std.testing.allocator, .info);
        _ = l.str("msg", "request").int("n", i);
        l.done();
    }
    var buf: [4096]u8 = undefined;
    const now = try countLines(tmp.dir, "vent.log", &buf);
    const one = try countLines(tmp.dir, "vent.log.1", &buf);
    const two = try countLines(tmp.dir, "vent.log.2", &buf);
    try std.testing.expect(one > 0 and two > 0);
    try std.testing.expectEqual(@as(usize, 0), try countLines(tmp.dir, "vent.log.3", &buf));
    try std.testing.expect(now + one + two < 40);
    const st = try tmp.dir.statFile("vent.log.1");
    try std.testing.expect(st.size >= 300 and st.size < 300 + 200);
    const newest = try tmp.dir.readFile("vent.log", &buf);
    try std.testing.expect(now == 0 or std.mem.indexOf(u8, newest, "\"n\":39") != null);
}

test "log.reopen: after the file is moved away, lines go to a new file at the path" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const path = try std.fs.path.join(a, &.{ try tmp.dir.realpathAlloc(a, "."), "vent.log" });
    var log = Log{};
    try log.openFile(path, 0, 5);
    defer log.close();
    var first = log.line(std.testing.allocator, .info);
    _ = first.str("msg", "before");
    first.done();
    try tmp.dir.rename("vent.log", "vent.log.moved");
    log.reopen();
    var second = log.line(std.testing.allocator, .info);
    _ = second.str("msg", "after");
    second.done();
    var buf: [4096]u8 = undefined;
    try std.testing.expect(std.mem.indexOf(u8, try tmp.dir.readFile("vent.log.moved", &buf), "before") != null);
    const now = try tmp.dir.readFile("vent.log", &buf);
    try std.testing.expect(std.mem.indexOf(u8, now, "after") != null and std.mem.indexOf(u8, now, "before") == null);
    const st = try tmp.dir.statFile("vent.log");
    try std.testing.expectEqual(@as(std.fs.File.Mode, 0), st.mode & 0o007);
}

test "log.openFile: a file moved away without SIGHUP is made anew at the next rotation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const path = try std.fs.path.join(a, &.{ try tmp.dir.realpathAlloc(a, "."), "vent.log" });
    var log = Log{};
    try log.openFile(path, 200, 2);
    defer log.close();
    var first = log.line(std.testing.allocator, .info);
    _ = first.str("msg", "first");
    first.done();
    try tmp.dir.rename("vent.log", "elsewhere.log");
    for (0..20) |i| {
        var l = log.line(std.testing.allocator, .info);
        _ = l.str("msg", "more").int("n", i);
        l.done();
    }
    var buf: [8192]u8 = undefined;
    const now = try tmp.dir.readFile("vent.log", &buf);
    try std.testing.expect(std.mem.indexOf(u8, now, "\"n\":19") != null);
}

test "log.reopen: a symlink planted at the path is not followed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const dir = try tmp.dir.realpathAlloc(a, ".");
    const path = try std.fs.path.join(a, &.{ dir, "vent.log" });
    (try tmp.dir.createFile("victim", .{})).close();
    var log = Log{};
    try log.openFile(path, 0, 2);
    defer log.close();
    try tmp.dir.rename("vent.log", "vent.log.1");
    try tmp.dir.symLink("victim", "vent.log", .{});
    log.reopen();
    var l = log.line(std.testing.allocator, .info);
    _ = l.str("msg", "after");
    l.done();
    var buf: [4096]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), (try tmp.dir.readFile("victim", &buf)).len);
    try std.testing.expect(std.mem.indexOf(u8, try tmp.dir.readFile("vent.log.1", &buf), "after") != null);
}

test "log.emit: a line cut short by a failed write does not run into the next" {
    const fds = try std.posix.pipe2(.{ .NONBLOCK = true });
    defer std.posix.close(fds[0]);
    defer std.posix.close(fds[1]);
    var log = Log{ .fd = fds[1] };
    const filler = [_]u8{'x'} ** 4096;
    while (true) _ = std.posix.write(fds[1], &filler) catch break;
    var drain: [1 << 16]u8 = undefined;
    _ = try std.posix.read(fds[0], drain[0..8192]);
    const long = [_]u8{'c'} ** 2048;
    var cut = log.line(std.testing.allocator, .info);
    _ = cut.str("a", &long).str("b", &long).str("c", &long).str("d", &long).str("e", &long);
    cut.done();
    try std.testing.expect(log.cut);
    while (true) _ = std.posix.read(fds[0], &drain) catch break;
    var next = log.line(std.testing.allocator, .info);
    _ = next.str("msg", "next");
    next.done();
    const n = try std.posix.read(fds[0], &drain);
    try std.testing.expect(drain[0] == '\n' and drain[1] == '{');
    try std.testing.expect(std.mem.endsWith(u8, drain[0..n], "\"msg\":\"next\"}\n"));
}
