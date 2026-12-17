//! The log: one JSON object per line on stderr, which journald, Docker or a
//! collector take as is. Each request writes one access line, and events (start,
//! endpoint problems, kernel failures) their own. A line is built whole and
//! written in one call under a lock, so lines of different threads never mix.
//! Param values are never logged: a line names what ran, not with what.

const std = @import("std");
const json = @import("../base/json.zig");

pub const Level = enum { debug, info, warn, @"error" };

pub const Log = struct {
    fd: std.posix.fd_t = std.posix.STDERR_FILENO,
    mu: std.Thread.Mutex = .{},
    min: Level = .info,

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
        var off: usize = 0;
        while (off < bytes.len) {
            const n = std.posix.write(self.fd, bytes[off..]) catch return;
            if (n == 0) return;
            off += n;
        }
    }
};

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
