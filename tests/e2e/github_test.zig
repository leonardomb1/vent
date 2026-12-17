//! End to end for `vent cdc --repo`: the sync against a fake GitHub served in
//! plain HTTP by vent's own server, its tarballs built here (a tar in a stored
//! gzip), and the feeds run by real `basalt kernel` processes.

const std = @import("std");
const vent = @import("vent");
const posix = std.posix;
const github = vent.cdc_github;
const scheduler = vent.cdc_scheduler;

/// A commit: its id and its files, under the tarball's top folder.
const Commit = struct { sha: []const u8, files: []const [2][]const u8 };

const Fake = struct {
    gpa: std.mem.Allocator,
    mu: std.Thread.Mutex = .{},
    /// Newest first.
    commits: []const Commit = &.{},
    auth: [128]u8 = undefined,
    auth_len: usize = 0,

    pub fn serve(self: *Fake, ex: *vent.server.Exchange) void {
        const h = ex.head.?;
        self.mu.lock();
        defer self.mu.unlock();
        if (std.mem.startsWith(u8, h.path, "/repos/o/r/commits")) {
            if (h.header("authorization")) |v| {
                self.auth_len = @min(v.len, self.auth.len);
                @memcpy(self.auth[0..self.auth_len], v[0..self.auth_len]);
            }
            var aw = std.Io.Writer.Allocating.init(self.gpa);
            defer aw.deinit();
            aw.writer.writeByte('[') catch {};
            for (self.commits, 0..) |c, i| aw.writer.print("{s}{{\"sha\":\"{s}\",\"commit\":{{}}}}", .{ if (i == 0) "" else ",", c.sha }) catch {};
            aw.writer.writeByte(']') catch {};
            return ex.respond(200, "application/json", &.{}, aw.written());
        }
        const tarball = "/repos/o/r/tarball/";
        if (std.mem.startsWith(u8, h.path, tarball)) {
            var buf: [128]u8 = undefined;
            const loc = std.fmt.bufPrint(&buf, "/codeload/{s}", .{h.path[tarball.len..]}) catch return ex.respond(500, "text/plain", &.{}, "");
            return ex.respond(302, "text/plain", &.{.{ .name = "Location", .value = loc }}, "");
        }
        if (std.mem.startsWith(u8, h.path, "/codeload/")) {
            const sha = h.path["/codeload/".len..];
            for (self.commits) |c| if (std.mem.eql(u8, c.sha, sha)) {
                const bytes = tarGz(self.gpa, c) catch return ex.respond(500, "text/plain", &.{}, "");
                defer self.gpa.free(bytes);
                return ex.respond(200, "application/x-gzip", &.{}, bytes);
            };
        }
        ex.respond(404, "text/plain", &.{}, "no such thing\n");
    }

    pub fn refuse(_: *Fake, ex: *vent.server.Exchange, p: vent.request.Problem) void {
        ex.respond(p.status, "text/plain", &.{}, p.msg);
    }

    fn set(self: *Fake, commits: []const Commit) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.commits = commits;
    }
};

/// `c`'s files as GitHub's tarball holds them, under `o-r-<sha>/`, in a gzip of
/// stored deflate blocks.
fn tarGz(gpa: std.mem.Allocator, c: Commit) ![]u8 {
    var tar_out = std.Io.Writer.Allocating.init(gpa);
    defer tar_out.deinit();
    var tw = std.tar.Writer{ .underlying_writer = &tar_out.writer };
    var root_buf: [96]u8 = undefined;
    try tw.setRoot(try std.fmt.bufPrint(&root_buf, "o-r-{s}", .{c.sha}));
    for (c.files) |f| try tw.writeFileBytes(f[0], f[1], .{});
    try tw.finishPedantically();
    const raw = tar_out.written();
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, &.{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff });
    var off: usize = 0;
    while (true) {
        const n = @min(raw.len - off, 65535);
        const last = off + n == raw.len;
        try out.append(gpa, if (last) 1 else 0);
        try out.appendSlice(gpa, &std.mem.toBytes(std.mem.nativeToLittle(u16, @intCast(n))));
        try out.appendSlice(gpa, &std.mem.toBytes(std.mem.nativeToLittle(u16, ~@as(u16, @intCast(n)))));
        try out.appendSlice(gpa, raw[off .. off + n]);
        off += n;
        if (last) break;
    }
    try out.appendSlice(gpa, &std.mem.toBytes(std.mem.nativeToLittle(u32, std.hash.Crc32.hash(raw))));
    try out.appendSlice(gpa, &std.mem.toBytes(std.mem.nativeToLittle(u32, @truncate(raw.len))));
    return out.toOwnedSlice(gpa);
}

fn findBasalt(gpa: std.mem.Allocator) ![]const u8 {
    if (posix.getenv("VENT_BASALT")) |p| return gpa.dupe(u8, p);
    var it = std.mem.tokenizeScalar(u8, posix.getenv("PATH") orelse "", ':');
    while (it.next()) |d| {
        const cand = try std.fs.path.join(gpa, &.{ d, "basalt" });
        posix.access(cand, posix.X_OK) catch {
            gpa.free(cand);
            continue;
        };
        return cand;
    }
    return error.NoBasalt;
}

fn runs(s: *scheduler.Scheduler, name: []const u8) u64 {
    s.mu.lock();
    defer s.mu.unlock();
    for (s.list.items) |f| if (std.mem.eql(u8, f.name, name)) return f.runs.get(.loaded);
    return 0;
}

fn waitLoaded(s: *scheduler.Scheduler, name: []const u8, n: u64) !void {
    var waited: u64 = 0;
    while (runs(s, name) < n) : (waited += 20) {
        if (waited > 10_000) return error.TestTimedOut;
        std.Thread.sleep(20 * std.time.ns_per_ms);
    }
}

const good_a = Commit{ .sha = "aaaaaaaa11111111", .files = &.{.{ "feeds/a.sql", "-- @cdc every=50ms\nLOAD INTO 'out/a.csv' REPLACE AS SELECT 1 AS x;" }} };
const broken = Commit{ .sha = "bbbbbbbb22222222", .files = &.{.{ "feeds/a.sql", "SELEC nonsense;" }} };
const good_b = Commit{ .sha = "cccccccc33333333", .files = &.{.{ "feeds/b.sql", "-- @cdc every=50ms\nLOAD INTO 'out/b.csv' REPLACE AS SELECT 2 AS x;" }} };
const escaping = Commit{ .sha = "dddddddd44444444", .files = &.{.{ "../outside.sql", "SELECT 1;" }} };

test "cdc e2e: --repo runs the newest commit basalt accepts, refuses a broken one, and sweeps the versions left" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(.{ .sub_path = "token", .data = "secret-token\n" });
    try tmp.dir.makePath("work");
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const token_path = try tmp.dir.realpathAlloc(a, "token");
    const work = try tmp.dir.realpathAlloc(a, "work");
    const basalt = try findBasalt(a);

    var fake = Fake{ .gpa = gpa };
    fake.set(&.{good_a});
    const listener = try vent.server.Listener.open(try std.net.Address.parseIp("127.0.0.1", 0));
    var srv = vent.server.Server(Fake){ .gpa = gpa, .listener = listener, .cfg = .{ .workers = 4, .max_connections = 32 }, .handler = &fake };
    try srv.start();
    defer {
        srv.stop();
        srv.wait();
        listener.close();
    }
    const api = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}", .{listener.address.getPort()});

    var lg = vent.log.Log{ .fd = try posix.open("/dev/null", .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0) };
    defer posix.close(lg.fd);
    var sched = scheduler.Scheduler.init(gpa, .{ .basalt = basalt, .poll_slots = 2, .heavy_slots = 1 }, &lg);
    defer sched.deinit();
    try sched.start();
    defer sched.stop();
    var src = github.Source.init(gpa, .{ .api = api, .repo = "o/r", .token_file = token_path, .work_dir = work });
    defer src.deinit();
    var sync = github.Sync{ .gpa = gpa, .src = &src, .sched = &sched, .lg = &lg, .basalt = basalt };
    defer sync.deinit();

    sync.round();
    try std.testing.expectEqualStrings(good_a.sha, sync.current.?);
    try std.testing.expectEqualStrings("Bearer secret-token", fake.auth[0..fake.auth_len]);
    var cbuf: [64]u8 = undefined;
    try std.testing.expectEqualStrings(good_a.sha, sched.commit(&cbuf).?);
    try waitLoaded(&sched, "feeds/a", 1);

    fake.set(&.{ broken, good_a });
    sync.round();
    try std.testing.expectEqualStrings(good_a.sha, sync.current.?);
    try std.testing.expect(sched.rejected_newest);
    try std.testing.expectEqual(@as(usize, 1), sync.refused.items.len);
    const a_runs = runs(&sched, "feeds/a");
    try waitLoaded(&sched, "feeds/a", a_runs + 1);

    fake.set(&.{ good_b, broken, good_a });
    sync.round();
    try std.testing.expectEqualStrings(good_b.sha, sync.current.?);
    try std.testing.expect(!sched.rejected_newest);
    try waitLoaded(&sched, "feeds/b", 1);
    try std.testing.expectEqual(@as(usize, 2), sync.dirs.items.len);
    var waited: u64 = 0;
    while (sync.dirs.items.len > 1) : (waited += 20) {
        if (waited > 10_000) return error.TestTimedOut;
        sync.sweep(false);
        std.Thread.sleep(20 * std.time.ns_per_ms);
    }
    var it = (try tmp.dir.openDir("work", .{ .iterate = true })).iterate();
    var on_disk: usize = 0;
    while (try it.next()) |_| on_disk += 1;
    try std.testing.expectEqual(@as(usize, 1), on_disk);

    fake.set(&.{ escaping, good_b, broken, good_a });
    sync.round();
    try std.testing.expectEqualStrings(good_b.sha, sync.current.?);
    try std.testing.expectEqual(@as(usize, 1), sync.refused.items.len);
    try std.testing.expect(tmp.dir.access("outside.sql", .{}) == error.FileNotFound);
}
