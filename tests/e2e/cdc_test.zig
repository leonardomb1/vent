//! End to end for `vent cdc`: the scheduler over real `basalt kernel` processes
//! (the binary `VENT_BASALT` names, else `basalt` on the PATH), on feeds written
//! to a temporary folder, with the intervals cut to tens of milliseconds so the
//! backoffs show within a test.

const std = @import("std");
const vent = @import("vent");
const posix = std.posix;
const scheduler = vent.cdc_scheduler;
const Kind = vent.cdc_state.Kind;

const Rig = struct {
    gpa: std.mem.Allocator,
    tmp: std.testing.TmpDir,
    root: []const u8,
    secrets: []const u8,
    basalt: []const u8,
    lg: vent.log.Log,
    sched: scheduler.Scheduler,

    fn start(gpa: std.mem.Allocator, files: []const [2][]const u8) !*Rig {
        const r = try gpa.create(Rig);
        errdefer gpa.destroy(r);
        r.gpa = gpa;
        r.tmp = std.testing.tmpDir(.{});
        errdefer r.tmp.cleanup();
        try r.tmp.dir.makePath("feeds");
        try r.tmp.dir.makePath("secrets");
        for (files) |f| try r.write(f[0], f[1]);
        r.root = try r.tmp.dir.realpathAlloc(gpa, "feeds");
        r.secrets = try r.tmp.dir.realpathAlloc(gpa, "secrets");
        r.basalt = try findBasalt(gpa);
        r.lg = .{ .fd = try posix.open("/dev/null", .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0) };
        r.sched = scheduler.Scheduler.init(gpa, .{ .basalt = r.basalt, .poll_slots = 3, .heavy_slots = 1, .secrets_dir = r.secrets, .grace_ms = 3_000 }, &r.lg);
        var set = try vent.cdc_feeds.load(gpa, r.root, r.basalt);
        defer set.deinit();
        if (set.fatal()) {
            for (set.problems) |p| std.debug.print("fixture problem: {s}: {s}\n", .{ p.file, p.msg });
            return error.FixtureRefused;
        }
        try r.sched.apply(&set, "v1");
        try r.sched.start();
        return r;
    }

    fn stop(r: *Rig) void {
        r.sched.stop();
        r.sched.deinit();
        posix.close(r.lg.fd);
        r.gpa.free(r.root);
        r.gpa.free(r.secrets);
        r.gpa.free(r.basalt);
        r.tmp.cleanup();
        r.gpa.destroy(r);
    }

    /// Writes `text` at `path` under the rig's folder (`feeds/...`, `secrets/...`).
    fn write(r: *Rig, path: []const u8, text: []const u8) !void {
        if (std.fs.path.dirname(path)) |d| try r.tmp.dir.makePath(d);
        try r.tmp.dir.writeFile(.{ .sub_path = path, .data = text });
    }

    fn reload(r: *Rig) void {
        vent.cdc_cmd.reloadFeeds(r.gpa, r.root, r.basalt, &r.sched, &r.lg, "test");
    }

    fn runs(r: *Rig, name: []const u8, kind: Kind) u64 {
        r.sched.mu.lock();
        defer r.sched.mu.unlock();
        for (r.sched.list.items) |f| if (std.mem.eql(u8, f.name, name)) return f.runs.get(kind);
        return 0;
    }

    fn halted(r: *Rig, name: []const u8) bool {
        r.sched.mu.lock();
        defer r.sched.mu.unlock();
        for (r.sched.list.items) |f| if (std.mem.eql(u8, f.name, name)) return f.st.halted;
        return false;
    }

    fn running(r: *Rig, name: []const u8) bool {
        r.sched.mu.lock();
        defer r.sched.mu.unlock();
        for (r.sched.list.items) |f| if (std.mem.eql(u8, f.name, name)) return f.running;
        return false;
    }

    /// Waits until feed `name` has `n` runs of `kind`, at most `ms`.
    fn waitRuns(r: *Rig, name: []const u8, kind: Kind, n: u64, ms: u64) !void {
        var waited: u64 = 0;
        while (r.runs(name, kind) < n) : (waited += 20) {
            if (waited >= ms) {
                std.debug.print("feed {s}: {d} {s} runs after {d} ms, wanted {d}\n", .{ name, r.runs(name, kind), @tagName(kind), ms, n });
                return error.TestTimedOut;
            }
            std.Thread.sleep(20 * std.time.ns_per_ms);
        }
    }

    fn read(r: *Rig, a: std.mem.Allocator, path: []const u8) ![]const u8 {
        return r.tmp.dir.readFileAlloc(a, path, 1 << 20);
    }
};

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

const slow_query = "SELECT count(*) AS n FROM range(30000000000) a WHERE a.range % 7 = 3";

test "cdc e2e: a feed that loads runs every `every`, its rows counted; one that loads nothing is quiet" {
    const r = try Rig.start(std.testing.allocator, &.{
        .{ "feeds/loads.sql", "-- @cdc every=50ms idle=50ms\nLOAD INTO 'out/a.csv' REPLACE AS SELECT range AS id FROM range(3);" },
        .{ "feeds/quiet.sql", "-- @cdc every=50ms idle=200ms\nLOAD INTO 'out/q.csv' REPLACE AS SELECT range AS id FROM range(3) WHERE range > 9;" },
    });
    defer r.stop();
    try r.waitRuns("loads", .loaded, 4, 10_000);
    try r.waitRuns("quiet", .quiet, 2, 10_000);
    try std.testing.expectEqual(@as(u64, 0), r.runs("quiet", .loaded));
    r.sched.mu.lock();
    defer r.sched.mu.unlock();
    for (r.sched.list.items) |f| if (std.mem.eql(u8, f.name, "loads")) try std.testing.expectEqual(f.runs.get(.loaded) * 3, f.rows);
}

test "cdc e2e: a failed run waits its backoff, and a run past its timeout halts the feed until its SQL changes" {
    const r = try Rig.start(std.testing.allocator, &.{
        .{ "feeds/fails.sql", "-- @cdc every=50ms\nLOAD INTO 'out/f.csv' REPLACE AS SELECT CAST('x' || CAST(range AS VARCHAR) AS INT) AS n FROM range(2);" },
        .{ "feeds/slow.sql", "-- @cdc every=50ms timeout=300ms\nLOAD INTO 'out/s.csv' REPLACE AS " ++ slow_query ++ ";" },
    });
    defer r.stop();
    try r.waitRuns("fails", .failed, 1, 10_000);
    try r.waitRuns("slow", .timeout, 1, 10_000);
    std.Thread.sleep(800 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(u64, 1), r.runs("fails", .failed));
    try std.testing.expectEqual(@as(u64, 1), r.runs("slow", .timeout));
    try std.testing.expect(r.halted("slow"));

    try r.write("feeds/slow.sql", "-- @cdc every=50ms timeout=5s\nLOAD INTO 'out/s.csv' REPLACE AS SELECT 1 AS n;");
    r.reload();
    try r.waitRuns("slow", .loaded, 1, 10_000);
    try std.testing.expect(!r.halted("slow"));
}

test "cdc e2e: a secret rotated reaches the next run" {
    const r = try Rig.start(std.testing.allocator, &.{
        .{ "secrets/GREETING", "one\n" },
        .{ "feeds/greet.sql", "-- @cdc every=50ms\nLET g = env('GREETING');\nLOAD INTO 'out/g.csv' REPLACE AS SELECT $g AS g;" },
    });
    defer r.stop();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    try r.waitRuns("greet", .loaded, 1, 10_000);
    try std.testing.expectEqualStrings("g\none\n", try r.read(ar.allocator(), "feeds/out/g.csv"));
    try r.write("secrets/GREETING", "two");
    var waited: u64 = 0;
    while (!std.mem.eql(u8, try r.read(ar.allocator(), "feeds/out/g.csv"), "g\ntwo\n")) : (waited += 20) {
        if (waited > 10_000) return error.TestTimedOut;
        std.Thread.sleep(20 * std.time.ns_per_ms);
    }
}

test "cdc e2e: a stop cancels the run in flight and returns within the grace" {
    const r = try Rig.start(std.testing.allocator, &.{
        .{ "feeds/slow.sql", "-- @cdc every=50ms timeout=60s\nLOAD INTO 'out/s.csv' REPLACE AS " ++ slow_query ++ ";" },
    });
    var waited: u64 = 0;
    while (!r.running("slow")) : (waited += 20) {
        if (waited > 10_000) return error.TestTimedOut;
        std.Thread.sleep(20 * std.time.ns_per_ms);
    }
    std.Thread.sleep(300 * std.time.ns_per_ms);
    const t0 = std.time.milliTimestamp();
    r.sched.stop();
    const took = std.time.milliTimestamp() - t0;
    try std.testing.expectEqual(@as(u64, 1), r.runs("slow", .stopped));
    try std.testing.expect(took < 4_000);
    r.stop();
}

test "cdc e2e: a removed feed stops, a paused one never runs, and a folder basalt refuses leaves the last one running" {
    const r = try Rig.start(std.testing.allocator, &.{
        .{ "feeds/a.sql", "-- @cdc every=50ms\nLOAD INTO 'out/a.csv' REPLACE AS SELECT 1 AS x;" },
        .{ "feeds/p.sql", "-- @cdc every=50ms paused=true\nLOAD INTO 'out/p.csv' REPLACE AS SELECT 1 AS x;" },
    });
    defer r.stop();
    try r.waitRuns("a", .loaded, 2, 10_000);
    try r.tmp.dir.deleteFile("feeds/a.sql");
    try r.write("feeds/b.sql", "-- @cdc every=50ms\nLOAD INTO 'out/b.csv' REPLACE AS SELECT 2 AS x;");
    r.reload();
    try r.waitRuns("b", .loaded, 2, 10_000);
    const a_runs = r.runs("a", .loaded);
    std.Thread.sleep(300 * std.time.ns_per_ms);
    try std.testing.expectEqual(a_runs, r.runs("a", .loaded));
    try std.testing.expectEqual(@as(u64, 0), r.runs("p", .loaded));

    try r.write("feeds/broken.sql", "SELEC nonsense;");
    r.reload();
    r.sched.mu.lock();
    const rejected = r.sched.rejected_newest;
    r.sched.mu.unlock();
    try std.testing.expect(rejected);
    const b_runs = r.runs("b", .loaded);
    try r.waitRuns("b", .loaded, b_runs + 2, 10_000);
}

fn get(port: u16, a: std.mem.Allocator, path: []const u8) ![]const u8 {
    const s = try std.net.tcpConnectToAddress(try std.net.Address.parseIp("127.0.0.1", port));
    defer s.close();
    const req = try std.fmt.allocPrint(a, "GET {s} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{path});
    try s.writeAll(req);
    var out: std.ArrayList(u8) = .empty;
    var buf: [16 << 10]u8 = undefined;
    while (true) {
        const n = try posix.read(s.handle, &buf);
        if (n == 0) break;
        try out.appendSlice(a, buf[0..n]);
    }
    return out.items;
}

test "cdc e2e: --listen answers /healthz, /readyz with the version in use, and /metrics" {
    const r = try Rig.start(std.testing.allocator, &.{
        .{ "feeds/a.sql", "-- @cdc every=50ms\nLOAD INTO 'out/a.csv' REPLACE AS SELECT 1 AS x;" },
    });
    defer r.stop();
    try r.waitRuns("a", .loaded, 1, 10_000);
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var http = scheduler.Http{ .gpa = std.testing.allocator, .sched = &r.sched };
    const listener = try vent.server.Listener.open(try std.net.Address.parseIp("127.0.0.1", 0));
    var srv = vent.server.Server(scheduler.Http){ .gpa = std.testing.allocator, .listener = listener, .cfg = .{ .workers = 2, .max_connections = 16 }, .handler = &http };
    try srv.start();
    defer {
        srv.stop();
        srv.wait();
        listener.close();
    }
    const port = listener.address.getPort();
    try std.testing.expect(std.mem.endsWith(u8, try get(port, a, "/healthz"), "\r\n\r\nok\n"));
    try std.testing.expect(std.mem.endsWith(u8, try get(port, a, "/readyz"), "\r\n\r\nv1\n"));
    const m = try get(port, a, "/metrics");
    try std.testing.expect(std.mem.indexOf(u8, m, "cdc_runs_total{feed=\"a\",result=\"loaded\"} ") != null);
    try std.testing.expect(std.mem.indexOf(u8, m, "cdc_version_info{commit=\"v1\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, m, "cdc_commit_rejected 0\n") != null);
    try std.testing.expect(std.mem.startsWith(u8, try get(port, a, "/nope"), "HTTP/1.1 404"));
}

/// Sends `method path` with no body to the admin listener; the status and body.
fn call(port: u16, a: std.mem.Allocator, method: []const u8, path: []const u8) !struct { status: u16, body: []const u8 } {
    const s = try std.net.tcpConnectToAddress(try std.net.Address.parseIp("127.0.0.1", port));
    defer s.close();
    try s.writeAll(try std.fmt.allocPrint(a, "{s} {s} HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .{ method, path }));
    var out: std.ArrayList(u8) = .empty;
    var buf: [16 << 10]u8 = undefined;
    while (true) {
        const n = try posix.read(s.handle, &buf);
        if (n == 0) break;
        try out.appendSlice(a, buf[0..n]);
    }
    const all = out.items;
    const end = std.mem.indexOf(u8, all, "\r\n\r\n") orelse return error.NoHead;
    return .{ .status = try std.fmt.parseInt(u16, all[9..12], 10), .body = all[end + 4 ..] };
}

/// Asks for a run until the feed is not in the middle of one, which answers 409;
/// any other answer, or the last after 10 seconds, is returned.
fn runWhenIdle(port: u16, a: std.mem.Allocator, path: []const u8) !u16 {
    var tries: usize = 0;
    while (true) : (tries += 1) {
        const got = try call(port, a, "POST", path);
        const running = got.status == 409 and std.mem.indexOf(u8, got.body, "running now") != null;
        if (!running or tries == 1000) return got.status;
        std.Thread.sleep(10 * std.time.ns_per_ms);
    }
}

test "cdc e2e: the admin API shows the feeds, pauses, resumes, runs, lifts a halt and asks for a reload" {
    const r = try Rig.start(std.testing.allocator, &.{
        .{ "feeds/a.sql", "-- @cdc every=50ms\nLOAD INTO 'out/a.csv' REPLACE AS SELECT 1 AS x;" },
        .{ "feeds/slow.sql", "-- @cdc every=50ms timeout=300ms\nLOAD INTO 'out/s.csv' REPLACE AS " ++ slow_query ++ ";" },
    });
    defer r.stop();
    var reload = std.atomic.Value(bool).init(false);
    var adm = vent.cdc_admin.Admin{ .gpa = std.testing.allocator, .sched = &r.sched, .reload = &reload };
    const listener = try vent.server.Listener.open(try std.net.Address.parseIp("127.0.0.1", 0));
    var srv = vent.server.Server(vent.cdc_admin.Admin){ .gpa = std.testing.allocator, .listener = listener, .cfg = .{ .workers = 2, .max_connections = 16 }, .handler = &adm };
    try srv.start();
    defer {
        srv.stop();
        srv.wait();
        listener.close();
    }
    const port = listener.address.getPort();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();

    try r.waitRuns("a", .loaded, 2, 10_000);
    const st = try call(port, a, "GET", "/v1/feeds");
    try std.testing.expectEqual(@as(u16, 200), st.status);
    try std.testing.expect(std.mem.indexOf(u8, st.body, "{\"name\":\"a\",\"state\":\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, st.body, "\"version\":\"v1\"") != null);

    try std.testing.expectEqual(@as(u16, 202), (try call(port, a, "POST", "/v1/feeds/a/pause")).status);
    std.Thread.sleep(200 * std.time.ns_per_ms);
    const paused_at = r.runs("a", .loaded);
    std.Thread.sleep(300 * std.time.ns_per_ms);
    try std.testing.expectEqual(paused_at, r.runs("a", .loaded));
    try std.testing.expect(std.mem.indexOf(u8, (try call(port, a, "GET", "/v1/feeds")).body, "{\"name\":\"a\",\"state\":\"paused_by_command\"") != null);
    const refused = try call(port, a, "POST", "/v1/feeds/a/run");
    try std.testing.expectEqual(@as(u16, 409), refused.status);
    try std.testing.expect(std.mem.indexOf(u8, refused.body, "vent cdc resume") != null);
    try std.testing.expectEqual(@as(u16, 202), (try call(port, a, "POST", "/v1/feeds/a/resume")).status);
    try r.waitRuns("a", .loaded, paused_at + 2, 10_000);

    try r.waitRuns("slow", .timeout, 1, 10_000);
    var waited: u64 = 0;
    while (!r.halted("slow")) : (waited += 20) {
        if (waited > 10_000) return error.TestTimedOut;
        std.Thread.sleep(20 * std.time.ns_per_ms);
    }
    try std.testing.expectEqual(@as(u16, 409), (try call(port, a, "POST", "/v1/feeds/slow/run")).status);
    try std.testing.expectEqual(@as(u16, 202), (try call(port, a, "POST", "/v1/feeds/slow/resume")).status);
    try r.waitRuns("slow", .timeout, 2, 10_000);

    try std.testing.expectEqual(@as(u16, 202), try runWhenIdle(port, a, "/v1/feeds/a/run"));
    try std.testing.expectEqual(@as(u16, 202), (try call(port, a, "POST", "/v1/reload")).status);
    try std.testing.expect(reload.load(.acquire));
    try std.testing.expectEqual(@as(u16, 404), (try call(port, a, "POST", "/v1/feeds/nope/run")).status);
    try std.testing.expectEqual(@as(u16, 405), (try call(port, a, "GET", "/v1/feeds/a/run")).status);
    try std.testing.expectEqual(@as(u16, 405), (try call(port, a, "POST", "/v1/feeds")).status);
}
