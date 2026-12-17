//! Feeds from a GitHub repository, as basalt-cdc reads them: the ten newest
//! commits of `ref` are listed, and the newest one not yet seen is downloaded
//! (its tarball), unpacked under `work_dir` and loaded as a folder of feeds; it
//! is used only when basalt accepts every file in it (feeds.zig), else it is
//! remembered as refused and the one before it is tried, the version in use
//! running on meanwhile. A version's files are deleted once no feed of it is
//! running any more (`sweep`).
//!
//! The API is reached over HTTPS with Zig's TLS client (hybrid post-quantum key
//! exchange first) and the system's CAs. A token (`--github-token-file`, read
//! before each request so a rotated one is used, else GITHUB_TOKEN) goes only to
//! the API's own origin: redirects are followed here, not by std.http.Client, so
//! the tarball's redirect to another host carries none.
//!
//! The tarball is unpacked by hand, not by std.tar's pipeToFileSystem: a path
//! that would leave the version's folder (`..`) refuses the whole tarball, a
//! link is skipped, the archive's own top folder is taken away, and the files
//! together may not pass `max_unpacked`.

const std = @import("std");
const tar = std.tar;
const flate = std.compress.flate;
const log = @import("../serve/log.zig");
const catalog = @import("../serve/catalog.zig");
const feeds = @import("feeds.zig");
const scheduler = @import("scheduler.zig");

pub const Config = struct {
    api: []const u8 = "https://api.github.com",
    /// `owner/repo`.
    repo: []const u8,
    ref: []const u8 = "main",
    token_file: ?[]const u8 = null,
    work_dir: []const u8,
};

/// The most a version's files may take on disk together.
pub const max_unpacked = 512 << 20;
/// The largest tarball read.
pub const max_tarball = 256 << 20;
/// Commits of `ref` looked at a sync.
const commits_listed = 10;

pub const Source = struct {
    gpa: std.mem.Allocator,
    cfg: Config,
    client: std.http.Client,

    pub fn init(gpa: std.mem.Allocator, cfg: Config) Source {
        return .{ .gpa = gpa, .cfg = cfg, .client = .{ .allocator = gpa } };
    }

    pub fn deinit(self: *Source) void {
        self.client.deinit();
    }

    /// The newest commits of `ref`, newest first, in `a`.
    pub fn recentCommits(self: *Source, a: std.mem.Allocator) ![]const []const u8 {
        const ref = try pathEscape(a, self.cfg.ref);
        const url = try std.fmt.allocPrint(a, "{s}/repos/{s}/commits?sha={s}&per_page={d}", .{ self.cfg.api, self.cfg.repo, ref, commits_listed });
        const body = try self.get(a, url, 4 << 20);
        const Commit = struct { sha: []const u8 };
        const list = try std.json.parseFromSliceLeaky([]const Commit, a, body, .{ .ignore_unknown_fields = true });
        const out = try a.alloc([]const u8, list.len);
        for (list, out) |c, *o| {
            if (c.sha.len == 0 or c.sha.len > 64 or !hexOnly(c.sha)) return error.BadCommitId;
            o.* = c.sha;
        }
        return out;
    }

    /// Downloads commit `sha` and unpacks it under a new folder of `work_dir`:
    /// that folder's path, in `a`.
    pub fn fetch(self: *Source, a: std.mem.Allocator, sha: []const u8) ![]const u8 {
        const url = try std.fmt.allocPrint(a, "{s}/repos/{s}/tarball/{s}", .{ self.cfg.api, self.cfg.repo, sha });
        const bytes = try self.get(a, url, max_tarball);
        var rnd: [8]u8 = undefined;
        std.crypto.random.bytes(&rnd);
        const name = try std.fmt.allocPrint(a, "{s}-{s}", .{ sha[0..@min(sha.len, 12)], std.fmt.bytesToHex(rnd, .lower) });
        try std.fs.cwd().makePath(self.cfg.work_dir);
        var work = try std.fs.cwd().openDir(self.cfg.work_dir, .{});
        defer work.close();
        try work.makeDir(name);
        errdefer work.deleteTree(name) catch {};
        var dir = try work.openDir(name, .{});
        defer dir.close();
        try unpack(bytes, dir);
        return std.fs.path.join(a, &.{ try std.fs.cwd().realpathAlloc(a, self.cfg.work_dir), name });
    }

    /// The body `url` answers, redirects followed (at most 3), the token sent
    /// only while the request goes to the API's own origin.
    fn get(self: *Source, a: std.mem.Allocator, url: []const u8, limit: usize) ![]const u8 {
        const api = origin(self.cfg.api);
        var next = url;
        for (0..4) |_| {
            const with_token = std.mem.eql(u8, origin(next), api);
            switch (try self.getOnce(a, next, with_token, limit)) {
                .body => |b| return b,
                .redirect => |loc| next = if (std.mem.startsWith(u8, loc, "http://") or std.mem.startsWith(u8, loc, "https://")) loc else try std.mem.concat(a, u8, &.{ origin(next), loc }),
            }
        }
        return error.TooManyRedirects;
    }

    const Got = union(enum) { body: []const u8, redirect: []const u8 };

    fn getOnce(self: *Source, a: std.mem.Allocator, url: []const u8, with_token: bool, limit: usize) !Got {
        const bearer = if (with_token) try self.token(a) else null;
        const auth: std.http.Client.Request.Headers.Value = if (bearer) |t| .{ .override = try std.fmt.allocPrint(a, "Bearer {s}", .{t}) } else .omit;
        var req = try self.client.request(.GET, try std.Uri.parse(url), .{
            .redirect_behavior = .unhandled,
            .headers = .{ .user_agent = .{ .override = "vent-cdc" }, .authorization = auth },
            .extra_headers = &.{.{ .name = "accept", .value = "application/vnd.github+json" }},
        });
        defer req.deinit();
        try req.sendBodiless();
        var response = try req.receiveHead(&.{});
        const status = response.head.status;
        if (status.class() == .redirect) {
            const loc = response.head.location orelse return error.GithubRefused;
            return .{ .redirect = try a.dupe(u8, loc) };
        }
        if (status != .ok) return error.GithubRefused;
        const window: []u8 = switch (response.head.content_encoding) {
            .identity => &.{},
            .zstd => try a.alloc(u8, std.compress.zstd.default_window_len),
            .deflate, .gzip => try a.alloc(u8, flate.max_window_len),
            .compress => return error.UnsupportedCompressionMethod,
        };
        var transfer: [64]u8 = undefined;
        var decompress: std.http.Decompress = undefined;
        const reader = response.readerDecompressing(&transfer, &decompress, window);
        var aw = std.Io.Writer.Allocating.init(a);
        _ = reader.streamRemaining(&aw.writer) catch |e| switch (e) {
            error.ReadFailed => return response.bodyErr().?,
            else => |x| return x,
        };
        if (aw.written().len > limit) return error.TooLarge;
        return .{ .body = aw.written() };
    }

    fn token(self: *Source, a: std.mem.Allocator) !?[]const u8 {
        if (self.cfg.token_file) |path| {
            const text = try std.fs.cwd().readFileAlloc(a, path, 64 << 10);
            return std.mem.trim(u8, text, " \t\r\n");
        }
        return std.posix.getenv("GITHUB_TOKEN");
    }
};

/// What one round of a sync did with a commit.
const Tried = enum { used, rejected, failed };

/// Keeps the scheduler on the newest commit basalt accepts. Only the sync
/// thread touches it.
pub const Sync = struct {
    gpa: std.mem.Allocator,
    src: *Source,
    sched: *scheduler.Scheduler,
    lg: *log.Log,
    basalt: []const u8,
    /// The commit in use; owned.
    current: ?[]u8 = null,
    /// Commits refused, never tried again; owned.
    refused: std.ArrayList([]u8) = .empty,
    /// The versions unpacked and not deleted yet; owned.
    dirs: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *Sync) void {
        if (self.current) |c| self.gpa.free(c);
        for (self.refused.items) |c| self.gpa.free(c);
        self.refused.deinit(self.gpa);
        for (self.dirs.items) |d| self.gpa.free(d);
        self.dirs.deinit(self.gpa);
    }

    /// One read of the repository: the newest commit not yet seen that basalt
    /// accepts is put in use; a failed request is logged and tried again next round.
    pub fn round(self: *Sync) void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const commits = self.src.recentCommits(a) catch |e| {
            var l = self.lg.line(self.gpa, .@"error");
            _ = l.str("msg", "github sync failed; the feeds in use run on").str("repo", self.src.cfg.repo).str("error", @errorName(e));
            l.done();
            return;
        };
        for (commits) |sha| {
            if (self.current) |c| if (std.mem.eql(u8, c, sha)) break;
            if (self.wasRefused(sha)) continue;
            switch (self.tryCommit(a, sha)) {
                .used => break,
                .rejected => continue,
                .failed => return,
            }
        }
        self.sched.synced(commits.len > 0 and self.wasRefused(commits[0]));
    }

    fn wasRefused(self: *const Sync, sha: []const u8) bool {
        for (self.refused.items) |c| if (std.mem.eql(u8, c, sha)) return true;
        return false;
    }

    fn tryCommit(self: *Sync, a: std.mem.Allocator, sha: []const u8) Tried {
        const dir = self.src.fetch(a, sha) catch |e| {
            var l = self.lg.line(self.gpa, .@"error");
            _ = l.str("msg", "github download failed; the feeds in use run on").str("commit", sha).str("error", @errorName(e));
            l.done();
            return .failed;
        };
        var set = feeds.load(self.gpa, dir, self.basalt) catch |e| {
            deleteDir(dir);
            var l = self.lg.line(self.gpa, .@"error");
            _ = l.str("msg", "github commit could not be read; the feeds in use run on").str("commit", sha).str("error", @errorName(e));
            l.done();
            return .failed;
        };
        defer set.deinit();
        catalog.logProblems(self.gpa, self.lg, set.problems);
        const refusal: ?[]const u8 = if (set.fatal()) "basalt refuses files in it (above)" else if (set.feeds.len == 0) "it holds no .sql feed" else null;
        if (refusal) |r| {
            deleteDir(dir);
            const own = self.gpa.dupe(u8, sha) catch return .failed;
            self.refused.append(self.gpa, own) catch {
                self.gpa.free(own);
                return .failed;
            };
            var l = self.lg.line(self.gpa, .@"error");
            _ = l.str("msg", "commit refused; the feeds in use run on").str("commit", sha).str("reason", r);
            l.done();
            return .rejected;
        }
        self.dirs.ensureUnusedCapacity(self.gpa, 1) catch return .failed;
        const own_dir = self.gpa.dupe(u8, dir) catch return .failed;
        const own_sha = self.gpa.dupe(u8, sha) catch {
            self.gpa.free(own_dir);
            return .failed;
        };
        self.sched.apply(&set, sha) catch |e| {
            self.gpa.free(own_dir);
            self.gpa.free(own_sha);
            deleteDir(dir);
            var l = self.lg.line(self.gpa, .@"error");
            _ = l.str("msg", "github commit could not be put in use; the feeds in use run on").str("commit", sha).str("error", @errorName(e));
            l.done();
            return .failed;
        };
        self.dirs.appendAssumeCapacity(own_dir);
        if (self.current) |c| self.gpa.free(c);
        self.current = own_sha;
        var l = self.lg.line(self.gpa, .info);
        _ = l.str("msg", "feeds of a new commit in use").str("commit", sha).int("feeds", set.feeds.len);
        l.done();
        return .used;
    }

    /// Deletes the versions on disk that no feed or run holds any more, the one in
    /// use kept; with `all`, every one (at stop, once no run is left).
    pub fn sweep(self: *Sync, all: bool) void {
        var i: usize = 0;
        while (i < self.dirs.items.len) {
            const d = self.dirs.items[i];
            const newest = i + 1 == self.dirs.items.len;
            if (!all and (newest or self.sched.uses(d))) {
                i += 1;
                continue;
            }
            deleteDir(d);
            self.gpa.free(d);
            _ = self.dirs.orderedRemove(i);
        }
    }
};

fn deleteDir(path: []const u8) void {
    std.fs.cwd().deleteTree(path) catch {};
}

/// Unpacks the gzipped tarball `bytes` into `dir`, its top folder taken away.
pub fn unpack(bytes: []const u8, dir: std.fs.Dir) !void {
    var in: std.Io.Reader = .fixed(bytes);
    var window: [flate.max_window_len]u8 = undefined;
    var dec = flate.Decompress.init(&in, .gzip, &window);
    var name_buf: [std.fs.max_path_bytes]u8 = undefined;
    var link_buf: [std.fs.max_path_bytes]u8 = undefined;
    var it = tar.Iterator.init(&dec.reader, .{ .file_name_buffer = &name_buf, .link_name_buffer = &link_buf });
    var total: u64 = 0;
    var file_buf: [16 << 10]u8 = undefined;
    while (try it.next()) |f| {
        const inside = try inner(f.name) orelse continue;
        switch (f.kind) {
            .directory => try dir.makePath(inside),
            .file => {
                total += f.size;
                if (total > max_unpacked) return error.TooLarge;
                if (std.fs.path.dirname(inside)) |d| try dir.makePath(d);
                const out = try dir.createFile(inside, .{ .exclusive = true });
                defer out.close();
                var w = out.writer(&file_buf);
                try it.streamRemaining(f, &w.interface);
                try w.interface.flush();
            },
            .sym_link => {},
        }
    }
}

/// `name` without the archive's top folder; null for the top folder itself
/// (or the GitHub archive's comment entry); an error for a path that leaves it.
fn inner(name: []const u8) !?[]const u8 {
    const slash = std.mem.indexOfScalar(u8, name, '/') orelse return null;
    const rest = std.mem.trimRight(u8, name[slash + 1 ..], "/");
    if (rest.len == 0) return null;
    var parts = std.mem.splitScalar(u8, rest, '/');
    while (parts.next()) |p| if (std.mem.eql(u8, p, "..") or p.len == 0) return error.UnexpectedPath;
    if (rest[0] == '/') return error.UnexpectedPath;
    return rest;
}

/// `text` with every character but the unreserved ones %-escaped, for a URL.
fn pathEscape(a: std.mem.Allocator, text: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (text) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~') {
            try out.append(a, c);
        } else try out.print(a, "%{X:0>2}", .{c});
    }
    return out.items;
}

/// `scheme://host[:port]` of `url`: what decides whether a request may carry the token.
fn origin(url: []const u8) []const u8 {
    const after = (std.mem.indexOf(u8, url, "://") orelse return url) + 3;
    const end = std.mem.indexOfScalarPos(u8, url, after, '/') orelse url.len;
    return url[0..end];
}

fn hexOnly(s: []const u8) bool {
    for (s) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

test "github.inner: the top folder goes, a path that leaves it refuses the tarball" {
    try std.testing.expectEqualStrings("feeds/a.sql", (try inner("o-r-abc/feeds/a.sql")).?);
    try std.testing.expectEqualStrings("feeds", (try inner("o-r-abc/feeds/")).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try inner("o-r-abc/"));
    try std.testing.expectEqual(@as(?[]const u8, null), try inner("pax_global_header"));
    try std.testing.expectError(error.UnexpectedPath, inner("o-r-abc/../etc/passwd"));
    try std.testing.expectError(error.UnexpectedPath, inner("o-r-abc/a/../../b"));
    try std.testing.expectError(error.UnexpectedPath, inner("o-r-abc//etc"));
}

test "github.pathEscape: a branch with a slash" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    try std.testing.expectEqualStrings("release%2Fv1.2", try pathEscape(ar.allocator(), "release/v1.2"));
}

test "github.origin: scheme, host and port" {
    try std.testing.expectEqualStrings("https://api.github.com", origin("https://api.github.com/repos/o/r/commits"));
    try std.testing.expectEqualStrings("http://127.0.0.1:9", origin("http://127.0.0.1:9"));
    try std.testing.expect(!std.mem.eql(u8, origin("https://codeload.github.com/o/r"), origin("https://api.github.com/x")));
}
