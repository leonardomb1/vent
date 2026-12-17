//! The feeds: every `.sql` file under the folder, named by its path without the
//! extension, under the same rules as `vent http`'s endpoints (catalog.zig): a
//! file or folder whose name starts with `_` or `.` is a module other files
//! `@include`, no feed; only regular files are read. Each feed's first line may
//! hold its schedule (settings.zig), and basalt checks each file in a probe
//! kernel: one refused file, or one refused header, refuses the whole folder, so
//! a broken feed is found before any feed of that folder runs. An error basalt
//! calls transient (a database that is down) is reported and passes, as the run
//! will meet it again and back off.

const std = @import("std");
const json = @import("../base/json.zig");
const catalog = @import("../serve/catalog.zig");
const settings = @import("settings.zig");

pub const Feed = struct {
    name: []const u8,
    dir: []const u8,
    /// The file's text, already a JSON string for `run` requests.
    script_json: []const u8,
    /// Its text and every module's, hashed: equal across loads while neither changed.
    hash: u64,
    settings: settings.Settings,
};

pub const Set = struct {
    arena: std.heap.ArenaAllocator,
    root: []const u8,
    feeds: []Feed,
    problems: []const catalog.Problem,
    /// The folder's files together, hashed: what /readyz and `cdc_version_info` name.
    version: u64,

    pub fn deinit(self: *Set) void {
        self.arena.deinit();
    }

    pub fn fatal(self: *const Set) bool {
        for (self.problems) |p| if (p.fatal) return true;
        return false;
    }
};

/// Loads every feed under `root_path`, asking `basalt` about each file.
pub fn load(gpa: std.mem.Allocator, root_path: []const u8, basalt: []const u8) !Set {
    var set = Set{ .arena = .init(gpa), .root = "", .feeds = &.{}, .problems = &.{}, .version = 0 };
    errdefer set.deinit();
    const a = set.arena.allocator();
    set.root = try std.fs.cwd().realpathAlloc(a, root_path);
    var problems: std.ArrayList(catalog.Problem) = .empty;
    const files = try catalog.scan(a, gpa, set.root, "feed", &problems);
    var probes = catalog.Probes.init(gpa, basalt);
    defer probes.deinit();
    var feeds: std.ArrayList(Feed) = .empty;
    var vh = std.hash.Wyhash.init(0);
    for (files) |f| {
        vh.update(f.rel);
        vh.update(std.mem.asBytes(&f.hash));
        const s = switch (try settings.parse(a, f.text)) {
            .ok => |s| s,
            .bad => |m| {
                try problems.append(a, .{ .file = f.rel, .line = 1, .msg = m, .fatal = true });
                continue;
            },
        };
        const probe = try probes.get(a, f, &problems) orelse continue;
        if (!try catalog.check(a, probe, f, &problems)) continue;
        try feeds.append(a, .{ .name = f.name(), .dir = f.dir, .script_json = try json.allocString(a, f.text), .hash = f.hash, .settings = s });
    }
    set.feeds = feeds.items;
    set.problems = problems.items;
    set.version = vh.final();
    return set;
}
