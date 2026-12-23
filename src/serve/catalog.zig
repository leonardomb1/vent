//! The endpoints: every `.sql` file under the served folder, named by its path
//! without the extension (`finance/revenue.sql` is `finance/revenue`). A file or
//! folder whose name starts with `_` or `.` is no endpoint, so a module other
//! files `@include` stays private. Only regular files are served; a symlink is
//! skipped, so the folder alone decides what is exposed.
//!
//! Loading asks basalt about each file, in a probe kernel started in the file's
//! folder: `check` for its problems (an error refuses the whole folder, so a
//! broken endpoint is found at start, not by a client; a transient one, such as
//! a database that is down, is only reported), then `complete` and `hover` for
//! the PARAMs it declares, with their types, defaults and doc comments. vent
//! never parses SQL itself.
//!
//! A file or folder named `[name]` is a path param: `orders/[id].sql` serves
//! `/v1/q/orders/42` with `$id` = 42, so it must declare `PARAM id`. A path takes
//! the endpoint whose name matches it exactly, else the template that matches it
//! with the most literal segments first, from the left; two templates that match
//! the same paths refuse the folder.
//!
//! Each endpoint carries a hash of its text and of every module beside it (the
//! `.sql` files a `_` or `.` name keeps private, which any file may include): a
//! reload (live.zig) keeps what an endpoint holds, warm kernels and cached
//! answers, only while that hash and its folder stay the same.

const std = @import("std");
const json = @import("../base/json.zig");
const kernel = @import("../kernel/kernel.zig");
const protocol = @import("../kernel/protocol.zig");
const log = @import("log.zig");
const route = @import("route.zig");

pub const max_file = 1 << 20;
const probe_timeout_ms = 60_000;

pub const Param = struct {
    name: []const u8,
    type_name: []const u8,
    default: ?[]const u8,
    doc: ?[]const u8,

    pub fn required(self: Param) bool {
        return self.default == null;
    }
};

pub const Endpoint = struct {
    name: []const u8,
    path: []const u8,
    dir: []const u8,
    /// The file's text, already a JSON string for `run` requests.
    script_json: []const u8,
    /// The file's text, and every module's joined, for rules.zig to look into.
    text: []const u8 = "",
    modules: []const u8 = "",
    params: []const Param,
    /// Its text and every module's, hashed: equal across loads while neither changed.
    hash: u64 = 0,
    /// How it is called: its `-- @http` line.
    route: route.Route = .{},
    /// Whether its name holds a `[param]` segment.
    template: bool = false,
    /// The file's opening comment, its lines joined: what it answers.
    doc: ?[]const u8 = null,

    pub fn param(self: *const Endpoint, name: []const u8) ?*const Param {
        for (self.params) |*p| if (std.mem.eql(u8, p.name, name)) return p;
        return null;
    }
};

pub const PathParam = struct { name: []const u8, value: []const u8 };

pub const Matched = struct { index: usize, params: []const PathParam };

/// The param a `[name]` segment names; null for a literal segment.
pub fn paramOf(seg: []const u8) ?[]const u8 {
    if (seg.len < 3 or seg[0] != '[' or seg[seg.len - 1] != ']') return null;
    return seg[1 .. seg.len - 1];
}

/// Whether template `t` matches path `name`: as many segments, literal ones equal.
fn fits(t: []const u8, name: []const u8) bool {
    var ts = std.mem.splitScalar(u8, t, '/');
    var ns = std.mem.splitScalar(u8, name, '/');
    while (true) {
        const a = ts.next();
        const b = ns.next();
        if (a == null or b == null) return a == null and b == null;
        if (paramOf(a.?) == null and !std.mem.eql(u8, a.?, b.?)) return false;
    }
}

/// Whether template `x` wins over `y` for a path both match: at the first segment
/// where one is literal and the other a param, the literal one.
fn before(x: []const u8, y: []const u8) bool {
    var xs = std.mem.splitScalar(u8, x, '/');
    var ys = std.mem.splitScalar(u8, y, '/');
    while (xs.next()) |a| {
        const b = ys.next() orelse return false;
        const pa = paramOf(a) != null;
        const pb = paramOf(b) != null;
        if (pa != pb) return !pa;
    }
    return false;
}

/// Whether templates `x` and `y` match the same paths: as many segments, each a
/// param in both or the same literal.
fn sameShape(x: []const u8, y: []const u8) bool {
    var xs = std.mem.splitScalar(u8, x, '/');
    var ys = std.mem.splitScalar(u8, y, '/');
    while (true) {
        const a = xs.next();
        const b = ys.next();
        if (a == null or b == null) return a == null and b == null;
        const pa = paramOf(a.?) != null;
        if (pa != (paramOf(b.?) != null)) return false;
        if (!pa and !std.mem.eql(u8, a.?, b.?)) return false;
    }
}

pub const Problem = struct {
    file: []const u8,
    line: ?u64 = null,
    col: ?u64 = null,
    msg: []const u8,
    fatal: bool,
};

pub const Catalog = struct {
    arena: std.heap.ArenaAllocator,
    root: []const u8,
    endpoints: []Endpoint,
    problems: []const Problem,

    pub fn deinit(self: *Catalog) void {
        self.arena.deinit();
    }

    /// The index of the endpoint `name`, endpoints being sorted by name.
    pub fn find(self: *const Catalog, name: []const u8) ?usize {
        var lo: usize = 0;
        var hi: usize = self.endpoints.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            switch (std.mem.order(u8, self.endpoints[mid].name, name)) {
                .eq => return mid,
                .lt => lo = mid + 1,
                .gt => hi = mid,
            }
        }
        return null;
    }

    /// The endpoint `name` (a request's path below /v1/q/) calls, and the path
    /// params it gives, in `a`: its exact name first, else the template whose
    /// first literal segment comes soonest.
    pub fn match(self: *const Catalog, a: std.mem.Allocator, name: []const u8) !?Matched {
        if (self.find(name)) |i| return .{ .index = i, .params = &.{} };
        var best: ?usize = null;
        for (self.endpoints, 0..) |ep, i| {
            if (!ep.template or !fits(ep.name, name)) continue;
            if (best == null or before(ep.name, self.endpoints[best.?].name)) best = i;
        }
        const i = best orelse return null;
        var out: std.ArrayList(PathParam) = .empty;
        var t = std.mem.splitScalar(u8, self.endpoints[i].name, '/');
        var p = std.mem.splitScalar(u8, name, '/');
        while (t.next()) |seg| {
            const v = p.next().?;
            if (paramOf(seg)) |n| try out.append(a, .{ .name = n, .value = v });
        }
        return .{ .index = i, .params = out.items };
    }

    pub fn fatal(self: *const Catalog) bool {
        for (self.problems) |p| if (p.fatal) return true;
        return false;
    }

    /// The endpoints `allowed` lets through, with their params, as JSON: what
    /// `GET /v1/q` answers. A null `allowed` lets every one through.
    pub fn writeList(self: *const Catalog, w: *std.Io.Writer, allowed: ?*const fn (ctx: *const anyopaque, name: []const u8) bool, ctx: *const anyopaque) !void {
        try w.writeAll("{\"endpoints\":[");
        var first = true;
        for (self.endpoints) |ep| {
            if (allowed) |f| if (!f(ctx, ep.name)) continue;
            if (!first) try w.writeByte(',');
            first = false;
            try w.writeAll("{\"name\":");
            try json.string(w, ep.name);
            if (ep.doc) |d| {
                try w.writeAll(",\"doc\":");
                try json.string(w, d);
            }
            if (ep.route.method) |m| try w.print(",\"methods\":[\"{s}\"]", .{@tagName(m)}) else try w.writeAll(",\"methods\":[\"GET\",\"POST\"]");
            try w.writeAll(",\"returns\":[");
            for (ep.route.returns(), 0..) |f, j| {
                if (j > 0) try w.writeByte(',');
                try json.string(w, f.mime());
            }
            try w.writeAll("],\"params\":[");
            for (ep.params, 0..) |p, j| {
                if (j > 0) try w.writeByte(',');
                try w.writeAll("{\"name\":");
                try json.string(w, p.name);
                try w.writeAll(",\"type\":");
                try json.string(w, p.type_name);
                try w.print(",\"required\":{}", .{p.required()});
                if (p.default) |d| {
                    try w.writeAll(",\"default\":");
                    try json.string(w, d);
                }
                if (p.doc) |d| {
                    try w.writeAll(",\"doc\":");
                    try json.string(w, d);
                }
                try w.writeByte('}');
            }
            try w.writeAll("]}");
        }
        try w.writeAll("]}");
    }
};

/// Loads every endpoint under `root`, asking `basalt` about each file.
pub fn load(gpa: std.mem.Allocator, root_path: []const u8, basalt: []const u8) !Catalog {
    var cat = Catalog{ .arena = .init(gpa), .root = "", .endpoints = &.{}, .problems = &.{} };
    errdefer cat.deinit();
    const a = cat.arena.allocator();
    cat.root = try std.fs.cwd().realpathAlloc(a, root_path);
    var problems: std.ArrayList(Problem) = .empty;
    const files = try scan(a, gpa, cat.root, .endpoint, &problems);
    var eps: std.ArrayList(Endpoint) = .empty;
    var probes = Probes.init(gpa, basalt);
    defer probes.deinit();
    for (files) |f| {
        const probe = try probes.get(a, f, &problems) orelse continue;
        const ep = probeFile(a, probe, f, &problems) catch |e| {
            try problems.append(a, .{ .file = f.rel, .msg = try std.fmt.allocPrint(a, "the kernel's answer could not be read: {s}", .{@errorName(e)}), .fatal = true });
            continue;
        } orelse continue;
        try eps.append(a, ep);
    }
    std.mem.sort(Endpoint, eps.items, {}, lessEndpoint);
    for (eps.items, 0..) |x, i| if (x.template) for (eps.items[i + 1 ..]) |y| if (y.template and sameShape(x.name, y.name))
        try problems.append(a, .{ .file = try std.fmt.allocPrint(a, "{s}.sql", .{y.name}), .msg = try std.fmt.allocPrint(a, "`{s}` and `{s}` match the same paths; rename one", .{ x.name, y.name }), .fatal = true });
    cat.endpoints = eps.items;
    cat.problems = problems.items;
    return cat;
}

/// A `.sql` file of the folder that is no module: its path from the folder
/// (`/`-separated), its full path and folder, its text, and the hash of its text
/// and every module's.
pub const File = struct {
    rel: []const u8,
    path: []const u8,
    dir: []const u8,
    text: []const u8,
    hash: u64,
    /// Every module's text, joined.
    modules: []const u8 = "",

    /// The path without `.sql`: the endpoint's or feed's name.
    pub fn name(self: File) []const u8 {
        return self.rel[0 .. self.rel.len - ".sql".len];
    }
};

/// The files under `root_abs` that are no module, sorted by path, read into `a`;
/// the problems of the rest go to `problems`. `kind` names a file in them, and
/// only an endpoint's name may hold `[param]` segments.
pub fn scan(a: std.mem.Allocator, gpa: std.mem.Allocator, root_abs: []const u8, kind: Kind, problems: *std.ArrayList(Problem)) ![]File {
    const noun = @tagName(kind);
    var root = try std.fs.openDirAbsolute(root_abs, .{ .iterate = true });
    defer root.close();
    var rels: std.ArrayList([]const u8) = .empty;
    var modules: std.ArrayList([]const u8) = .empty;
    var walker = try root.walk(gpa);
    defer walker.deinit();
    while (try walker.next()) |entry| {
        if (!std.mem.endsWith(u8, entry.basename, ".sql")) continue;
        if (hidden(entry.path)) {
            if (entry.kind == .file) try modules.append(a, try a.dupe(u8, entry.path));
            continue;
        }
        const rel = try a.dupe(u8, entry.path);
        std.mem.replaceScalar(u8, rel, std.fs.path.sep, '/');
        if (entry.kind != .file) {
            try problems.append(a, .{ .file = rel, .msg = "skipped: only regular files are read, not symlinks", .fatal = false });
            continue;
        }
        if (!(if (kind == .endpoint) validTemplate(rel[0 .. rel.len - ".sql".len]) else validName(rel[0 .. rel.len - ".sql".len]))) {
            try problems.append(a, .{ .file = rel, .msg = try std.fmt.allocPrint(a, "a {s} name takes letters, digits, `-` and `_` in each folder and file name{s}; rename the file", .{ noun, if (kind == .endpoint) ", or `[param]` for a path param" else "" }), .fatal = true });
            continue;
        }
        try rels.append(a, rel);
    }
    std.mem.sort([]const u8, rels.items, {}, lessStr);
    std.mem.sort([]const u8, modules.items, {}, lessStr);
    var mh = std.hash.Wyhash.init(0);
    var joined: std.ArrayList(u8) = .empty;
    for (modules.items) |rel| {
        mh.update(rel);
        mh.update("\x00");
        const text = root.readFileAlloc(a, rel, max_file) catch "\x00unreadable";
        mh.update(text);
        try joined.appendSlice(a, text);
        try joined.append(a, '\n');
        mh.update("\x00");
    }
    const modules_hash = mh.final();
    var files: std.ArrayList(File) = .empty;
    for (rels.items) |rel| {
        const text = root.readFileAlloc(a, rel, max_file) catch |e| {
            try problems.append(a, .{ .file = rel, .msg = if (e == error.FileTooBig) "larger than 1 MiB" else @errorName(e), .fatal = true });
            continue;
        };
        const path = try std.fs.path.join(a, &.{ root_abs, rel });
        try files.append(a, .{ .rel = rel, .path = path, .dir = std.fs.path.dirname(path) orelse root_abs, .text = text, .hash = std.hash.Wyhash.hash(modules_hash, text), .modules = joined.items });
    }
    return files.items;
}

/// One probe kernel per folder, started in it, for the questions loading asks.
pub const Probes = struct {
    gpa: std.mem.Allocator,
    basalt: []const u8,
    map: std.StringHashMap(*kernel.Kernel),

    pub fn init(gpa: std.mem.Allocator, basalt: []const u8) Probes {
        return .{ .gpa = gpa, .basalt = basalt, .map = .init(gpa) };
    }

    pub fn deinit(self: *Probes) void {
        var it = self.map.valueIterator();
        while (it.next()) |k| k.*.close(2000);
        self.map.deinit();
    }

    /// The probe of `f`'s folder; null once `problems` says why none started.
    pub fn get(self: *Probes, a: std.mem.Allocator, f: File, problems: *std.ArrayList(Problem)) !?*kernel.Kernel {
        const gop = try self.map.getOrPut(f.dir);
        if (gop.found_existing) return gop.value_ptr.*;
        gop.value_ptr.* = kernel.Kernel.spawn(self.gpa, .{ .basalt = self.basalt, .cwd = f.dir }) catch |e| {
            _ = self.map.remove(f.dir);
            try problems.append(a, .{ .file = f.rel, .msg = try std.fmt.allocPrint(a, "cannot start `{s} kernel`: {s}", .{ self.basalt, @errorName(e) }), .fatal = true });
            return null;
        };
        return gop.value_ptr.*;
    }
};

/// Has `probe` check `f`; false when basalt found an error in it, which
/// `problems` then holds. A transient one (a database that is down) is reported
/// and passes.
pub fn check(a: std.mem.Allocator, probe: *kernel.Kernel, f: File, problems: *std.ArrayList(Problem)) !bool {
    const chk = try probe.ask(a, "check", f.text, null, probe_timeout_ms) orelse {
        try problems.append(a, .{ .file = f.rel, .msg = "the probe kernel did not answer `check`", .fatal = true });
        return false;
    };
    const st = try protocol.parse(protocol.Status, a, chk);
    var ok = true;
    for (st.diagnostics orelse &.{}) |d| {
        if (!std.mem.eql(u8, d.level, "error")) continue;
        const transient = d.class != null and std.mem.eql(u8, d.class.?, "transient");
        const where = if (d.file != null and !std.mem.eql(u8, d.file.?, "script")) try std.fmt.allocPrint(a, "{s} (included from {s})", .{ d.file.?, f.rel }) else f.rel;
        try problems.append(a, .{ .file = where, .line = d.line, .col = d.col, .msg = d.msg, .fatal = !transient });
        if (!transient) ok = false;
    }
    return ok;
}

/// Logs what basalt said of a folder's files.
pub fn logProblems(gpa: std.mem.Allocator, lg: *log.Log, problems: []const Problem) void {
    for (problems) |p| {
        var l = lg.line(gpa, if (p.fatal) .@"error" else .warn);
        _ = l.str("msg", if (p.fatal) "file refused" else "file warning").str("file", p.file);
        if (p.line) |n| _ = l.int("line", n);
        if (p.col) |n| _ = l.int("col", n);
        _ = l.str("problem", p.msg);
        l.done();
    }
}

fn probeFile(a: std.mem.Allocator, probe: *kernel.Kernel, f: File, problems: *std.ArrayList(Problem)) !?Endpoint {
    const rt = switch (try route.parse(a, f.text)) {
        .ok => |r| r,
        .bad => |m| {
            try problems.append(a, .{ .file = f.rel, .line = 1, .msg = m, .fatal = true });
            return null;
        },
    };
    if (!try check(a, probe, f, problems)) return null;
    const text = f.text;
    const rel = f.rel;

    const probe_text = try std.mem.concat(a, u8, &.{ text, "\n;\nSELECT $" });
    const cl = try probe.ask(a, "complete", probe_text, probe_text.len, probe_timeout_ms) orelse {
        try problems.append(a, .{ .file = rel, .msg = "the probe kernel did not answer `complete`", .fatal = true });
        return null;
    };
    const cs = try protocol.parse(protocol.Status, a, cl);
    var params: std.ArrayList(Param) = .empty;
    for (if (cs.complete) |c| c.items else &.{}) |item| {
        if (!std.mem.eql(u8, item.kind, "param") or item.text.len < 2 or item.text[0] != '$') continue;
        const ht = try std.mem.concat(a, u8, &.{ text, "\n;\nSELECT ", item.text, ";" });
        const hl = try probe.ask(a, "hover", ht, ht.len - 2, probe_timeout_ms) orelse continue;
        const hs = try protocol.parse(protocol.Status, a, hl);
        const h = hs.hover orelse continue;
        if (h.kind == null or !std.mem.eql(u8, h.kind.?, "param")) continue;
        try params.append(a, .{
            .name = h.name orelse item.text[1..],
            .type_name = h.type orelse "string",
            .default = h.default,
            .doc = h.doc,
        });
    }
    std.mem.sort(Param, params.items, {}, lessParam);
    if (rt.body == .data) if (try bodyProblem(a, &rt, params.items)) |m| {
        try problems.append(a, .{ .file = rel, .line = 1, .msg = m, .fatal = true });
        return null;
    };
    var template = false;
    var segs = std.mem.splitScalar(u8, f.name(), '/');
    while (segs.next()) |seg| if (paramOf(seg)) |pn| {
        template = true;
        const declared = for (params.items) |p| {
            if (std.mem.eql(u8, p.name, pn)) break true;
        } else false;
        if (!declared or std.mem.eql(u8, pn, "body") or std.mem.eql(u8, pn, "body_format")) {
            try problems.append(a, .{ .file = rel, .msg = try std.fmt.allocPrint(a, "the path param `[{s}]` needs `PARAM {s}` in the file, and a name other than body and body_format", .{ pn, pn }), .fatal = true });
            return null;
        }
    };
    return .{
        .name = f.name(),
        .path = f.path,
        .dir = f.dir,
        .script_json = try json.allocString(a, text),
        .params = params.items,
        .hash = f.hash,
        .text = f.text,
        .modules = f.modules,
        .route = rt,
        .template = template,
        .doc = try leadingComment(a, text),
    };
}

/// The `--` comment lines a file opens with, before its first other line, joined
/// by spaces; its `-- @http` line is not part of it. Null when there are none.
pub fn leadingComment(a: std.mem.Allocator, text: []const u8) !?[]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var lines = std.mem.splitScalar(u8, if (std.mem.startsWith(u8, text, "\xEF\xBB\xBF")) text[3..] else text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (!std.mem.startsWith(u8, line, "--")) break;
        const body = std.mem.trim(u8, line[2..], " \t");
        if (std.mem.startsWith(u8, body, "@")) continue;
        if (body.len == 0) continue;
        if (out.items.len > 0) try out.append(a, ' ');
        try out.appendSlice(a, body);
    }
    return if (out.items.len == 0) null else out.items;
}

/// Why a file whose body is rows cannot take them: it must declare `PARAM body
/// STRING` (the file's path), and `PARAM body_format STRING` (its type) when it
/// takes more than one type.
fn bodyProblem(a: std.mem.Allocator, rt: *const route.Route, ps: []const Param) !?[]const u8 {
    const names = [_][]const u8{ "body", "body_format" };
    for (names, 0..) |name, i| {
        const p = for (ps) |*p| {
            if (std.mem.eql(u8, p.name, name)) break p;
        } else null;
        const needed = i == 0 or rt.inputs().len > 1;
        const q = p orelse {
            if (!needed) continue;
            return try std.fmt.allocPrint(a, "a body of rows needs `PARAM {s} STRING;`, read with `FROM IDENTIFIER($body) WITH (format = {s})`", .{ name, if (rt.inputs().len > 1) "$body_format" else try std.fmt.allocPrint(a, "'{s}'", .{@tagName(rt.inputs()[0])}) });
        };
        if (!std.mem.eql(u8, q.type_name, "string")) return try std.fmt.allocPrint(a, "`{s}` is the request body's {s}: declare it `PARAM {s} STRING;`", .{ name, if (i == 0) "path" else "type", name });
        if (q.default != null) return try std.fmt.allocPrint(a, "`{s}` is the request body's {s}: declare it with no DEFAULT", .{ name, if (i == 0) "path" else "type" });
    }
    return null;
}

/// What the folder's `.sql` files are now, endpoints and modules alike: their
/// paths, sizes, change times and inodes, hashed. `--watch` reloads when it
/// changes; reading it costs a stat a file, never a read.
pub fn fingerprint(gpa: std.mem.Allocator, root_path: []const u8) !u64 {
    var root = try std.fs.cwd().openDir(root_path, .{ .iterate = true });
    defer root.close();
    var walker = try root.walk(gpa);
    defer walker.deinit();
    var paths: std.ArrayList([]const u8) = .empty;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    while (try walker.next()) |entry| {
        if (!std.mem.endsWith(u8, entry.basename, ".sql")) continue;
        try paths.append(a, try a.dupe(u8, entry.path));
    }
    std.mem.sort([]const u8, paths.items, {}, lessStr);
    var h = std.hash.Wyhash.init(0);
    for (paths.items) |rel| {
        h.update(rel);
        const st = root.statFile(rel) catch {
            h.update("\x00gone");
            continue;
        };
        h.update(std.mem.asBytes(&st.size));
        h.update(std.mem.asBytes(&st.mtime));
        h.update(std.mem.asBytes(&st.ctime));
        h.update(std.mem.asBytes(&st.inode));
    }
    return h.final();
}

fn hidden(path: []const u8) bool {
    var it = std.mem.tokenizeAny(u8, path, "/\\");
    while (it.next()) |seg| if (seg[0] == '.' or seg[0] == '_') return true;
    return false;
}

pub const Kind = enum { endpoint, feed };

/// `validName`, where a whole segment may also be `[param]`, the param a name
/// of letters, digits and `_`, each named once.
pub fn validTemplate(name: []const u8) bool {
    if (name.len == 0) return false;
    var it = std.mem.splitScalar(u8, name, '/');
    var seen: [16][]const u8 = undefined;
    var n: usize = 0;
    while (it.next()) |seg| {
        const p = paramOf(seg) orelse {
            if (!validName(seg)) return false;
            continue;
        };
        for (p) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_')) return false;
        for (seen[0..n]) |q| if (std.mem.eql(u8, q, p)) return false;
        if (n == seen.len) return false;
        seen[n] = p;
        n += 1;
    }
    return true;
}

/// Letters, digits, `-` and `_` per segment, segments joined by `/`.
pub fn validName(name: []const u8) bool {
    if (name.len == 0) return false;
    var it = std.mem.splitScalar(u8, name, '/');
    while (it.next()) |seg| {
        if (seg.len == 0) return false;
        for (seg) |c| if (!(std.ascii.isAlphanumeric(c) or c == '-' or c == '_')) return false;
    }
    return true;
}

fn lessStr(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.order(u8, x, y) == .lt;
}

fn lessEndpoint(_: void, x: Endpoint, y: Endpoint) bool {
    return std.mem.order(u8, x.name, y.name) == .lt;
}

fn lessParam(_: void, x: Param, y: Param) bool {
    return std.mem.order(u8, x.name, y.name) == .lt;
}

test "catalog.validName: segments of letters, digits, - and _" {
    try std.testing.expect(validName("finance/revenue_by-mode"));
    try std.testing.expect(validName("a1"));
    try std.testing.expect(!validName(""));
    try std.testing.expect(!validName("a//b"));
    try std.testing.expect(!validName("a b"));
    try std.testing.expect(!validName("../etc/passwd"));
    try std.testing.expect(!validName("a.b"));
}

test "catalog.hidden: a dot or underscore segment hides the file" {
    try std.testing.expect(hidden("_lib/x.sql"));
    try std.testing.expect(hidden("a/.git/x.sql"));
    try std.testing.expect(hidden("a/_private.sql"));
    try std.testing.expect(!hidden("a/b.sql"));
}

test "catalog.fingerprint: changes with a file's text or the files there, not with another kind of file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("_lib");
    try tmp.dir.writeFile(.{ .sub_path = "a.sql", .data = "SELECT 1 AS a;" });
    try tmp.dir.writeFile(.{ .sub_path = "_lib/m.sql", .data = "-- module" });
    const path = try tmp.dir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(path);
    const f0 = try fingerprint(std.testing.allocator, path);
    try std.testing.expectEqual(f0, try fingerprint(std.testing.allocator, path));
    try tmp.dir.writeFile(.{ .sub_path = "notes.txt", .data = "not sql" });
    try std.testing.expectEqual(f0, try fingerprint(std.testing.allocator, path));
    try tmp.dir.writeFile(.{ .sub_path = "_lib/m.sql", .data = "-- module, longer now" });
    const f1 = try fingerprint(std.testing.allocator, path);
    try std.testing.expect(f1 != f0);
    try tmp.dir.writeFile(.{ .sub_path = "b.sql", .data = "SELECT 2 AS b;" });
    const f2 = try fingerprint(std.testing.allocator, path);
    try std.testing.expect(f2 != f1);
    try tmp.dir.deleteFile("b.sql");
    try std.testing.expect(try fingerprint(std.testing.allocator, path) != f2);
}

test "catalog.validTemplate: `[param]` segments, each named once, on endpoint names only" {
    try std.testing.expect(validTemplate("orders/[id]"));
    try std.testing.expect(validTemplate("orders/[id]/items/[n]"));
    try std.testing.expect(validTemplate("orders/list"));
    try std.testing.expect(!validTemplate("orders/[id]/[id]"));
    try std.testing.expect(!validTemplate("orders/a[id]"));
    try std.testing.expect(!validTemplate("orders/[]"));
    try std.testing.expect(!validTemplate("orders/[i-d]"));
    try std.testing.expect(!validName("orders/[id]"));
}

test "catalog.match: the exact name, else the template literal first from the left" {
    var eps = [_]Endpoint{
        .{ .name = "orders/[id]", .path = "", .dir = "", .script_json = "", .params = &.{}, .template = true },
        .{ .name = "orders/[id]/items", .path = "", .dir = "", .script_json = "", .params = &.{}, .template = true },
        .{ .name = "orders/latest", .path = "", .dir = "", .script_json = "", .params = &.{} },
        .{ .name = "orders/latest/[n]", .path = "", .dir = "", .script_json = "", .params = &.{}, .template = true },
    };
    std.mem.sort(Endpoint, &eps, {}, lessEndpoint);
    const cat = Catalog{ .arena = undefined, .root = "", .endpoints = &eps, .problems = &.{} };
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const one = (try cat.match(a, "orders/42")).?;
    try std.testing.expectEqualStrings("orders/[id]", eps[one.index].name);
    try std.testing.expectEqualStrings("id", one.params[0].name);
    try std.testing.expectEqualStrings("42", one.params[0].value);
    try std.testing.expectEqualStrings("orders/latest", eps[(try cat.match(a, "orders/latest")).?.index].name);
    try std.testing.expectEqual(@as(usize, 0), (try cat.match(a, "orders/latest")).?.params.len);
    try std.testing.expectEqualStrings("orders/latest/[n]", eps[(try cat.match(a, "orders/latest/items")).?.index].name);
    try std.testing.expectEqualStrings("orders/[id]/items", eps[(try cat.match(a, "orders/7/items")).?.index].name);
    try std.testing.expect(try cat.match(a, "orders") == null);
    try std.testing.expect(try cat.match(a, "orders/7/lines") == null);
    try std.testing.expect(sameShape("a/[x]/b", "a/[y]/b"));
    try std.testing.expect(!sameShape("a/[x]/b", "a/[y]/c"));
    try std.testing.expect(!sameShape("a/[x]", "a/[x]/b"));
}

test "catalog.leadingComment: the comment a file opens with, past its header" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expectEqualStrings("Revenue by ship mode. Decimals as text.", (try leadingComment(a, "-- @http GET\n-- Revenue by ship mode.\n--\n-- Decimals as text.\nPARAM x INT;\n-- not this")).?);
    try std.testing.expect(try leadingComment(a, "SELECT 1;\n-- later") == null);
    try std.testing.expect(try leadingComment(a, "-- @http POST\nSELECT 1;") == null);
}
