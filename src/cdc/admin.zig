//! The admin API of `vent cdc`, on `--admin-listen` (127.0.0.1:9101), plain HTTP
//! on loopback only: whoever reaches it may stop a feed, so it is reached from
//! the same host, or in Kubernetes with `kubectl exec` or `kubectl port-forward`,
//! whose own auth guards it. `vent cdc status|run|pause|resume|reload` (cli/cdc.zig)
//! are its client.
//!
//!   GET  /v1/feeds               every feed in use and how it stands (JSON)
//!   POST /v1/feeds/<name>/run    run it at once
//!   POST /v1/feeds/<name>/pause  stop scheduling it until resume or a restart
//!   POST /v1/feeds/<name>/resume undo a pause by command, lift a timeout's halt
//!   POST /v1/reload              read the folder or the repository now, as SIGHUP
//!
//! An answer is JSON, `{"ok":true}` or `{"error":"..."}` with what to do instead.

const std = @import("std");
const json = @import("../base/json.zig");
const server = @import("../http/server.zig");
const request = @import("../http/request.zig");
const scheduler = @import("scheduler.zig");

pub const Admin = struct {
    gpa: std.mem.Allocator,
    sched: *scheduler.Scheduler,
    /// Set to have the main loop reload, as SIGHUP does.
    reload: *std.atomic.Value(bool),

    const json_type = "application/json";

    pub fn serve(self: *Admin, ex: *server.Exchange) void {
        const h = ex.head.?;
        if (std.mem.eql(u8, h.path, "/v1/feeds")) {
            if (h.method != .GET) return refuseMethod(ex, "GET");
            var aw = std.Io.Writer.Allocating.init(self.gpa);
            defer aw.deinit();
            self.sched.writeStatus(&aw.writer) catch return fail(ex, 500, "the status could not be written");
            return ex.respond(200, json_type, &.{}, aw.written());
        }
        if (std.mem.eql(u8, h.path, "/v1/reload")) {
            if (h.method != .POST) return refuseMethod(ex, "POST");
            self.reload.store(true, .release);
            return ex.respond(202, json_type, &.{}, "{\"ok\":true}");
        }
        const prefix = "/v1/feeds/";
        if (std.mem.startsWith(u8, h.path, prefix)) {
            const rest = h.path[prefix.len..];
            const slash = std.mem.lastIndexOfScalar(u8, rest, '/') orelse return fail(ex, 404, "no such path; POST /v1/feeds/<name>/run, pause or resume");
            const name = rest[0..slash];
            const verb = rest[slash + 1 ..];
            if (h.method != .POST) return refuseMethod(ex, "POST");
            const done = if (std.mem.eql(u8, verb, "run")) self.sched.run(name) else if (std.mem.eql(u8, verb, "pause")) self.sched.pause(name) else if (std.mem.eql(u8, verb, "resume")) self.sched.@"resume"(name) else return fail(ex, 404, "a feed takes run, pause or resume");
            done catch |e| return switch (e) {
                error.NoSuchFeed => fail(ex, 404, "no such feed; `vent cdc status` lists them"),
                error.Running => fail(ex, 409, "the feed is running now"),
                error.Halted => fail(ex, 409, "the feed halted after a run past its timeout; `vent cdc resume` lifts it"),
                error.Paused => fail(ex, 409, "the feed is paused; `vent cdc resume` undoes a pause by command, and a `paused=true` header holds until the file changes"),
            };
            return ex.respond(202, json_type, &.{}, "{\"ok\":true}");
        }
        fail(ex, 404, "no such path; GET /v1/feeds, POST /v1/feeds/<name>/run|pause|resume, POST /v1/reload");
    }

    pub fn refuse(_: *Admin, ex: *server.Exchange, p: request.Problem) void {
        fail(ex, p.status, p.msg);
    }
};

fn refuseMethod(ex: *server.Exchange, allow: []const u8) void {
    ex.respond(405, Admin.json_type, &.{.{ .name = "Allow", .value = allow }}, if (std.mem.eql(u8, allow, "GET")) "{\"error\":\"this path takes GET\"}" else "{\"error\":\"this path takes POST\"}");
}

fn fail(ex: *server.Exchange, status: u16, msg: []const u8) void {
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    w.writeAll("{\"error\":") catch {};
    json.string(&w, msg) catch {};
    w.writeByte('}') catch {};
    ex.respond(status, Admin.json_type, &.{}, w.buffered());
}
