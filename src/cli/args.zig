//! The flags of `vent http`, `vent cdc` and `vent check`. Each takes `--flag value` or
//! `--flag=value`, but a switch (`--tls-pq-only`) takes no value; a bad value is
//! refused with what the flag takes, and the command exits 2. A flag given twice
//! takes the last value, but `--trusted-proxy`, a list, takes every one.

const std = @import("std");
const units = @import("../base/units.zig");
const ip = @import("../base/ip.zig");
const pool = @import("../serve/pool.zig");
const agent = @import("../serve/agent.zig");
const log = @import("../serve/log.zig");

pub const Http = struct {
    dir: ?[]const u8 = null,
    listen: []const u8 = "127.0.0.1:8080",
    basalt: ?[]const u8 = null,
    kernels: ?usize = null,
    per_query: ?usize = null,
    isolation: pool.Isolation = .query,
    kernel_threads: ?u32 = null,
    kernel_idle_ms: u64 = 5 * std.time.ms_per_min,
    watch_ms: ?u64 = null,
    timeout_ms: u64 = 30 * std.time.ms_per_s,
    queue_timeout_ms: u64 = 5 * std.time.ms_per_s,
    max_rows: u64 = 100_000,
    max_response: usize = 64 << 20,
    max_body: usize = 1 << 20,
    body_dir: ?[]const u8 = null,
    connections: usize = 64,
    max_connections: ?usize = null,
    per_ip: usize = 32,
    per_ip_rate: usize = 20,
    per_ip_workers: ?usize = null,
    max_pending: usize = 64 << 20,
    cache_ttl_ms: u64 = 0,
    cache_size: usize = 256 << 20,
    cache_shared: ?[]const u8 = null,
    cache_password_file: ?[]const u8 = null,
    cache_prefix: []const u8 = "vent",
    scan_cache: ?usize = null,
    tls_cert: ?[]const u8 = null,
    tls_key: ?[]const u8 = null,
    tls_pq_only: bool = false,
    tls_client_ca: ?[]const u8 = null,
    keys: ?[]const u8 = null,
    public: bool = false,
    sql_prelude: ?[]const u8 = null,
    sql_rules: ?[]const u8 = null,
    store: ?[]const u8 = null,
    store_keep_free: usize = 10 << 30,
    mcp_tools: agent.Tools = .few,
    mcp_name: []const u8 = "vent",
    admin_listen: ?[]const u8 = null,
    admin_token_file: ?[]const u8 = null,
    usage_dir: ?[]const u8 = null,
    instance: ?[]const u8 = null,
    credit_weights: ?[]const u8 = null,
    log_level: log.Level = .info,
    log_file: ?[]const u8 = null,
    log_max_size: ?usize = null,
    log_keep: ?usize = null,
    metrics_listen: ?[]const u8 = null,
    otlp_endpoint: ?[]const u8 = null,
    otlp_sample: ?f64 = null,
    trusted_proxy: Trusted = .{},
};

pub const Cdc = struct {
    dir: ?[]const u8 = null,
    listen: []const u8 = "127.0.0.1:9100",
    admin_listen: []const u8 = "127.0.0.1:9101",
    basalt: ?[]const u8 = null,
    kernel_threads: ?u32 = null,
    poll_slots: usize = 4,
    heavy_slots: usize = 1,
    secrets_dir: ?[]const u8 = null,
    watch_ms: ?u64 = null,
    log_level: log.Level = .info,
    log_file: ?[]const u8 = null,
    log_max_size: ?usize = null,
    log_keep: ?usize = null,
    otlp_endpoint: ?[]const u8 = null,
    otlp_sample: ?f64 = null,
    repo: ?[]const u8 = null,
    ref: ?[]const u8 = null,
    github_token_file: ?[]const u8 = null,
    github_api: ?[]const u8 = null,
    sync_ms: ?u64 = null,
    work_dir: ?[]const u8 = null,
};

/// The proxies whose X-Forwarded-For names the client (`--trusted-proxy`).
pub const Trusted = struct {
    ranges: [max_trusted]ip.Cidr = undefined,
    n: usize = 0,

    pub const max_trusted = 64;

    pub fn slice(self: *const Trusted) []const ip.Cidr {
        return self.ranges[0..self.n];
    }
};

/// The log file's rotation when the flags leave it out.
pub const default_log_max_size = 100 << 20;
pub const default_log_keep = 5;

const Kind = enum { text, count, duration, size, isolation, level, switch_, ratio, cidrs, tools };

const Spec = struct { flag: []const u8, field: []const u8, kind: Kind, what: []const u8 };

/// Every flag, the field it sets, and what it takes.
/// The flags `vent http` and `vent cdc` share.
const common = [_]Spec{
    .{ .flag = "--basalt", .field = "basalt", .kind = .text, .what = "the path of the basalt binary" },
    .{ .flag = "--watch", .field = "watch_ms", .kind = .duration, .what = "how often to look for changed .sql files in the folder and reload it, such as 10s (SIGHUP reloads it too)" },
    .{ .flag = "--log-level", .field = "log_level", .kind = .level, .what = "debug, info, warn or error" },
    .{ .flag = "--log-file", .field = "log_file", .kind = .text, .what = "a file to log to instead of stderr, reopened on SIGHUP" },
    .{ .flag = "--log-max-size", .field = "log_max_size", .kind = .size, .what = "the size at which the log file is rotated, such as 100MiB (0 leaves it to SIGHUP)" },
    .{ .flag = "--log-keep", .field = "log_keep", .kind = .count, .what = "how many rotated log files are kept, a number from 1" },
    .{ .flag = "--otlp-endpoint", .field = "otlp_endpoint", .kind = .text, .what = "the http:// base URL of an OpenTelemetry collector to send traces to, such as http://127.0.0.1:4318" },
    .{ .flag = "--otlp-sample", .field = "otlp_sample", .kind = .ratio, .what = "the share of requests or feed runs traced, from 0 to 1, such as 0.1 (a caller's traceparent decides for its own request)" },
};

/// `vent http`'s own flags, then the common ones.
pub const specs = [_]Spec{
    .{ .flag = "--listen", .field = "listen", .kind = .text, .what = "an address and port, such as 127.0.0.1:8080 or [::1]:8080" },
    .{ .flag = "--kernels", .field = "kernels", .kind = .count, .what = "the most kernels alive at once, a number from 1" },
    .{ .flag = "--per-query", .field = "per_query", .kind = .count, .what = "the most kernels one endpoint holds, a number from 1" },
    .{ .flag = "--isolation", .field = "isolation", .kind = .isolation, .what = "query (warm kernels per SQL file) or request (a fresh kernel per request)" },
    .{ .flag = "--kernel-threads", .field = "kernel_threads", .kind = .count, .what = "the threads each kernel runs a query on, a number from 1" },
    .{ .flag = "--kernel-idle", .field = "kernel_idle_ms", .kind = .duration, .what = "how long an idle kernel is kept, such as 5m" },
    .{ .flag = "--timeout", .field = "timeout_ms", .kind = .duration, .what = "how long a query may run, such as 30s" },
    .{ .flag = "--queue-timeout", .field = "queue_timeout_ms", .kind = .duration, .what = "how long a request waits for a kernel, such as 5s" },
    .{ .flag = "--max-rows", .field = "max_rows", .kind = .count, .what = "the most rows an answer holds, a number from 1" },
    .{ .flag = "--max-response", .field = "max_response", .kind = .size, .what = "the largest answer, a size such as 64MiB" },
    .{ .flag = "--max-body", .field = "max_body", .kind = .size, .what = "the largest request body, a size such as 1MiB" },
    .{ .flag = "--body-dir", .field = "body_dir", .kind = .text, .what = "where vent makes its private folder for request bodies of rows ($TMPDIR, else /tmp)" },
    .{ .flag = "--connections", .field = "connections", .kind = .count, .what = "the requests served at once (worker threads), a number from 1" },
    .{ .flag = "--max-connections", .field = "max_connections", .kind = .count, .what = "the connections open at once, idle ones included, a number from 1" },
    .{ .flag = "--per-ip", .field = "per_ip", .kind = .count, .what = "the connections one address holds at once (an IPv6 /64 is one; loopback is exempt), a number from 1" },
    .{ .flag = "--per-ip-rate", .field = "per_ip_rate", .kind = .count, .what = "the new connections one address opens a second, twice that at once (loopback is exempt), a number from 1" },
    .{ .flag = "--per-ip-workers", .field = "per_ip_workers", .kind = .count, .what = "the workers one address takes at once (an eighth of --connections by default; loopback is exempt), a number from 1" },
    .{ .flag = "--max-pending", .field = "max_pending", .kind = .size, .what = "the memory for requests half in, waiting for the rest, such as 64MiB" },
    .{ .flag = "--cache-ttl", .field = "cache_ttl_ms", .kind = .duration, .what = "how long an answer is cached, such as 60s (0 turns the cache off)" },
    .{ .flag = "--cache-size", .field = "cache_size", .kind = .size, .what = "the response cache's memory, a size such as 256MiB" },
    .{ .flag = "--cache-shared", .field = "cache_shared", .kind = .text, .what = "a Valkey or Redis server where vents share cached answers, redis://[user@]host[:port][/db]; needs --cache-ttl" },
    .{ .flag = "--cache-password-file", .field = "cache_password_file", .kind = .text, .what = "a file holding the shared cache's password, read at start" },
    .{ .flag = "--cache-prefix", .field = "cache_prefix", .kind = .text, .what = "what the shared cache's keys start with, one for each group of vents that serve the same data (vent when not given)" },
    .{ .flag = "--scan-cache", .field = "scan_cache", .kind = .size, .what = "the memory each kernel keeps of the files it read, such as 2GiB (needs basalt 0.17.2 or newer)" },
    .{ .flag = "--tls-cert", .field = "tls_cert", .kind = .text, .what = "the PEM certificate chain to serve HTTPS with, leaf first" },
    .{ .flag = "--tls-key", .field = "tls_key", .kind = .text, .what = "the PEM private key of the leaf: ECDSA P-256 or P-384, or Ed25519" },
    .{ .flag = "--tls-pq-only", .field = "tls_pq_only", .kind = .switch_, .what = "nothing: it refuses clients without a hybrid post-quantum key exchange" },
    .{ .flag = "--tls-client-ca", .field = "tls_client_ca", .kind = .text, .what = "the PEM CAs a client certificate must reach (mutual TLS); needs --keys" },
    .{ .flag = "--keys", .field = "keys", .kind = .text, .what = "the keys file: who may call which endpoints (see `vent key`)" },
    .{ .flag = "--public", .field = "public", .kind = .switch_, .what = "nothing: it serves every endpoint to anyone, on purpose, without --keys" },
    .{ .flag = "--mcp-tools", .field = "mcp_tools", .kind = .tools, .what = "few (find, describe, run, sql and syntax, whatever the folder's size) or each (a tool per endpoint, for a small folder)" },
    .{ .flag = "--mcp-name", .field = "mcp_name", .kind = .text, .what = "the name the MCP server gives itself, which clients show (vent when not given)" },
    .{ .flag = "--sql-prelude", .field = "sql_prelude", .kind = .text, .what = "a basalt prelude whose tables callers may query with their own SQL at /v1/sql, in sandboxed kernels (basalt 0.19 or newer)" },
    .{ .flag = "--sql-rules", .field = "sql_rules", .kind = .text, .what = "who may see which of the prelude's tables, rows and columns, by the attributes of their keys" },
    .{ .flag = "--store", .field = "store", .kind = .text, .what = "the folder that keeps copies of the prelude's materialized views, which queries then read instead of their sources" },
    .{ .flag = "--store-keep-free", .field = "store_keep_free", .kind = .size, .what = "the disk space a copy must leave free, else its view stays on its source (10GiB)" },
    .{ .flag = "--admin-listen", .field = "admin_listen", .kind = .text, .what = "an address and port for the admin API (callers and their use, in plain HTTP), such as 127.0.0.1:9465; needs --keys, and --admin-token-file off loopback" },
    .{ .flag = "--admin-token-file", .field = "admin_token_file", .kind = .text, .what = "a file holding the bearer token the admin API takes, read at start" },
    .{ .flag = "--usage-dir", .field = "usage_dir", .kind = .text, .what = "a folder the vents serving one keys file share, where each keeps what its callers used, so a budget counts every vent's" },
    .{ .flag = "--instance", .field = "instance", .kind = .text, .what = "this vent's name in --usage-dir, letters, digits, `.`, `_` and `-` (its --listen address when not given)" },
    .{ .flag = "--credit-weights", .field = "credit_weights", .kind = .text, .what = "the credits a CPU second, a GiB read and a GiB answered cost, such as cpu_s=1,read_gib=1,out_gib=1 (the default)" },
    .{ .flag = "--metrics-listen", .field = "metrics_listen", .kind = .text, .what = "an address and port to serve Prometheus /metrics on, in plain HTTP, such as 127.0.0.1:9464" },
    .{ .flag = "--trusted-proxy", .field = "trusted_proxy", .kind = .cidrs, .what = "the addresses or CIDR ranges of proxies whose X-Forwarded-For names the client, such as 127.0.0.1 or 10.0.0.0/8, comma-separated or repeated (64 at most)" },
} ++ common;

/// `vent cdc`'s own flags, then the common ones.
pub const cdc_specs = [_]Spec{
    .{ .flag = "--listen", .field = "listen", .kind = .text, .what = "the address and port of /healthz, /readyz and /metrics, in plain HTTP, such as 0.0.0.0:9100" },
    .{ .flag = "--admin-listen", .field = "admin_listen", .kind = .text, .what = "the loopback address and port of the admin commands (`vent cdc status` ...), such as 127.0.0.1:9101 (the default), or off" },
    .{ .flag = "--kernel-threads", .field = "kernel_threads", .kind = .count, .what = "the threads each feed's kernel runs on, a number from 1 (1 when not given)" },
    .{ .flag = "--poll-slots", .field = "poll_slots", .kind = .count, .what = "the feeds run at once past their first load, a number from 1" },
    .{ .flag = "--heavy-slots", .field = "heavy_slots", .kind = .count, .what = "the feeds run at once on their first load, a number from 1" },
    .{ .flag = "--secrets-dir", .field = "secrets_dir", .kind = .text, .what = "a folder whose files the kernels get as environment variables, one a file, named by it" },
    .{ .flag = "--repo", .field = "repo", .kind = .text, .what = "a GitHub repository, owner/repo, to run the feeds of instead of a folder" },
    .{ .flag = "--ref", .field = "ref", .kind = .text, .what = "the branch of --repo to follow (main when not given)" },
    .{ .flag = "--github-token-file", .field = "github_token_file", .kind = .text, .what = "a file holding the token of a private --repo, read before each request (GITHUB_TOKEN when not given)" },
    .{ .flag = "--github-api", .field = "github_api", .kind = .text, .what = "the GitHub API's base URL, such as https://ghe.example.com/api/v3 (https://api.github.com when not given)" },
    .{ .flag = "--sync", .field = "sync_ms", .kind = .duration, .what = "how often --repo is read for a new commit, such as 60s (the default)" },
    .{ .flag = "--work-dir", .field = "work_dir", .kind = .text, .what = "where --repo's commits are unpacked (/tmp/vent-cdc when not given)" },
} ++ common;

/// Parses `args` (the command's own, after its name) into `out`; null after a
/// refusal was written to `err`.
pub fn parseHttp(args: []const []const u8, out: *Http, err: *std.Io.Writer) !?void {
    return parse(Http, &specs, "one folder of SQL files is served", args, out, err);
}

pub fn parseCdc(args: []const []const u8, out: *Cdc, err: *std.Io.Writer) !?void {
    return parse(Cdc, &cdc_specs, "one folder of feeds is run", args, out, err);
}

fn parse(comptime T: type, comptime table: []const Spec, comptime one: []const u8, args: []const []const u8, out: *T, err: *std.Io.Writer) !?void {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (!std.mem.startsWith(u8, a, "--")) {
            if (out.dir != null) {
                try err.print("error: " ++ one ++ ", and `{s}` is a second; see `vent help`\n", .{a});
                return null;
            }
            out.dir = a;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, a, '=');
        const flag = a[0 .. eq orelse a.len];
        const spec = for (table) |s| {
            if (std.mem.eql(u8, s.flag, flag)) break s;
        } else {
            try err.print("error: unknown option `{s}`; see `vent help`\n", .{flag});
            return null;
        };
        if (spec.kind == .switch_) {
            if (eq != null) {
                try err.print("error: {s} takes no value\n", .{flag});
                return null;
            }
            _ = set(T, out, spec, "");
            continue;
        }
        const value = if (eq) |e| a[e + 1 ..] else blk: {
            i += 1;
            if (i == args.len) {
                try err.print("error: {s} takes {s}\n", .{ flag, spec.what });
                return null;
            }
            break :blk args[i];
        };
        if (!set(T, out, spec, value)) {
            try err.print("error: {s} takes {s}, not `{s}`\n", .{ flag, spec.what, value });
            return null;
        }
    }
}

fn set(comptime S: type, out: *S, spec: Spec, value: []const u8) bool {
    inline for (std.meta.fields(S)) |f| {
        if (std.mem.eql(u8, f.name, spec.field)) {
            const T = f.type;
            const v: ?T = switch (spec.kind) {
                .text => if (T == []const u8 or T == ?[]const u8) value else null,
                .count => if (@typeInfo(T) == .int or (@typeInfo(T) == .optional and @typeInfo(@typeInfo(T).optional.child) == .int)) countOf(T, value) else null,
                .duration => if (T == u64 or T == ?u64) if (units.duration(value)) |d| @as(?T, d) else null else null,
                .size => if (T == usize or T == ?usize) if (units.size(value)) |n| @as(?T, @as(usize, @intCast(n))) else null else null,
                .isolation => if (T == pool.Isolation) std.meta.stringToEnum(pool.Isolation, value) else null,
                .level => if (T == log.Level) std.meta.stringToEnum(log.Level, value) else null,
                .tools => if (T == agent.Tools) std.meta.stringToEnum(agent.Tools, value) else null,
                .switch_ => if (T == bool) true else null,
                .ratio => if (T == ?f64) ratioOf(value) else null,
                .cidrs => if (T == Trusted) withCidrs(@field(out, f.name), value) else null,
            };
            if (v) |x| {
                @field(out, f.name) = x;
                return true;
            }
            return false;
        }
    }
    return false;
}

/// `into` with the comma-separated ranges of `value` added; null when one is not
/// a range or there would be more than `max_trusted`.
fn withCidrs(into: Trusted, value: []const u8) ?Trusted {
    var t = into;
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |part| {
        const c = ip.parseCidr(std.mem.trim(u8, part, " ")) orelse return null;
        if (t.n == Trusted.max_trusted) return null;
        t.ranges[t.n] = c;
        t.n += 1;
    }
    return t;
}

fn ratioOf(value: []const u8) ??f64 {
    const v = std.fmt.parseFloat(f64, value) catch return null;
    if (!(v >= 0 and v <= 1)) return null;
    return v;
}

fn countOf(comptime T: type, value: []const u8) ?T {
    const I = switch (@typeInfo(T)) {
        .optional => |o| o.child,
        else => T,
    };
    const n = std.fmt.parseInt(I, value, 10) catch return null;
    if (n == 0) return null;
    return n;
}

fn parseOk(args: []const []const u8) !Http {
    var s = Http{};
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    (try parseHttp(args, &s, &w)) orelse {
        std.debug.print("{s}", .{w.buffered()});
        return error.TestUnexpectedRefusal;
    };
    return s;
}

fn parseRefusal(args: []const []const u8) ![]const u8 {
    var s = Http{};
    const S = struct {
        var buf: [1024]u8 = undefined;
    };
    var w = std.Io.Writer.fixed(&S.buf);
    if ((try parseHttp(args, &s, &w)) != null) return error.TestExpectedRefusal;
    return w.buffered();
}

test "args.parseHttp: both spellings, every kind" {
    const s = try parseOk(&.{ "queries", "--listen", "[::1]:9000", "--kernels=8", "--isolation", "request", "--timeout=2m", "--max-body", "4KiB", "--cache-ttl", "60s", "--kernel-threads", "2", "--log-level=warn" });
    try std.testing.expectEqualStrings("queries", s.dir.?);
    try std.testing.expectEqualStrings("[::1]:9000", s.listen);
    try std.testing.expectEqual(@as(?usize, 8), s.kernels);
    try std.testing.expectEqual(pool.Isolation.request, s.isolation);
    try std.testing.expectEqual(@as(u64, 120_000), s.timeout_ms);
    try std.testing.expectEqual(@as(usize, 4096), s.max_body);
    try std.testing.expectEqual(@as(u64, 60_000), s.cache_ttl_ms);
    try std.testing.expectEqual(@as(?u32, 2), s.kernel_threads);
    try std.testing.expectEqual(log.Level.warn, s.log_level);
    try std.testing.expectEqual(@as(?usize, null), s.scan_cache);
    const c = try parseOk(&.{ "q", "--scan-cache", "2GiB", "--tls-pq-only", "--tls-cert", "c.pem" });
    try std.testing.expectEqual(@as(?usize, 2 << 30), c.scan_cache);
    try std.testing.expect(c.tls_pq_only);
    try std.testing.expectEqualStrings("c.pem", c.tls_cert.?);
    try std.testing.expectEqualStrings("error: --tls-pq-only takes no value\n", try parseRefusal(&.{"--tls-pq-only=yes"}));
    const l = try parseOk(&.{ "q", "--log-file", "/var/log/vent.log", "--log-max-size=0", "--log-keep", "3" });
    try std.testing.expectEqualStrings("/var/log/vent.log", l.log_file.?);
    try std.testing.expectEqual(@as(?usize, 0), l.log_max_size);
    try std.testing.expectEqual(@as(?usize, 3), l.log_keep);
    const o = try parseOk(&.{ "q", "--otlp-endpoint", "http://127.0.0.1:4318", "--otlp-sample=0.25" });
    try std.testing.expectEqual(@as(?f64, 0.25), o.otlp_sample);
    try std.testing.expectEqualStrings("error: --otlp-sample takes the share of requests or feed runs traced, from 0 to 1, such as 0.1 (a caller's traceparent decides for its own request), not `1.5`\n", try parseRefusal(&.{ "--otlp-sample", "1.5" }));
    _ = try parseRefusal(&.{ "--otlp-sample", "nan" });
}

test "args.parseHttp: refusals name the flag and what it takes" {
    try std.testing.expectEqualStrings("error: unknown option `--nope`; see `vent help`\n", try parseRefusal(&.{"--nope"}));
    try std.testing.expectEqualStrings("error: --kernels takes the most kernels alive at once, a number from 1, not `0`\n", try parseRefusal(&.{ "--kernels", "0" }));
    try std.testing.expectEqualStrings("error: --timeout takes how long a query may run, such as 30s, not `30`\n", try parseRefusal(&.{"--timeout=30"}));
    try std.testing.expectEqualStrings("error: --listen takes an address and port, such as 127.0.0.1:8080 or [::1]:8080\n", try parseRefusal(&.{"--listen"}));
    try std.testing.expectEqualStrings("error: one folder of SQL files is served, and `b` is a second; see `vent help`\n", try parseRefusal(&.{ "a", "b" }));
}
test "args.parseHttp: --trusted-proxy adds every range, listed or repeated, and refuses what is none" {
    const s = try parseOk(&.{ "q", "--trusted-proxy", "127.0.0.1, ::1", "--trusted-proxy=10.0.0.0/8" });
    try std.testing.expectEqual(@as(usize, 3), s.trusted_proxy.n);
    try std.testing.expect(ip.inAny(s.trusted_proxy.slice(), ip.parse("10.9.9.9").?));
    try std.testing.expect(ip.inAny(s.trusted_proxy.slice(), ip.parse("::1").?));
    try std.testing.expect(!ip.inAny(s.trusted_proxy.slice(), ip.parse("11.0.0.1").?));
    try std.testing.expectEqual(@as(usize, 0), (try parseOk(&.{"q"})).trusted_proxy.n);
    const r = try parseRefusal(&.{ "q", "--trusted-proxy", "10.0.0.1/8" });
    try std.testing.expect(std.mem.startsWith(u8, r, "error: --trusted-proxy takes the addresses or CIDR ranges"));
    try std.testing.expect(std.mem.endsWith(u8, r, "not `10.0.0.1/8`\n"));
    var many: [65 * 10]u8 = undefined;
    var w = std.Io.Writer.fixed(&many);
    for (0..65) |k| try w.print("{s}10.0.0.{d}", .{ if (k == 0) "" else ",", k });
    _ = try parseRefusal(&.{ "q", "--trusted-proxy", w.buffered() });
}

test "args.parseCdc: its own flags and the common ones" {
    var c = Cdc{};
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    (try parseCdc(&.{ "feeds", "--listen", "0.0.0.0:9100", "--poll-slots=8", "--heavy-slots", "2", "--secrets-dir", "/run/secrets", "--watch", "30s", "--log-level", "warn" }, &c, &w)) orelse return error.TestUnexpectedRefusal;
    try std.testing.expectEqualStrings("feeds", c.dir.?);
    try std.testing.expectEqualStrings("0.0.0.0:9100", c.listen);
    try std.testing.expectEqual(@as(usize, 8), c.poll_slots);
    try std.testing.expectEqual(@as(usize, 2), c.heavy_slots);
    try std.testing.expectEqualStrings("/run/secrets", c.secrets_dir.?);
    try std.testing.expectEqual(@as(?u64, 30_000), c.watch_ms);
    try std.testing.expectEqual(log.Level.warn, c.log_level);
    var c2 = Cdc{};
    var w2 = std.Io.Writer.fixed(&buf);
    try std.testing.expect((try parseCdc(&.{ "--keys", "k.txt" }, &c2, &w2)) == null);
    try std.testing.expectEqualStrings("error: unknown option `--keys`; see `vent help`\n", w2.buffered());
    var c3 = Cdc{};
    var w3 = std.Io.Writer.fixed(&buf);
    try std.testing.expect((try parseCdc(&.{ "a", "b" }, &c3, &w3)) == null);
    try std.testing.expectEqualStrings("error: one folder of feeds is run, and `b` is a second; see `vent help`\n", w3.buffered());
}
