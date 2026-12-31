//! What vent counts, in Prometheus's text format (0.0.4), served by `Http` on
//! `--metrics-listen`, apart from the API. Every label comes from a set vent
//! fixes, not a client: the folder's endpoints (a request that names none counts
//! under `endpoint=""`; a reload adds the endpoints it brings and keeps the
//! counters of every other, so no counter restarts), the status codes vent
//! answers (any other as `code="other"`), and the TLS groups, suites and alerts. A path or a param value is
//! never a label, so no client can grow the series. A caller is a label of the
//! `vent_caller_*` series alone, named as the keys file names it, so the series
//! grow with the callers the operator adds and say what each one used, never
//! what it asked: they are what budgets are watched by. Counters are atomics bumped where the thing happens; gauges
//! (kernels, queues, connections, memory) are read when scraped. A series that
//! has counted nothing yet is left out.

const std = @import("std");
const protocol = @import("../kernel/protocol.zig");
const build_options = @import("build_options");
const server = @import("../http/server.zig");
const request = @import("../http/request.zig");
const kex = @import("../tls/kex.zig");
const schedule = @import("../tls/schedule.zig");
const tls = @import("../tls/server.zig");
const pool = @import("pool.zig");
const ledger = @import("ledger.zig");
const copies = @import("copies.zig");
const shared = @import("shared.zig");
const exporter = @import("../otel/exporter.zig");

pub const Counter = struct {
    v: std.atomic.Value(u64) = .init(0),

    pub fn add(self: *Counter, n: u64) void {
        _ = self.v.fetchAdd(n, .monotonic);
    }

    pub fn get(self: *const Counter) u64 {
        return self.v.load(.monotonic);
    }
};

/// Bucket bounds of the latency histograms, in microseconds and as `le` labels.
const bounds_us = [_]u64{ 1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000, 5_000_000, 10_000_000, 30_000_000, 60_000_000 };
const bounds_le = [_][]const u8{ "0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "30", "60" };

pub const Histogram = struct {
    buckets: [bounds_us.len + 1]Counter = [_]Counter{.{}} ** (bounds_us.len + 1),
    sum_us: Counter = .{},

    pub fn observe(self: *Histogram, us: u64) void {
        const i = for (bounds_us, 0..) |b, j| {
            if (us <= b) break j;
        } else bounds_us.len;
        self.buckets[i].add(1);
        self.sum_us.add(us);
    }

    fn count(self: *const Histogram) u64 {
        var n: u64 = 0;
        for (&self.buckets) |*b| n += b.get();
        return n;
    }
};

/// The status codes vent answers; any other is counted as `other`.
const codes = [_]u16{ 200, 400, 401, 403, 404, 405, 408, 413, 414, 415, 417, 422, 429, 431, 499, 500, 501, 502, 503, 504, 505 };

fn codeIndex(status: u16) usize {
    return std.mem.indexOfScalar(u16, &codes, status) orelse codes.len;
}

pub const PerEndpoint = struct {
    requests: [codes.len + 1]Counter = [_]Counter{.{}} ** (codes.len + 1),
    duration: Histogram = .{},
    queue: Histogram = .{},
    rows: Counter = .{},
    cache_hits: Counter = .{},
    cache_misses: Counter = .{},
    scan_hits: Counter = .{},
    scan_misses: Counter = .{},
    cpu_ms: Counter = .{},
    read_bytes: Counter = .{},
    out_bytes: Counter = .{},

    /// Counts what one run cost.
    pub fn cost(self: *PerEndpoint, c: protocol.Cost) void {
        self.cpu_ms.add(c.cpu_ms);
        self.read_bytes.add(c.bytes_read orelse 0);
        self.out_bytes.add(c.bytes_out);
    }
};

pub const Reload = enum { keys, tls, folder };

/// An endpoint's counters under its name, and the pool serving it now: null once
/// a reload took the endpoint away.
const Named = struct {
    name: []const u8,
    c: PerEndpoint = .{},
    pool: ?*pool.Pool = null,
};

const alerts = std.meta.fields(tls.Alert);

pub const Metrics = struct {
    gpa: std.mem.Allocator,
    /// Every endpoint served since start, in the order first seen; under `eps_mu`,
    /// which a scrape holds while it writes and a reload while it rebinds pools.
    eps: std.ArrayList(*Named) = .empty,
    eps_mu: std.Thread.Mutex = .{},
    /// Requests that name no endpoint.
    none: PerEndpoint = .{},
    tls_ok: std.EnumArray(kex.Group, std.EnumArray(schedule.Suite, Counter)) = .initFill(.initFill(.{})),
    /// By the alert vent sent, the last for a handshake that ended without one.
    tls_failed: [alerts.len + 1]Counter = [_]Counter{.{}} ** (alerts.len + 1),
    reloads: std.EnumArray(Reload, [2]Counter) = .initFill(.{ .{}, .{} }),
    exporter: ?*const exporter.Exporter = null,
    started_s: i64,
    pools: ?*pool.Pools = null,
    max_kernels: usize = 0,
    conns: ?*const server.Stats = null,
    slots: usize = 0,
    /// The callers' use and budgets; null writes no `vent_caller_*` series.
    ledger: ?*ledger.Ledger = null,

    /// Reads a materialized view's copy served, and those its source did, with a store.
    store_copy: Counter = .{},
    store_source: Counter = .{},
    copies: ?*copies.Keeper = null,
    /// The cache shared with other vents; null when there is none.
    shared: ?*shared.Shared = null,

    pub fn init(gpa: std.mem.Allocator) Metrics {
        return .{ .gpa = gpa, .started_s = std.time.timestamp() };
    }

    pub fn deinit(self: *Metrics) void {
        for (self.eps.items) |e| {
            self.gpa.free(e.name);
            self.gpa.destroy(e);
        }
        self.eps.deinit(self.gpa);
    }

    /// The counters of the endpoint `name`, made on its first appearance.
    pub fn counters(self: *Metrics, name: []const u8) !*PerEndpoint {
        self.eps_mu.lock();
        defer self.eps_mu.unlock();
        return &(try self.named(name)).c;
    }

    fn named(self: *Metrics, name: []const u8) !*Named {
        for (self.eps.items) |e| if (std.mem.eql(u8, e.name, name)) return e;
        const e = try self.gpa.create(Named);
        errdefer self.gpa.destroy(e);
        e.* = .{ .name = try self.gpa.dupe(u8, name) };
        errdefer self.gpa.free(e.name);
        try self.eps.append(self.gpa, e);
        return e;
    }

    /// The pools serving `names` from now on, for the kernel gauges; every other
    /// endpoint shows none. A pool replaced here may be freed once this returns.
    pub fn show(self: *Metrics, names: []const []const u8, pools: []const *pool.Pool) !void {
        self.eps_mu.lock();
        defer self.eps_mu.unlock();
        for (self.eps.items) |e| e.pool = null;
        for (names, pools) |n, p| (try self.named(n)).pool = p;
    }

    /// One answered request, and how long it took when it was served; `e` null for
    /// a request that names no endpoint.
    pub fn request(self: *Metrics, e_: ?*PerEndpoint, status: u16, us: ?u64) void {
        const e = e_ orelse &self.none;
        e.requests[codeIndex(status)].add(1);
        if (us) |t| e.duration.observe(t);
    }

    pub fn tlsDone(self: *Metrics, t: *const tls.Conn) void {
        const g = t.group orelse return;
        const s = t.suite orelse return;
        self.tls_ok.getPtr(g).getPtr(s).add(1);
    }

    pub fn tlsFailed(self: *Metrics, t: *const tls.Conn) void {
        const a = t.sent_alert orelse return self.tls_failed[alerts.len].add(1);
        inline for (alerts, 0..) |f, j| if (@intFromEnum(a) == f.value) return self.tls_failed[j].add(1);
        self.tls_failed[alerts.len].add(1);
    }

    pub fn reload(self: *Metrics, what: Reload, ok: bool) void {
        self.reloads.getPtr(what)[@intFromBool(ok)].add(1);
    }

    /// The exposition, as /metrics answers it.
    pub fn write(self: *Metrics, w: *std.Io.Writer) !void {
        self.eps_mu.lock();
        defer self.eps_mu.unlock();
        try writeProcess(w, self.started_s);

        if (self.copies) |k| try writeCopies(w, k, &self.store_copy, &self.store_source);
        try head(w, "vent_requests_total", "counter", "Requests answered, by endpoint and status code");
        for (0..self.eps.items.len + 1) |i| for (&self.at(i).requests, 0..) |*c, j| {
            const n = c.get();
            if (n == 0) continue;
            try w.writeAll("vent_requests_total{endpoint=");
            try label(w, self.nameOf(i));
            if (j < codes.len) try w.print(",code=\"{d}\"}} {d}\n", .{ codes[j], n }) else try w.print(",code=\"other\"}} {d}\n", .{n});
        };
        try self.histograms(w, "vent_request_duration_seconds", "Time from a request's head to its answer, by endpoint", .duration);
        try self.histograms(w, "vent_queue_wait_seconds", "Time a request waited for a kernel, by endpoint", .queue);
        try self.sums(w, "vent_rows_total", "Rows answered, by endpoint", .rows);
        try self.sums(w, "vent_cache_hits_total", "Requests answered from the response cache, by endpoint", .cache_hits);
        try self.sums(w, "vent_cache_misses_total", "Requests the response cache did not hold, by endpoint", .cache_misses);
        if (self.shared) |s| {
            try head(w, "vent_shared_cache_up", "gauge", "Whether the shared cache answered the last time it was asked (--cache-shared)");
            try w.print("vent_shared_cache_up {d}\n", .{@intFromBool(s.up())});
            try head(w, "vent_shared_cache_reads_total", "counter", "Answers asked of the shared cache, by what came of it");
            try w.print("vent_shared_cache_reads_total{{outcome=\"hit\"}} {d}\nvent_shared_cache_reads_total{{outcome=\"miss\"}} {d}\n", .{ s.hits.load(.monotonic), s.misses.load(.monotonic) });
            try head(w, "vent_shared_cache_errors_total", "counter", "Calls to the shared cache that failed; it is then left alone for a few seconds");
            try w.print("vent_shared_cache_errors_total {d}\n", .{s.errors.load(.monotonic)});
            try head(w, "vent_shared_cache_writes_total", "counter", "Answers given to the shared cache, stored or dropped as it was down or behind");
            try w.print("vent_shared_cache_writes_total{{outcome=\"stored\"}} {d}\nvent_shared_cache_writes_total{{outcome=\"dropped\"}} {d}\n", .{ s.stored.load(.monotonic), s.dropped.load(.monotonic) });
        }
        try self.sums(w, "vent_scan_cache_hits_total", "File reads the kernels' scan cache served, by endpoint", .scan_hits);
        try self.sums(w, "vent_scan_cache_misses_total", "File reads the kernels' scan cache did not hold, by endpoint", .scan_misses);
        try self.seconds(w, "vent_kernel_cpu_seconds_total", "CPU time the kernels spent on runs, by endpoint", .cpu_ms);
        try self.sums(w, "vent_read_bytes_total", "Bytes runs read from files, stores and URLs, by endpoint", .read_bytes);
        try self.sums(w, "vent_result_bytes_total", "Bytes of the results runs gave, by endpoint", .out_bytes);

        if (self.pools) |pools| {
            try head(w, "vent_kernels", "gauge", "Kernels alive, by endpoint and whether a request holds them");
            for (self.eps.items) |e| {
                const s = pools.snapshot(e.pool orelse continue);
                try w.writeAll("vent_kernels{endpoint=");
                try label(w, e.name);
                try w.print(",state=\"busy\"}} {d}\n", .{s.live - s.idle});
                try w.writeAll("vent_kernels{endpoint=");
                try label(w, e.name);
                try w.print(",state=\"idle\"}} {d}\n", .{s.idle});
            }
            try self.snapshots(w, pools, "vent_queue_waiting", "gauge", "Requests waiting for a kernel, by endpoint", .waiting);
            try self.snapshots(w, pools, "vent_kernels_started_total", "counter", "Kernels started, by endpoint", .started);
            try self.snapshots(w, pools, "vent_kernels_lost_total", "counter", "Kernels found dead or killed after a run that broke them, by endpoint", .lost);
            try head(w, "vent_kernels_limit", "gauge", "The most kernels alive at once (--kernels)");
            try w.print("vent_kernels_limit {d}\n", .{self.max_kernels});
            try head(w, "vent_kernels_resident_memory_bytes", "gauge", "Resident memory of the kernel processes together, scan caches included");
            try w.print("vent_kernels_resident_memory_bytes {d}\n", .{childrenRss()});
        }
        if (self.conns) |c| {
            try head(w, "vent_connections_open", "gauge", "Client connections being served");
            try w.print("vent_connections_open {d}\n", .{c.open.load(.monotonic)});
            try head(w, "vent_connection_slots", "gauge", "Requests served at once (--connections, the worker threads)");
            try w.print("vent_connection_slots {d}\n", .{self.slots});
            try head(w, "vent_connections_accepted_total", "counter", "Client connections accepted");
            try w.print("vent_connections_accepted_total {d}\n", .{c.accepted.load(.monotonic)});
            try head(w, "vent_connections_idle", "gauge", "Connections waiting for their first or next request, held by no worker");
            try w.print("vent_connections_idle {d}\n", .{c.idle.load(.monotonic)});
            try head(w, "vent_pending_bytes", "gauge", "Bytes held for requests half in, waiting for the rest (--max-pending)");
            try w.print("vent_pending_bytes {d}\n", .{c.pending_bytes.load(.monotonic)});
            try head(w, "vent_connections_dropped_total", "counter", "Connections closed because their request half in found no room in --max-pending");
            try w.print("vent_connections_dropped_total{{reason=\"max_pending\"}} {d}\n", .{c.dropped_pending.load(.monotonic)});
            try head(w, "vent_connections_refused_total", "counter", "Connections closed at accept, by the limit they passed");
            try w.print("vent_connections_refused_total{{reason=\"max_connections\"}} {d}\nvent_connections_refused_total{{reason=\"per_ip\"}} {d}\nvent_connections_refused_total{{reason=\"per_ip_rate\"}} {d}\n", .{ c.refused_full.load(.monotonic), c.refused_per_ip.load(.monotonic), c.refused_rate.load(.monotonic) });
        }

        try head(w, "vent_tls_handshakes_total", "counter", "TLS handshakes finished, by key exchange group and cipher suite");
        for (std.enums.values(kex.Group)) |g| for (std.enums.values(schedule.Suite)) |s| {
            const n = self.tls_ok.getPtrConst(g).getPtrConst(s).get();
            if (n > 0) try w.print("vent_tls_handshakes_total{{group=\"{s}\",suite=\"{s}\"}} {d}\n", .{ g.name(), s.name(), n });
        };
        try head(w, "vent_tls_handshake_failures_total", "counter", "TLS handshakes that failed, by the alert vent sent (none when it sent none)");
        inline for (alerts, 0..) |f, j| {
            const n = self.tls_failed[j].get();
            if (n > 0) try w.print("vent_tls_handshake_failures_total{{alert=\"{s}\"}} {d}\n", .{ f.name, n });
        }
        if (self.tls_failed[alerts.len].get() > 0) try w.print("vent_tls_handshake_failures_total{{alert=\"none\"}} {d}\n", .{self.tls_failed[alerts.len].get()});

        if (self.ledger) |l| try writeCallers(w, l);

        try head(w, "vent_reloads_total", "counter", "Reloads of the keys file, the TLS certificate and the served folder, by result");
        for (std.enums.values(Reload)) |what| for ([_]bool{ true, false }) |ok| {
            const n = self.reloads.getPtrConst(what)[@intFromBool(ok)].get();
            if (n > 0) try w.print("vent_reloads_total{{what=\"{s}\",result=\"{s}\"}} {d}\n", .{ @tagName(what), if (ok) "ok" else "failed", n });
        };
        if (self.exporter) |e| {
            try head(w, "vent_otlp_spans_total", "counter", "Trace spans sent to the OTLP collector, or dropped when it could not take them");
            try w.print("vent_otlp_spans_total{{result=\"exported\"}} {d}\nvent_otlp_spans_total{{result=\"dropped\"}} {d}\n", .{ e.exported.load(.monotonic), e.dropped.load(.monotonic) });
        }
    }

    /// Endpoint `i`'s name, the last one being requests that name none.
    fn nameOf(self: *const Metrics, i: usize) []const u8 {
        return if (i < self.eps.items.len) self.eps.items[i].name else "";
    }

    fn at(self: *Metrics, i: usize) *PerEndpoint {
        return if (i < self.eps.items.len) &self.eps.items[i].c else &self.none;
    }

    fn sums(self: *Metrics, w: *std.Io.Writer, name: []const u8, text: []const u8, comptime field: std.meta.FieldEnum(PerEndpoint)) !void {
        try head(w, name, "counter", text);
        for (0..self.eps.items.len + 1) |i| {
            const n = @field(self.at(i), @tagName(field)).get();
            if (n == 0) continue;
            try w.print("{s}{{endpoint=", .{name});
            try label(w, self.nameOf(i));
            try w.print("}} {d}\n", .{n});
        }
    }

    /// `sums` of a millisecond counter, written in seconds.
    fn seconds(self: *Metrics, w: *std.Io.Writer, name: []const u8, text: []const u8, comptime field: std.meta.FieldEnum(PerEndpoint)) !void {
        try head(w, name, "counter", text);
        for (0..self.eps.items.len + 1) |i| {
            const n = @field(self.at(i), @tagName(field)).get();
            if (n == 0) continue;
            try w.print("{s}{{endpoint=", .{name});
            try label(w, self.nameOf(i));
            try w.print("}} {d}.{d:0>3}\n", .{ n / 1000, n % 1000 });
        }
    }

    /// Each bucket is read once, so a scrape racing `observe` still shows
    /// cumulative buckets whose last is the count.
    fn histograms(self: *Metrics, w: *std.Io.Writer, name: []const u8, text: []const u8, comptime field: std.meta.FieldEnum(PerEndpoint)) !void {
        try head(w, name, "histogram", text);
        for (0..self.eps.items.len + 1) |i| {
            const h = &@field(self.at(i), @tagName(field));
            var seen: [bounds_us.len + 1]u64 = undefined;
            var total: u64 = 0;
            for (&h.buckets, &seen) |*b, *v| {
                v.* = b.get();
                total += v.*;
            }
            if (total == 0) continue;
            var run: u64 = 0;
            for (bounds_le, 0..) |le, j| {
                run += seen[j];
                try w.print("{s}_bucket{{endpoint=", .{name});
                try label(w, self.nameOf(i));
                try w.print(",le=\"{s}\"}} {d}\n", .{ le, run });
            }
            try w.print("{s}_bucket{{endpoint=", .{name});
            try label(w, self.nameOf(i));
            try w.print(",le=\"+Inf\"}} {d}\n", .{total});
            const sum = h.sum_us.get();
            try w.print("{s}_sum{{endpoint=", .{name});
            try label(w, self.nameOf(i));
            try w.print("}} {d}.{d:0>6}\n", .{ sum / std.time.us_per_s, sum % std.time.us_per_s });
            try w.print("{s}_count{{endpoint=", .{name});
            try label(w, self.nameOf(i));
            try w.print("}} {d}\n", .{total});
        }
    }

    fn snapshots(self: *Metrics, w: *std.Io.Writer, pools: *pool.Pools, name: []const u8, kind: []const u8, text: []const u8, comptime field: std.meta.FieldEnum(pool.Pools.Snapshot)) !void {
        try head(w, name, kind, text);
        for (self.eps.items) |e| {
            const p = e.pool orelse continue;
            try w.print("{s}{{endpoint=", .{name});
            try label(w, e.name);
            try w.print("}} {d}\n", .{@field(pools.snapshot(p), @tagName(field))});
        }
    }
};

/// The materialized views: how fresh each copy is, what refreshes came to, and who
/// served the reads.
fn writeCopies(w: *std.Io.Writer, k: *copies.Keeper, copy: *const Counter, source: *const Counter) !void {
    try head(w, "vent_store_checked_timestamp_seconds", "gauge", "When a materialized view's copy was last found the same as its source, by view");
    k.mu.lock();
    defer k.mu.unlock();
    for (k.views) |v| if (v.checked_s) |s| {
        try w.writeAll("vent_store_checked_timestamp_seconds{view=");
        try label(w, v.name);
        try w.print("}} {d}\n", .{s});
    };
    try head(w, "vent_store_limit_seconds", "gauge", "How long after its last good check a copy is still read, by view");
    for (k.views) |v| {
        try w.writeAll("vent_store_limit_seconds{view=");
        try label(w, v.name);
        try w.print("}} {d}\n", .{copies.limitOf(v.every_ms) / 1000});
    }
    try head(w, "vent_store_view_outcome", "gauge", "What a materialized view's last refresh came to, by view: 1 on that outcome");
    for (k.views) |v| if (v.last) |o| {
        try w.writeAll("vent_store_view_outcome{view=");
        try label(w, v.name);
        try w.print(",outcome=\"{s}\"}} 1\n", .{@tagName(o)});
    };
    try head(w, "vent_store_refreshes_total", "counter", "Refreshes of materialized views, by outcome");
    for (std.enums.values(copies.Outcome)) |o| try w.print("vent_store_refreshes_total{{outcome=\"{s}\"}} {d}\n", .{ @tagName(o), k.outcomes.getPtr(o).load(.monotonic) });
    try head(w, "vent_store_copied_bytes_total", "counter", "Bytes copied into the store");
    try w.print("vent_store_copied_bytes_total {d}\n", .{k.copied_bytes.load(.monotonic)});
    try head(w, "vent_store_restarts_total", "counter", "Times the materialized views' kernel ended and was started again");
    try w.print("vent_store_restarts_total {d}\n", .{k.restarts.load(.monotonic)});
    try head(w, "vent_store_reads_total", "counter", "Reads by queries, by what served them: a copy or its source");
    try w.print("vent_store_reads_total{{from=\"copy\"}} {d}\nvent_store_reads_total{{from=\"source\"}} {d}\n", .{ copy.get(), source.get() });
}

/// What each caller used on this vent since it started, and each budget with the
/// credits spent against it this month on every vent (so the month is the same
/// on each vent: take the max, not the sum, across them).
fn writeCallers(w: *std.Io.Writer, l: *ledger.Ledger) !void {
    const series = [_]struct { name: []const u8, kind: []const u8, text: []const u8 }{
        .{ .name = "vent_caller_requests_total", .kind = "counter", .text = "Requests a caller made that were let through, by caller" },
        .{ .name = "vent_caller_refused_total", .kind = "counter", .text = "Requests refused for a caller's budget or rate, by caller" },
        .{ .name = "vent_caller_cpu_seconds_total", .kind = "counter", .text = "CPU time a caller's runs took, by caller" },
        .{ .name = "vent_caller_read_bytes_total", .kind = "counter", .text = "Bytes a caller's runs read, by caller" },
        .{ .name = "vent_caller_result_bytes_total", .kind = "counter", .text = "Bytes of the results a caller got, by caller" },
        .{ .name = "vent_caller_rows_total", .kind = "counter", .text = "Rows a caller got, by caller" },
    };
    inline for (series, 0..) |s, j| {
        try head(w, s.name, s.kind, s.text);
        const Ctx = struct {
            w: *std.Io.Writer,
            fn one(ctx: @This(), caller: []const u8, u: ledger.Usage) anyerror!void {
                const v: u64 = switch (j) {
                    0 => u.requests,
                    1 => u.refused,
                    2 => u.cpu_ms,
                    3 => u.read_bytes,
                    4 => u.out_bytes,
                    else => u.rows,
                };
                if (v == 0) return;
                try ctx.w.print("{s}{{caller=", .{s.name});
                try label(ctx.w, caller);
                if (j == 2) try ctx.w.print("}} {d}.{d:0>3}\n", .{ v / 1000, v % 1000 }) else try ctx.w.print("}} {d}\n", .{v});
            }
        };
        try l.eachSinceStart(Ctx{ .w = w }, Ctx.one);
    }
    const today = ledger.dayOf(std.time.timestamp());
    try head(w, "vent_caller_budget_credits", "gauge", "The credits a caller may spend a calendar month (UTC), by caller");
    const Budget = struct {
        w: *std.Io.Writer,
        fn one(ctx: @This(), caller: []const u8, budget: u64, _: f64) anyerror!void {
            try ctx.w.writeAll("vent_caller_budget_credits{caller=");
            try label(ctx.w, caller);
            try ctx.w.print("}} {d}\n", .{budget});
        }
    };
    try l.eachBudget(today, Budget{ .w = w }, Budget.one);
    try head(w, "vent_caller_month_credits", "gauge", "The credits a caller with a budget spent this calendar month (UTC) on every vent, by caller");
    const Spent = struct {
        w: *std.Io.Writer,
        fn one(ctx: @This(), caller: []const u8, _: u64, spent: f64) anyerror!void {
            try ctx.w.writeAll("vent_caller_month_credits{caller=");
            try label(ctx.w, caller);
            try ctx.w.print("}} {d:.6}\n", .{spent});
        }
    };
    try l.eachBudget(today, Spent{ .w = w }, Spent.one);
}

/// vent's version and its process: start time, memory, CPU and open files, its
/// kernels apart.
pub fn writeProcess(w: *std.Io.Writer, started_s: i64) !void {
    try head(w, "vent_build_info", "gauge", "vent's version, as a label");
    try w.print("vent_build_info{{version=\"{s}\"}} 1\n", .{build_options.version});
    try head(w, "process_start_time_seconds", "gauge", "When vent started, in seconds since the epoch");
    try w.print("process_start_time_seconds {d}\n", .{started_s});
    try head(w, "process_resident_memory_bytes", "gauge", "vent's resident memory, its kernels apart");
    try w.print("process_resident_memory_bytes {d}\n", .{rss(std.os.linux.getpid())});
    const ru = std.posix.getrusage(std.posix.rusage.SELF);
    const cpu_us: u64 = @intCast(@max(0, (ru.utime.sec + ru.stime.sec) * std.time.us_per_s + ru.utime.usec + ru.stime.usec));
    try head(w, "process_cpu_seconds_total", "counter", "CPU time vent spent, user and system, its kernels apart");
    try w.print("process_cpu_seconds_total {d}.{d:0>6}\n", .{ cpu_us / std.time.us_per_s, cpu_us % std.time.us_per_s });
    try head(w, "process_open_fds", "gauge", "File descriptors vent holds open");
    try w.print("process_open_fds {d}\n", .{openFds()});
}

fn head(w: *std.Io.Writer, name: []const u8, kind: []const u8, text: []const u8) !void {
    try w.print("# HELP {s} {s}.\n# TYPE {s} {s}\n", .{ name, text, name, kind });
}

/// A label value in quotes, with `\`, `"` and newlines escaped.
fn label(w: *std.Io.Writer, v: []const u8) !void {
    try w.writeByte('"');
    for (v) |c| switch (c) {
        '\\' => try w.writeAll("\\\\"),
        '"' => try w.writeAll("\\\""),
        '\n' => try w.writeAll("\\n"),
        else => try w.writeByte(c),
    };
    try w.writeByte('"');
}

/// A process's resident memory, from /proc; 0 when unreadable.
fn rss(pid: i32) u64 {
    var path_buf: [64]u8 = undefined;
    var buf: [256]u8 = undefined;
    const path = std.fmt.bufPrint(&path_buf, "/proc/{d}/statm", .{pid}) catch return 0;
    const text = readSmall(path, &buf) orelse return 0;
    var it = std.mem.tokenizeScalar(u8, text, ' ');
    _ = it.next();
    return (std.fmt.parseInt(u64, it.next() orelse "0", 10) catch 0) * std.heap.pageSize();
}

/// The resident memory of every child process together: vent's kernels.
fn childrenRss() u64 {
    const me = std.os.linux.getpid();
    var proc = std.fs.openDirAbsolute("/proc", .{ .iterate = true }) catch return 0;
    defer proc.close();
    var total: u64 = 0;
    var it = proc.iterate();
    var buf: [1024]u8 = undefined;
    var path_buf: [64]u8 = undefined;
    while (it.next() catch null) |e| {
        const pid = std.fmt.parseInt(i32, e.name, 10) catch continue;
        const path = std.fmt.bufPrint(&path_buf, "/proc/{d}/stat", .{pid}) catch continue;
        const text = readSmall(path, &buf) orelse continue;
        const close = std.mem.lastIndexOfScalar(u8, text, ')') orelse continue;
        var fields = std.mem.tokenizeScalar(u8, text[close + 1 ..], ' ');
        _ = fields.next();
        const ppid = std.fmt.parseInt(i32, fields.next() orelse continue, 10) catch continue;
        if (ppid == me) total += rss(pid);
    }
    return total;
}

fn openFds() u64 {
    var dir = std.fs.openDirAbsolute("/proc/self/fd", .{ .iterate = true }) catch return 0;
    defer dir.close();
    var n: u64 = 0;
    var it = dir.iterate();
    while (it.next() catch null) |_| n += 1;
    return if (n > 0) n - 1 else 0;
}

fn readSmall(path: []const u8, buf: []u8) ?[]const u8 {
    const f = std.fs.openFileAbsolute(path, .{}) catch return null;
    defer f.close();
    const n = f.read(buf) catch return null;
    return buf[0..n];
}

/// The /metrics listener's handler.
pub const Http = struct {
    gpa: std.mem.Allocator,
    metrics: *Metrics,

    const text_type = "text/plain; version=0.0.4; charset=utf-8";

    pub fn serve(self: *Http, ex: *server.Exchange) void {
        const h = ex.head.?;
        if (!std.mem.eql(u8, h.path, "/metrics")) return ex.respond(404, text_type, &.{}, "not found: the metrics are at /metrics\n");
        if (h.method != .GET) return ex.respond(405, text_type, &.{.{ .name = "Allow", .value = "GET" }}, "/metrics takes GET\n");
        var aw = std.Io.Writer.Allocating.init(self.gpa);
        defer aw.deinit();
        self.metrics.write(&aw.writer) catch return ex.respond(500, text_type, &.{}, "the metrics could not be written\n");
        ex.respond(200, text_type, &.{}, aw.written());
    }

    pub fn refuse(_: *Http, ex: *server.Exchange, p: request.Problem) void {
        ex.respond(p.status, text_type, &.{}, p.msg);
    }
};

test "metrics.Histogram: a value lands in the first bucket that holds it" {
    var h = Histogram{};
    h.observe(500);
    h.observe(1_000);
    h.observe(1_001);
    h.observe(90_000_000);
    try std.testing.expectEqual(@as(u64, 2), h.buckets[0].get());
    try std.testing.expectEqual(@as(u64, 1), h.buckets[1].get());
    try std.testing.expectEqual(@as(u64, 1), h.buckets[bounds_us.len].get());
    try std.testing.expectEqual(@as(u64, 4), h.count());
}

test "metrics.label: quotes, backslashes and newlines are escaped" {
    var buf: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try label(&w, "a\"b\\c\nd");
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\\nd\"", w.buffered());
}

test "metrics.write: a histogram scraped while it is observed stays cumulative" {
    var m = Metrics.init(std.testing.allocator);
    defer m.deinit();
    const ep = try m.counters("e");
    var stop = std.atomic.Value(bool).init(false);
    const T = struct {
        fn spin(e: *PerEndpoint, s: *std.atomic.Value(bool)) void {
            while (!s.load(.monotonic)) e.duration.observe(50_000_000);
        }
    };
    const t = try std.Thread.spawn(.{}, T.spin, .{ ep, &stop });
    defer {
        stop.store(true, .monotonic);
        t.join();
    }
    var buf: [1 << 16]u8 = undefined;
    for (0..3000) |_| {
        var w = std.Io.Writer.fixed(&buf);
        try m.histograms(&w, "h", "x", .duration);
        var last: u64 = 0;
        var it = std.mem.splitScalar(u8, w.buffered(), '\n');
        while (it.next()) |line| {
            if (!std.mem.startsWith(u8, line, "h_bucket") and !std.mem.startsWith(u8, line, "h_count")) continue;
            const v = try std.fmt.parseInt(u64, line[std.mem.lastIndexOfScalar(u8, line, ' ').? + 1 ..], 10);
            if (v < last) return error.TestNotCumulative;
            last = v;
        }
    }
}
