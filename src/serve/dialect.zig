//! What a caller's SQL may use, for the MCP tool `syntax`: a short guide to
//! basalt's dialect, and every function the kernels answer to.
//!
//! The functions come from the sandboxed kernel's own catalog at start, so they
//! are those of the basalt in use; the ones a sandboxed request is refused, as
//! they read files, are left out. The guide is vent's, each example a whole query
//! that runs as it is (the e2e tests run every one).

const std = @import("std");
const clock = @import("../base/clock.zig");
const kernel = @import("../kernel/kernel.zig");
const protocol = @import("../kernel/protocol.zig");

pub const Topic = struct { topic: []const u8, how: []const u8, example: []const u8 };

pub const guide = [_]Topic{
    .{ .topic = "query", .how = "One query a request: SELECT, WITH ... SELECT or VALUES over the tables `find` names. No INSERT, CREATE, file or URL. Filter on the column a table is sorted by, and name the columns you need: tables may hold millions of rows.", .example = "WITH t AS (SELECT range AS n FROM range(10)) SELECT count(*) AS n FROM t WHERE n > 3" },
    .{ .topic = "params", .how = "Values go in `params` and are read as $name.", .example = "SELECT * FROM (VALUES ('SP', 10), ('RJ', 7)) AS t(uf, n) WHERE uf = $uf" },
    .{ .topic = "cast types", .how = "CAST(x AS type), or try_cast for null where it does not fit. x::type is not taken.", .example = "SELECT CAST('12.50' AS DECIMAL(10, 2)) AS price, try_cast('n/a' AS INT) AS none" },
    .{ .topic = "numbers, integer division, rounding", .how = "An INT over an INT is a whole number: multiply by 1.0, or cast to DOUBLE. A decimal answers as text, exact.", .example = "SELECT 7 / 2 AS whole, 7 * 1.0 / 2 AS exact, round(CAST(7 AS DOUBLE) / 2, 1) AS rounded" },
    .{ .topic = "dates, times, intervals", .how = "DATE '2026-01-31', INTERVAL 7 DAY, current_date, now(); date_diff, date_trunc, extract, strftime and strptime with % formats.", .example = "SELECT DATE '2026-01-31' + INTERVAL 7 DAY AS later, date_diff('day', DATE '2026-01-01', DATE '2026-01-31') AS days, strftime(DATE '2026-01-31', '%Y-%m') AS month, extract(year FROM DATE '2026-01-31') AS year" },
    .{ .topic = "text search, accents, case", .how = "LIKE minds case, ILIKE does not; strip_accents drops accents. Also regexp_matches, regexp_extract, split_part and ||.", .example = "SELECT upper(strip_accents('São Paulo')) LIKE '%SAO%' AS found, 'Ab' ILIKE 'a%' AS any_case, regexp_extract('BR-116', '[0-9]+') AS digits, split_part('a;b', ';', 2) AS second" },
    .{ .topic = "group by, aggregates, filter, having", .how = "GROUP BY ALL groups by every column that is no aggregate. FILTER (WHERE ...) counts some rows only.", .example = "SELECT uf, count(*) AS n, sum(v) AS total, count(*) FILTER (WHERE v > 5) AS big FROM (VALUES ('SP', 10), ('SP', 2), ('RJ', 7)) AS t(uf, v) GROUP BY ALL HAVING count(*) > 0 ORDER BY total DESC" },
    .{ .topic = "median, percentiles, value of the greatest", .how = "median, percentile_cont ... WITHIN GROUP, mode, arg_max(value, by).", .example = "SELECT median(v) AS med, percentile_cont(0.9) WITHIN GROUP (ORDER BY v) AS p90, arg_max(uf, v) AS top FROM (VALUES ('SP', 10), ('RJ', 7)) AS t(uf, v)" },
    .{ .topic = "subtotals, rollup, cube", .how = "GROUP BY ROLLUP, CUBE or GROUPING SETS; a subtotal's key is null.", .example = "SELECT uf, kind, sum(v) AS v FROM (VALUES ('SP', 'x', 1), ('SP', 'y', 2)) AS t(uf, kind, v) GROUP BY ROLLUP (uf, kind) ORDER BY 1, 2" },
    .{ .topic = "first or top rows of each group, latest row", .how = "QUALIFY filters by a window function, with no subquery.", .example = "SELECT * FROM (VALUES ('SP', 10), ('SP', 2), ('RJ', 7)) AS t(uf, v) QUALIFY row_number() OVER (PARTITION BY uf ORDER BY v DESC) = 1" },
    .{ .topic = "window functions, change, moving average, running total", .how = "f(...) OVER (PARTITION BY ... ORDER BY ... [ROWS BETWEEN ...]).", .example = "SELECT d, v, v - lag(v) OVER (ORDER BY d) AS change, avg(v) OVER (ORDER BY d ROWS BETWEEN 6 PRECEDING AND CURRENT ROW) AS avg_7 FROM (VALUES (1, 10), (2, 12)) AS t(d, v)" },
    .{ .topic = "joins", .how = "INNER, LEFT, RIGHT, FULL, CROSS, SEMI and ANTI, ON or USING. The right side is held in memory: put the smaller table there, filtered.", .example = "SELECT a.k, b.v FROM (VALUES (1), (2)) AS a(k) LEFT JOIN (VALUES (1, 'x')) AS b(k, v) ON a.k = b.k" },
    .{ .topic = "join on the nearest earlier date, value in effect", .how = "ASOF JOIN pairs each row with the last one at or before it.", .example = "SELECT s.d, r.rate FROM (VALUES (DATE '2026-01-05')) AS s(d) ASOF JOIN (VALUES (DATE '2026-01-01', 5.1), (DATE '2026-01-09', 5.3)) AS r(d, rate) ON s.d >= r.d" },
    .{ .topic = "subqueries, exists, in", .how = "IN, EXISTS, scalar and correlated subqueries.", .example = "SELECT k FROM (VALUES (1), (2)) AS a(k) WHERE EXISTS (SELECT 1 FROM (VALUES (2)) AS b(k) WHERE b.k = a.k)" },
    .{ .topic = "pivot rows to columns", .how = "PIVOT (aggregate FOR column IN (values)); UNPIVOT turns back.", .example = "SELECT * FROM (VALUES ('SP', 'x', 1), ('SP', 'y', 2)) AS t(uf, kind, v) PIVOT (sum(v) FOR kind IN ('x', 'y'))" },
    .{ .topic = "all columns but some", .how = "SELECT * EXCLUDE (...), REPLACE (expr AS col), RENAME (a AS b).", .example = "SELECT * EXCLUDE (b) REPLACE (a * 2 AS a) FROM (VALUES (1, 2, 3)) AS t(a, b, c)" },
    .{ .topic = "nulls, conditions", .how = "CASE, if(c, a, b), coalesce or ??, nullif, IS DISTINCT FROM.", .example = "SELECT CASE WHEN 1 > 0 THEN 'yes' ELSE 'no' END AS c, NULL ?? 'none' AS a, 1 IS DISTINCT FROM NULL AS d" },
    .{ .topic = "lists, splitting text into rows", .how = "UNNEST gives a row an element, of SPLIT(text, delimiter) or a list. [1, 2] is not taken.", .example = "SELECT tag FROM (VALUES ('a,b')) AS t(tags) CROSS JOIN UNNEST(SPLIT(tags, ',')) AS tag" },
    .{ .topic = "json", .how = "json_get(text, 'path.to[0]') reads a value as text.", .example = "SELECT json_get('{\"a\":{\"b\":[1,2]}}', 'a.b[1]') AS v" },
    .{ .topic = "columns and types of a query", .how = "DESCRIBE answers a query's columns without running it.", .example = "DESCRIBE SELECT 1 AS a, 'x' AS b" },
};

pub const Function = struct {
    name: []const u8,
    kind: []const u8 = "",
    signature: []const u8 = "",
    doc: []const u8 = "",
    aliases: []const []const u8 = &.{},
};

/// The functions of basalt's catalog a sandboxed request is refused.
const refused = [_][]const u8{ "read_bytes", "file_size", "lines", "fixed", "split", "chunks", "table_history", "env", "secret" };

fn served(f: Function) bool {
    for (refused) |r| if (std.mem.eql(u8, f.name, r)) return false;
    return true;
}

/// Asks `k` for its functions, those a request may call, in `a`.
pub fn functions(a: std.mem.Allocator, k: *kernel.Kernel, timeout_ms: u64) ![]const Function {
    const id = k.nextId();
    var req = std.Io.Writer.Allocating.init(a);
    try protocol.writeAsk(&req.writer, "catalog", id, "", null);
    if (!k.send(req.written())) return error.Exited;
    var idbuf: [24]u8 = undefined;
    const want = try std.fmt.bufPrint(&idbuf, "{d}", .{id});
    const deadline = clock.ms() + @as(i64, @intCast(timeout_ms));
    while (true) switch (k.wait(deadline, null)) {
        .header => |h| {
            const st = try protocol.parse(struct { type: []const u8 = "", id: ?[]const u8 = null, ok: bool = false, catalog: ?struct { functions: []const Function = &.{} } = null }, a, h);
            if (!std.mem.eql(u8, st.type, "status") or st.id == null or !std.mem.eql(u8, st.id.?, want)) continue;
            const c = st.catalog orelse return error.NoCatalog;
            var out: std.ArrayList(Function) = .empty;
            for (c.functions) |f| if (served(f)) try out.append(a, f);
            return out.items;
        },
        .timeout => return error.Timeout,
        .exited => return error.Exited,
        .data, .client_gone => {},
    };
}
