# vent

vent is a front end to [basalt](https://github.com/leonardomb1/basalt) for a
folder of its SQL files. `vent http` serves the folder as a JSON HTTP API; `vent
cdc` runs each file as a feed on its own schedule, keeping tables in sync (see
[Feeds](#feeds)). basalt is the data plane; vent is the control plane in front of
it: it runs `basalt kernel` processes, checks every file and every request before
a kernel sees it, and reports on them. One static binary, no dependencies, written
in Zig.

The operator writes the SQL files; clients call them by name and pass their
`PARAM`s. Clients send SQL of their own only where the operator allows it, over
the tables `--sql-prelude` names and in sandboxed kernels. vent speaks HTTPS itself, TLS 1.3 with hybrid
post-quantum key exchange first.

## Install

Each [release](https://github.com/leonardomb1/vent/releases) has static Linux
binaries with their sha256: `vent-x86_64-linux` (AVX2), `-baseline` (any x86-64),
`-avx512`, and `vent-aarch64-linux`. vent runs `basalt` from the PATH, or from
`--basalt PATH`; it is tested with basalt v0.20.1.

## Quick start

```sql
-- queries/finance/revenue.sql
-- First ship date counted.
PARAM desde DATE;
-- Last ship date counted.
PARAM ate DATE DEFAULT '1995-12-31';

SELECT l_shipmode, SUM(l_extendedprice * (1 - l_discount)) AS revenue, COUNT(*) AS n
FROM 'lineitem.parquet'
WHERE l_shipdate BETWEEN $desde AND $ate
GROUP BY l_shipmode ORDER BY l_shipmode;
```

```console
$ vent http queries/
$ curl 'http://127.0.0.1:8080/v1/q/finance/revenue?desde=1995-01-01'
{"rows":[{"l_shipmode":"AIR","revenue":"4750920069.8284","n":130569},{"l_shipmode":"FOB",...},...],
 "stats":{"rows":7,"truncated":false,"elapsed_ms":27,"query_ms":26,"cached":false},
 "trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}
$ curl -X POST -H 'Content-Type: application/json' \
       -d '{"params":{"desde":"1995-01-01"}}' http://127.0.0.1:8080/v1/q/finance/revenue
```

Over HTTPS, on any address, for the callers a keys file lists:

```console
$ vent key new reports --keys keys.txt --grant 'finance/*'
vent_6M3y...            # shown once; keys.txt keeps only its SHA-256
$ vent http queries/ --listen 0.0.0.0:8443 --tls-cert fullchain.pem --tls-key key.pem --keys keys.txt
$ curl -H "Authorization: Bearer vent_6M3y..." 'https://api.example.com:8443/v1/q/finance/revenue?desde=1995-01-01'
```

`vent check http queries/` loads the folder as `vent http` would and lists what
it would serve. `vent help` lists every option.

## The API

| Request | Answer |
|---|---|
| `GET /v1/q/<name>?k=v` | runs `<name>.sql` with the query string's params |
| `POST /v1/q/<name>` with `{"params":{...}}` | the same, params from the body |
| `<METHOD> /v1/q/<name>` | runs a file whose first line is `-- @http <METHOD>` ([Methods and answers](#methods-and-answers)) |
| `GET /v1/q` | every endpoint, its methods, answer types, params, their types, defaults and doc comments |
| `GET /healthz` | `{"ok":true}` |
| `POST /mcp` | the endpoints as MCP tools ([MCP](#mcp)) |
| `POST /v1/sql` with `{"sql":"...","params":{...}}` | the caller's own query over the tables the prelude serves ([SQL](#sql)) |
| `GET /v1/sql?q=...&k=v` | the same, the params strings from the query string |
| `GET /v1/sql/tables` | the tables SQL may read, their docs and columns |

A run answers `{"rows":[...],"stats":{...},"trace_id":"..."}`. The rows are
basalt's own JSON (decimals as strings, so no digit is lost). An error answers
`{"error":{"status":400,"code":"bad_param","msg":"param `desde` is required: a date"},"trace_id":"..."}`.

| Status | Code | When |
|---|---|---|
| 400 | `bad_param`, `bad_request` | an unknown, repeated or missing param, a value not of its type, a malformed body |
| 404 | `not_found` | no such endpoint |
| 4xx | the script's own | a `THROW '<status> <code>: <text>'` fired ([below](#statuses-from-the-script)) |
| 405 | `method_not_allowed` | not GET or POST, or not the method its `-- @http` line names |
| 406 | `not_acceptable` | Accept names none of the endpoint's answer types |
| 415 | `unsupported_media_type` | a body that is not `application/json` |
| 422 | `scan_limit` | a run read past the caller's `scan=` limit |
| 429 | `rate_limited`, `budget_exhausted` | the caller's `rate=` or monthly `budget=` is spent ([Callers](#callers)) |
| 500 | `query_failed` | the query failed; the reason is in the server log under the trace id |
| 500 | `endpoint_shape` | the file gave more than one result |
| 502 | `kernel_failed` | the kernel stopped during the run |
| 503 | `busy`, `unavailable` | every kernel of the endpoint is busy, or a source is down (transient) |
| 504 | `timeout` | the query ran past `--timeout` (or the caller's `timeout=`) and was cancelled |

What basalt says about a failed query goes to the log, never to the client: it can
name files, hosts and tables the caller has no business seeing.

## Methods and answers

A file's first line may say how it is called:

```sql
-- orders/create.sql
-- @http POST status=201
PARAM customer STRING;
PARAM qty INT;
THROW '422 invalid: qty must be positive' WHEN $qty <= 0;
INSERT INTO pg.orders SELECT $customer AS customer, $qty AS qty;
```

```console
$ curl -X POST -H 'Content-Type: application/json' -d '{"customer":"C1","qty":3}' http://127.0.0.1:8080/v1/q/orders/create
{"written":{"rows":1},"stats":{"elapsed_ms":9,"query_ms":8},"trace_id":"..."}
```

| Word | Meaning | Default |
|---|---|---|
| method | `GET`, `POST`, `PUT`, `PATCH` or `DELETE`, the only one the endpoint takes | none: GET with the query string or POST with `{"params":{...}}` |
| `body=` | `none`: params from the query string; `params`: the body is a JSON object of name: value; or rows, in the types listed ([below](#rows-in-the-body)), the params then from the query string | `params` for POST, PUT and PATCH; `none` for GET and DELETE, and a GET takes no body |
| `body_max=` | the largest body, a size such as `64MiB`, below `--max-body` | `--max-body` |
| `returns=` | the answer types, comma separated, the first when Accept names none: `json`, `ndjson`, `csv`, `tsv`, `arrow`, `parquet`, `xlsx` | `json` |
| `status=` | the success status: `200`, or `201`, `202` or `204` for a method other than GET; `204` answers no body | `200` |
| `empty=` | `404`: a write that wrote, deleted and updated no row answers 404 `not_found` | off |

A header that does not read refuses the folder at start, naming the file, as a
file basalt refuses does.

- **Reads and writes.** A file with no method, or `GET`, is a read: cached under
  `--cache-ttl`, and cancelled when its caller hangs up. Any other method is a
  write: never cached, and run to its end once it began, since a caller that
  hangs up cannot take back half a write. A write does not clear the cached
  answers of reads, which keep to their `--cache-ttl`.
- **Answer types.** `json` is the `{"rows":[...]}` answer above. The others are
  what the kernel writes as it runs, sent as they are: `ndjson`
  (`application/x-ndjson`, a row a line), `csv` (`text/csv`, a header line
  first), `tsv` (`text/tab-separated-values`) and `arrow`
  (`application/vnd.apache.arrow.stream`, an Arrow IPC stream for pandas,
  polars or DuckDB), `parquet` (`application/vnd.apache.parquet`) and `xlsx`
  (an Excel workbook), the last two whole files sent as downloads
  (`Content-Disposition: attachment; filename="<endpoint>.parquet"`; basalt
  newer than 0.17.4). Their row count is the `Vent-Rows` header, the trace id
  `Vent-Trace-Id`, and `Vent-Truncated: true` says the answer stopped at
  `--max-rows`. The cache keeps each type apart. An error is always JSON.
- **A write's answer.** A write that ends in a query answers its rows, so
  `INSERT ...; SELECT ...` reads back what it wrote. One that gives no result
  answers `{"written":{"rows":n}}`, `n` the rows its `INSERT`, `UPSERT` and
  `LOAD INTO` statements wrote and its `DELETE` and `UPDATE` statements
  changed, as basalt (newer than 0.17.4) counts them; a database that does not
  say how many it changed counts none.

### Rows in the body

`body=` may list the types a body of rows comes in, among what basalt reads:
`csv` (`text/csv`), `json` (`application/json`, an array or one object a
line), `ndjson` (`application/x-ndjson`), `parquet`
(`application/vnd.apache.parquet`), `arrow` (`application/vnd.apache.arrow.stream`
or `.file`), `avro` (`application/avro`), `xml` (`application/xml`) and `xlsx`.
vent writes the body to a file of its own, in a folder only its user reads
(`vent-bodies-…` under `--body-dir`, `$TMPDIR` or `/tmp`), runs the script with
`$body` its path and `$body_format` the type it came in, and deletes it after:

```sql
-- orders/import.sql
-- @http POST body=csv,ndjson,parquet status=201 body_max=64MiB
PARAM body STRING;
PARAM body_format STRING;
PARAM source STRING DEFAULT 'api';
INSERT INTO pg.orders
SELECT id, qty, $source AS source FROM IDENTIFIER($body) WITH (format = $body_format);
```

```console
$ curl -X POST -H 'Content-Type: text/csv' --data-binary @orders.csv 'http://127.0.0.1:8080/v1/q/orders/import?source=erp'
{"written":{"rows":1500},"stats":{"elapsed_ms":41,"query_ms":39},"trace_id":"..."}
```

- The file must declare `PARAM body STRING;`, and `PARAM body_format STRING;`
  when it takes more than one type (with one, `WITH (format = 'csv')` names
  it); vent refuses the folder at start otherwise. A caller cannot give either
  in the query string.
- `Content-Encoding: gzip` or `zstd` sends a CSV, JSON, NDJSON, Avro or XML body
  compressed, and basalt reads it through; Parquet, Arrow and Excel compress
  their own pages and are sent as they are.
- A body is held whole before it runs, so `--max-body` (1MiB by default) bounds
  every one; raise it for bulk loads and lower an endpoint's own with `body_max=`.
- Reading a path by its format hint needs basalt newer than 0.17.4.

### Statuses from the script

A `THROW` whose message reads `<status> <code>: <text>`, with a status from 400
to 499 that HTTP names and a code of lowercase letters, digits and `_`, is
answered as that error, with the script's text:

```sql
PARAM id INT;
LET n = (SELECT count(*) AS c FROM pg.orders WHERE id = $id);
THROW '404 not_found: no such order' WHEN $n = 0;
SELECT * FROM pg.orders WHERE id = $id;
```

`{"error":{"status":404,"code":"not_found","msg":"no such order"},"trace_id":"..."}`.
The script's author wrote that text, so it may reach the caller. basalt
(newer than 0.17.4) marks the error of a fired `THROW` as one, so no other
message, whatever it reads, is ever shown; any other `THROW` is a 500 with its
words in the log, as before.

## MCP

vent is also a [Model Context Protocol](https://modelcontextprotocol.io) server,
so an AI assistant can use the data. A tool list and its answers take room in the
assistant's context, so both are kept small: five tools, however many endpoints
and tables there are.

| Tool | Arguments | Answers |
|---|---|---|
| `find` | `words` | the endpoints and SQL tables they match, best first, each with its comment; without words, every name |
| `describe` | `names` | an endpoint's params, their types and defaults; a table's columns and types |
| `run` | `name`, `params`, `limit` | an endpoint's rows; `name` as `find` gives it, or a filled path (`orders/42`) |
| `sql` | `sql`, `params`, `limit` | the rows of the assistant's own query, for a caller that may send SQL ([SQL](#sql)) |
| `syntax` | `words` | what that query may use: the functions the words match, with their arguments, and a guide to the dialect whose examples run; without words, the whole guide and every function's name |

- **Rows** come with each column named once:
  `{"columns":["l_shipmode","revenue"],"types":["string","decimal(18,2)"],"rows":[["AIR","290.00"]]}`.
  A decimal is text, so no digit is lost; its type says it is a number. The types
  need a basalt that tells them (newer than 0.19), and are left out without it.
- **`limit`** is 100 when not given. A cut answer says `"truncated":true` with a
  note to aggregate, filter or raise it.
- **An error** answers `isError` with vent's error, which says what to change: a
  bad param is told with the endpoint's params.
- **A tool per endpoint:** `--mcp-tools each` makes every endpoint a tool of its
  own instead, its params typed in the tool's schema: for a small folder. The
  endpoint `finance/revenue` is then the tool `finance.revenue` (`/` becomes `.`,
  a path param `[id]` becomes `by_id`), described by the file's opening comment.
- **Its name:** clients show the server as `vent`; `--mcp-name 'Sales data'` gives
  it yours.

- **Over HTTP:** `vent http` answers MCP at `POST /mcp` (Streamable HTTP, each
  reply a JSON body; a GET is 405, as vent sends no stream of its own). A
  client authenticates as for the API, with `Authorization: Bearer <key>`, and
  finds and runs only the endpoints its grants cover.
- **Over stdio:** `vent mcp <folder>` serves the same tools but the SQL ones on stdin and stdout,
  one message a line, for an assistant on the same machine. It takes the run
  options of `vent http` (`--basalt`, `--kernels`, `--timeout`, `--cache-ttl`,
  `--scan-cache`, ...), not the network ones; the log goes to stderr.

```json
{"mcpServers": {"vent": {"command": "vent", "args": ["mcp", "/srv/queries"]}}}
```

vent keeps no session: `initialize` is answered, but `tools/list` and
`tools/call` work without it, as the protocol's 2025-03-26 to 2026-07-28
versions allow. An endpoint whose body is rows (`body=csv,...`) is no tool, as
an assistant has no file to send.

## SQL

`--sql-prelude prelude.sql` lets a caller send its own query: joins, GROUP BY,
window functions, over the tables the prelude declares, and nothing else. The
query runs in kernels of their own, started `basalt kernel --sandbox
prelude.sql` (basalt 0.19 or newer), so basalt holds the line: a request may
read the prelude's views, table functions and table LETs, its own CTEs,
`VALUES`, `range()` and `UNNEST`, and is refused before it runs when it names a
file, a URL or a connection, calls `env()` or `secret()`, writes, or declares
anything. On Linux the kernel also confines itself with Landlock to the files
the prelude names.

```sql
-- Daily quotes of each fund, one row a fund and day.
CREATE VIEW fund_quotes AS SELECT * FROM 's3://vent-data/serve/cvm_fund_quotes.parquet';
```

```sh
curl -H "Authorization: Bearer $KEY" https://api.example.com/v1/sql \
  -d '{"sql":"SELECT date, quota FROM fund_quotes WHERE cnpj = $cnpj ORDER BY date DESC LIMIT 5","params":{"cnpj":"07593972000186"}}'
```

- **Who:** with `--keys`, a caller whose line says `sql=yes`; without keys, on
  loopback, anyone. The caller's `budget`, `rate`, `timeout`, `scan` and `rows`
  hold as for an endpoint, and its use is counted under endpoint `sql`.
- **Values** come as `params` (strings, numbers, bools), read as `$name`; the
  query string's params are strings. A request is one query: more than one
  result answers 400 `one_query`.
- **Answers:** as an endpoint's, in every format `returns=` takes, by Accept,
  cached by the query, its params, the prelude and the caller's attributes, with
  `stats.cost`.
- **Errors:** a refusal is 400 `sql_refused` with basalt's reason and the tables
  served; a query that fails is 400 `sql_failed` with basalt's message, any file
  path or URL in it written `<source>`; a source down is 503.
- **Tables:** `GET /v1/sql/tables` lists each `CREATE VIEW`, table function and
  table LET with the comment above it and, for a view, its columns, asked of a
  sandboxed kernel at start. A prelude basalt refuses stops vent at start; a
  changed prelude is served after a restart.

### Materialized views: local copies

A query over an object store waits on the network. A view declared
`MATERIALIZED` is kept copied on vent's disk, and `--store DIR` says where:

```sql
CREATE MATERIALIZED VIEW jobs_city REFRESH EVERY 1 MINUTE
  AS SELECT * FROM 's3://data/serve/jobs_city.parquet';
```

```sh
vent http queries --sql-prelude prelude.sql --store /srv/vent/store --store-keep-free 40GiB
```

- **Nothing else runs or changes.** vent asks basalt to bring each view up to date
  when it is due; only what changed is fetched. Every query of the view, and every
  endpoint that reads the same path or a file of the same folder, is answered from
  the copy.
- **How old an answer may be:** a copy answers until twice its interval after the last
  check that found it current, and five minutes at least. Past that queries read the
  source again. When the source cannot be reached, the last copy answers.
- **A refresh is a new version.** Queries under way finish on the one they began with,
  a folder changes as a whole, and old versions go once no query needs them.
- **Disk:** a copy that would leave less than `--store-keep-free` (10GiB) is not made,
  and its view is read from its source.
- **What it copies:** one file or folder as it is, `SELECT * FROM '<path>'`. Columns,
  filters and joins go in a plain view that reads it.
- **Several vents** on one machine share a store: one refreshes, the others stand by
  and take over when it is gone.
- Without `--store` a materialized view is a plain view. The store holds every row of
  every copy: keep its folder as private as the data. [Rules](#who-sees-what) hold
  over copies as over sources.

`/metrics` has `vent_store_checked_timestamp_seconds` and
`vent_store_limit_seconds` by view (alert when the first is older than the second),
`vent_store_view_outcome`, `vent_store_refreshes_total`,
`vent_store_copied_bytes_total` and `vent_store_reads_total` by what served them.
It needs a basalt with materialized views.

### Who sees what

`--sql-rules rules.txt` rules what each caller sees of those tables, by the
[attributes](#callers) of its key. One rule a line:

```text
# table    rule
exempt     role=admin
salaries   only role=hr,finance
people     rows sees_state(state)
people     mask cpf = hide_cpf(cpf)
people     mask phone = 'hidden'
```

- **`only`** keeps a table to callers with one of the values. To any other it does
  not exist, nor does what the prelude builds on it.
- **`rows`** is a condition a row meets to be seen; **`mask`** what a column shows
  instead of its value. Both are SQL over the view's own columns, best a function
  the prelude declares, so one policy serves many tables. A caller filters on a
  masked column by what it shows, never by what it hides.
- **`exempt`** callers see every table whole. A table with no rule is open, and
  vent logs those at start, with a warning for one that reads the same source as a
  ruled table. Rules of one table add up.
- **Who asks** is `$caller_<attribute>` in the prelude and the rules, and
  `$caller_name`. An attribute the key does not have is NULL, which meets no
  condition, so its caller sees no row, and vent's log says what it lacks.
- **Several values** go in one attribute, `attr.state=SP,MG`:
  `$caller_state_list` is the list of them, for `IN`, in the prelude and the
  rules alike, and `only` and `exempt` match any one. `$caller_state` is then the
  text as it stands, `SP,MG`, which equals no one state.

```sql
CREATE FUNCTION sees_state(s) AS $s IN $caller_state_list;
CREATE FUNCTION hide_cpf(v)   AS '***' || right($v, 2);
```

A permissions table does as well, read in the rule so callers have no name for it:
`people rows state IN (SELECT state FROM 's3://b/grants.parquet' WHERE who = $caller_name)`.

vent writes each profile of callers a prelude with its rules inside, in its private
folder, and gives it kernels of its own, so basalt filters the rows as it reads them
and a query has no other way to the table. Callers are not told that anything was
kept from them. The columns of a masked view are those it had at start: one its
source gains later shows after a restart.

Rules hold for `/v1/sql` and the MCP `sql` tool. An endpoint is the operator's own
SQL and reads its files whole, so one whose text, or a module's, names what a ruled
table reads is refused to every caller not exempt. vent looks for the path or table
as it is written: an endpoint that puts a path together from a param is not found.

## Writing endpoints

- **Names.** `finance/revenue.sql` is served at `/v1/q/finance/revenue`. A name takes
  letters, digits, `-` and `_`. A file or folder whose name starts with `_` or `.`
  is not served, so a module other files `@include` stays private.
- **Path params.** A file or folder named `[name]` takes that part of the path
  as the PARAM of that name: `orders/[id].sql` serves `GET /v1/q/orders/42`
  with `$id` = 42, and `orders/[id]/items.sql` serves `/v1/q/orders/42/items`.
  The file must declare the PARAM, whose type vent and basalt check as any
  other's; the value takes letters, digits, `-` and `_`, and the query string or
  body cannot give it again. A path takes the endpoint named as it exactly
  (`orders/latest.sql` before `orders/[id].sql`), else the template with a
  literal segment soonest from the left; two templates that match the same paths
  refuse the folder. Grants (`--grant`) and metrics name the template,
  `orders/[id]`.
- **Params.** Each `PARAM` is a param; one without a `DEFAULT` is required. The
  comment above a `PARAM` is its documentation in `GET /v1/q`. vent checks names,
  required params, and the values it can judge (int, float, decimal, bool, date)
  before a kernel sees them, and basalt checks the rest.
- **Paths.** A kernel runs in the folder of its SQL file, so relative paths and
  `@include`s resolve as they do for `basalt run` from that folder.
- **One result.** An endpoint answers one result: make earlier queries CTEs or
  `LET t = TABLE (...)`.
- **Checked at start.** vent asks basalt to check every file before it listens and
  refuses to start on an error, so a broken endpoint is found by the operator, not
  by a client.
- **Reloaded in place.** SIGHUP reloads the folder, and `--watch 10s` does when a
  `.sql` file in it changes, is added or goes. The new files are served once
  basalt accepts every one of them; a folder it refuses leaves the last good one
  served, and the log says why. Requests already in finish on the files they began
  with. An endpoint whose file and the folder's modules stayed the same keeps its
  warm kernels and cached answers; any other gets new kernels, so no kernel that
  ran one version of a file runs another.

## How it runs

- **One pool per SQL file.** A kernel only ever runs one file, so what one run
  declares (basalt keeps a session's PARAMs and LETs) is declared anew by the
  same file's next run and never meets another file. `--isolation request` starts
  a fresh kernel per request instead.
- **Bounds.** `--kernels` bounds the kernels of all endpoints together and
  `--per-query` those of one; an idle kernel of another endpoint is closed to make
  room. Requests wait first come, first served, up to `--queue-timeout`. Idle
  kernels are closed after `--kernel-idle`. Give each kernel `--kernel-threads` so
  kernels × threads is about the number of cores.
- **Cancellation.** A client that hangs up, or a run past `--timeout`, cancels the
  run in its kernel; a kernel that does not stop in time is killed. A kernel that
  dies, while busy or idle, is replaced.
- **Caching.** `--cache-ttl 60s` keeps each answer for that long, keyed by the
  endpoint, its file's version and its params, within `--cache-size`. `--scan-cache 2GiB` (basalt
  0.17.2 or newer) has each kernel keep the files it read in memory, validated
  against the file's version on every read, so any params are served from memory:
  on TPC-H sf1 `lineitem`, a date-range revenue query goes from 25 ms to 5 ms after
  its first run. Each kernel holds its own cache, so size it per kernel.
- **Logs.** One JSON line per request on stderr: trace id, client address,
  endpoint, status, rows, bytes, milliseconds. Param values are never logged: when a query fails, the
  kernel's error goes to the log with the request's param values (3 characters
  and longer, and all of a value basalt refused for its type) replaced by `…`;
  such a refusal is the client's 400, in basalt's words. `--log-file vent.log`
  writes to a file instead, rotated past `--log-max-size` (100MiB) to
  `vent.log.1`, `.2`, ... keeping `--log-keep` (5) of them; SIGHUP reopens it, for
  logrotate (`--log-max-size 0` leaves rotation to it).
- **Stopping.** SIGTERM or SIGINT refuses new connections at once and closes the
  idle ones, so a proxy in front moves to another vent without waiting, and the
  requests in flight are answered before vent exits.

## Metrics

`--metrics-listen 127.0.0.1:9464` serves Prometheus `/metrics` on its own
address, in plain HTTP as exporters do; keep it on loopback or behind a firewall.

- **Requests:** `vent_requests_total{endpoint,code}`,
  `vent_request_duration_seconds` and `vent_queue_wait_seconds` (histograms, by
  endpoint), `vent_rows_total`, response-cache and scan-cache hits and misses.
- **Kernels:** busy and idle by endpoint, requests waiting, kernels started and
  lost, the limit, and the kernels' resident memory together.
- **Connections and TLS:** connections open, idle, accepted, refused by limit,
  and the workers for them; handshakes by group and suite, failures by the alert
  sent.
- **Process:** start time, memory, CPU, open files, version; reloads of the keys
  file, the certificate and the folder by result; OTLP spans exported and dropped.
- **Cost:** by endpoint, the CPU time its runs took
  (`vent_kernel_cpu_seconds_total`), the bytes they read
  (`vent_read_bytes_total`) and the bytes of their results
  (`vent_result_bytes_total`).
- **Callers** (with `--keys`): by caller, requests let through and refused,
  CPU time, bytes read, result bytes and rows on this vent
  (`vent_caller_*_total`); for a caller with a budget, the budget
  (`vent_caller_budget_credits`) and what it spent this month on every vent
  (`vent_caller_month_credits`, the same on each vent: take the max).

Labels come only from fixed sets: the folder's endpoints (`endpoint=""` for a
request that names none), status codes, TLS groups, suites and alerts, and the
callers the keys file names. A path or a param never becomes a label, so no
client can grow the series.

## Traces

`--otlp-endpoint http://127.0.0.1:4318` sends OpenTelemetry traces to a
collector, OTLP over HTTP in protobuf, to `<base>/v1/traces`:

- **Spans:** one server span per request (`GET /v1/q/<endpoint>`), with
  `kernel.acquire` (the wait for a kernel) and `kernel.run` under it when a kernel
  ran. Attributes follow OpenTelemetry's HTTP and TLS conventions, plus the
  caller, endpoint, rows, cache use and the kernel's pid; never a param, the
  query string or a key. A 5xx marks the span as an error. `/healthz` is not
  traced.
- **Context:** a request's W3C `traceparent` joins the caller's trace: its trace
  id becomes the request's, in the answer and the log too, and its sampled flag
  decides. Without one, `--otlp-sample 0.1` keeps that share of trace ids (1 by
  default).
- **Cost:** a request's thread encodes its spans once and queues them, never
  waiting on the network; a background thread sends a batch every 2 s. A
  collector that is down or slow costs spans, counted in `vent_otlp_spans_total`
  and logged once, never a request's time.
- **Plain HTTP only:** run a collector agent beside vent, which forwards over its
  own TLS. std's TLS client trusts the certificates it parses, so vent does not
  send HTTPS until it has a client of its own.

`tests/otel/run.sh` checks the spans against the OpenTelemetry Collector itself.

## Callers

`--keys keys.txt` names who may call and what. Each line is one caller:

```text
# name    key's SHA-256, or `cert`   endpoints it may call    options
reports   3f1c...e9                  finance/*
ops       a27b...04                  *
alice     cert                       finance/*,hr/headcount
partner   9c0d...71                  funds/*,fuel/*           budget=500 rate=60/m timeout=10s scan=2GiB rows=5000
```

- **API keys** go in `Authorization: Bearer <key>`. `vent key new <name> --keys
  keys.txt --grant GLOB` makes one, prints it once and writes its line; the file
  holds no secret. `vent key revoke <name>` removes it. Each change rewrites the
  file whole, under a lock, so concurrent runs and a reload in between never see
  half of it. It keeps the file's mode and owner, and refuses a change when the
  owner cannot be kept (run it as the owner or as root); a symlink is followed.
- **Client certificates** (mutual TLS): with `--tls-client-ca ca.pem` vent asks
  every client for a certificate. One that reaches the CA file is the caller its
  common name lists (`vent key new alice --cert --grant ...`); a certificate whose
  name is not listed is refused, as is one with two common names. A client may
  send none and use a key instead.
- **What a chain must meet** (RFC 5280): the client's certificate is no CA, and
  its key usage and extended key usage, when present, allow signing and client
  authentication; each intermediate is a CA allowed to sign certificates, within
  its path length; no SHA-1 signature and no RSA key under 2048 bits. vent refuses
  name constraints and unknown critical extensions, which it cannot honour, and a
  CA file holding such a CA does not start.
- **Grants** are endpoint globs: `*` matches any run of characters, `/` included,
  so `finance/*` is everything under `finance/` and `*` is everything.
- **Answers:** a caller who is not known gets 401, even for a path that does not
  exist; a known one gets 403 for an endpoint outside its grants; `GET /v1/q`
  lists only the endpoints the caller may call. `/healthz` stays open.
- **Options** limit a caller, each at most once:
  - `budget=<credits>`: what it may spend a calendar month (UTC). A request past
    it gets 429 `budget_exhausted`, with the day it renews and `Retry-After`.
  - `rate=<n>/<s|m|h|d>`: requests in that time on each vent; past it, 429
    `rate_limited` with `Retry-After`. A burst of `n` passes, then one request
    per share of the window.
  - `timeout=<duration>`: how long one run may take, below `--timeout`; past it,
    504 `timeout`.
  - `scan=<size>`: the bytes one run may read from files, stores and URLs; past
    it the run is stopped and answered 422 `scan_limit`. A run is watched while
    it goes, so one that finishes first is answered.
  - `rows=<n>`: the rows one answer holds, below `--max-rows`.
  - `sql=yes`: it may send its own SQL (see below).
  - `cost=<yes|no>`: whether its answers carry `stats.cost`. When not given, a
    caller with attributes is not told: what a run read can tell of rows the
    caller may not see, since a value that is there costs more to look for than
    one that is not. The time an answer takes can still hint at it.
- **Attributes** say who a caller is, for rules on what it may see:
  `attr.role=analyst attr.state=SP`, up to 32 of them. A name takes lower-case
  letters, digits and `_`, and does not end in `_list`; a value takes no spaces. Callers with the same
  attributes are of one profile: the response cache keeps each profile's answers
  apart, so one is never answered with rows another was given. What they decide is
  in the [SQL rules](#who-sees-what); by themselves attributes hide nothing. A vent older than them refuses a keys file that has
  any, so update every vent before giving the first.

  `vent key new ... --set budget=500 --set attr.role=analyst` gives options to a new caller, and
  `vent key set <name> --keys keys.txt --set rate=10/s --set budget=` changes
  them (`name=` takes one off; `--grant` replaces the grants).
- **Credits** are what a caller's runs cost: by default 1 a CPU second, 1 a GiB
  read and 1 a GiB answered (`--credit-weights cpu_s=1,read_gib=1,out_gib=1`).
  Each answer's `stats.cost` says what its run cost, in those units and in
  credits, to a caller that is told (`cost=`). An answer from the response cache costs nothing; every request counts
  toward `rate`. vent keeps the raw sums by day and works credits out when asked,
  so new weights re-price the month already spent.
- **Several vents** behind one proxy share a budget through `--usage-dir DIR`:
  each writes its callers' days to `DIR/<instance>.json` (`--instance`, its
  `--listen` address by default) every 2 s and reads the others', so a budget
  counts every vent's use, a few seconds late at worst. A vent that restarts reads
  its own file back. Without `--usage-dir` the month lives in memory and a
  restart forgets it.
- **Admin API:** `--admin-listen 127.0.0.1:9465` serves the callers to a
  dashboard or a tool, in plain HTTP. Off loopback it takes
  `--admin-token-file`, a bearer token of 16 characters or more, since whoever
  reaches it may make keys.

  ```text
  GET    /v1/callers                every caller, its grants, its options and its month
  POST   /v1/callers                {"name","grants":[...],"options":{...},"cert":false}: answers its key once
  PATCH  /v1/callers/<name>         {"grants":[...],"options":{"budget":1000,"rate":null}}: null takes one off
  DELETE /v1/callers/<name>         revokes it
  GET    /v1/usage?caller=&from=&to=  use by UTC day (YYYY-MM-DD), this month by default
  ```

  Each change goes through the same lock and rename as `vent key`; the vent
  serving the API takes it at once, the others within a second.
- **Reload:** a changed keys file is read again within a second (and on
  `kill -HUP`, with the certificate); a key revoked is refused from the next
  request. The client CA file is read once, at start: restart vent to change it.
- **Start:** a non-loopback address needs `--keys`, or `--public` to serve every
  endpoint to anyone on purpose.
- **Audit:** each request's log line names the caller (`who`, `auth`: key or
  cert, never the key itself) and carries `params_hmac`, an HMAC of the bound
  params under a key vent makes at start and never writes anywhere, so equal
  requests of one run can be matched without the log keeping what they asked,
  and a param (a date, a small id) cannot be guessed back from the log. A restart
  makes a new key: the same params match within one run only.

## HTTPS

vent's TLS is its own, written on Zig's standard crypto, with no dependency:

- **TLS 1.3 only.** A full handshake every time: no session tickets, so no
  resumption and no 0-RTT data to replay.
- **Key exchange, hybrid post-quantum first:** X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024, then X25519, P-256, P-384. A hybrid holds while either of its
  halves does, so traffic recorded today stays sealed against a future quantum
  computer. A client that lists a hybrid group but sent no share for it is asked
  for one (HelloRetryRequest) rather than settled with a classical share.
  `--tls-pq-only` refuses clients with no hybrid group.
- **Suites:** AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM, in that order.
- **Certificates:** ECDSA P-256 or P-384, or Ed25519, as PEM (PKCS#8 or SEC1 keys);
  RSA and encrypted keys are refused at start, as is a key that is not the
  certificate's and a certificate that is not valid now. Let's Encrypt issues
  ECDSA certificates (`--key-type ecdsa` in certbot).
- **Renewal:** `kill -HUP` reloads the certificate and key; a file that no longer
  loads keeps the one in use, and the log says why.
- **Logs:** each request line carries `tls_group` and `tls_suite`, so how much
  traffic is post-quantum shows in the logs.
- **Client certificates:** ECDSA P-256 and P-384, Ed25519 and RSA (RSA-PSS in
  CertificateVerify), with intermediates; every issuer on the way must be a CA.
  Certificates from the network are parsed by vent's own bounds-checked reader:
  std's trusts its input.

Post-quantum signatures (ML-DSA certificates) are not served yet: browsers and
public CAs do not take them yet.

## Security

- Clients run only the SQL files the operator wrote.
- The HTTP parser is strict (RFC 9112): a bare LF, a folded header, two
  Content-Lengths, any Transfer-Encoding and a missing Host are refused, so no
  proxy in front reads a request differently. Heads, bodies and slow clients are
  bounded.
- Plain HTTP is served on loopback only (`127.0.0.1`, `::1`); every other address
  takes HTTPS, and callers who prove who they are (or `--public`).
- The TLS record layer refuses what RFC 8446 forbids at each step (a plaintext
  record after the keys, a handshake message across a key change, an oversized
  record, a run of empty records) with the matching alert.
- **Connections that wait cost no worker.** One epoll thread holds every
  connection that is not being served: a new one until its first bytes, an idle
  one between requests (an idle TLS connection keeps only its keys, under 1 KiB),
  and one whose request is half in. A worker reads what has arrived and no more:
  a head, a body or a TLS record that stops half in goes back to the poller with
  its bytes, within `--max-pending` (64MiB) in all, until the rest arrives or its
  deadline passes (head 10 s from its first byte, body 30 s), when it is answered
  408. A client that sends slowly costs memory, not a worker.
  `--connections` (64) is the requests served at once; `--max-connections` (4096,
  lowered to fit the open-file limit, which vent raises to its hard limit) the
  connections open at once.
- **Per address** (an IPv6 /64 counts as one; loopback is exempt): at most
  `--per-ip` (32) connections and `--per-ip-rate` (20) new ones a second, twice
  that at once. A connection past a limit is closed at accept, unanswered, and
  counted in `vent_connections_refused_total`. At most half the workers
  handshake at once, so a flood of handshakes leaves workers for the clients
  already in, and at most `--per-ip-workers` (an eighth of the workers) serve one
  address at once: its other connections wait their turn, so a few addresses
  slow to handshake or to read their answers, the waits a worker still does,
  cannot take every worker.
- **Behind a proxy.** Each log line names the `client`, the connection's address.
  `--trusted-proxy 127.0.0.1` (addresses or CIDR ranges, comma-separated or
  repeated) names the proxies whose `X-Forwarded-For` vent believes: from one of
  them, the client is the rightmost address in the header that is not itself a
  trusted proxy, and the proxy is logged as `peer`. An entry that is not an
  address ends the search and the connection's address stands; from any other
  address the header is ignored, so a client cannot choose what the log says of
  it. Traces carry the same as `client.address` and `network.peer.address`. The
  per-address limits still count connections, which a proxy shares among its
  clients, so behind one they apply to the proxy (or to nothing, from loopback):
  limits per client belong in the proxy.

## Feeds

`vent cdc feeds/` runs every `.sql` file under `feeds/` as a feed: basalt reads,
merges and writes, and vent schedules each feed, gives it its own kernel and
reports on it. It keeps no state: a feed's position lives in its target table.
The rules of `vent http`'s folder hold (names, `_` modules, everything checked by
basalt before anything runs), and the first line of a feed may hold its schedule:

```sql
-- @cdc every=1s idle=5s timeout=280s paused=false
```

| Setting | Default | Meaning |
|---|---|---|
| `every` | `5s` | Wait after a run that loaded rows |
| `idle` | `30s` | Longest wait while nothing changes; a run that loads nothing backs off from `every` to it |
| `timeout` | `280s` | A run past this is cancelled, and the feed halts until its SQL changes or vent restarts |
| `paused` | `false` | Does not run the feed |

A failed run backs off from `every` (at least 1s) for an error basalt calls
transient, from 30s for any other, doubling up to 5 minutes. A feed's first load
(until it first loads) runs in `--heavy-slots` (1), the rest in `--poll-slots`
(4), so a long backfill never holds up the feeds caught up.

```console
$ vent check cdc feeds/                  # each feed and its schedule
$ vent cdc feeds/ --listen 0.0.0.0:9100 --secrets-dir /run/secrets
```

- **Secrets.** Each file in `--secrets-dir` is an environment variable of the
  kernels, named by the file, read before each run, so a rotated secret reaches
  the next one (a feed reads it with `LET k = env('NAME')`). `GITHUB_TOKEN` never
  reaches a kernel.
- **Kernels.** A feed keeps its kernel while its file, its modules and its
  secrets stay the same; a run that fails, times out or is stopped closes it.
  `--kernel-threads` (1) sizes each. What a kernel logs goes to vent's log at
  basalt's level, with `"from":"basalt"`, the feed and the version it runs.
- **Reloads.** SIGHUP, and `--watch 10s` when a file changes, load the folder
  again and run it once basalt accepts every file; a changed feed starts afresh,
  an unchanged one keeps its schedule, a removed one stops. A folder basalt
  refuses leaves the last good one running.
- **Probes and metrics.** `--listen` (127.0.0.1:9100) serves `/healthz`,
  `/readyz` (503 until feeds run, then their version) and `/metrics`:
  `cdc_runs_total{feed,result}` (`loaded`, `quiet`, `failed`, `timeout`,
  `stopped`), `cdc_rows_total`, `cdc_loads_failed_total` (loads a
  `FOR EACH ... ON ERROR CONTINUE` went on past), `cdc_last_success_timestamp_seconds`,
  `cdc_halted`, `cdc_paused`, `cdc_version_info{commit}`, `cdc_commit_rejected`
  and `cdc_last_sync_timestamp_seconds`, the names basalt-cdc uses. With
  `--otlp-endpoint` each run is a span.
- **From GitHub.** `vent cdc --repo acme/feeds` runs the feeds of a repository
  instead of a folder: every `--sync` (60s) it lists the newest commits of
  `--ref` (main) and puts in use the newest one basalt accepts, unpacked under
  `--work-dir`; a commit basalt refuses is remembered and the one before it runs
  on (`cdc_commit_rejected` 1). `/readyz` answers 503 until a commit is in use;
  SIGHUP reads the repository at once. A private repository takes a token in
  `--github-token-file` (read before each request) or `GITHUB_TOKEN`; it is sent
  to the API's own origin only, never on the tarball's redirect.
  `--github-api` points at GitHub Enterprise.
- **Admin commands.** `vent cdc status` lists each feed: its state, how its last
  run ended and when, when it runs next, its rows and its last error. `vent cdc
  run <feed>` runs one at once, `pause <feed>` stops scheduling it (until
  `resume` or a restart: the `paused=true` header is the lasting switch),
  `resume <feed>` undoes that and lifts a timeout's halt, and `reload` reads the
  folder or the repository now. They talk to `--admin-listen` (127.0.0.1:9101,
  `off` to close it), plain HTTP on loopback only, as whoever reaches it may
  stop a feed: in Kubernetes, `kubectl exec <pod> -- vent cdc status`, or
  `kubectl port-forward` and `--admin`. `status --json` gives the API's answer
  (`GET /v1/feeds`) as it is.

  ```console
  $ vent cdc status
  version 9dda01115a65eab9
  FEED   STATE                 LAST     ENDED   NEXT    ROWS  ERROR
  fails  waiting (first load)  failed   4s ago  in 25s  0     CAST: 'x0' is not an INT: ...
  loads  waiting               loaded   0s ago  in 0s   15
  slow   halted                timeout  3s ago  -       0     the run passed its timeout
  ```
- **One writer.** Two `vent cdc` on the same feeds would run each twice into its
  target, so keep one replica and replace it stopped first (Kubernetes'
  `strategy: Recreate`). SIGTERM cancels the runs in flight (basalt commits a load
  whole, so none is left half written) and exits once they stopped.

## Image

`docker build -t vent .` builds one static image, for amd64 or arm64, with vent
and a pinned basalt (each checked by sha256), on a distroless base with the
system CAs and a non-root user. It serves either use:

```console
$ docker run -d -p 8443:8443 -v "$PWD/queries:/queries:ro" -v "$PWD/tls:/tls:ro" \
    vent http /queries --listen 0.0.0.0:8443 --tls-cert /tls/fullchain.pem --tls-key /tls/key.pem --keys /tls/keys.txt
$ docker run -d -p 9100:9100 --read-only --tmpfs /tmp -v /run/secrets/feeds:/secrets:ro \
    vent cdc --repo acme/feeds --listen 0.0.0.0:9100 --secrets-dir /secrets
```

## Development

Zig 0.15.2. The end-to-end tests run real kernels: put `basalt` on the PATH or set
`VENT_BASALT`.

```console
zig build                     # zig-out/bin/vent
zig build test-unit           # unit tests beside the code
zig build test-e2e            # tests/e2e against basalt kernels
zig build test                # both
zig fmt --check src tests build.zig
tests/interop/run.sh          # TLS against OpenSSL 3.5+ s_client and curl
tests/tlsfuzzer/run.sh        # TLS 1.3 conformance, tlsfuzzer in Docker
tests/otel/run.sh             # traces against the OpenTelemetry Collector, in Docker
zig build test-unit -Dllvm=true -Dtest-filter="fuzz: request.parse" --fuzz
zig build -Doptimize=ReleaseFast -Dtarget=x86_64-linux-musl -Dcpu=x86_64_v3+aes+pclmul -Dstrip=true
```

Release builds target what basalt's release assets do, since vent runs beside
basalt: `x86_64_v3+aes+pclmul` (AVX2, Haswell, Zen and on), `baseline` for any
64-bit x86, `x86_64_v4+aes+pclmul`, and `aarch64-linux-musl` at `baseline`. The
v3 build does TLS records with AES-NI and PCLMUL instead of in software.

The interop script runs every certificate type, group and suite against OpenSSL,
with the HelloRetryRequest, `--tls-pq-only`, the TLS 1.2 and ALPN refusals, a
KeyUpdate, and mutual TLS with every client fixture (`tests/tls/make-clients.sh`
makes them), keys made by `vent key`, and a key revoked over SIGHUP, then the
log file and /metrics. The TLS key schedule and record layer are checked against
RFC 8448's traces in the unit tests.

The tlsfuzzer script runs, with tlsfuzzer and tlslite-ng pinned, the 23 TLS 1.3
scripts whose every probe vent must pass (ML-KEM hybrids, HelloRetryRequest,
KeyUpdate, record limits and padding, ChangeCipherSpec, 0-RTT skipping, legacy
versions, extension handling, Finished): what vent leaves out on purpose
(x448, secp521r1, brainpool, FFDHE, CCM, tickets, PSK, TLS 1.2, RSA keys) is not.

Fuzz targets (`fuzz:` tests: the HTTP parser, the query string, traceparent, the
ClientHello, x509, the keys file, JSON and protobuf strings, and a whole TLS
handshake) run their seeds in every test run; `--fuzz` searches past them. Zig
0.15.2's fuzzer needs `-Dllvm=true`, one target at a time.

How changes are named and releases numbered: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT
