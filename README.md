# vent

vent serves a folder of [basalt](https://github.com/leonardomb1/basalt) SQL files
as a JSON HTTP API. basalt is the data plane; vent is the control plane in front
of it: it runs a pool of `basalt kernel` processes, checks every request before a
kernel sees it, and answers in JSON. One static binary, no dependencies, written
in Zig.

Clients never send SQL. The operator writes the SQL files; clients call them by
name and pass their `PARAM`s.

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
$ vent serve queries/
$ curl 'http://127.0.0.1:8080/v1/q/finance/revenue?desde=1995-01-01'
{"rows":[{"l_shipmode":"AIR","revenue":"4750920069.8284","n":130569},{"l_shipmode":"FOB",...},...],
 "stats":{"rows":7,"truncated":false,"elapsed_ms":27,"query_ms":26,"cached":false},
 "trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}
$ curl -X POST -H 'Content-Type: application/json' \
       -d '{"params":{"desde":"1995-01-01"}}' http://127.0.0.1:8080/v1/q/finance/revenue
```

`vent check queries/` loads the folder as `serve` would and lists what it would
serve. `vent help` lists every option.

## The API

| Request | Answer |
|---|---|
| `GET /v1/q/<name>?k=v` | runs `<name>.sql` with the query string's params |
| `POST /v1/q/<name>` with `{"params":{...}}` | the same, params from the body |
| `GET /v1/q` | every endpoint, its params, their types, defaults and doc comments |
| `GET /healthz` | `{"ok":true}` |

A run answers `{"rows":[...],"stats":{...},"trace_id":"..."}`. The rows are
basalt's own JSON (decimals as strings, so no digit is lost). An error answers
`{"error":{"status":400,"code":"bad_param","msg":"param `desde` is required: a date"},"trace_id":"..."}`.

| Status | Code | When |
|---|---|---|
| 400 | `bad_param`, `bad_request` | an unknown, repeated or missing param, a value not of its type, a malformed body |
| 404 | `not_found` | no such endpoint |
| 405 | `method_not_allowed` | not GET or POST |
| 500 | `query_failed` | the query failed; the reason is in the server log under the trace id |
| 500 | `endpoint_shape` | the file gave more than one result |
| 502 | `kernel_failed` | the kernel stopped during the run |
| 503 | `busy`, `unavailable` | every kernel of the endpoint is busy, or a source is down (transient) |
| 504 | `timeout` | the query ran past `--timeout` and was cancelled |

What basalt says about a failed query goes to the log, never to the client: it can
name files, hosts and tables the caller has no business seeing.

## Writing endpoints

- **Names.** `finance/revenue.sql` is served at `/v1/q/finance/revenue`. A name takes
  letters, digits, `-` and `_`. A file or folder whose name starts with `_` or `.`
  is not served, so a module other files `@include` stays private.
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
  by a client. Files are read once; a change needs a restart.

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
  endpoint and its params, within `--cache-size`. `--scan-cache 2GiB` (a basalt
  newer than 0.17.1) has each kernel keep the files it read in memory, validated
  against the file's version on every read, so any params are served from memory.
- **Logs.** One JSON line per request on stderr: trace id, endpoint, status, rows,
  bytes, milliseconds. Param values are never logged.

## Security

- Clients run only the SQL files the operator wrote.
- The HTTP parser is strict (RFC 9112): a bare LF, a folded header, two
  Content-Lengths, any Transfer-Encoding and a missing Host are refused, so no
  proxy in front reads a request differently. Heads, bodies and slow clients are
  bounded.
- Plain HTTP is served on loopback only (`127.0.0.1`, `::1`). Until vent speaks TLS
  itself, reach it from elsewhere through a TLS proxy on the same host.

Planned: TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768), API keys
and mutual TLS, and OpenTelemetry traces and Prometheus metrics.

## Development

Zig 0.15.2. The end-to-end tests run real kernels: put `basalt` on the PATH or set
`VENT_BASALT`.

```console
zig build                     # zig-out/bin/vent
zig build test-unit           # unit tests beside the code
zig build test-e2e            # tests/e2e against basalt kernels
zig build test                # both
zig fmt --check src tests build.zig
```

How changes are named and releases numbered: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT
