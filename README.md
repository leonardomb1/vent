# vent

[![CI](https://github.com/leonardomb1/vent/actions/workflows/ci.yml/badge.svg)](https://github.com/leonardomb1/vent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/leonardomb1/vent)](https://github.com/leonardomb1/vent/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Turn a folder of SQL files into an API.** Each file becomes an HTTP endpoint and a
tool for AI assistants (MCP). [basalt](https://github.com/leonardomb1/basalt) runs the
SQL, over files, databases, data lakes and web APIs. vent is one small binary with
nothing else to install but basalt.

[Getting started](docs/getting-started.md) ·
[Writing endpoints](docs/writing-endpoints.md) ·
[AI assistants](docs/mcp.md) ·
[All the documentation](https://leonardomb1.github.io/vent/)

![A SQL file with a parameter is served by one command; curl gets its rows as JSON, a wrong value gets an error that says what is wrong, and the same file is found and run as a tool over MCP](.github/assets/demo.gif)

## Examples

`queries/survival.sql` reads a CSV on the web. Its comments become its documentation:

```sql
-- @http returns=json,csv
-- Who survived the Titanic, by sex and class.

-- The class travelled in: 1, 2 or 3.
PARAM class INT;

SELECT Sex AS sex, count(*) AS passengers, round(avg(Survived) * 100, 1) AS survived_pct
FROM 'https://raw.githubusercontent.com/datasciencedojo/datasets/master/titanic.csv'
WHERE Pclass = $class
GROUP BY Sex
ORDER BY sex;
```

```console
$ vent http queries &
$ curl -H 'Accept: text/csv' 'http://127.0.0.1:8080/v1/q/survival?class=3'
sex,passengers,survived_pct
female,144,50
male,347,13.5
```

For an assistant on the same machine, the same folder in its MCP settings:

```json
{"mcpServers": {"vent": {"command": "vent", "args": ["mcp", "/srv/queries"]}}}
```

For others, over HTTPS, with a key that opens only what you grant:

```console
$ vent key new reports --keys keys.txt --grant 'finance/*'
vent_6M3y...            # shown once; keys.txt keeps only its SHA-256
$ vent http queries --listen 0.0.0.0:8443 --tls-cert cert.pem --tls-key key.pem --keys keys.txt
```

## Install

vent runs on Linux and needs `basalt` on the PATH:

```console
curl -fsSL -o vent https://github.com/leonardomb1/vent/releases/latest/download/vent-x86_64-linux
curl -fsSL -o basalt https://github.com/leonardomb1/basalt/releases/latest/download/basalt-x86_64-linux
chmod +x vent basalt
```

Both also come for CPUs without AVX2 (`-x86_64-linux-baseline`), with AVX-512
(`-x86_64-linux-avx512`) and for 64-bit ARM (`-aarch64-linux`). There is a
[Dockerfile](docs/container.md) too.

## What it does

| | |
|---|---|
| **[Endpoints](docs/writing-endpoints.md)** | typed parameters, `orders/[id].sql` paths, files checked before they are served and reloaded when they change |
| **[Answers](docs/methods.md)** | JSON, CSV, Parquet, Arrow or Excel; endpoints that write, and take rows in the body |
| **[AI assistants](docs/mcp.md)** | five MCP tools, however many endpoints there are, so they take little of the assistant's context |
| **[SQL from callers](docs/sql.md)** | their own queries, in a sandbox, over the tables, [rows and columns](docs/access-rules.md) you allow |
| **[Callers](docs/callers.md)** | keys or client certificates, each with its grants, rate, budget and limits |
| **[HTTPS](docs/https.md)** | TLS 1.3 built in, with a post-quantum key exchange first |
| **[Speed](docs/how-it-runs.md)** | answers and files kept in memory, answers [shared by several vents](docs/shared-cache.md) through Valkey, [remote tables kept on disk](docs/materialized-views.md) |
| **[Watching it](docs/metrics.md)** | Prometheus metrics, [OpenTelemetry traces](docs/traces.md), a log line a request |
| **[Feeds](docs/feeds.md)** | `vent cdc` runs SQL files on a schedule, to keep tables in sync |

## Performance

Three queries over TPC-H's Parquet files at scale factor 1 (6 million `lineitem` rows), on
an 8-core server. Every request has parameters of its own, so no answer is a repeated one.
Median of a request / requests a second with 16 clients; bold is the best of each row.

| | vent¹ | vent | FastAPI + DuckDB² | ROAPI¹ | ROAPI |
|---|---|---|---|---|---|
| One customer's orders | **1.1 ms / 2,419** | 16.5 ms / 242 | 10.7 ms / 307 | 2.8 ms / 427 | 59 ms / 20 |
| Revenue between two dates | **11.8 ms / 308** | 29.0 ms / 121 | 25.1 ms / 108 | 32.9 ms / 52 | 229 ms / 6 |
| Top 10 customers (a join) | 52.3 ms / 45 | 32.2 ms / 101 | **22.2 ms / 140** | 49.9 ms / 38 | 94 ms / 19 |
| Memory | 4.2 GB | 2.2 GB | 2.9 GB | 1.7 GB | **0.8 GB** |

¹ With the data kept in memory: `--scan-cache 1GiB` in vent, `use_memory_table` in ROAPI.
² A service [written by hand](bench/fastapi_duckdb.py) for these three queries.

Asked for the same answers again, vent with `--cache-ttl` gives some 278,000 a second.
[Every figure and version](bench/results/2026-12-29-amd-ryzen-7-pro-8700ge.md);
[`bench/run.py`](bench/run.py) runs it yourself.

## Development

```console
zig build test
zig fmt --check src tests build.zig
```

Building needs [Zig 0.15.2](https://ziglang.org/download/), and the tests a `basalt` on the
PATH. [CONTRIBUTING.md](CONTRIBUTING.md) has the other test suites, how commits are named
and how releases are numbered. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
