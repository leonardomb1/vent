# Methods and answers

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

## Rows in the body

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

## Statuses from the script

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
