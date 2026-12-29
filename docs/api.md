# The API

| Request | Answer |
|---|---|
| `GET /v1/q/<name>?k=v` | runs `<name>.sql` with the query string's params |
| `POST /v1/q/<name>` with `{"params":{...}}` | the same, params from the body |
| `<METHOD> /v1/q/<name>` | runs a file whose first line is `-- @http <METHOD>` ([Methods and answers](methods.md)) |
| `GET /v1/q` | every endpoint, its methods, answer types, params, their types, defaults and doc comments |
| `GET /healthz` | `{"ok":true}` |
| `POST /mcp` | the endpoints as MCP tools ([MCP](mcp.md)) |
| `POST /v1/sql` with `{"sql":"...","params":{...}}` | the caller's own query over the tables the prelude serves ([SQL](sql.md)) |
| `GET /v1/sql?q=...&k=v` | the same, the params strings from the query string |
| `GET /v1/sql/tables` | the tables SQL may read, their docs and columns |

A run answers `{"rows":[...],"stats":{...},"trace_id":"..."}`. The rows are
basalt's own JSON (decimals as strings, so no digit is lost). An error answers
`{"error":{"status":400,"code":"bad_param","msg":"param `desde` is required: a date"},"trace_id":"..."}`.

| Status | Code | When |
|---|---|---|
| 400 | `bad_param`, `bad_request` | an unknown, repeated or missing param, a value not of its type, a malformed body |
| 404 | `not_found` | no such endpoint |
| 4xx | the script's own | a `THROW '<status> <code>: <text>'` fired ([below](methods.md#statuses-from-the-script)) |
| 405 | `method_not_allowed` | not GET or POST, or not the method its `-- @http` line names |
| 406 | `not_acceptable` | Accept names none of the endpoint's answer types |
| 415 | `unsupported_media_type` | a body that is not `application/json` |
| 422 | `scan_limit` | a run read past the caller's `scan=` limit |
| 429 | `rate_limited`, `budget_exhausted` | the caller's `rate=` or monthly `budget=` is spent ([Callers](callers.md)) |
| 500 | `query_failed` | the query failed; the reason is in the server log under the trace id |
| 500 | `endpoint_shape` | the file gave more than one result |
| 502 | `kernel_failed` | the kernel stopped during the run |
| 503 | `busy`, `unavailable` | every kernel of the endpoint is busy, or a source is down (transient) |
| 504 | `timeout` | the query ran past `--timeout` (or the caller's `timeout=`) and was cancelled |

What basalt says about a failed query goes to the log, never to the client: it can
name files, hosts and tables the caller has no business seeing.
