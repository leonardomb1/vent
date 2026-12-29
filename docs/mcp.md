# AI assistants (MCP)

vent is also a [Model Context Protocol](https://modelcontextprotocol.io) server,
so an AI assistant can use the data. A tool list and its answers take room in the
assistant's context, so both are kept small: five tools, however many endpoints
and tables there are.

| Tool | Arguments | Answers |
|---|---|---|
| `find` | `words` | the endpoints and SQL tables they match, best first, each with its comment; without words, every name |
| `describe` | `names` | an endpoint's params, their types and defaults; a table's columns and types |
| `run` | `name`, `params`, `limit` | an endpoint's rows; `name` as `find` gives it, or a filled path (`orders/42`) |
| `sql` | `sql`, `params`, `limit` | the rows of the assistant's own query, for a caller that may send SQL ([SQL](sql.md)) |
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
