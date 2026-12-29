# SQL from callers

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
