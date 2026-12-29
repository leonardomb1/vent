# vent

vent is a front end to [basalt](https://github.com/leonardomb1/basalt) for a
folder of its SQL files. `vent http` serves the folder as a JSON HTTP API; `vent
cdc` runs each file as a feed on its own schedule, keeping tables in sync (see
[Feeds](feeds.md)). basalt is the data plane; vent is the control plane in front of
it: it runs `basalt kernel` processes, checks every file and every request before
a kernel sees it, and reports on them. One static binary, no dependencies, written
in Zig.

The operator writes the SQL files; clients call them by name and pass their
`PARAM`s. Clients send SQL of their own only where the operator allows it, over
the tables `--sql-prelude` names and in sandboxed kernels. vent speaks HTTPS itself, TLS 1.3 with hybrid
post-quantum key exchange first.

- [Getting started](getting-started.md): install vent and serve a first query.
- [Writing endpoints](writing-endpoints.md) and [Methods and answers](methods.md): what a
  SQL file can say about how it is called and what it answers.
- [AI assistants](mcp.md): the same folder as tools an assistant finds and runs.
- [SQL from callers](sql.md): let callers you trust send queries of their own.
- [Callers and keys](callers.md) and [HTTPS](https.md): before you open it to others.
