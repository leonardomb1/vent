# Callers and keys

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
  in the [SQL rules](access-rules.md); by themselves attributes hide nothing. A vent older than them refuses a keys file that has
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
