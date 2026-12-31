# How it runs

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
- **Sharing the cache.** Several vents, on one machine or many, can keep their
  answers in one [Valkey or Redis](shared-cache.md), so each answers what another ran.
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
