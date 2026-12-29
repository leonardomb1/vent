# Feeds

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
