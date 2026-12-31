# A cache several vents share

Each vent keeps its answers in its own memory. Behind a load balancer that sends a
repeated question to another vent, the query runs again. With `--cache-shared` the
vents also keep them in a [Valkey](https://valkey.io) or Redis server, so each
answers what any of them ran:

```console
$ vent http queries --cache-ttl 60s \
    --cache-shared redis://vent@10.0.0.5:6379 --cache-password-file /etc/vent/cache.password
```

A request looks in the vent's own memory first, then in the shared cache, and only
then runs its query.

- **It never fails a request.** A server that is down or slow costs one request half
  a second at most; it is then left alone and tried again every five seconds, and
  queries run as without it. The log says when it stops answering and when it is back.
- **Requests do not wait to store.** Answers are sent by a thread of their own, and
  dropped when it falls behind.
- **How old an answer may be** is `--cache-ttl`, counted from when its query ran,
  whichever vent keeps it. The machines' clocks must agree to within a second or so.
- **Who sees what holds.** An answer is found again only by a caller whose attributes
  are the same, for the same version of the file, row limit, format and params.
  Keys, rates and budgets are checked before any cache is.
- **Answers over 16 MiB** are not shared.

| Option | Meaning | Default |
|---|---|---|
| `--cache-shared` | `redis://[user@]host[:port][/db]` (or `valkey://`) | none |
| `--cache-password-file` | a file with the password, so that it is on no command line | none |
| `--cache-prefix` | what the keys start with | `vent` |

**One prefix for one set of data.** Vents that share a server and a prefix must serve
the same data: an answer is known by its file's text, not by what the file reads. Give
staging and production, whose relative paths or environments differ, a prefix each.

**Keep the server private.** It holds the rows of the answers, and whoever can write to
it decides what vent answers. vent speaks to it in plain TCP: put it on the same
machine or a private network, with a password, and never on the internet. The keys are
SHA-256 digests, so they show no param.

**Let it evict.** It needs no persistence, and a limit on its memory:

```console
$ valkey-server --save '' --maxmemory 1gb --maxmemory-policy allkeys-lru --requirepass "$PASSWORD"
```

A user of its own needs only this:

```text
ACL SETUSER vent on >PASSWORD ~vent:* +get +set +select
```

`/metrics` has `vent_shared_cache_up`, `vent_shared_cache_reads_total` by outcome,
`vent_shared_cache_writes_total` and `vent_shared_cache_errors_total`.
