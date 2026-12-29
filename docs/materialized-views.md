# Materialized views: local copies

A query over an object store waits on the network. A view declared
`MATERIALIZED` is kept copied on vent's disk, and `--store DIR` says where:

```sql
CREATE MATERIALIZED VIEW jobs_city REFRESH EVERY 1 MINUTE
  AS SELECT * FROM 's3://data/serve/jobs_city.parquet';
```

```sh
vent http queries --sql-prelude prelude.sql --store /srv/vent/store --store-keep-free 40GiB
```

- **Nothing else runs or changes.** vent asks basalt to bring each view up to date
  when it is due; only what changed is fetched. Every query of the view, and every
  endpoint that reads the same path or a file of the same folder, is answered from
  the copy.
- **How old an answer may be:** a copy answers until twice its interval after the last
  check that found it current, and five minutes at least. Past that queries read the
  source again. When the source cannot be reached, the last copy answers.
- **A refresh is a new version.** Queries under way finish on the one they began with,
  a folder changes as a whole, and old versions go once no query needs them.
- **Disk:** a copy that would leave less than `--store-keep-free` (10GiB) is not made,
  and its view is read from its source.
- **What it copies:** one file or folder as it is, `SELECT * FROM '<path>'`. Columns,
  filters and joins go in a plain view that reads it.
- **Several vents** on one machine share a store: one refreshes, the others stand by
  and take over when it is gone.
- Without `--store` a materialized view is a plain view. The store holds every row of
  every copy: keep its folder as private as the data. [Rules](access-rules.md) hold
  over copies as over sources.

`/metrics` has `vent_store_checked_timestamp_seconds` and
`vent_store_limit_seconds` by view (alert when the first is older than the second),
`vent_store_view_outcome`, `vent_store_refreshes_total`,
`vent_store_copied_bytes_total` and `vent_store_reads_total` by what served them.
It needs a basalt with materialized views.
