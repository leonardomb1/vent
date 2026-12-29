# Metrics

`--metrics-listen 127.0.0.1:9464` serves Prometheus `/metrics` on its own
address, in plain HTTP as exporters do; keep it on loopback or behind a firewall.

- **Requests:** `vent_requests_total{endpoint,code}`,
  `vent_request_duration_seconds` and `vent_queue_wait_seconds` (histograms, by
  endpoint), `vent_rows_total`, response-cache and scan-cache hits and misses.
- **Kernels:** busy and idle by endpoint, requests waiting, kernels started and
  lost, the limit, and the kernels' resident memory together.
- **Connections and TLS:** connections open, idle, accepted, refused by limit,
  and the workers for them; handshakes by group and suite, failures by the alert
  sent.
- **Process:** start time, memory, CPU, open files, version; reloads of the keys
  file, the certificate and the folder by result; OTLP spans exported and dropped.
- **Cost:** by endpoint, the CPU time its runs took
  (`vent_kernel_cpu_seconds_total`), the bytes they read
  (`vent_read_bytes_total`) and the bytes of their results
  (`vent_result_bytes_total`).
- **Callers** (with `--keys`): by caller, requests let through and refused,
  CPU time, bytes read, result bytes and rows on this vent
  (`vent_caller_*_total`); for a caller with a budget, the budget
  (`vent_caller_budget_credits`) and what it spent this month on every vent
  (`vent_caller_month_credits`, the same on each vent: take the max).

Labels come only from fixed sets: the folder's endpoints (`endpoint=""` for a
request that names none), status codes, TLS groups, suites and alerts, and the
callers the keys file names. A path or a param never becomes a label, so no
client can grow the series.
