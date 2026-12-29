# Traces

`--otlp-endpoint http://127.0.0.1:4318` sends OpenTelemetry traces to a
collector, OTLP over HTTP in protobuf, to `<base>/v1/traces`:

- **Spans:** one server span per request (`GET /v1/q/<endpoint>`), with
  `kernel.acquire` (the wait for a kernel) and `kernel.run` under it when a kernel
  ran. Attributes follow OpenTelemetry's HTTP and TLS conventions, plus the
  caller, endpoint, rows, cache use and the kernel's pid; never a param, the
  query string or a key. A 5xx marks the span as an error. `/healthz` is not
  traced.
- **Context:** a request's W3C `traceparent` joins the caller's trace: its trace
  id becomes the request's, in the answer and the log too, and its sampled flag
  decides. Without one, `--otlp-sample 0.1` keeps that share of trace ids (1 by
  default).
- **Cost:** a request's thread encodes its spans once and queues them, never
  waiting on the network; a background thread sends a batch every 2 s. A
  collector that is down or slow costs spans, counted in `vent_otlp_spans_total`
  and logged once, never a request's time.
- **Plain HTTP only:** run a collector agent beside vent, which forwards over its
  own TLS. std's TLS client trusts the certificates it parses, so vent does not
  send HTTPS until it has a client of its own.

`tests/otel/run.sh` checks the spans against the OpenTelemetry Collector itself.
