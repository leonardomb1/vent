#!/usr/bin/env bash
# vent's traces against the OpenTelemetry Collector itself: the collector's OTLP
# HTTP receiver must take every batch vent sends, and its debug exporter must show
# the spans with their names, parent, attributes and the caller's trace id.
# Needs Docker, and basalt on the PATH or VENT_BASALT.
#
#   tests/otel/run.sh [path/to/vent]      (default zig-out/bin/vent)

set -u
cd "$(dirname "$0")/../.."
VENT=${1:-zig-out/bin/vent}
IMAGE=${OTELCOL_IMAGE:-otel/opentelemetry-collector:0.167.0}
PORT=${PORT:-18480}
OTLP_PORT=${OTLP_PORT:-14318}
BASALT_ARG=()
[ -n "${VENT_BASALT:-}" ] && BASALT_ARG=(--basalt "$VENT_BASALT")
pass=0
fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
has() { grep -qF -- "$2" <<<"$1" && ok || bad "$3: no \`$2\`"; }

dir=$(mktemp -d)
cat >"$dir/config.yaml" <<'YAML'
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  debug:
    verbosity: detailed
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
YAML
chmod 644 "$dir/config.yaml"
name=vent-otelcol-$$
cleanup() {
    [ -n "${vpid:-}" ] && kill "$vpid" 2>/dev/null
    docker rm -f "$name" >/dev/null 2>&1
    rm -rf "$dir"
}
trap cleanup EXIT
docker run -d --name "$name" -p "127.0.0.1:$OTLP_PORT:4318" -v "$dir/config.yaml:/etc/otelcol/config.yaml:ro" "$IMAGE" >/dev/null || exit 1
up=
for _ in $(seq 50); do
    curl -s -o /dev/null -X POST -H 'Content-Type: application/x-protobuf' --data-binary '' "http://127.0.0.1:$OTLP_PORT/v1/traces" && up=1 && break
    sleep 0.2
done
[ -n "$up" ] || { echo "the collector did not start:"; docker logs "$name" 2>&1 | tail -5; exit 1; }

"$VENT" serve tests/e2e/queries --listen "127.0.0.1:$PORT" --kernels 2 --log-level warn --otlp-endpoint "http://127.0.0.1:$OTLP_PORT" "${BASALT_ARG[@]}" >/dev/null 2>"$dir/vent.err" &
vpid=$!
for _ in $(seq 50); do
    curl -s -o /dev/null "http://127.0.0.1:$PORT/healthz" && break
    sleep 0.1
done
tp=00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
curl -s -o /dev/null -H "traceparent: $tp" "http://127.0.0.1:$PORT/v1/q/finance/revenue?desde=1995-01-01"
curl -s -o /dev/null "http://127.0.0.1:$PORT/v1/q/hello"
curl -s -o /dev/null "http://127.0.0.1:$PORT/v1/q/nope"
kill -TERM "$vpid"
wait "$vpid"
vpid=
sleep 1
out=$(docker logs "$name" 2>&1)

has "$out" "Trace ID       : 4bf92f3577b34da6a3ce929d0e0e4736" "the caller's trace id"
has "$out" "Parent ID      : 00f067aa0ba902b7" "the caller's span as parent"
has "$out" "Name           : GET /v1/q/finance/revenue" "the server span"
has "$out" "Name           : kernel.acquire" "the queue span"
has "$out" "Name           : kernel.run" "the kernel span"
has "$out" "Name           : GET /v1/q/hello" "a second request's span"
has "$out" "Kind           : Server" "server kind"
has "$out" "Kind           : Internal" "internal kind"
has "$out" "-> http.route: Str(/v1/q/finance/revenue)" "the route"
has "$out" "-> http.response.status_code: Int(200)" "the status"
has "$out" "-> http.response.status_code: Int(404)" "the 404"
has "$out" "-> vent.cached: Bool(false)" "a bool attribute"
has "$out" "-> service.name: Str(vent)" "the resource"
has "$out" "-> vent.kernel.pid: Int(" "the kernel's pid"
grep -q '1995-01-01' <<<"$out" && bad "a param reached the collector" || ok
grep -qi 'error' <<<"$out" && bad "the collector logged an error: $(grep -i -m1 error <<<"$out")" || ok
grep -q 'otlp export failing' "$dir/vent.err" && bad "vent logged export failures" || ok

if [ "$fail" -gt 0 ]; then
    echo "--- vent's log"
    tail -5 "$dir/vent.err"
    echo "--- the collector's log"
    tail -15 <<<"$out"
fi
echo "otel: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
