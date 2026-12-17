#!/usr/bin/env bash
# TLS interop: vent's HTTPS against OpenSSL's s_client and curl, which must be
# built on OpenSSL 3.5 or newer for the hybrid post-quantum groups. For each
# identity in tests/tls it checks every group and suite vent offers, the
# HelloRetryRequest that obtains a hybrid share, --tls-pq-only, the refusals
# (TLS 1.2, ALPN without http/1.1), a KeyUpdate, and an HTTP request over each.
#
#   tests/interop/run.sh [path/to/vent]      (default zig-out/bin/vent)
#
# Needs basalt on the PATH or VENT_BASALT, as vent serve does.

set -u
cd "$(dirname "$0")/../.."
VENT=${1:-zig-out/bin/vent}
BASALT_ARG=()
[ -n "${VENT_BASALT:-}" ] && BASALT_ARG=(--basalt "$VENT_BASALT")
PORT=${PORT:-18443}
pass=0
fail=0
pids=()

cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }

start() {
    local port=$1 cert=$2 key=$3; shift 3
    "$VENT" serve tests/e2e/queries --listen "127.0.0.1:$port" --tls-cert "$cert" --tls-key "$key" --kernels 2 --log-level warn "${BASALT_ARG[@]}" "$@" >/dev/null 2>&1 &
    pids+=($!)
    for _ in $(seq 50); do
        curl -s -o /dev/null --cacert "$cert" "https://localhost:$port/healthz" && return 0
        sleep 0.1
    done
    echo "vent did not start on $port with $cert"
    exit 1
}

stop() { kill "${pids[-1]}"; wait "${pids[-1]}" 2>/dev/null; unset 'pids[-1]'; }

# s_client output for one handshake and one HTTP request; extra args pass through.
sclient() {
    local port=$1 ca=$2; shift 2
    printf 'GET /v1/q/hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
        timeout 10 openssl s_client -connect "127.0.0.1:$port" -servername localhost -CAfile "$ca" -ign_eof "$@" 2>&1
}

expect() {
    local what=$1 out=$2; shift 2
    for pat in "$@"; do
        if ! grep -qF -- "$pat" <<<"$out"; then
            bad "$what: no \`$pat\`"
            return
        fi
    done
    ok
}

refused() {
    local what=$1 out=$2 alert=$3
    if grep -q '"name":"vent"' <<<"$out"; then bad "$what: was served"; return; fi
    if ! grep -qi -- "$alert" <<<"$out"; then bad "$what: no alert \`$alert\`"; return; fi
    ok
}

openssl version | grep -qE 'OpenSSL 3\.([5-9]|[1-9][0-9])' || { echo "needs OpenSSL 3.5+: $(openssl version)"; exit 1; }

groups=(X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 X25519 P-256 P-384)
# What s_client prints for each: hybrids by name, classical groups as the peer's temp key.
names=("Negotiated TLS1.3 group: X25519MLKEM768" "Negotiated TLS1.3 group: SecP256r1MLKEM768"
    "Negotiated TLS1.3 group: SecP384r1MLKEM1024" "Peer Temp Key: X25519" "Peer Temp Key: ECDH, prime256v1"
    "Peer Temp Key: ECDH, secp384r1")
suites=(TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256)

for id in p256:p256.key p384:p384.key ed25519:ed25519.key chain:leaf.key; do
    crt=tests/tls/${id%%:*}.crt
    key=tests/tls/${id##*:}
    ca=$crt
    [ "${id%%:*}" = chain ] && ca=tests/tls/ca.crt
    start "$PORT" "$crt" "$key"
    for i in "${!groups[@]}"; do
        for s in "${suites[@]}"; do
            out=$(sclient "$PORT" "$ca" -groups "${groups[$i]}" -ciphersuites "$s")
            expect "$id ${groups[$i]} $s" "$out" "${names[$i]}" "Cipher is $s" "Verify return code: 0 (ok)" '"name":"vent"'
        done
    done
    out=$(sclient "$PORT" "$ca" -groups X25519:X25519MLKEM768 -msg)
    expect "$id hello retry to the hybrid group" "$out" "Negotiated TLS1.3 group: X25519MLKEM768" '"name":"vent"'
    [ "$(grep -c 'Handshake .*ClientHello' <<<"$out")" -eq 2 ] && ok || bad "$id hello retry: not two ClientHellos"
    out=$(sclient "$PORT" "$ca" -tls1_2)
    refused "$id TLS 1.2" "$out" "protocol version"
    out=$(sclient "$PORT" "$ca" -alpn h2)
    refused "$id ALPN h2 only" "$out" "no application protocol"
    out=$(sclient "$PORT" "$ca" -alpn h2,http/1.1)
    expect "$id ALPN h2,http/1.1" "$out" "ALPN protocol: http/1.1" '"name":"vent"'
    # s_client takes its `K` command (KeyUpdate, update requested) only without -ign_eof,
    # so the input is paced to keep the connection open for the answer.
    out=$( (printf 'K\n'; sleep 1; printf 'GET /v1/q/hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'; sleep 2) |
        timeout 10 openssl s_client -connect "127.0.0.1:$PORT" -servername localhost -CAfile "$ca" 2>&1)
    expect "$id KeyUpdate requested" "$out" "KEYUPDATE" '"name":"vent"'
    body=$(curl -sS --cacert "$ca" "https://localhost:$PORT/v1/q/finance/revenue?desde=1995-01-01")
    expect "$id curl" "$body" '"revenue":"290.00"'
    body=$(curl -sS --cacert "$ca" -X POST -H 'Content-Type: application/json' -d '{"params":{"desde":"1995-06-01","ate":"1995-06-30"}}' "https://localhost:$PORT/v1/q/finance/revenue")
    expect "$id curl POST" "$body" '"revenue":"200.00"'
    stop
done

start "$PORT" tests/tls/p256.crt tests/tls/p256.key --tls-pq-only
out=$(sclient "$PORT" tests/tls/p256.crt -groups X25519:P-256)
refused "pq-only refuses classical groups" "$out" "insufficient security"
out=$(sclient "$PORT" tests/tls/p256.crt -groups X25519:SecP384r1MLKEM1024)
expect "pq-only takes a hybrid group" "$out" "Negotiated TLS1.3 group: SecP384r1MLKEM1024" '"name":"vent"'
stop

echo "interop: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
