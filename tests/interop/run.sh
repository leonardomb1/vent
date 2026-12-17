#!/usr/bin/env bash
# TLS interop: vent's HTTPS against OpenSSL's s_client and curl, which must be
# built on OpenSSL 3.5 or newer for the hybrid post-quantum groups. For each
# identity in tests/tls it checks every group and suite vent offers, the
# HelloRetryRequest that obtains a hybrid share, --tls-pq-only, the refusals
# (TLS 1.2, ALPN without http/1.1), a KeyUpdate, and an HTTP request over each.
# Then mutual TLS and keys, the binary's log file (rotated by size, reopened on
# SIGHUP) and its /metrics listener.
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
errs=/dev/null

cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }

start() {
    local port=$1 cert=$2 key=$3; shift 3
    "$VENT" serve tests/e2e/queries --listen "127.0.0.1:$port" --tls-cert "$cert" --tls-key "$key" --kernels 2 --log-level warn "${BASALT_ARG[@]}" "$@" >/dev/null 2>>"$errs" &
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

# Mutual TLS and keys: callers from `vent key new`, client certificates of every
# key type and chain shape, the refusals, a key revoked by SIGHUP with nothing
# freed twice or leaked (a Debug vent reports both on stderr), and the rule that
# a public address needs auth.
kdir=$(mktemp -d)
keys=$kdir/keys.txt
errs=$kdir/vent.err
cdir=tests/tls/clients
ops=$("$VENT" key new ops --keys "$keys" --grant '*' 2>/dev/null)
for c in "alice finance/*" "bob finance/*,hello" "dave *" "frank hello"; do
    "$VENT" key new ${c%% *} --keys "$keys" --grant "${c#* }" --cert 2>/dev/null
done
start "$PORT" tests/tls/p256.crt tests/tls/p256.key --keys "$keys" --tls-client-ca $cdir/client-ca.crt --log-level info
code() { curl -s -o /dev/null -w '%{http_code}' --cacert tests/tls/p256.crt "$@"; }
want() { [ "$1" = "$2" ] && ok || bad "$3: got $1, want $2"; }
rev="https://localhost:$PORT/v1/q/finance/revenue?desde=1995-01-01"
hello="https://localhost:$PORT/v1/q/hello"
want "$(code --cert $cdir/alice.crt --key $cdir/alice.key "$rev")" 200 "mtls alice (P-256) finance"
want "$(code --cert $cdir/alice.crt --key $cdir/alice.key "$hello")" 403 "mtls alice outside her grants"
want "$(code --cert $cdir/bob.crt --key $cdir/bob.key "$hello")" 200 "mtls bob (P-384)"
want "$(code --cert $cdir/dave.crt --key $cdir/dave.key "$hello")" 200 "mtls dave (RSA-PSS)"
want "$(code --cert $cdir/frank-chain.crt --key $cdir/frank.key "$hello")" 200 "mtls frank through an intermediate"
want "$(code --cert $cdir/frank-chain.crt --key $cdir/frank.key "$rev")" 403 "mtls frank outside his grants"
want "$(code --cert $cdir/carol.crt --key $cdir/carol.key "$hello")" 403 "mtls carol (Ed25519) not listed"
want "$(code -H "Authorization: Bearer $ops" "$hello")" 200 "key without a certificate"
want "$(code "$hello")" 401 "no key, no certificate"
want "$(code -H "Authorization: Bearer vent_wrong" "$hello")" 401 "unknown key"
out=$(sclient "$PORT" tests/tls/p256.crt -cert $cdir/mallory.crt -key $cdir/mallory.key)
refused "mtls mallory (another CA) refused" "$out" "unknown ca"
out=$(sclient "$PORT" tests/tls/p256.crt -cert $cdir/erin.crt -key $cdir/erin.key)
refused "mtls erin (expired) refused" "$out" "certificate expired"
# s_client sends only -cert's first certificate; an intermediate goes in -cert_chain.
out=$(sclient "$PORT" tests/tls/p256.crt -cert $cdir/grace.crt -key $cdir/grace.key -cert_chain $cdir/notca.crt)
refused "mtls grace (through a non-CA) refused" "$out" "bad certificate"
out=$(sclient "$PORT" tests/tls/p256.crt -cert $cdir/ivan.crt -key $cdir/ivan.key)
refused "mtls ivan (a server-only certificate) refused" "$out" "unsupported certificate"
out=$(sclient "$PORT" tests/tls/p256.crt -cert $cdir/int.crt -key $cdir/int.key)
refused "mtls a CA as the client refused" "$out" "unsupported certificate"
cat $cdir/deep.crt $cdir/int0.crt >"$kdir/kate-issuers.crt"
out=$(sclient "$PORT" tests/tls/p256.crt -cert $cdir/kate.crt -key $cdir/kate.key -cert_chain "$kdir/kate-issuers.crt")
refused "mtls kate (a sub-CA past path length 0) refused" "$out" "bad certificate"
out=$(sclient "$PORT" tests/tls/p256.crt -cert $cdir/sam.crt -key $cdir/sam.key)
refused "mtls sam (two common names) refused" "$out" "bad certificate"
"$VENT" key revoke ops --keys "$keys" 2>/dev/null
kill -HUP "${pids[-1]}"
sleep 0.5
want "$(code -H "Authorization: Bearer $ops" "$hello")" 401 "a key revoked and reloaded"
stop
if grep -q 'error(gpa)' "$errs"; then bad "keys reload: the allocator reported $(grep -c 'error(gpa)' "$errs") errors"; else ok; fi
grep -q '"status":403.*"who":"carol","auth":"cert"' "$errs" && ok || bad "an unlisted certificate's name is not in the access log"
errs=/dev/null
rm -rf "$kdir"

ldir=$(mktemp -d)
mport=$((PORT + 1))
start "$PORT" tests/tls/p256.crt tests/tls/p256.key --log-file "$ldir/vent.log" --log-max-size 4KiB --log-keep 2 --log-level info --metrics-listen "127.0.0.1:$mport"
for _ in $(seq 60); do curl -s -o /dev/null --cacert tests/tls/p256.crt "https://localhost:$PORT/v1/q/hello"; done
[ -s "$ldir/vent.log.1" ] && [ -s "$ldir/vent.log.2" ] && [ ! -e "$ldir/vent.log.3" ] && ok || bad "log file: rotated by size, two kept"
mv "$ldir/vent.log" "$ldir/moved.log"
kill -HUP "${pids[-1]}"
sleep 0.5
curl -s -o /dev/null --cacert tests/tls/p256.crt "https://localhost:$PORT/v1/q/hello"
grep -q '"path":"/v1/q/hello"' "$ldir/vent.log" && ok || bad "log file: a new file at the path after SIGHUP"
m=$(curl -s "http://127.0.0.1:$mport/metrics")
expect "metrics: requests and hybrid handshakes counted" "$m" 'vent_requests_total{endpoint="hello",code="200"} 61' 'vent_tls_handshakes_total{group="X25519MLKEM768",suite="TLS_AES_256_GCM_SHA384"}' 'vent_reloads_total{what="tls",result="ok"} 1'
want "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$mport/other")" 404 "metrics: other paths are 404"
stop
rm -rf "$ldir"
"$VENT" serve tests/e2e/queries --listen 0.0.0.0:$PORT --tls-cert tests/tls/p256.crt --tls-key tests/tls/p256.key "${BASALT_ARG[@]}" >/dev/null 2>&1
want "$?" 2 "a public address without auth refuses to start"

echo "interop: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
