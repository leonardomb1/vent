#!/usr/bin/env bash
# TLS 1.3 conformance: tlsfuzzer's scripts against vent, run in a throwaway
# Python container (Docker, --network host) with tlsfuzzer and tlslite-ng pinned.
# Each script listed must pass whole; the probes vent refuses by design are named
# with -e. Most scripts offer only RSA signatures and vent signs with ECDSA, so
# sitecustomize.py puts ecdsa_secp256r1_sha256 first in every list that has no
# ECDSA scheme; that is why the exact-size ClientHello probe is left out. What
# vent leaves out on purpose (x448, secp521r1, brainpool and FFDHE groups, CCM
# suites, tickets, PSK and 0-RTT, certificate compression, TLS 1.2, RSA keys) is
# not run. Needs basalt on the PATH or VENT_BASALT.
#
#   tests/tlsfuzzer/run.sh [path/to/vent]      (default zig-out/bin/vent)

set -u
cd "$(dirname "$0")/../.."
VENT=${1:-zig-out/bin/vent}
PORT=${PORT:-14433}
IMAGE=python:3.13-slim
TLSFUZZER=51aad6e9ae42f5b045fa9b76129fe0746631784d
TLSLITE=7e95ea1a86c0d42d8d931ff14134d31f01ce1d76
BASALT_ARG=()
[ -n "${VENT_BASALT:-}" ] && BASALT_ARG=(--basalt "$VENT_BASALT")

scripts=(
    ccs conversation count-tickets empty-alert finished finished-plaintext hrr
    invalid-ciphers keyshare-omitted keyupdate large-number-of-extensions
    legacy-version minerva mlkem multiple-ccs-messages nociphers record-padding
    shuffled-extentions unencrypted-alert zero-content-type zero-length-data
)
declare -A excluded=(
    [record-layer-limits]="max size of ClientHello msg, with 16167 bytes of padding"
    [0rtt-garbage]="handshake with invalid 0-RTT and unknown version (downgrade to TLS 1.2)"
)

dir=$(mktemp -d)
name=vent-tlsfuzzer-$$
cleanup() {
    [ -n "${vpid:-}" ] && kill "$vpid" 2>/dev/null
    docker rm -f "$name" >/dev/null 2>&1
    rm -rf "$dir"
}
trap cleanup EXIT
cat >"$dir/sitecustomize.py" <<'PY'
from tlslite.extensions import SignatureAlgorithmsExtension
from tlslite.constants import SignatureScheme

_create = SignatureAlgorithmsExtension.create

def create(self, sigalgs=None):
    if sigalgs is not None and not any("ecdsa" in (SignatureScheme.toRepr(s) or "") for s in sigalgs):
        sigalgs = [SignatureScheme.ecdsa_secp256r1_sha256] + list(sigalgs)
    return _create(self, sigalgs)

SignatureAlgorithmsExtension.create = create
PY
chmod -R a+rX "$dir"
docker run -d --name "$name" --network host -v "$dir:/site:ro" "$IMAGE" sleep 3600 >/dev/null || exit 1
docker exec "$name" sh -c "pip install -q --root-user-action=ignore ecdsa kyber-py https://github.com/tlsfuzzer/tlslite-ng/archive/$TLSLITE.tar.gz >/dev/null 2>&1 &&
    python -c 'import urllib.request,tarfile,io; tarfile.open(fileobj=io.BytesIO(urllib.request.urlopen(\"https://github.com/tlsfuzzer/tlsfuzzer/archive/$TLSFUZZER.tar.gz\").read())).extractall(\"/opt\", filter=\"data\")'" || {
    echo "cannot set up tlsfuzzer"
    exit 1
}

"$VENT" serve tests/e2e/queries --listen "127.0.0.1:$PORT" --tls-cert tests/tls/p256.crt --tls-key tests/tls/p256.key --kernels 1 --log-level warn "${BASALT_ARG[@]}" >/dev/null 2>&1 &
vpid=$!
for _ in $(seq 50); do
    curl -s -o /dev/null --cacert tests/tls/p256.crt "https://localhost:$PORT/healthz" && break
    sleep 0.1
done

pass=0
fail=0
run() {
    local s=$1
    shift
    local out
    out=$(docker exec -w "/opt/tlsfuzzer-$TLSFUZZER" -e PYTHONPATH=/site:. "$name" timeout 600 python "scripts/test-tls13-$s.py" -h 127.0.0.1 -p "$PORT" "$@" 2>&1)
    if grep -q '^FAIL: 0$' <<<"$out"; then
        pass=$((pass + 1))
        echo "ok   $s ($(grep -m1 '^PASS:' <<<"$out"))"
    else
        fail=$((fail + 1))
        echo "FAIL $s ($(grep -m1 '^FAIL:' <<<"$out" || echo 'did not finish'))"
        grep -m3 'AssertionError:' <<<"$out" | sed 's/^/     /'
    fi
}
for s in "${scripts[@]}"; do run "$s"; done
for s in "${!excluded[@]}"; do run "$s" -e "${excluded[$s]}"; done

echo "tlsfuzzer: $pass scripts passed, $fail failed"
[ "$fail" -eq 0 ]
