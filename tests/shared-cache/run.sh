#!/usr/bin/env bash
# Two vents that share a Valkey (--cache-shared), in Docker: each answers what the
# other ran, never past the TTL, and both go on answering while the server is
# stopped, frozen, full or refuses the password. Needs Docker, curl, a built vent
# (zig-out/bin/vent) and basalt on the PATH, or VENT and VENT_BASALT.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
vent=${VENT:-$here/../../zig-out/bin/vent}
basalt=${VENT_BASALT:-$(command -v basalt)}
image=${VALKEY_IMAGE:-valkey/valkey:9-alpine}
work=$(mktemp -d)
name=vent-shared-cache-test
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  docker rm -f $name >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

say() { echo "ok   $*"; }
die() { echo "FAIL $*" >&2; tail -5 "$work"/*.log >&2; exit 1; }
ask() { curl -sS -m 10 "http://127.0.0.1:$1/v1/q/run?a=$2"; }
run_of() { ask "$1" "$2" | sed -E 's/.*"run":"([^"]*)".*/\1/'; }
metric() { curl -sS "http://127.0.0.1:$1/metrics" | awk -v m="$2" '$1 == m { print $2 }'; }
ms() { local t; t=$(date +%s%N); "$@" >/dev/null; echo $((($(date +%s%N) - t) / 1000000)); }

echo 'a-password-of-tests' > "$work/password"
docker run -d --name $name -p 127.0.0.1:18379:6379 "$image" valkey-server --save '' --requirepass a-password-of-tests --maxmemory 64mb --maxmemory-policy allkeys-lru >/dev/null
until docker exec $name valkey-cli -a a-password-of-tests --no-auth-warning ping 2>/dev/null | grep -q PONG; do sleep 0.2; done

serve() { # port, metrics port, options
  local port=$1 metrics=$2
  shift 2
  "$vent" http "$here/queries" --listen "127.0.0.1:$port" --metrics-listen "127.0.0.1:$metrics" --basalt "$basalt" --kernels 2 --cache-ttl 6s \
    --cache-shared redis://127.0.0.1:18379/1 --log-file "$work/$port.log" "$@" >/dev/null 2>&1 &
  pids+=($!)
  for _ in $(seq 100); do curl -fsS -o /dev/null "http://127.0.0.1:$port/healthz" 2>/dev/null && return; sleep 0.1; done
  die "vent on $port did not start"
}
serve 18481 18491 --cache-password-file "$work/password"
serve 18482 18492 --cache-password-file "$work/password"

one=$(run_of 18481 1); sleep 0.3
[ "$(run_of 18482 1)" = "$one" ] || die "the second vent ran what the first had answered"
[ "$(metric 18492 'vent_shared_cache_reads_total{outcome="hit"}')" = 1 ] || die "no hit was counted"
ask 18482 1 | grep -q '"cached":true' || die "a shared answer does not say it is cached"
say "a vent answers what another ran"

[ "$(run_of 18482 2)" != "$one" ] || die "another param got the same answer"
say "other params are another answer"

sleep 3; [ "$(run_of 18482 1)" = "$one" ] || die "the answer went before its TTL"
sleep 3; [ "$(run_of 18482 1)" != "$one" ] || die "an answer outlived the TTL of its query"
say "an answer's age counts from its query, whichever vent keeps it"

docker exec $name valkey-cli -a a-password-of-tests --no-auth-warning -n 1 --scan | grep -q '^vent:1:[0-9a-f]\{64\}$' || die "keys are not digests"
say "keys are digests under the prefix"

docker pause $name >/dev/null
t=$(ms ask 18481 10); [ "$t" -lt 1500 ] || die "a frozen server held a request $t ms"
t2=$(ms ask 18481 11); [ "$t2" -lt 400 ] || die "a server left alone still held a request $t2 ms"
[ "$(metric 18491 vent_shared_cache_up)" = 0 ] || die "the metrics call a frozen server up"
docker unpause $name >/dev/null
say "a frozen server delays one request ($t ms), not the next ($t2 ms)"

docker stop -t 1 $name >/dev/null
for a in 20 21 22; do ask 18481 $a | grep -q '"run"' || die "no answer with the server gone"; done
docker start $name >/dev/null; sleep 6
again=$(run_of 18481 30); sleep 0.3
[ "$(run_of 18482 30)" = "$again" ] || die "sharing did not come back with the server"
[ "$(metric 18491 vent_shared_cache_up)" = 1 ] || die "the metrics call a server that came back down"
[ "$(grep -c 'shared cache does not answer' "$work/18481.log")" -le 2 ] || die "the log repeats itself"
say "a stopped server costs nothing but its hits, and is used again once back"

docker exec $name valkey-cli -a a-password-of-tests --no-auth-warning config set maxmemory-policy noeviction >/dev/null
docker exec $name valkey-cli -a a-password-of-tests --no-auth-warning config set maxmemory 1 >/dev/null
ask 18481 40 | grep -q '"run"' || die "no answer with the server full"; sleep 0.3
grep -q 'refuses to store' "$work/18481.log" || die "the log does not tell the server is full"
say "a full server is told in the log, and answers go on"

echo wrong-password > "$work/wrong"
serve 18483 18493 --cache-password-file "$work/wrong"
ask 18483 50 | grep -q '"run"' || die "a wrong password stops the answers"
grep -q 'shared cache does not answer' "$work/18483.log" || die "a wrong password is not told"
! grep -qE 'a-password-of-tests|wrong-password' "$work"/*.log || die "a password is in the log"
say "a wrong password is told in the log, never the password"
echo "all passed"
