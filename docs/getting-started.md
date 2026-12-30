# Getting started

## Install

Each [release](https://github.com/leonardomb1/vent/releases) has static Linux
binaries with their sha256: `vent-x86_64-linux` (AVX2), `-baseline` (any x86-64),
`-avx512`, and `vent-aarch64-linux`. vent runs `basalt` from the PATH, or from
`--basalt PATH`; it is tested with basalt v0.20.4.

```console
curl -fsSL -o vent https://github.com/leonardomb1/vent/releases/latest/download/vent-x86_64-linux
curl -fsSL -o basalt https://github.com/leonardomb1/basalt/releases/latest/download/basalt-x86_64-linux
chmod +x vent basalt
```

## Quick start

```sql
-- queries/finance/revenue.sql
-- First ship date counted.
PARAM desde DATE;
-- Last ship date counted.
PARAM ate DATE DEFAULT '1995-12-31';

SELECT l_shipmode, SUM(l_extendedprice * (1 - l_discount)) AS revenue, COUNT(*) AS n
FROM 'lineitem.parquet'
WHERE l_shipdate BETWEEN $desde AND $ate
GROUP BY l_shipmode ORDER BY l_shipmode;
```

```console
$ vent http queries/
$ curl 'http://127.0.0.1:8080/v1/q/finance/revenue?desde=1995-01-01'
{"rows":[{"l_shipmode":"AIR","revenue":"4750920069.8284","n":130569},{"l_shipmode":"FOB",...},...],
 "stats":{"rows":7,"truncated":false,"elapsed_ms":27,"query_ms":26,"cached":false},
 "trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}
$ curl -X POST -H 'Content-Type: application/json' \
       -d '{"params":{"desde":"1995-01-01"}}' http://127.0.0.1:8080/v1/q/finance/revenue
```

Over HTTPS, on any address, for the callers a keys file lists:

```console
$ vent key new reports --keys keys.txt --grant 'finance/*'
vent_6M3y...            # shown once; keys.txt keeps only its SHA-256
$ vent http queries/ --listen 0.0.0.0:8443 --tls-cert fullchain.pem --tls-key key.pem --keys keys.txt
$ curl -H "Authorization: Bearer vent_6M3y..." 'https://api.example.com:8443/v1/q/finance/revenue?desde=1995-01-01'
```

`vent check http queries/` loads the folder as `vent http` would and lists what
it would serve. `vent help` lists every option.
