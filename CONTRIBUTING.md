# Contributing

How to build and test vent, how changes are named and how releases are numbered; the
last two follow basalt's.

## Building and testing

Zig 0.15.2. The end-to-end tests run real kernels: put `basalt` on the PATH or set
`VENT_BASALT`.

```console
zig build                     # zig-out/bin/vent
zig build test-unit           # unit tests beside the code
zig build test-e2e            # tests/e2e against basalt kernels
zig build test                # both
zig fmt --check src tests build.zig
tests/interop/run.sh          # TLS against OpenSSL 3.5+ s_client and curl
tests/tlsfuzzer/run.sh        # TLS 1.3 conformance, tlsfuzzer in Docker
tests/otel/run.sh             # traces against the OpenTelemetry Collector, in Docker
tests/shared-cache/run.sh     # two vents that share a Valkey, in Docker
zig build test-unit -Dllvm=true -Dtest-filter="fuzz: request.parse" --fuzz
zig build -Doptimize=ReleaseFast -Dtarget=x86_64-linux-musl -Dcpu=x86_64_v3+aes+pclmul -Dstrip=true
```

Release builds target what basalt's release assets do, since vent runs beside
basalt: `x86_64_v3+aes+pclmul` (AVX2, Haswell, Zen and on), `baseline` for any
64-bit x86, `x86_64_v4+aes+pclmul`, and `aarch64-linux-musl` at `baseline`. The
v3 build does TLS records with AES-NI and PCLMUL instead of in software.

The interop script runs every certificate type, group and suite against OpenSSL,
with the HelloRetryRequest, `--tls-pq-only`, the TLS 1.2 and ALPN refusals, a
KeyUpdate, and mutual TLS with every client fixture (`tests/tls/make-clients.sh`
makes them), keys made by `vent key`, and a key revoked over SIGHUP, then the
log file and /metrics. The TLS key schedule and record layer are checked against
RFC 8448's traces in the unit tests.

The tlsfuzzer script runs, with tlsfuzzer and tlslite-ng pinned, the 23 TLS 1.3
scripts whose every probe vent must pass (ML-KEM hybrids, HelloRetryRequest,
KeyUpdate, record limits and padding, ChangeCipherSpec, 0-RTT skipping, legacy
versions, extension handling, Finished): what vent leaves out on purpose
(x448, secp521r1, brainpool, FFDHE, CCM, tickets, PSK, TLS 1.2, RSA keys) is not.

Fuzz targets (`fuzz:` tests: the HTTP parser, the query string, traceparent, the
ClientHello, x509, the keys file, JSON and protobuf strings, and a whole TLS
handshake) run their seeds in every test run; `--fuzz` searches past them. Zig
0.15.2's fuzzer needs `-Dllvm=true`, one target at a time.

The documentation in `docs/` is an [mdBook](https://rust-lang.github.io/mdBook/):
`mdbook serve` shows it as you edit. `bench/run.py` makes the README's benchmark and
`tools/demo/record.sh` its recording.

## Commit subjects

One line, `type(area): what changed`, lowercase, no body:

```
feat(serve): an endpoint answers 503 with Retry-After when every kernel is busy
fix(http): a head split across reads is parsed whole
perf(kernel): rows are spliced from the kernel's lines without decoding them
```

The area is the part of vent the change is about (`http`, `kernel`, `serve`,
`cli`, ...). The type decides where the change shows in the release notes:

| type | release notes |
|---|---|
| `feat` | Features |
| `fix` | Fixes |
| `perf` | Performance |
| `!` before the colon, any type | Breaking, listed first |
| `docs`, `refactor`, `test`, `ci`, `build`, `style`, `chore` | left out |

A type is judged by someone running the last release: repairing something that
was never released is `build` or `refactor`, not `fix`.

## Code

- Comments are English and only head a file, function, struct, constant or magic
  number, and only when needed.
- `src/` is layered: base → http and kernel → serve → cli. A file imports only
  from its own layer or below; `src/testing/layers.zig` fails otherwise.
- No dependencies: what vent needs it carries.
- A refusal names the rule and the fix.

## Versions

vent is `0.y.z`: nothing it offers is promised stable yet.

- **Patch:** fixes, performance, small features that only add, documentation.
- **Minor:** a large feature, **or** any breaking change (a commit with `!`), **or**
  a changed default that changes an answer.
- **Major** (`1.0`): when the interface is declared stable.

The interface `1.0` will freeze: the HTTP API and its JSON, the CLI's flags, and
how a folder of SQL files maps to endpoints. Error messages are text, not
contract; error codes are contract.

A release is a version bump in `build.zig.zon` (`chore: bump to vX.Y.Z`) and a
tag of the same name.
