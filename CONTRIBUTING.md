# Contributing

How to build and test is in the README's [Development](README.md#development)
section. This file is how changes are named and how releases are numbered; both
follow basalt's.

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
