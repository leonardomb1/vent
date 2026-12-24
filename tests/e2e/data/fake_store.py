#!/usr/bin/env python3
"""A stand-in for `basalt kernel --store`: answers REFRESH MATERIALIZED VIEW as the file
`script` in its store says, a line a refresh (`jobs=copied,trade=failed`, `die`, `hang`,
`refuse`; the last line repeats), and notes in `seen` what it was asked."""
import datetime, json, os, re, sys, time

store = sys.argv[sys.argv.index("--store") + 1]
writes = "--store-write" in sys.argv


def note(line):
    with open(os.path.join(store, "seen"), "a") as f:
        f.write(line + "\n")


def out(frame, data=b""):
    sys.stdout.buffer.write(json.dumps(frame, separators=(",", ":")).encode() + b"\n" + data)
    sys.stdout.buffer.flush()


note("start " + " ".join(sys.argv[sys.argv.index("--store") :]))
for line in sys.stdin:
    ask = json.loads(line)
    if ask.get("op") != "run":
        continue
    done = {"type": "status", "id": ask["id"], "ok": True}
    named = re.fullmatch(r"REFRESH MATERIALIZED VIEW (.+);", ask.get("script", ""))
    if named:
        note("refresh " + named[1])
        with open(os.path.join(store, "script")) as f:
            steps = f.read().split("\n")
        with open(os.path.join(store, "seen")) as f:
            n = sum(1 for s in f if s.startswith("refresh "))
        step = steps[min(n, len(steps)) - 1]
        if step == "die":
            os._exit(9)
        if step == "hang":
            parent = os.getppid()
            while os.getppid() == parent:
                time.sleep(0.1)
            os._exit(1)
        if step == "refuse":
            done = {"type": "status", "id": ask["id"], "ok": False, "error": {"msg": "no such view"}}
        else:
            what = dict(s.split("=") for s in step.split(","))
            now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
            rows = b""
            for v in named[1].split(", "):
                o = what.get(v, "unchanged")
                rows += json.dumps({"name": v, "outcome": o, "bytes": 1000 if o == "copied" else 0, "files": 1 if o == "copied" else 0, "seconds": 0.5,
                                    "checked_at": now if o in ("unchanged", "copied") else None, "reason": None if o in ("unchanged", "copied") else "said so"}).encode() + b"\n"
            out({"type": "data", "id": ask["id"], "len": len(rows)}, rows)
    out(done)
