#!/usr/bin/env python3
"""Measures vent against other ways to put a SQL query behind HTTP: the three
queries of bench/queries over TPC-H's Parquet files, each request with params of
its own, so no answer is one kept from before.

  bench/run.py --data DIR --vent BIN --basalt BIN [--roapi BIN] [--python BIN]
               --oha BIN [--seconds 10] [--clients 16] [--out FILE.md]

DIR holds customer, orders and lineitem.parquet. --roapi is a ROAPI binary,
--python a Python with fastapi, uvicorn and duckdb. For every service: the time
to its first answer, the median and 99th percentile with one client, requests a
second with --clients, and the most memory its processes held. Last, vent with its
answers kept (--cache-ttl), asked the same ten things over and over. The services'
answers are compared first: a run whose answers differ stops."""

import argparse
import datetime
import json
import os
import pathlib
import platform
import random
import signal
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
PORT = 18090
SEGMENTS = ["AUTOMOBILE", "BUILDING", "FURNITURE", "HOUSEHOLD", "MACHINERY"]


def params(query, r):
    day = lambda a, b: (datetime.date(1992, 1, 1) + datetime.timedelta(days=r.randint(a, b))).isoformat()
    if query == "orders_of":
        return {"customer": r.randint(1, 150_000)}
    if query == "revenue":
        since = r.randint(0, 2100)
        return {"since": day(since, since), "until": day(since + 30, since + 365)}
    return {"segment": r.choice(SEGMENTS), "since": day(0, 2000)}


def sql(query, p):
    text = "\n".join(l for l in (HERE / f"queries/{query}.sql").read_text().splitlines() if not l.startswith(("--", "PARAM")))
    text = text.replace("'../data/orders.parquet'", "orders").replace("'../data/lineitem.parquet'", "lineitem").replace("'../data/customer.parquet'", "customer")
    for k, v in p.items():
        text = text.replace(f"${k}", str(v) if isinstance(v, int) else f"DATE '{v}'" if v[0].isdigit() else f"'{v}'")
    return " ".join(text.rstrip(";\n").split())


class Service:
    def __init__(self, name, cmd, env=None, cwd=None, post=False, base=""):
        self.name, self.cmd, self.env, self.cwd, self.post, self.base = name, cmd, env or {}, cwd, post, base

    def ask(self, query, p):
        url = f"http://127.0.0.1:{PORT}{self.base}"
        if self.post:
            req = urllib.request.Request(url, sql(query, p).encode())
        else:
            req = url + query + "?" + urllib.parse.urlencode(p)
        got = json.load(urllib.request.urlopen(req, timeout=60))
        return got if isinstance(got, list) else got["rows"]


def tree(pid):
    kids = {}
    for d in pathlib.Path("/proc").glob("[0-9]*"):
        try:
            kids.setdefault(int((d / "stat").read_text().rsplit(")", 1)[1].split()[1]), []).append(int(d.name))
        except (OSError, IndexError):
            pass
    out, todo = [], [pid]
    while todo:
        out.append(todo.pop())
        todo += kids.get(out[-1], [])
    return out


def memory(pid):
    total = 0
    for p in tree(pid):
        try:
            total += next(int(l.split()[1]) for l in open(f"/proc/{p}/smaps_rollup") if l.startswith("Pss:")) / 1024
        except (OSError, StopIteration):
            pass
    return total


def plain(rows):
    norm = lambda v: round(float(v), 2) if not isinstance(v, bool) and str(v).replace(".", "", 1).isdigit() else str(v)[:10] if str(v)[4:5] == "-" else v
    return [[norm(v) for v in r.values()] for r in rows]


def load(a, s, query, clients, seconds, tmp, different=20_000):
    r = random.Random(f"{query}{clients}")
    ps = [params(query, r) for _ in range(different)]
    f = pathlib.Path(tmp) / "requests"
    url = f"http://127.0.0.1:{PORT}{s.base}"
    if s.post:
        f.write_text("\n".join(sql(query, p) for p in ps) + "\n")
        what = ["-m", "POST", "-Z", str(f), url]
    else:
        f.write_text("\n".join(url + query + "?" + urllib.parse.urlencode(p) for p in ps) + "\n")
        what = ["--urls-from-file", str(f)]
    out = subprocess.run([a.oha, "--no-tui", "--output-format", "json", "-z", f"{seconds}s", "-c", str(clients), *what], capture_output=True, text=True, check=True).stdout
    d = json.loads(out)
    codes = d["statusCodeDistribution"]
    if set(codes) != {"200"}:
        raise SystemExit(f"{s.name}, {query}: answers {codes} {d.get('errorDistribution')}")
    return d["latencyPercentiles"]["p50"] * 1000, d["latencyPercentiles"]["p99"] * 1000, d["summary"]["requestsPerSec"]


def main():
    ap = argparse.ArgumentParser()
    for k in ("data", "vent", "basalt", "oha"):
        ap.add_argument("--" + k, required=True, type=os.path.abspath)
    ap.add_argument("--roapi", type=os.path.abspath)
    ap.add_argument("--python", type=os.path.abspath)
    ap.add_argument("--seconds", type=int, default=10)
    ap.add_argument("--clients", type=int, default=16)
    ap.add_argument("--kernels", type=int, default=8)
    ap.add_argument("--threads", type=int, default=2)
    ap.add_argument("--out")
    a = ap.parse_args()
    tables = ("customer", "orders", "lineitem")
    with tempfile.TemporaryDirectory() as tmp:
        os.symlink(a.data, f"{tmp}/data")
        subprocess.run(["cp", "-r", HERE / "queries", f"{tmp}/queries"], check=True)
        vent = [a.vent, "http", f"{tmp}/queries", "--listen", f"127.0.0.1:{PORT}", "--basalt", a.basalt, "--kernels", str(a.kernels), "--per-query", str(a.kernels), "--kernel-threads", str(a.threads), "--log-file", f"{tmp}/vent.log"]
        services = [Service("vent", vent + ["--cache-ttl", "0", "--scan-cache", "1GiB"], base="/v1/q/"), Service("vent, no scan cache", vent + ["--cache-ttl", "0"], base="/v1/q/")]
        if a.python:
            services.append(Service("FastAPI + DuckDB", [a.python, "-m", "uvicorn", "fastapi_duckdb:app", "--port", str(PORT), "--workers", str(a.kernels), "--no-access-log", "--log-level", "warning"], {"DATA": a.data, "THREADS": str(a.threads)}, HERE, base="/"))
        if a.roapi:
            for name, mem in (("ROAPI, tables in memory", "true"), ("ROAPI", "false")):
                conf = f"{tmp}/roapi-{mem}.yml"
                pathlib.Path(conf).write_text(f"addr:\n  http: 127.0.0.1:{PORT}\n  postgres: 127.0.0.1:{PORT + 1}\ntables:\n" + "".join(f"  - name: {t}\n    uri: {a.data}/{t}.parquet\n    option:\n      format: parquet\n      use_memory_table: {mem}\n" for t in tables))
                services.append(Service(name, [a.roapi, "-c", conf], post=True, base="/api/sql"))
        queries = ("orders_of", "revenue", "top_customers")
        r = random.Random(7)
        checks = [(q, params(q, r)) for q in queries for _ in range(4)]
        agreed, results = None, []
        for s in services:
            began = time.time()
            proc = subprocess.Popen(s.cmd, env={**os.environ, **s.env}, cwd=s.cwd or tmp, stdout=subprocess.DEVNULL, stderr=open(f"{tmp}/err", "w"), start_new_session=True)
            try:
                while True:
                    try:
                        s.ask(*checks[0])
                        break
                    except OSError:
                        if proc.poll() is not None or time.time() - began > 120:
                            raise SystemExit(f"{s.name} did not start: {open(f'{tmp}/err').read()[-600:]}")
                        time.sleep(0.02)
                first = time.time() - began
                answers = [plain(s.ask(q, p)) for q, p in checks]
                if agreed is None:
                    agreed = answers
                for (q, p), x, y in zip(checks, agreed, answers):
                    if x != y:
                        raise SystemExit(f"{s.name} answers {q} {p} differently:\n{x[:2]}\n{y[:2]}")
                peak, stop = [0.0], threading.Event()
                watch = threading.Thread(target=lambda: [peak.__setitem__(0, max(peak[0], memory(proc.pid))) for _ in iter(lambda: stop.wait(0.5), True)])
                watch.start()
                row = {"name": s.name, "first": first}
                for q in queries:
                    load(a, s, q, a.clients, 3, tmp)
                    p50, p99, _ = load(a, s, q, 1, a.seconds, tmp)
                    _, busy99, rps = load(a, s, q, a.clients, a.seconds, tmp)
                    row[q] = (p50, p99, rps, busy99)
                    print(f"{s.name:26s} {q:14s} {p50:8.2f} ms {p99:8.2f} ms p99 {rps:9.0f} req/s {busy99:8.1f} ms p99 busy", flush=True)
                stop.set()
                watch.join()
                row["peak"] = peak[0]
                print(f"{s.name:26s} first answer {first:.2f} s, memory {peak[0]:.0f} MB", flush=True)
                results.append(row)
            finally:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                time.sleep(1)
        s = Service("vent", vent + ["--cache-ttl", "60s"], base="/v1/q/")
        proc = subprocess.Popen(s.cmd, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        time.sleep(1)
        load(a, s, "revenue", a.clients, 3, tmp, 10)
        again50, _, _ = load(a, s, "revenue", 1, a.seconds, tmp, 10)
        _, again99, again = load(a, s, "revenue", a.clients, a.seconds, tmp, 10)
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(10)
    cpu = next((l.split(":")[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), platform.machine())
    say = lambda c: subprocess.run(c, capture_output=True, text=True).stdout.strip().splitlines()[0]
    lines = [f"# {datetime.date.today()}, {cpu}", "", f"{say([a.vent, '--version'])}, {say([a.basalt, '--version'])}" + (f", {say([a.roapi, '--version'])}" if a.roapi else "") + (", " + say([a.python, "-c", "import duckdb,fastapi;print('DuckDB',duckdb.__version__+', FastAPI',fastapi.__version__)"]) if a.python else "") + ".",
             "", f"{a.seconds} s a measure; {a.kernels} kernels or workers of {a.threads} threads (ROAPI is one process that uses every core); the load comes from the same machine.", "",
             "| | First answer | Memory | " + " | ".join(f"`{q}` median | p99 | {a.clients} clients, req/s | p99" for q in queries) + " |", "|---|" + "---|" * (2 + 4 * len(queries))]
    for r in results:
        lines.append(f"| {r['name']} | {r['first']:.2f} s | {r['peak']:.0f} MB | " + " | ".join(f"{r[q][0]:.1f} ms | {r[q][1]:.1f} ms | {r[q][2]:,.0f} | {r[q][3]:.0f} ms" for q in queries) + " |")
    lines += ["", f"vent with `--cache-ttl 60s`, asked for the same ten `revenue` answers: {again50:.2f} ms median, {again:,.0f} requests a second with {a.clients} clients ({again99:.1f} ms p99)."]
    text = "\n".join(lines) + "\n"
    print(text)
    if a.out:
        pathlib.Path(a.out).write_text(text)


main()
