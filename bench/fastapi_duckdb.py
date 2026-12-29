"""The service one writes by hand: the three queries of bench/queries over FastAPI
and DuckDB, a connection a worker, params bound. DATA is the folder of Parquet
files and THREADS DuckDB's threads in each worker."""

import datetime
import os
import threading

import duckdb
from fastapi import FastAPI

DATA, THREADS = os.environ["DATA"], int(os.environ["THREADS"])
con = duckdb.connect(config={"threads": THREADS})
con.execute("SET enable_object_cache = true") if os.environ.get("OBJECT_CACHE") else None
local = threading.local()
app = FastAPI()


def rows(sql: str, params: list):
    if not hasattr(local, "cur"):
        local.cur = con.cursor()
    r = local.cur.execute(sql, params)
    names = [d[0] for d in r.description]
    return {"rows": [dict(zip(names, x)) for x in r.fetchall()]}


@app.get("/orders_of")
def orders_of(customer: int):
    return rows(f"SELECT o_orderkey, o_orderdate, o_orderstatus, o_totalprice FROM '{DATA}/orders.parquet' WHERE o_custkey = ? ORDER BY o_orderdate DESC, o_orderkey", [customer])


@app.get("/revenue")
def revenue(since: datetime.date, until: datetime.date):
    return rows(f"SELECT l_shipmode, SUM(l_extendedprice * (1 - l_discount)) AS revenue, COUNT(*) AS n FROM '{DATA}/lineitem.parquet' WHERE l_shipdate BETWEEN ? AND ? GROUP BY l_shipmode ORDER BY l_shipmode", [since, until])


@app.get("/top_customers")
def top_customers(segment: str, since: datetime.date):
    return rows(f"SELECT c.c_custkey, c.c_name, SUM(o.o_totalprice) AS total, COUNT(*) AS orders FROM '{DATA}/customer.parquet' c JOIN '{DATA}/orders.parquet' o ON o.o_custkey = c.c_custkey WHERE c.c_mktsegment = ? AND o.o_orderdate >= ? GROUP BY c.c_custkey, c.c_name ORDER BY total DESC, c.c_custkey LIMIT 10", [segment, since])
