-- The ten customers of a market segment that ordered most since a date.
PARAM segment STRING;
PARAM since DATE;

SELECT c.c_custkey, c.c_name, SUM(o.o_totalprice) AS total, COUNT(*) AS orders
FROM '../data/customer.parquet' c
JOIN '../data/orders.parquet' o ON o.o_custkey = c.c_custkey
WHERE c.c_mktsegment = $segment AND o.o_orderdate >= $since
GROUP BY c.c_custkey, c.c_name
ORDER BY total DESC, c.c_custkey
LIMIT 10;
