-- Revenue by ship mode between two dates.
PARAM since DATE;
PARAM until DATE;

SELECT l_shipmode, SUM(l_extendedprice * (1 - l_discount)) AS revenue, COUNT(*) AS n
FROM '../data/lineitem.parquet'
WHERE l_shipdate BETWEEN $since AND $until
GROUP BY l_shipmode
ORDER BY l_shipmode;
