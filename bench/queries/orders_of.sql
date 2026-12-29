-- The orders of one customer, newest first.
PARAM customer INT;

SELECT o_orderkey, o_orderdate, o_orderstatus, o_totalprice
FROM '../data/orders.parquet'
WHERE o_custkey = $customer
ORDER BY o_orderdate DESC, o_orderkey;
