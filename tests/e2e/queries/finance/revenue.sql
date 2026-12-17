-- Revenue per ship mode over a range of ship dates.

-- First ship date counted.
PARAM desde DATE;
-- Last ship date counted.
PARAM ate DATE DEFAULT '1995-12-31';

SELECT l_shipmode,
       CAST(SUM(l_extendedprice * (1 - l_discount)) AS DECIMAL(18,2)) AS revenue,
       COUNT(*) AS n
FROM '../../data/lineitem.csv'
WHERE l_shipdate BETWEEN $desde AND $ate
GROUP BY l_shipmode
ORDER BY l_shipmode;
