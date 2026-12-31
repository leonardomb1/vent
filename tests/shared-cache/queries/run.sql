-- A row of its own each run, so a repeated answer tells it was kept.
PARAM a INT;
SELECT $a AS a, CAST(random() AS VARCHAR) AS run FROM range(1);
