-- A module: under `_lib`, so vent serves it as no endpoint.
EXPORT FUNCTION cents(x) AS CAST(round(x * 100) AS BIGINT);
