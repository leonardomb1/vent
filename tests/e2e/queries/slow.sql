PARAM upto BIGINT DEFAULT 3000000000;

SELECT count(*) AS n FROM range($upto) a WHERE a.range % 7 = 3;
