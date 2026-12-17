PARAM tenant STRING;
LET secret = (SELECT $tenant || '-data' AS v);

SELECT $secret AS v;
