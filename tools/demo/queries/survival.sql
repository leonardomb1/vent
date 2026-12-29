-- @http returns=json,csv
-- Who survived the Titanic, by sex and class.

-- The class travelled in: 1, 2 or 3.
PARAM class INT;

SELECT Sex AS sex, count(*) AS passengers, round(avg(Survived) * 100, 1) AS survived_pct
FROM 'https://raw.githubusercontent.com/datasciencedojo/datasets/master/titanic.csv'
WHERE Pclass = $class
GROUP BY Sex
ORDER BY sex;
