# Who sees what

`--sql-rules rules.txt` rules what each caller sees of those tables, by the
[attributes](callers.md) of its key. One rule a line:

```text
# table    rule
exempt     role=admin
salaries   only role=hr,finance
people     rows sees_state(state)
people     mask cpf = hide_cpf(cpf)
people     mask phone = 'hidden'
```

- **`only`** keeps a table to callers with one of the values. To any other it does
  not exist, nor does what the prelude builds on it.
- **`rows`** is a condition a row meets to be seen; **`mask`** what a column shows
  instead of its value. Both are SQL over the view's own columns, best a function
  the prelude declares, so one policy serves many tables. A caller filters on a
  masked column by what it shows, never by what it hides.
- **`exempt`** callers see every table whole. A table with no rule is open, and
  vent logs those at start, with a warning for one that reads the same source as a
  ruled table. Rules of one table add up.
- **Who asks** is `$caller_<attribute>` in the prelude and the rules, and
  `$caller_name`. An attribute the key does not have is NULL, which meets no
  condition, so its caller sees no row, and vent's log says what it lacks.
- **Several values** go in one attribute, `attr.state=SP,MG`:
  `$caller_state_list` is the list of them, for `IN`, in the prelude and the
  rules alike, and `only` and `exempt` match any one. `$caller_state` is then the
  text as it stands, `SP,MG`, which equals no one state.

```sql
CREATE FUNCTION sees_state(s) AS $s IN $caller_state_list;
CREATE FUNCTION hide_cpf(v)   AS '***' || right($v, 2);
```

A permissions table does as well, read in the rule so callers have no name for it:
`people rows state IN (SELECT state FROM 's3://b/grants.parquet' WHERE who = $caller_name)`.

vent writes each profile of callers a prelude with its rules inside, in its private
folder, and gives it kernels of its own, so basalt filters the rows as it reads them
and a query has no other way to the table. Callers are not told that anything was
kept from them. The columns of a masked view are those it had at start: one its
source gains later shows after a restart.

Rules hold for `/v1/sql` and the MCP `sql` tool. An endpoint is the operator's own
SQL and reads its files whole, so one whose text, or a module's, names what a ruled
table reads is refused to every caller not exempt. vent looks for the path or table
as it is written: an endpoint that puts a path together from a param is not found.
