# Writing endpoints

- **Names.** `finance/revenue.sql` is served at `/v1/q/finance/revenue`. A name takes
  letters, digits, `-` and `_`. A file or folder whose name starts with `_` or `.`
  is not served, so a module other files `@include` stays private.
- **Path params.** A file or folder named `[name]` takes that part of the path
  as the PARAM of that name: `orders/[id].sql` serves `GET /v1/q/orders/42`
  with `$id` = 42, and `orders/[id]/items.sql` serves `/v1/q/orders/42/items`.
  The file must declare the PARAM, whose type vent and basalt check as any
  other's; the value takes letters, digits, `-` and `_`, and the query string or
  body cannot give it again. A path takes the endpoint named as it exactly
  (`orders/latest.sql` before `orders/[id].sql`), else the template with a
  literal segment soonest from the left; two templates that match the same paths
  refuse the folder. Grants (`--grant`) and metrics name the template,
  `orders/[id]`.
- **Params.** Each `PARAM` is a param; one without a `DEFAULT` is required. The
  comment above a `PARAM` is its documentation in `GET /v1/q`. vent checks names,
  required params, and the values it can judge (int, float, decimal, bool, date)
  before a kernel sees them, and basalt checks the rest.
- **Paths.** A kernel runs in the folder of its SQL file, so relative paths and
  `@include`s resolve as they do for `basalt run` from that folder.
- **One result.** An endpoint answers one result: make earlier queries CTEs or
  `LET t = TABLE (...)`.
- **Checked at start.** vent asks basalt to check every file before it listens and
  refuses to start on an error, so a broken endpoint is found by the operator, not
  by a client.
- **Reloaded in place.** SIGHUP reloads the folder, and `--watch 10s` does when a
  `.sql` file in it changes, is added or goes. The new files are served once
  basalt accepts every one of them; a folder it refuses leaves the last good one
  served, and the log says why. Requests already in finish on the files they began
  with. An endpoint whose file and the folder's modules stayed the same keeps its
  warm kernels and cached answers; any other gets new kernels, so no kernel that
  ran one version of a file runs another.
