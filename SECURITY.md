# Security

## Reporting a vulnerability

Report it privately, never in a public issue: through GitHub's **Report a
vulnerability** button on the repository's Security tab, or by email to
**lmbaudin2013@gmail.com** with `vent security` in the subject.

Say what is affected (the version from `vent version`), how to reproduce it, and
what an attacker gains. vent has one maintainer: expect an answer within a week.

## Supported versions

vent is `0.y.z`: only the latest release gets fixes.

## What counts

A vulnerability is a way for a client, or anyone between a client and vent, to
make vent do what its operator did not configure. For example:

- a request that runs SQL other than the operator's files, or reaches a file
  vent does not serve (a `_` module, a path outside the folder);
- a request that crashes vent, reads or writes memory it should not, holds a
  connection or a kernel past the limits, or is read differently by vent and by a
  proxy in front of it;
- a param value that changes what a query does beyond the value it binds;
- one request seeing what another request's run declared, under either isolation;
- a kernel's error text, a param value or a secret reaching a client or the log.

The SQL files are the operator's programs: what they read and where they connect
is the operator's choice, not a vulnerability in vent.
