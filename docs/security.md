# Security

- Clients run only the SQL files the operator wrote.
- The HTTP parser is strict (RFC 9112): a bare LF, a folded header, two
  Content-Lengths, any Transfer-Encoding and a missing Host are refused, so no
  proxy in front reads a request differently. Heads, bodies and slow clients are
  bounded.
- Plain HTTP is served on loopback only (`127.0.0.1`, `::1`); every other address
  takes HTTPS, and callers who prove who they are (or `--public`).
- The TLS record layer refuses what RFC 8446 forbids at each step (a plaintext
  record after the keys, a handshake message across a key change, an oversized
  record, a run of empty records) with the matching alert.
- **Connections that wait cost no worker.** One epoll thread holds every
  connection that is not being served: a new one until its first bytes, an idle
  one between requests (an idle TLS connection keeps only its keys, under 1 KiB),
  and one whose request is half in. A worker reads what has arrived and no more:
  a head, a body or a TLS record that stops half in goes back to the poller with
  its bytes, within `--max-pending` (64MiB) in all, until the rest arrives or its
  deadline passes (head 10 s from its first byte, body 30 s), when it is answered
  408. A client that sends slowly costs memory, not a worker.
  `--connections` (64) is the requests served at once; `--max-connections` (4096,
  lowered to fit the open-file limit, which vent raises to its hard limit) the
  connections open at once.
- **Per address** (an IPv6 /64 counts as one; loopback is exempt): at most
  `--per-ip` (32) connections and `--per-ip-rate` (20) new ones a second, twice
  that at once. A connection past a limit is closed at accept, unanswered, and
  counted in `vent_connections_refused_total`. At most half the workers
  handshake at once, so a flood of handshakes leaves workers for the clients
  already in, and at most `--per-ip-workers` (an eighth of the workers) serve one
  address at once: its other connections wait their turn, so a few addresses
  slow to handshake or to read their answers, the waits a worker still does,
  cannot take every worker.
- **Behind a proxy.** Each log line names the `client`, the connection's address.
  `--trusted-proxy 127.0.0.1` (addresses or CIDR ranges, comma-separated or
  repeated) names the proxies whose `X-Forwarded-For` vent believes: from one of
  them, the client is the rightmost address in the header that is not itself a
  trusted proxy, and the proxy is logged as `peer`. An entry that is not an
  address ends the search and the connection's address stands; from any other
  address the header is ignored, so a client cannot choose what the log says of
  it. Traces carry the same as `client.address` and `network.peer.address`. The
  per-address limits still count connections, which a proxy shares among its
  clients, so behind one they apply to the proxy (or to nothing, from loopback):
  limits per client belong in the proxy.
