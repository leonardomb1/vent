# HTTPS

vent's TLS is its own, written on Zig's standard crypto, with no dependency:

- **TLS 1.3 only.** A full handshake every time: no session tickets, so no
  resumption and no 0-RTT data to replay.
- **Key exchange, hybrid post-quantum first:** X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024, then X25519, P-256, P-384. A hybrid holds while either of its
  halves does, so traffic recorded today stays sealed against a future quantum
  computer. A client that lists a hybrid group but sent no share for it is asked
  for one (HelloRetryRequest) rather than settled with a classical share.
  `--tls-pq-only` refuses clients with no hybrid group.
- **Suites:** AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM, in that order.
- **Certificates:** ECDSA P-256 or P-384, or Ed25519, as PEM (PKCS#8 or SEC1 keys);
  RSA and encrypted keys are refused at start, as is a key that is not the
  certificate's and a certificate that is not valid now. Let's Encrypt issues
  ECDSA certificates (`--key-type ecdsa` in certbot).
- **Renewal:** `kill -HUP` reloads the certificate and key; a file that no longer
  loads keeps the one in use, and the log says why.
- **Logs:** each request line carries `tls_group` and `tls_suite`, so how much
  traffic is post-quantum shows in the logs.
- **Client certificates:** ECDSA P-256 and P-384, Ed25519 and RSA (RSA-PSS in
  CertificateVerify), with intermediates; every issuer on the way must be a CA.
  Certificates from the network are parsed by vent's own bounds-checked reader:
  std's trusts its input.

Post-quantum signatures (ML-DSA certificates) are not served yet: browsers and
public CAs do not take them yet.
