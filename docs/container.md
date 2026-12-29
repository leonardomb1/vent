# Container image

`docker build -t vent .` builds one static image, for amd64 or arm64, with vent
and a pinned basalt (each checked by sha256), on a distroless base with the
system CAs and a non-root user. It serves either use:

```console
$ docker run -d -p 8443:8443 -v "$PWD/queries:/queries:ro" -v "$PWD/tls:/tls:ro" \
    vent http /queries --listen 0.0.0.0:8443 --tls-cert /tls/fullchain.pem --tls-key /tls/key.pem --keys /tls/keys.txt
$ docker run -d -p 9100:9100 --read-only --tmpfs /tmp -v /run/secrets/feeds:/secrets:ro \
    vent cdc --repo acme/feeds --listen 0.0.0.0:9100 --secrets-dir /secrets
```
