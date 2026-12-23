# vent and a pinned basalt in one static image, for `vent http` and `vent cdc`:
#
#   docker build -t vent .
#   docker run --rm vent version
#   docker run -d -p 9100:9100 -v "$PWD/feeds:/feeds:ro" vent cdc /feeds --listen 0.0.0.0:9100
#
# vent is built here from this checkout with the pinned Zig, cross-compiled on
# the build machine for the image's platform with the flags of basalt's release
# assets: x86_64_v3 (AVX2) on amd64, as basalt's default asset assumes, baseline
# on arm64. basalt is its pinned release asset. Every download is checked against
# the sha256 pinned here, Zig's from a mirror first. The image is distroless static: no shell, the system
# CAs vent's and basalt's TLS clients read, a non-root user, and basalt on the
# PATH where vent looks for it.

FROM --platform=$BUILDPLATFORM alpine:3.22 AS build
ARG BUILDARCH
ARG TARGETARCH
ARG ZIG_VERSION=0.15.2
ARG ZIG_SHA256_amd64=02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239
ARG ZIG_SHA256_arm64=958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f
ARG BASALT_VERSION=v0.19.7
ARG BASALT_SHA256_amd64=e99a9dfbd270de8cf244d3068ef970058f57fe9e8e8d686f02509ac3fa9ced39
ARG BASALT_SHA256_arm64=971c6f695903c5c1eef30465c45839968c265757dd074b0e581cef72bd98588b
RUN apk add --no-cache curl xz
RUN set -eu; \
    case "$BUILDARCH" in \
      amd64) zarch=x86_64; zsum="$ZIG_SHA256_amd64" ;; \
      arm64) zarch=aarch64; zsum="$ZIG_SHA256_arm64" ;; \
      *) echo "no pinned Zig for a $BUILDARCH build machine" >&2; exit 1 ;; \
    esac; \
    for url in https://zig.linus.dev/zig https://zig.squirl.dev "https://ziglang.org/download/$ZIG_VERSION"; do \
      curl -fsSL --connect-timeout 10 --max-time 300 -o /tmp/zig.tar.xz "$url/zig-$zarch-linux-$ZIG_VERSION.tar.xz" || continue; \
      echo "$zsum  /tmp/zig.tar.xz" | sha256sum -c - && break; \
    done; \
    echo "$zsum  /tmp/zig.tar.xz" | sha256sum -c -; \
    mkdir /zig; tar -xJf /tmp/zig.tar.xz -C /zig --strip-components=1; rm /tmp/zig.tar.xz
RUN set -eu; mkdir -p /out; \
    case "$TARGETARCH" in \
      amd64) asset=basalt-x86_64-linux; sum="$BASALT_SHA256_amd64" ;; \
      arm64) asset=basalt-aarch64-linux; sum="$BASALT_SHA256_arm64" ;; \
      *) echo "no basalt asset for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /out/basalt "https://github.com/leonardomb1/basalt/releases/download/$BASALT_VERSION/$asset"; \
    echo "$sum  /out/basalt" | sha256sum -c -; \
    chmod 755 /out/basalt
WORKDIR /src
COPY build.zig build.zig.zon ./
COPY src src
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) target=x86_64-linux-musl; cpu=x86_64_v3+aes+pclmul ;; \
      arm64) target=aarch64-linux-musl; cpu=baseline ;; \
    esac; \
    /zig/zig build -Doptimize=ReleaseFast -Dtarget="$target" -Dcpu="$cpu" -Dstrip=true --prefix /tmp/vent \
      --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-global; \
    cp /tmp/vent/bin/vent /out/vent

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
ENV PATH=/usr/local/bin
EXPOSE 9100
ENTRYPOINT ["/usr/local/bin/vent"]
