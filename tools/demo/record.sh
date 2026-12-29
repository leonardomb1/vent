#!/usr/bin/env bash
# Records the README's demo into .github/assets/demo.gif, in VHS's image: a SQL file
# served as an API and as tools for an assistant (demo.tape). Give it release
# binaries of vent and basalt:
#
#     tools/demo/record.sh ./vent-x86_64-linux ./basalt-x86_64-linux
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp "$1" "$work/vent"
cp "$2" "$work/basalt"
cp -r "$here/queries" "$work/queries"
curl -fsSL -o "$work/jq" https://github.com/jqlang/jq/releases/download/jq-1.8.1/jq-linux-amd64
curl -fsSL https://github.com/stunnel/static-curl/releases/download/8.17.0/curl-linux-x86_64-musl-8.17.0.tar.xz | tar -xJ -C "$work" curl
chmod +x "$work/vent" "$work/basalt" "$work/jq" "$work/curl"
mkdir -p "$root/.github/assets"

# `mcp TOOL ARGUMENTS`: the message an assistant's client sends to call a tool.
cat > "$work/mcp" <<'EOF'
#!/bin/bash
curl -s http://127.0.0.1:8080/mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}" | jq -r '.result.content[0].text' | jq -c .
EOF
chmod +x "$work/mcp"

docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -w /work -v "$work":/work -v "$here":/demo:ro \
  -v "$root/.github/assets":/work/out -v /etc/ssl/certs:/etc/ssl/certs:ro ghcr.io/charmbracelet/vhs:latest /demo/demo.tape
ls -l "$root/.github/assets/"
