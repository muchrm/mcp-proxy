#!/bin/sh
# Probe upstreams without sending credentials or running MCP tools.
set -eu
docker compose config --quiet
if [ ! -s .secrets/tunnel-token ]; then
  echo "Missing .secrets/tunnel-token. Run ./set-tunnel-token.sh first." >&2
  exit 1
fi
docker compose run --rm --no-deps cloudflared --version
docker compose build mcp-proxy
docker compose run --rm --no-deps mcp-proxy --probe
