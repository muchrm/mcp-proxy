#!/bin/sh
# Probe upstreams without sending credentials or running MCP tools.
set -eu
docker compose config --quiet
docker compose run --rm --no-deps cloudflared --version
docker compose build mcp-proxy
docker compose run --rm --no-deps mcp-proxy --probe
