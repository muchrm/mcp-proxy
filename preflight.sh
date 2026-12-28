#!/bin/sh
# No credentials, mutations or MCP tool calls. Run before adding tunnel ingress.
set -eu
docker compose config --quiet
docker network inspect personal-proxy >/dev/null
docker compose build mcp-proxy
docker compose run --rm --no-deps mcp-proxy --probe
