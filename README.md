# mcp-proxy

Rust + Axum reverse proxy for separate Streamable HTTP MCP endpoints. One Cloudflare Access application covers the entire hostname. Each route has an exact public path and a separate upstream credential. Clients register each URL separately. Tools, sessions and permissions stay with each server.

| Public example | Private Docker destination | Credential |
| --- | --- | --- |
| `https://mcp.muchrm.me/orca` | `host.docker.internal:8765/mcp` | `X-Orca-Bridge-Token` |
| `https://mcp.muchrm.me/mt5` | `host.docker.internal:22346/mcp` | Bearer |

These are configuration examples. No domain, Cloudflare policy, tunnel or existing service is changed by this repository.

## Deploy on OrbStack

1. Use the existing external Docker network `personal-proxy` shared by Caddy. No host ports are published. The proxy needs outbound HTTPS to the configured Cloudflare team domain.
2. In Cloudflare Zero Trust create one self-hosted Access application for `mcp.muchrm.me` with the path left blank. Check for overlapping [path-specific applications](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/app-paths/) that could override this policy. Enable [Managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/) for compatible clients. Restrict the policy to identities trusted to access **every** configured route. Copy the application AUD to `CF_AUD`. Keep the hostname closed until the policies and origin work. Do not configure a bypass.
3. Prepare the configuration locally.

   ```sh
   cp -n .env.example .env
   chmod 600 .env
   cp -n routes.example.yaml routes.yaml
   ```

   Set `CF_TEAM` to the team slug, `CF_AUD` to the shared 64-character hex tag, and the raw secrets in `.env`. The usual host files are `~/.local/share/orca-mcp-bridge/.secrets/http-token` and `~/.mt5mcp/token`. Check the active service settings. Avoid displaying credentials in terminal output. Remove any unused routes from `routes.yaml`. The YAML contains references only and must be readable by container UID 65532. Set `public_origin` to the HTTPS origin without a trailing slash.

4. Run the checks and start the service.

   ```sh
   ./preflight.sh && docker compose up -d --wait
   docker compose ps
   docker compose exec mcp-proxy curl -si http://127.0.0.1:9080/orca
   ```

   Preflight validates Compose, checks the external network, builds and tests the image, validates configuration, then sends unauthenticated GETs from Docker. It expects 401 or 405. Neither proves the upstream token is correct. The local curl must return 401 without an Access assertion. Health checks cover the Access key cache. They do not call upstream tools.

   For an unreachable Mac endpoint, check the host service, OrbStack host access and port first. The Orca bridge expects a loopback Host header, which the example sets independently of the Docker destination. A Host override cannot make an unreachable TCP service reachable. Keep the original listeners on loopback. If host access is unavailable, keep the current tunnel in place and resolve connectivity before cutover.

5. Adapt `Caddyfile.example` to the existing Caddy configuration. Validate and reload it. Route the Cloudflare Tunnel hostname to the private Caddy HTTP listener with the public Host preserved. Do not expose that origin directly. Keep the Access assertion header intact. Exclude credentials, cookies and request bodies from logs. Verify an unauthenticated public call is challenged by Access before attaching a client.
6. Connect one URL at a time. Verify OAuth, MCP initialize and tools/list with the intended identity, then verify a denied identity. Check the tool list before permitting any writes. Keep the old Orca tunnel until the new connection passes. To roll back, remove the new tunnel ingress, revert the Caddy addition and run `docker compose down` here.

## Migrating from per-route audiences

Remove every `audience_env` entry from the YAML and replace the old per-route AUD variables with the single hostname application's `CF_AUD`. Keep the separate server tokens. Rebuild and recreate the container. Legacy YAML is rejected at startup. Verify that one approved account reaches both endpoints and a denied account reaches neither.

## Add another MCP

Add a route under `routes` and its own token in `.env`. The existing `CF_AUD` covers the new route. The example below assumes an existing HTTP MCP service on the shared network. Replace the destination with the actual service.

```yaml
  arena:
    upstream: http://arena-mcp:8080/mcp
    token_env: ARENA_MCP_TOKEN
```

Use `token_header: X-Project-Token` for raw custom headers. The default is `Authorization: Bearer <token>`. For mounted credentials, replace `token_env` with `token_file: /run/secrets/arena` and mount that file read-only with appropriate permissions. Environment variables are visible to Docker administrators. After a settings change run `docker compose run --rm --no-deps mcp-proxy --probe && docker compose up -d --force-recreate --wait`. Route changes require a restart only.

## Boundaries

- Access checks the user policy. The proxy [validates the signed Access JWT](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/) using the team JWKS, RS256, issuer, app type, time and shared application audience. Key refresh runs every five minutes. A missing initial key set prevents startup. Keys older than one hour fail closed.
- All allowed callers on a route share its upstream credential. The proxy does not identify the AI client by User-Agent, enforce per-tool rules or turn a powerful credential into a read-only one. Keep trading restrictions in the MT5 server. A separate watcher allowlist does not protect direct MCP access.
- Use trusted, private HTTP upstreams only. Client-supplied URLs, query strings and redirects are rejected. Only selected MCP headers pass through. Requests allow POST, GET and DELETE, up to 2 MiB, with a 15-second body timeout and 120 seconds to upstream headers. SSE response bodies stream without a total deadline. Legacy SSE and stdio transports need a separate adapter.
- A supplied Origin must equal `public_origin`. Native clients may omit it. This version targets server-side clients. It has no browser CORS layer.
- `/healthz` is internal. Keep production secrets out of Git, the image and issue reports.

## Development

```sh
cargo test --manifest-path core/Cargo.toml
cargo clippy --manifest-path core/Cargo.toml --all-targets -- -D warnings
cargo test
cargo build --release
```

The core tests use public test vectors signed with a discarded key and in-memory HTTP/1 streams. No production credentials or upstream calls are required. The root test parses the sample YAML. For native runs export the variables yourself, set `ROUTES_FILE` if needed and use `cargo run -- --check` for local configuration validation. The native default bind is 127.0.0.1:9080.
