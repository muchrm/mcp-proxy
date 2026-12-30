# mcp-proxy

Rust + Axum reverse proxy for separate Streamable HTTP MCP endpoints. One Cloudflare Access application covers the entire hostname. Each route has an exact public path and a separate upstream credential. Clients register each URL separately. Tools, sessions and permissions stay with each server.

| Public endpoint | Private Docker destination | Credential |
| --- | --- | --- |
| `https://mcp.muchrm.me/orca` | `host.docker.internal:8765/mcp` | `X-Orca-Bridge-Token` |
| `https://mcp.muchrm.me/mt5` (disabled in the sample) | `host.docker.internal:22346/mcp` | Bearer |

Cloudflare Access → Cloudflare Tunnel → `cloudflared` → `http://mcp-proxy:9080` → the configured MCP server. Compose starts both containers on its own network and publishes no host ports. Port 9080 is the internal service port. OrbStack can still route local Mac traffic to containers, so the proxy validates Access JWTs on every MCP route.

## Deploy on OrbStack

1. Create a dedicated remotely managed [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/get-started/) for this stack. Keep its published routes empty until Access is configured. Copy only its tunnel token. Compose runs the connector, so skip installing a host service. Reusing an active tunnel token adds a replica and may route unrelated traffic here. The proxy needs outbound HTTPS to the Cloudflare team domain.
2. In Cloudflare Zero Trust create one self-hosted Access application for `mcp.muchrm.me` with the path left blank. Check for overlapping [path-specific applications](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/app-paths/) that could override this policy. Enable [Managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/) for compatible clients. Restrict the policy to identities trusted to access **every** configured route. Copy the application AUD to `CF_AUD`. Keep the hostname closed until the policies and origin work. Do not configure a bypass.
3. Prepare the configuration locally.

   ```sh
   cp -n .env.example .env
   chmod 600 .env
   cp -n routes.example.yaml routes.yaml
   ```

   In `.env`, set [TUNNEL_TOKEN](https://developers.cloudflare.com/tunnel/reference/run-parameters/#token) to the raw connector token. Only `cloudflared` receives its value. Compose clears it for the proxy and keeps route credentials out of the connector. Unset any exported `TUNNEL_TOKEN` that would override the file. Keep `.env` private and use `docker compose config --quiet` to avoid printing secrets. To rotate, edit `.env` and run `docker compose up -d --force-recreate cloudflared`.

   Set `CF_TEAM` to the team slug, `CF_AUD` to the shared 64-character hex tag and `ORCA_MCP_TOKEN` to the raw bridge credential in `.env`. Only Orca is enabled by default. Check the session permissions granted by the bridge before publishing. To add MT5, verify the permitted tools on the MT5 server, set `MT5_MCP_TOKEN` and uncomment the MT5 block in `routes.yaml`. The usual host files are `~/.local/share/orca-mcp-bridge/.secrets/http-token` and `~/.mt5mcp/token`. Check the active service settings. Avoid displaying credentials in terminal output. Remove any unused routes from `routes.yaml`. The YAML contains references only and must be readable by container UID 65532. Set `public_origin` to the HTTPS origin without a trailing slash.

4. Start the stack. See [Optional diagnostics](#optional-diagnostics) for local checks and the live network probe.

   ```sh
   docker network create mcp-internal
   docker compose up -d --build --wait
   docker compose ps
   docker compose logs --tail 20 cloudflared
   docker compose exec mcp-proxy curl -si http://127.0.0.1:9080/orca
   ```

   The local curl must return 401 without an Access assertion. Health checks cover the Access key cache. They do not call upstream tools.

   For an unreachable Mac endpoint, check the host service, OrbStack host access and port first. The Orca bridge expects a loopback Host header, which the example sets independently of the Docker destination. A Host override cannot make an unreachable TCP service reachable. Keep the original listeners on loopback. If host access is unavailable, keep the current tunnel in place and resolve connectivity before cutover.

5. Confirm the tunnel is healthy in Cloudflare. Compose waits for proxy readiness before starting the connector. A running connector alone does not confirm a registered connection. In **Networking → Tunnels**, open the tunnel and add a published application route. Set hostname `mcp.muchrm.me`, leave Path blank, choose type **HTTP** and URL `mcp-proxy:9080`. For a single combined field enter `http://mcp-proxy:9080`. The service name resolves on the Compose network. Do not point this route at localhost. Keep the Access assertion header intact.
6. Verify an unauthenticated public call is challenged by Access. Connect one URL at a time. Verify OAuth, MCP initialize and tools/list with the intended identity, then verify a denied identity. Check the tool list before permitting any writes. Keep the old Orca tunnel until the new connection passes. To roll back, remove the new published route and run `docker compose down` in this project.

This Compose stack requires a dedicated tunnel token. If you already have a connector serving the hostname, avoid starting an extra replica by accident.

## Optional diagnostics

Run these commands from the project directory to validate Compose, the connector binary and the route configuration before startup.

```sh
docker compose config --quiet
docker compose run --rm --no-deps cloudflared --version
docker compose build mcp-proxy
docker compose run --rm --no-deps mcp-proxy --check
```

Once the proxy is running, use `docker compose exec -T mcp-proxy mcp-proxy --probe` for unauthenticated upstream GETs. A one-off container has a different IP and may receive 404 from Morning Brief even when the live proxy works. A 401 or 405 indicates that the endpoint responded. Verify the upstream credentials separately through an authenticated MCP connection.

## Migrating from per-route audiences

Remove every `audience_env` entry from the YAML and replace the old per-route AUD variables with the single hostname application's `CF_AUD`. Keep the separate server tokens. Rebuild and recreate the container. Legacy YAML is rejected at startup. Verify that one approved account reaches the enabled endpoints and a denied account reaches none.

## Add another MCP

Add a route under `routes` and its own token in `.env`. The existing `CF_AUD` covers the new route. The example below assumes an existing HTTP MCP service sharing a Docker network with the proxy. Attach the proxy to the upstream network as well as its default network when needed. Replace the destination with the actual service.

```yaml
  arena:
    upstream: http://arena-mcp:8080/mcp
    token_env: ARENA_MCP_TOKEN
```

For a service behind an HTTPS reverse proxy on port 443, such as Caddy on a Tailscale node, use its `https://` URL. Replace the placeholder hostname and path with the real ones:

```yaml
  teslamate:
    upstream: https://teslamate.example-tailnet.ts.net/mcp
    token_env: TESLAMATE_MCP_TOKEN
```

The upstream hostname sets the TLS server name (SNI) and must match the certificate. `host_header` changes only the HTTP Host. Certificates must be current and chain to the bundled public Mozilla roots. Let's Encrypt certificates issued through Tailscale qualify. Self-signed certificates and Caddy's internal CA are rejected, and there is no setting to skip verification. The proxy container must be able to resolve and reach the hostname. The connection is outbound, so no port needs publishing.

Use `token_header: X-Project-Token` for raw custom headers. The default is `Authorization: Bearer <token>`. For mounted credentials, replace `token_env` with `token_file: /run/secrets/arena` and mount that file read-only with appropriate permissions. Environment variables are visible to Docker administrators. Keep any application-specific forwarder and its configuration in the upstream project. A local, ignored `compose.override.yaml` can attach the proxy to an existing private network and mount the individual credentials it needs. The proxy project owns only `mcp-proxy` and `cloudflared`.

After changing routes, credentials or mounts, run:

```sh
docker compose run --rm --no-deps mcp-proxy --check &&
docker compose up -d --no-deps --force-recreate --wait mcp-proxy &&
docker compose exec -T mcp-proxy mcp-proxy --probe
```

This leaves the connector and upstream services running. Verify the new route with a read-only MCP call.

## Usage history

Run these from the deployed Compose project. The first command shows the newest 30 calls. The limit accepts 1 to 1000.

```sh
docker compose exec -T mcp-proxy mcp-proxy --usage
docker compose exec -T mcp-proxy mcp-proxy --usage --route /orca --tool list_bots --limit 10
docker compose exec -T mcp-proxy mcp-proxy --usage --route /morning-brief --limit 50
```

The columns show UTC request time, verified Access email (fallback subject ID or `verified`), route, MCP method, tool name, HTTP status and milliseconds until response headers. Calls rejected before identity verification show `unknown`. An account shared across clients cannot distinguish ChatGPT from another client. HTTP 200 can include an MCP error. Streaming bodies are never inspected.

Only configured routes are recorded. Health checks, unknown routes, query strings, headers, request IDs, arguments and results are excluded. Only recognized methods and simple tool names from authenticated requests are shown. Treat tool names as client-supplied labels. Docker administrators can read this personal data. Logs begin at deployment and are best effort. A full queue, shutdown or write failure can lose entries.

Set `USAGE_LOG_RETENTION_DAYS=7` in `.env` to change the rolling window (positive whole days, default 7), then run:

```sh
docker compose up -d --no-deps --force-recreate --wait mcp-proxy
```

The CLI hides expired entries immediately. SQLite deletes expired rows on startup and every five minutes, including when idle. Shortening the window deletes older records. The private `usage-data` volume persists across recreates. Removing that volume deletes the history. No additional port or database service is required. Native runs default to `usage.sqlite3` in the working directory. Use `USAGE_LOG_DB` to point to a private writable path for native runs.

## Boundaries

- Access checks the user policy. The proxy [validates the signed Access JWT](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/) using the team JWKS, RS256, issuer, app type, time and shared application audience. Key refresh runs every five minutes. A missing initial key set prevents startup. Keys older than one hour fail closed.
- All allowed callers on a route share its upstream credential. The proxy does not identify the AI client by User-Agent, enforce per-tool rules or turn a powerful credential into a read-only one. Keep trading restrictions in the MT5 server. A separate watcher allowlist does not protect direct MCP access.
- Use trusted, private HTTP or HTTPS upstreams only. Plain HTTP is unencrypted, so keep it on the local host or Docker network. Client-supplied URLs, query strings and redirects are rejected. Only selected MCP headers pass through. Requests allow POST, GET and DELETE, up to 2 MiB, with a 15-second body timeout and 120 seconds to upstream headers. SSE response bodies stream without a total deadline. Legacy SSE and stdio transports need a separate adapter.
- A supplied Origin must equal `public_origin`. Native clients may omit it. This version targets server-side clients. It has no browser CORS layer.
- `/healthz` is internal. Keep production secrets out of Git, the image and issue reports.

## Development

```sh
cargo test --manifest-path core/Cargo.toml
cargo clippy --manifest-path core/Cargo.toml --all-targets -- -D warnings
cargo test
cargo build --release
```

The core tests use public test vectors signed with a discarded key and in-memory HTTP/1 streams. The TLS tests generate throwaway certificates and listen on loopback. No production credentials or upstream calls are required. The root test parses the sample YAML. For native runs export the variables yourself, set `ROUTES_FILE` if needed and use `cargo run -- --check` for local configuration validation. The native default bind is 127.0.0.1:9080.
