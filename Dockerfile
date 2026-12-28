FROM rust:1-bookworm AS build
WORKDIR /build
COPY . .
RUN cargo test --locked --release --manifest-path core/Cargo.toml --target-dir /build/target \
 && cargo test --locked --release \
 && cargo build --locked --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/mcp-proxy /usr/local/bin/mcp-proxy
ENV ROUTES_FILE=/etc/mcp-proxy/routes.yaml BIND_ADDR=0.0.0.0:9080
RUN install -d -o 65532 -g 65532 -m 0700 /var/lib/mcp-proxy
ENV USAGE_LOG_DB=/var/lib/mcp-proxy/usage.sqlite3
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["curl","-fsS","--max-time","3","http://127.0.0.1:9080/healthz"]
ENTRYPOINT ["/usr/local/bin/mcp-proxy"]
