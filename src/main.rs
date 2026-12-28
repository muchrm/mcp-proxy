use anyhow::{Context, Result};
use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request},
};
use mcp_proxy_core::{Config, Proxy};
use std::{env, fs, net::SocketAddr, sync::Arc};

fn main() -> Result<()> {
    let mode = env::args().nth(1);
    if mode.as_deref() == Some("--usage") {
        return mcp_proxy_core::usage::Usage::from_env()?.show(env::args().skip(2));
    }
    let path = env::var("ROUTES_FILE").unwrap_or_else(|_| "routes.yaml".into());
    let yaml = fs::read_to_string(path).context("cannot read routes file")?;
    let config = serde_yaml_ng::from_str::<Config>(&yaml)
        .context("invalid routing YAML")?
        .load()?;
    if mode.as_deref() == Some("--check") {
        mcp_proxy_core::usage::Usage::from_env()?;
        println!("Routes and credentials validated locally");
        return Ok(());
    }
    tokio::runtime::Runtime::new()?.block_on(async move {
        if let Some(arg) = mode {
            anyhow::ensure!(arg == "--probe", "expected --probe, --check or --usage");
            return config.probe().await;
        }
        let proxy = Arc::new(Proxy::start(config).await?);
        let router = Router::new().fallback(
            move |ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request| {
                let proxy = proxy.clone();
                async move {
                    // Only the container health check may query readiness, even through the tunnel.
                    if !origin_allowed(peer, req.uri().path()) {
                        return axum::http::Response::builder()
                            .status(404)
                            .body(Body::empty())
                            .unwrap();
                    }
                    proxy.handle(req).await.map(Body::new)
                }
            },
        );
        let addr = env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:9080".into());
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        eprintln!("MCP proxy listening on {addr}");
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
        Ok(())
    })
}

#[test]
fn sample_routes_parse() {
    serde_yaml_ng::from_str::<Config>(include_str!("../routes.example.yaml")).unwrap();
}

fn origin_allowed(peer: SocketAddr, path: &str) -> bool {
    path != "/healthz" || peer.ip().is_loopback()
}

#[test]
fn health_check_only_accepts_loopback_peers() {
    let tunnel = "172.20.0.3:5000".parse().unwrap();
    assert!(!origin_allowed(tunnel, "/healthz"));
    assert!(origin_allowed(tunnel, "/orca"));
    assert!(origin_allowed(
        "127.0.0.1:5000".parse().unwrap(),
        "/healthz"
    ));
}
