use anyhow::{Context, Result};
use axum::{Router, body::Body, extract::Request};
use mcp_proxy_core::{Config, Proxy};
use std::{env, fs, sync::Arc};

fn main() -> Result<()> {
    let path = env::var("ROUTES_FILE").unwrap_or_else(|_| "routes.yaml".into());
    let yaml = fs::read_to_string(path).context("cannot read routes file")?;
    let config = serde_yaml_ng::from_str::<Config>(&yaml)
        .context("invalid routing YAML")?
        .load()?;
    let mode = env::args().nth(1);
    if mode.as_deref() == Some("--check") {
        println!("Routes and credentials validated locally");
        return Ok(());
    }
    tokio::runtime::Runtime::new()?.block_on(async move {
        if let Some(arg) = mode {
            anyhow::ensure!(arg == "--probe", "expected --probe or --check");
            return config.probe().await;
        }
        let proxy = Arc::new(Proxy::start(config).await?);
        let router = Router::new().fallback(move |req: Request| {
            let proxy = proxy.clone();
            async move { proxy.handle(req).await.map(Body::new) }
        });
        let addr = env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:9080".into());
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        eprintln!("MCP proxy listening on {addr}");
        axum::serve(listener, router).await?;
        Ok(())
    })
}

#[test]
fn sample_routes_parse() {
    serde_yaml_ng::from_str::<Config>(include_str!("../routes.example.yaml")).unwrap();
}
