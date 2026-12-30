//! Loopback upstreams with throwaway certificates. `localhost` is the configured name.
use super::*;
use crate::tests::{load, proxy_for, req, spec};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, date_time_ymd};
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::PrivateKeyDer};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

fn run(f: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { timeout(Duration::from_secs(20), f).await.unwrap() });
}

/// Returns a server for `name` and a client trusting only the CA that signed it.
fn tls(name: &str, expired: bool) -> (TlsAcceptor, Upstream) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(vec![]).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec![name.to_owned()]).unwrap();
    if expired {
        leaf.not_before = date_time_ymd(2020, 1, 1);
        leaf.not_after = date_time_ymd(2021, 1, 1);
    }
    let cert = leaf.signed_by(&key, &Issuer::new(ca, ca_key)).unwrap();

    let provider = Arc::new(crypto());
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        TlsAcceptor::from(Arc::new(server)),
        client_with(HttpsConnectorBuilder::new().with_tls_config(client)),
    )
}

async fn listen(scheme: &str) -> (TcpListener, Value) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut spec = spec();
    spec["routes"] = json!({"mt5": {
        "upstream": format!("{scheme}://localhost:{port}/mcp"), "token_env": "MT5"
    }});
    (listener, spec)
}

async fn accept(listener: &TcpListener) -> TcpStream {
    listener.accept().await.unwrap().0
}

/// The client must verify SNI, so check the name it sent as well.
async fn accept_tls(listener: &TcpListener, acceptor: &TlsAcceptor) -> TlsStream<TcpStream> {
    let stream = acceptor.accept(accept(listener).await).await.unwrap();
    assert_eq!(stream.get_ref().1.server_name(), Some("localhost"));
    stream
}

/// Reads one request head, plus the two-byte body that `req` sends with POST.
async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut data = Vec::new();
    loop {
        assert_ne!(stream.read_buf(&mut data).await.unwrap(), 0);
        let text = String::from_utf8(data.clone()).unwrap();
        if let Some((head, body)) = text.split_once("\r\n\r\n")
            && (head.starts_with("GET ") || body.len() == 2)
        {
            return text;
        }
    }
}

/// Holds the stream open after the first event until the client confirms receipt.
async fn serve_sse(mut stream: impl AsyncRead + AsyncWrite + Unpin, seen: oneshot::Receiver<()>) {
    let request = read_request(&mut stream).await;
    let lower = request.to_ascii_lowercase();
    assert!(request.starts_with("POST /mcp HTTP/1.1\r\n"));
    assert!(request.contains("Bearer mt5-secret"));
    assert!(request.ends_with("\r\n\r\n{}"));
    for expected in [
        "\r\nhost: localhost:",
        "\r\nmcp-session-id: session\r\n",
        "\r\nmcp-protocol-version: 2025-03-26\r\n",
        "\r\naccept: application/json, text/event-stream\r\n",
    ] {
        assert!(lower.contains(expected), "missing {expected:?}");
    }
    for private in ["cookie", "cf-access", "unrelated", "attacker", "forged"] {
        assert!(!lower.contains(private), "leaked {private}");
    }
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nmcp-session-id: sid\r\n\
              set-cookie: secret\r\ntransfer-encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();
    seen.await.unwrap();
    stream
        .write_all(b"9\r\ndata: 2\n\n\r\n0\r\n\r\n")
        .await
        .unwrap();
    stream.flush().await.unwrap();
}

async fn check_sse(proxy: &Proxy, seen: oneshot::Sender<()>) {
    let upstream = proxy.prepare(req("/mt5", "shared"), 1500).await.unwrap();
    let mut reply = proxy.forward(upstream).await;
    assert_eq!(reply.status(), Code::OK);
    assert_eq!(reply.headers()["content-type"], "text/event-stream");
    assert_eq!(reply.headers()["mcp-session-id"], "sid");
    assert!(!reply.headers().contains_key("set-cookie"));
    let first = reply.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(first.into_data().unwrap(), "data: 1\n\n");
    seen.send(()).unwrap();
    let rest = reply.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(rest, "data: 2\n\n");
}

#[test]
fn https_upstream_keeps_auth_session_and_unbuffered_sse() {
    run(async {
        let (acceptor, client) = tls("localhost", false);
        let (listener, spec) = listen("https").await;
        let mut proxy = proxy_for(spec);
        proxy.client = client;
        let (tx, rx) = oneshot::channel();
        tokio::join!(
            async { serve_sse(accept_tls(&listener, &acceptor).await, rx).await },
            check_sse(&proxy, tx)
        );
    })
}

#[test]
fn plain_http_upstream_still_works_with_the_production_client() {
    run(async {
        let (listener, spec) = listen("http").await;
        let proxy = proxy_for(spec);
        let (tx, rx) = oneshot::channel();
        tokio::join!(
            async { serve_sse(accept(&listener).await, rx).await },
            check_sse(&proxy, tx)
        );
    })
}

#[test]
fn bad_certificates_are_rejected_before_any_request_is_sent() {
    run(async {
        for (case, name, expired) in [
            ("untrusted issuer", "localhost", false),
            ("wrong name", "other.example.org", false),
            ("expired", "localhost", true),
        ] {
            let (acceptor, trusting) = tls(name, expired);
            let (listener, spec) = listen("https").await;
            let mut proxy = proxy_for(spec);
            // The untrusted case keeps the production client and its public roots.
            if case != "untrusted issuer" {
                proxy.client = trusting;
            }
            let upstream = proxy.prepare(req("/mt5", "shared"), 1500).await.unwrap();
            let (server, reply) = tokio::join!(
                async { acceptor.accept(accept(&listener).await).await },
                proxy.forward(upstream)
            );
            // The client aborts the handshake, so credentials never leave the proxy.
            assert!(server.is_err(), "{case}");
            assert_eq!(reply.status(), Code::BAD_GATEWAY, "{case}");

            let (server, probe) = tokio::join!(
                async { acceptor.accept(accept(&listener).await).await },
                proxy.config.probe_with(&proxy.client)
            );
            assert!(server.is_err() && probe.is_err(), "{case}");
        }
    })
}

#[test]
fn https_redirects_are_not_followed() {
    run(async {
        let (acceptor, client) = tls("localhost", false);
        let (listener, spec) = listen("https").await;
        let port = listener.local_addr().unwrap().port();
        let mut proxy = proxy_for(spec);
        proxy.client = client;
        let upstream = proxy.prepare(req("/mt5", "shared"), 1500).await.unwrap();
        let (_, reply) = tokio::join!(
            async {
                let mut stream = accept_tls(&listener, &acceptor).await;
                read_request(&mut stream).await;
                let response = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nlocation: https://localhost:{port}/other\r\n\
                     content-length: 0\r\nconnection: close\r\n\r\n"
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            },
            proxy.forward(upstream)
        );
        assert_eq!(reply.status(), Code::BAD_GATEWAY);
        assert!(!reply.headers().contains_key("location"));
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    })
}

#[test]
fn https_probe_sends_no_credentials_and_requires_an_auth_or_method_error() {
    run(async {
        for (status, ok) in [("401 Unauthorized", true), ("302 Found", false)] {
            let (acceptor, client) = tls("localhost", false);
            let (listener, spec) = listen("https").await;
            let config = load(spec).unwrap();
            let (_, probe) = tokio::join!(
                async {
                    let mut stream = accept_tls(&listener, &acceptor).await;
                    let request = read_request(&mut stream).await;
                    assert!(request.starts_with("GET /mcp HTTP/1.1\r\n"));
                    assert!(!request.to_ascii_lowercase().contains("authorization"));
                    let response = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n");
                    stream.write_all(response.as_bytes()).await.unwrap();
                    stream.flush().await.unwrap();
                },
                config.probe_with(&client)
            );
            assert_eq!(probe.is_ok(), ok, "{status}");
        }
    })
}
