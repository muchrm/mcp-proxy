use super::*;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;

fn fixtures() -> Value {
    serde_json::from_str(include_str!("test-vectors.json")).unwrap()
}
pub(crate) fn spec() -> Value {
    json!({"public_origin":"https://mcp.example.org","routes":{
        "orca":{"upstream":"http://host.docker.internal:8765/mcp","host_header":"127.0.0.1:8765","token_header":"X-Orca-Bridge-Token","token_env":"ORCA"},
        "mt5":{"upstream":"http://host.docker.internal:22346/mcp","token_env":"MT5"}
    }})
}
pub(crate) fn load(spec: Value) -> anyhow::Result<Settings> {
    serde_json::from_value::<Config>(spec)?.resolve(|name| {
        Some(match name {
            "CF_TEAM" => "team".into(),
            "CF_AUD" => "a".repeat(64),
            "ORCA" => "orca-secret".into(),
            "MT5" => "mt5-secret".into(),
            _ => return None,
        })
    })
}
fn proxy() -> Proxy {
    proxy_for(spec())
}
pub(crate) fn proxy_for(spec: Value) -> Proxy {
    let cfg = load(spec).unwrap();
    let access = Access::new(
        cfg.issuer.clone(),
        serde_json::from_value(fixtures()).unwrap(),
    );
    Proxy::new(cfg, access)
}
pub(crate) fn req(route: &str, vector: &str) -> Request<Full<Bytes>> {
    Request::post(route)
        .header(
            "cf-access-jwt-assertion",
            fixtures()[vector].as_str().unwrap(),
        )
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-session-id", "session")
        .header("mcp-protocol-version", "2025-03-26")
        .header("cookie", "private")
        .header("authorization", "Bearer unrelated")
        .header("x-orca-bridge-token", "forged")
        .header("x-forwarded-host", "attacker")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap()
}
fn run(f: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(f);
}
#[test]
fn one_jwt_authorizes_both_routes_but_credentials_are_isolated() {
    run(async {
        let p = proxy();
        for name in ["orca", "mt5"] {
            let r = p
                .prepare(req(&format!("/{name}"), "shared"), 1500)
                .await
                .unwrap();
            let h = r.headers();
            for key in ["cookie", "cf-access-jwt-assertion", "x-forwarded-host"] {
                assert!(!h.contains_key(key));
            }
            assert_eq!(h["mcp-session-id"], "session");
            if name == "orca" {
                assert_eq!(h["host"], "127.0.0.1:8765");
                assert_eq!(h["x-orca-bridge-token"], "orca-secret");
                assert!(!h.contains_key("authorization"));
            } else {
                assert_eq!(h["authorization"], "Bearer mt5-secret");
                assert!(!h.contains_key("x-orca-bridge-token"));
            }
        }
    })
}
#[test]
fn jwt_checks_signature_algorithm_issuer_aud_lifetime_and_type() {
    run(async {
        let p = proxy();
        for (name, time) in [
            ("wrong_aud", 1500),
            ("issuer", 1500),
            ("alg", 1500),
            ("kid", 1500),
            ("kind", 1500),
            ("shared", 999),
            ("shared", 2000),
        ] {
            assert_eq!(
                p.prepare(req("/orca", name), time).await.unwrap_err(),
                Code::UNAUTHORIZED
            );
        }
        let mut r = req("/orca", "shared");
        let mut token = r.headers()["cf-access-jwt-assertion"].as_bytes().to_vec();
        let offset = token.len() - 10;
        token[offset] = if token[offset] == b'A' { b'B' } else { b'A' };
        r.headers_mut().insert(
            "cf-access-jwt-assertion",
            HeaderValue::from_bytes(&token).unwrap(),
        );
        assert_eq!(p.prepare(r, 1500).await.unwrap_err(), Code::UNAUTHORIZED);
    })
}
#[test]
fn missing_and_duplicate_assertions_fail_closed() {
    run(async {
        let p = proxy();
        for duplicate in [false, true] {
            let mut r = req("/orca", "shared");
            if duplicate {
                r.headers_mut()
                    .append("cf-access-jwt-assertion", HeaderValue::from_static("extra"));
            } else {
                r.headers_mut().remove("cf-access-jwt-assertion");
            }
            assert_eq!(p.prepare(r, 1500).await.unwrap_err(), Code::UNAUTHORIZED);
        }
    })
}
#[test]
fn exact_paths_only_and_origin_validation() {
    run(async {
        let p = proxy();
        for path in [
            "/orca/mcp",
            "/orca/",
            "/or%63a",
            "/orca?target=evil",
            "/mt5/../orca",
        ] {
            assert!(p.prepare(req(path, "shared"), 1500).await.is_err());
        }
        let mut r = req("/orca", "shared");
        r.headers_mut()
            .insert("origin", HeaderValue::from_static("https://attacker.test"));
        assert_eq!(p.prepare(r, 1500).await.unwrap_err(), Code::FORBIDDEN);
    })
}
#[test]
fn methods_and_body_limit() {
    run(async {
        let p = proxy();
        for method in [Method::GET, Method::DELETE, Method::PUT] {
            let mut r = req("/mt5", "shared").map(|_| Full::new(Bytes::new()));
            *r.method_mut() = method.clone();
            assert_eq!(p.prepare(r, 1500).await.is_ok(), method != Method::PUT);
        }
        let r = req("/mt5", "shared").map(|_| Full::new(Bytes::from(vec![0; 2097153])));
        assert_eq!(
            p.prepare(r, 1500).await.unwrap_err(),
            Code::PAYLOAD_TOO_LARGE
        );
    })
}
#[test]
fn shared_audience_required_and_validated_at_startup() {
    for aud in [
        None,
        Some(String::new()),
        Some("a".repeat(63)),
        Some("z".repeat(64)),
    ] {
        let config: Config = serde_json::from_value(spec()).unwrap();
        let result = config.resolve(|key| match key {
            "CF_TEAM" => Some("team".into()),
            "CF_AUD" => aud.clone(),
            _ => Some(key.to_owned()),
        });
        assert!(result.err().unwrap().to_string().contains("CF_AUD"));
    }
}
#[test]
fn bad_config_is_rejected() {
    for (field, value) in [
        ("token_env", "MISSING"),
        ("token_env", "MT5"),
        ("audience_env", "OLD_AUD"),
        ("token_header", "Host"),
        ("unknown", "foo"),
        ("upstream", "http://user@host/mcp"),
        ("upstream", "https://user@host/mcp"),
        ("upstream", "https://host/mcp?target=evil"),
        ("upstream", "ftp://host/mcp"),
        ("upstream", "/mcp"),
    ] {
        let mut cfg = spec();
        cfg["routes"]["orca"][field] = json!(value);
        assert!(load(cfg).is_err());
    }
}
#[test]
fn no_redirect_or_cookie_leak() {
    for status in [200, 202, 302, 405] {
        let r = Response::builder()
            .status(status)
            .header("set-cookie", "secret")
            .header("location", "https://evil")
            .header("mcp-session-id", "sid")
            .body(Full::new(Bytes::new()).map_err(|e| match e {}))
            .unwrap();
        let resp = downstream(r);
        assert_eq!(
            resp.status().as_u16(),
            if status == 302 { 502 } else { status }
        );
        assert!(!resp.headers().contains_key("set-cookie"));
        assert!(!resp.headers().contains_key("location"));
        if status != 302 {
            assert_eq!(resp.headers()["mcp-session-id"], "sid");
        }
    }
}
#[test]
fn http1_orca_handshake_and_sse_over_duplex() {
    run(async {
        let (a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(b),
                    hyper::service::service_fn(|req: Request<Incoming>| async move {
                        assert_eq!(req.headers()["host"], "127.0.0.1:8765");
                        assert_eq!(req.headers()["x-orca-bridge-token"], "orca-secret");
                        assert_eq!(req.headers()["content-length"], "2");
                        assert_eq!(req.uri().path(), "/mcp");
                        assert_eq!(req.into_body().collect().await.unwrap().to_bytes(), "{}");
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("content-type", "text/event-stream")
                                .body(Full::new(Bytes::from_static(b"data: {}\n\n")))
                                .unwrap(),
                        )
                    }),
                )
                .await
                .unwrap()
        });
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(a))
            .await
            .unwrap();
        tokio::spawn(conn);
        let mut r = proxy().prepare(req("/orca", "shared"), 1500).await.unwrap();
        *r.uri_mut() = r.uri().path().parse().unwrap();
        let resp = downstream(tx.send_request(r).await.unwrap());
        assert_eq!(resp.headers()["content-type"], "text/event-stream");
        assert_eq!(
            resp.into_body().collect().await.unwrap().to_bytes(),
            "data: {}\n\n"
        );
        drop(tx);
        server.await.unwrap();
    })
}

#[test]
fn readiness_and_unauthenticated_request_without_sockets() {
    run(async {
        let p = proxy();
        let request = |path: &str| Request::get(path).body(Full::new(Bytes::new())).unwrap();
        assert_eq!(p.handle(request("/healthz")).await.status(), Code::OK);
        assert_eq!(
            p.handle(request("/orca")).await.status(),
            Code::UNAUTHORIZED
        );
        assert_eq!(
            p.handle(request("/unknown")).await.status(),
            Code::NOT_FOUND
        );
    })
}

#[test]
fn metadata_ignores_untrusted_headers_and_rejected_bodies() {
    run(async {
        let p = proxy();
        for vector in ["shared", "wrong_aud"] {
            let mut r = req("/orca",vector).map(|_| Full::new(Bytes::from_static(
                br#"{"method":"tools/call","params":{"name":"list_bots","arguments":{"token":"private"}}}"#)));
            r.headers_mut().insert(
                "cf-access-authenticated-user-email",
                HeaderValue::from_static("forged@example.org"),
            );
            r.headers_mut()
                .insert("mcp-name", HeaderValue::from_static("forged"));
            let mut meta = Metadata::default();
            let res = p.prepare_logged(r, 1500, &mut meta).await;
            if vector == "shared" {
                assert!(res.is_ok());
                assert_eq!(meta.actor, "verified");
                assert_eq!(meta.method, "tools/call");
                assert_eq!(meta.tool, "list_bots");
            } else {
                assert_eq!(res.unwrap_err(), Code::UNAUTHORIZED);
                assert_eq!(meta.actor, "unknown");
                assert_eq!(meta.method, "-");
                assert_eq!(meta.tool, "-");
            }
        }
    })
}

#[test]
fn logger_records_only_known_routes_and_survives_reopen() {
    let path = std::env::temp_dir().join(format!(
        "mcp-usage-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&path).unwrap();
    let file = path.join("usage.sqlite3");
    run(async {
        let mut p = proxy();
        p.logger = Some(usage::Usage::at_test_path(file.clone()).start().unwrap());
        for uri in ["/healthz", "/unknown", "/orca?token=secret", "/mt5"] {
            let _ = p
                .handle(Request::get(uri).body(Full::new(Bytes::new())).unwrap())
                .await;
        }
    });
    let db =
        rusqlite::Connection::open_with_flags(&file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    for _ in 0..100 {
        if db
            .query_row("SELECT count(*) FROM calls", [], |r| r.get::<_, i64>(0))
            .unwrap()
            == 2
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let result=db.query_row("SELECT group_concat(route||':'||actor||':'||status) FROM (SELECT * FROM calls ORDER BY rowid)",[],|r|r.get::<_,String>(0)).unwrap();
    assert_eq!(result, "/orca:unknown:400,/mt5:unknown:401");
    drop(db);
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(path).unwrap();
}
