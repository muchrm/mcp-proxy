use super::*;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;

fn fixtures() -> Value {
    serde_json::from_str(include_str!("test-vectors.json")).unwrap()
}
fn spec() -> Value {
    json!({"public_origin":"https://mcp.example.org","routes":{
        "orca":{"upstream":"http://host.docker.internal:8765/mcp","host_header":"127.0.0.1:8765","token_header":"X-Orca-Bridge-Token","token_env":"ORCA"},
        "mt5":{"upstream":"http://host.docker.internal:22346/mcp","token_env":"MT5"}
    }})
}
fn load(spec: Value) -> anyhow::Result<Settings> {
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
    let cfg = load(spec()).unwrap();
    let access = Access::new(
        cfg.issuer.clone(),
        serde_json::from_value(fixtures()).unwrap(),
    );
    Proxy::new(cfg, access).unwrap()
}
fn req(route: &str, vector: &str) -> Request<Full<Bytes>> {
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
        .enable_all()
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
            let res = p.validate(r, 1500, &mut meta).await;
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

fn gateway_spec() -> Value {
    let mut config = spec();
    config["gateway"] = json!({
        "enabled":true,
        "tools":{"allow":["shared","global-block","local-block","global-only"],
                 "block":["global-block"]}
    });
    config["routes"]["orca"]["gateway"] = json!({
        "allow":["shared","global-block","local-block","local-only"],"block":["local-block"]
    });
    config
}

fn configured_proxy(config: Value) -> Proxy {
    let cfg = load(config).unwrap();
    let access = Access::new(
        cfg.issuer.clone(),
        serde_json::from_value(fixtures()).unwrap(),
    );
    Proxy::new(cfg, access).unwrap()
}

fn rpc_request(path: &str, json: Value) -> Request<Full<Bytes>> {
    let mut request = req(path, "shared").map(|_| Full::new(Bytes::from(json.to_string())));
    request.headers_mut().remove("mcp-session-id");
    request
}

async fn body_json(reply: Reply) -> Value {
    serde_json::from_slice(&reply.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

#[test]
fn policy_is_opt_in_and_rejects_conflicting_routes() {
    run(async {
        let mut config = gateway_spec();
        config["routes"]["mcp"] = config["routes"]["orca"].take();
        config["routes"].as_object_mut().unwrap().remove("orca");
        assert!(load(config.clone()).is_err());
        config["gateway"]["enabled"] = json!(false);
        assert!(load(config).is_ok());

        let mut config = gateway_spec();
        config["gateway"]["tools"]["allow"] = Value::Null;
        assert!(load(config).is_err());

        let mut config = gateway_spec();
        config["routes"]["mt5"]["upstream"] = config["routes"]["orca"]["upstream"].clone();
        assert!(load(config).is_err());

        let mut config = gateway_spec();
        config["gateway"]["enabled"] = json!(false);
        let p = configured_proxy(config);
        let batch = json!([{"jsonrpc":"2.0","id":1,"method":"tools/call",
                           "params":{"name":"global-block"}}]);
        assert_eq!(
            p.handle_at(rpc_request("/mcp", batch.clone()), 1500)
                .await
                .status(),
            Code::NOT_FOUND
        );
        assert!(p.prepare(rpc_request("/orca", batch), 1500).await.is_ok());
    });
}

#[test]
fn denied_calls_cannot_bypass_through_direct_routes() {
    run(async {
        let p = configured_proxy(gateway_spec());
        for name in [
            "global-block",
            "local-block",
            "global-only",
            "local-only",
            "unknown",
        ] {
            let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name}});
            assert_eq!(
                p.handle_at(rpc_request("/orca", call), 1500).await.status(),
                Code::FORBIDDEN
            );
            let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"call_tool","arguments":{"service":"orca","name":name}}});
            let result = body_json(p.handle_at(rpc_request("/mcp", call), 1500).await).await;
            assert_eq!(
                result["result"]["content"][0]["text"],
                "Service or tool is not permitted"
            );
        }
        for payload in [
            json!([]),
            json!([{"jsonrpc":"2.0","id":1,"method":"ping"}]),
            json!({"method":"tools/call","params":{"name":"shared"}}),
        ] {
            assert_eq!(
                p.handle_at(rpc_request("/orca", payload.clone()), 1500)
                    .await
                    .status(),
                Code::BAD_REQUEST
            );
            assert_eq!(
                body_json(p.handle_at(rpc_request("/mcp", payload), 1500).await).await["error"]["code"],
                -32600
            );
        }
        for body in [
            br#"{"jsonrpc":"2.0","method":"ping","method":"tools/call","id":1}"#.as_slice(),
            br#"{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"global-block","name":"shared"}}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"shared"}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shared","arguments":[]}}"#,
        ] {
            let malformed = rpc_request("/orca", json!({})).map(|_| Full::new(Bytes::from_static(body)));
            assert_eq!(p.handle_at(malformed, 1500).await.status(), Code::BAD_REQUEST);
        }
        let mut unauthorized = gateway_call("list_services", json!({}));
        unauthorized.headers_mut().remove("cf-access-jwt-assertion");
        assert_eq!(
            p.handle_at(unauthorized, 1500).await.status(),
            Code::UNAUTHORIZED
        );
        let listed = body_json(
            p.handle_at(gateway_call("list_services", json!({})), 1500)
                .await,
        )
        .await;
        assert_eq!(
            listed["result"]["content"][0]["text"],
            r#"{"services":["orca"]}"#
        );
        let unconfigured = gateway_call("call_tool", json!({"service":"mt5","name":"shared"}));
        let response = body_json(p.handle_at(unconfigured, 1500).await).await;
        assert_eq!(
            response["result"]["content"][0]["text"],
            "Service or tool is not permitted"
        );
        for method in [
            "tasks/get",
            "prompts/get",
            "resources/read",
            "custom/execute",
        ] {
            let request = rpc_request("/orca", json!({"jsonrpc":"2.0","id":1,"method":method}));
            assert_eq!(p.handle_at(request, 1500).await.status(), Code::FORBIDDEN);
        }
        let request = rpc_request(
            "/orca",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"shared"}}),
        );
        assert!(p.prepare(request, 1500).await.is_ok());
        assert!(p.prepare(req("/mt5", "shared"), 1500).await.is_ok());
        let mut config = gateway_spec();
        config["routes"]["orca"]["gateway"]["allow"] = json!([]);
        let request = rpc_request(
            "/orca",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"shared"}}),
        );
        assert_eq!(
            configured_proxy(config)
                .handle_at(request, 1500)
                .await
                .status(),
            Code::FORBIDDEN
        );
    });
}

fn gateway_call(tool: &str, args: Value) -> Request<Full<Bytes>> {
    rpc_request(
        "/mcp",
        json!({"jsonrpc":"2.0","id":42,"method":"tools/call",
        "params":{"name":tool,"arguments":args}}),
    )
}

#[test]
fn gateway_discovery_execution_and_direct_filter_use_real_http() {
    run(async {
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let sequence = Arc::new(AtomicUsize::new(0));
        let server_calls = calls.clone();
        let server = tokio::spawn(async move {
            loop {
                let (conn, _) = listener.accept().await.unwrap();
                let calls = server_calls.clone();
                let sequence = sequence.clone();
                tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(
                    TokioIo::new(conn),
                    hyper::service::service_fn(move |req: Request<Incoming>| {
                        let calls = calls.clone();
                        let sequence = sequence.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            assert_eq!(parts.uri.path(), "/mcp");
                            assert_eq!(parts.headers["x-orca-bridge-token"], "orca-secret");
                            assert!(!parts.headers.contains_key("cookie"));
                            assert!(!parts.headers.contains_key("authorization"));
                            assert!(!parts.headers.contains_key("cf-access-jwt-assertion"));
                            let session = parts.headers.get("mcp-session-id")
                                .map(|v| v.to_str().unwrap().to_owned());
                            let bytes = body.collect().await.unwrap().to_bytes();
                            let mut response = Response::builder();
                            let reply = if parts.method == Method::DELETE {
                                calls.lock().unwrap().push(("DELETE".into(), session));
                                response = response.status(204);
                                Bytes::new()
                            } else {
                                let message: Value = serde_json::from_slice(&bytes).unwrap();
                                let method = message["method"].as_str().unwrap();
                                calls.lock().unwrap().push((method.to_owned(), session));
                                let result = match method {
                                    "notifications/initialized" => {
                                        return Ok::<_, Infallible>(response.status(202)
                                            .body(Full::new(Bytes::new())).unwrap());
                                    }
                                    "initialize" => {
                                        let index = sequence.fetch_add(1, Ordering::Relaxed);
                                        response = response.header("mcp-session-id", format!("server-{index}"));
                                        json!({"protocolVersion":"2025-03-26","capabilities":{"tools":{}}})
                                    }
                                    "tools/list" if message["params"]["cursor"] == "page2" => {
                                        json!({"tools":[{"name":"shared","description":"Find entries",
                                            "inputSchema":{"type":"object"}}]})
                                    }
                                    "tools/list" => json!({"tools":[{"name":"local-only"},
                                        {"name":"global-only"},{"name":"local-block"},{"name":"global-block"}],
                                        "nextCursor":"page2"}),
                                    "tools/call" => {
                                        assert_eq!(message["params"]["name"], "shared");
                                        json!({"content":[{"type":"text","text":"called"}]})
                                    }
                                    _ => panic!("Unexpected method {method}"),
                                };
                                let envelope = json!({"jsonrpc":"2.0","id":message["id"],"result":result});
                                if method == "tools/list" {
                                    response = response.header("content-type", "text/event-stream");
                                    Bytes::from(format!("event: message\r\ndata: {envelope}\r\n\r\n"))
                                } else {
                                    response = response.header("content-type", "application/json");
                                    Bytes::from(envelope.to_string())
                                }
                            };
                            Ok::<_, Infallible>(response.body(Full::new(reply)).unwrap())
                        }
                    }),
                ));
            }
        });
        // Reserve a TCP port with no HTTP server and make it close connections.
        let unavailable = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = unavailable.local_addr().unwrap();
        let dead_server = tokio::spawn(async move {
            while let Ok((conn, _)) = unavailable.accept().await {
                drop(conn);
            }
        });
        let mut config = gateway_spec();
        config["routes"]["orca"]["upstream"] = json!(format!("http://{addr}/mcp"));
        config["routes"]["mt5"]["upstream"] = json!(format!("http://{dead_addr}/mcp"));
        config["routes"]["mt5"]["gateway"] = json!({});
        let p = configured_proxy(config);

        let request = gateway_call("search_tools", json!({"query":"entries"}));
        let result = body_json(p.handle_at(request, 1500).await).await;
        let result: Value =
            serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            result["tools"],
            json!([{"service":"orca","name":"shared","description":"Find entries"}])
        );
        assert_eq!(result["unavailableServices"], json!(["mt5"]));
        let describe = gateway_call("describe_tool", json!({"service":"orca","name":"shared"}));
        let result = body_json(p.handle_at(describe, 1500).await).await;
        assert!(
            result["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("inputSchema")
        );
        let call = gateway_call("call_tool", json!({"service":"orca","name":"shared"}));
        let result = p.handle_at(call, 1500).await;
        assert!(!result.headers().contains_key("mcp-session-id"));
        assert_eq!(
            body_json(result).await["result"]["content"][0]["text"],
            "called"
        );

        let mut forged = gateway_call("call_tool", json!({"service":"orca","name":"shared"}));
        forged
            .headers_mut()
            .insert("mcp-session-id", HeaderValue::from_static("server-0"));
        assert_eq!(p.handle_at(forged, 1500).await.status(), Code::NOT_FOUND);
        let init = rpc_request(
            "/orca",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        );
        let reply = p.handle_at(init, 1500).await;
        let handle = reply.headers()["mcp-session-id"].clone();
        assert_ne!(handle, "server-3");
        let mut direct = rpc_request(
            "/orca",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        );
        direct
            .headers_mut()
            .insert("mcp-session-id", handle.clone());
        let result = body_json(p.handle_at(direct, 1500).await).await;
        assert_eq!(result["result"]["tools"], json!([]));
        assert_eq!(result["result"]["nextCursor"], "page2");
        let mut raw = rpc_request(
            "/orca",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        );
        raw.headers_mut()
            .insert("mcp-session-id", HeaderValue::from_static("server-3"));
        assert_eq!(p.handle_at(raw, 1500).await.status(), Code::NOT_FOUND);
        let mut cross_route = rpc_request(
            "/mt5",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        );
        cross_route.headers_mut().insert("mcp-session-id", handle);
        assert_eq!(
            p.handle_at(cross_route, 1500).await.status(),
            Code::NOT_FOUND
        );
        let records = calls.lock().unwrap();
        let used: Vec<_> = records
            .iter()
            .filter_map(|(method, session)| {
                (method == "DELETE").then_some(session.as_deref()).flatten()
            })
            .collect();
        assert_eq!(used, ["server-0", "server-1", "server-2"]);
        assert!(records.contains(&("tools/call".into(), Some("server-2".into()))));
        assert!(records.contains(&("tools/list".into(), Some("server-3".into()))));
        server.abort();
        dead_server.abort();
    });
}
