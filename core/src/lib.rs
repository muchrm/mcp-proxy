mod auth;
mod config;
mod gateway;
pub mod usage;
use auth::Access;
use bytes::Bytes;
pub use config::{Config, Settings};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode as Code};
use http_body_util::{BodyExt, Full, Limited, combinators::UnsyncBoxBody};
use hyper::body::Body;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::timeout;
use usage::{Event, Logger, Metadata};

type Reply = Response<UnsyncBoxBody<Bytes, hyper::Error>>;
const REQ_HEADERS: &[&str] = &[
    "accept",
    "content-type",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
    "mcp-method",
    "mcp-name",
];
const RESP_HEADERS: &[&str] = &[
    "content-type",
    "mcp-session-id",
    "mcp-protocol-version",
    "allow",
    "retry-after",
];

pub struct Proxy {
    config: Settings,
    access: Access,
    logger: Option<Logger>,
    client: Client<HttpConnector, Full<Bytes>>,
    direct_sessions: Option<gateway::DirectSessions>,
}

fn simple(code: Code) -> Reply {
    Response::builder()
        .status(code)
        .header("cache-control", "no-store")
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

fn copy_allowed(from: &HeaderMap, to: &mut HeaderMap, names: &[&'static str]) {
    for name in names {
        for value in from.get_all(*name) {
            to.append(*name, value.clone());
        }
    }
}

fn downstream<B: Body<Data = Bytes, Error = hyper::Error> + Send + 'static>(
    resp: Response<B>,
) -> Reply {
    if resp.status().is_redirection() || resp.status().is_informational() {
        return simple(Code::BAD_GATEWAY);
    }
    let (parts, body) = resp.into_parts();
    let mut out = Response::new(body.boxed_unsync());
    *out.status_mut() = parts.status;
    copy_allowed(&parts.headers, out.headers_mut(), RESP_HEADERS);
    out.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    out
}

fn upstream_request(route: &config::Route, method: Method, data: Bytes) -> Request<Full<Bytes>> {
    Request::builder()
        .uri(route.uri.clone())
        .method(method)
        .header("host", route.host.clone())
        .header(&route.name, route.secret.clone())
        .body(Full::new(data))
        .unwrap()
}

fn http_client() -> Client<HttpConnector, Full<Bytes>> {
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(Duration::from_secs(5)));
    Client::builder(TokioExecutor::new())
        .retry_canceled_requests(false)
        .build(connector)
}

impl Settings {
    /// Verify network reachability without sending credentials or dispatching tools.
    pub async fn probe(&self) -> anyhow::Result<()> {
        let client = http_client();
        let mut ok = true;
        for (path, route) in &self.routes {
            let request = Request::get(route.uri.clone())
                .header("host", route.host.clone())
                .header("accept", "text/event-stream")
                .body(Full::new(Bytes::new()))?;
            match timeout(Duration::from_secs(6), client.request(request)).await {
                Ok(Ok(resp)) => {
                    let status = resp.status();
                    println!("{path} unauthenticated GET returned {status}");
                    ok &= matches!(status, Code::UNAUTHORIZED | Code::METHOD_NOT_ALLOWED);
                }
                _ => {
                    eprintln!("{path} unreachable or timed out");
                    ok = false;
                }
            }
        }
        anyhow::ensure!(
            ok,
            "check network, Host and upstream authentication before exposing routes"
        );
        Ok(())
    }
}

impl Proxy {
    pub async fn start(config: Settings) -> anyhow::Result<Self> {
        let access = Access::start(config.issuer.clone()).await?;
        let mut proxy = Self::new(config, access)?;
        proxy.logger = Some(usage::Usage::from_env()?.start()?);
        Ok(proxy)
    }
    fn new(config: Settings, access: Access) -> anyhow::Result<Self> {
        let client = http_client();
        let direct_sessions = config
            .gateway
            .enabled
            .then(gateway::DirectSessions::new)
            .transpose()?;
        Ok(Self {
            config,
            access,
            client,
            logger: None,
            direct_sessions,
        })
    }

    #[cfg(test)]
    async fn prepare<B: Body<Data = Bytes>>(
        &self,
        req: Request<B>,
        now: u64,
    ) -> Result<Request<Full<Bytes>>, Code>
    where
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let route = self
            .config
            .routes
            .get(req.uri().path())
            .ok_or(Code::NOT_FOUND)?;
        let (parts, data) = self.validate(req, now, &mut Metadata::default()).await?;
        self.prepare_direct(route, parts, data)
            .map(|(request, _)| request)
    }

    async fn validate<B: Body<Data = Bytes>>(
        &self,
        req: Request<B>,
        now: u64,
        meta: &mut Metadata,
    ) -> Result<(http::request::Parts, Bytes), Code>
    where
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (mut parts, body) = req.into_parts();
        if parts.uri.query().is_some() || parts.uri.authority().is_some() {
            return Err(Code::BAD_REQUEST);
        }
        if !matches!(parts.method, Method::POST | Method::GET | Method::DELETE) {
            return Err(Code::METHOD_NOT_ALLOWED);
        }
        let headers = &parts.headers;
        if headers.get_all("origin").iter().count() > 1
            || headers
                .get("origin")
                .is_some_and(|v| v != self.config.origin.as_str())
        {
            return Err(Code::FORBIDDEN);
        }
        let mut assertions = headers.get_all("cf-access-jwt-assertion").iter();
        let jwt = assertions
            .next()
            .and_then(|v| v.to_str().ok())
            .ok_or(Code::UNAUTHORIZED)?;
        if assertions.next().is_some() {
            return Err(Code::UNAUTHORIZED);
        }
        let identity = self
            .access
            .identity(jwt, &self.config.audience, now)
            .await
            .ok_or(Code::UNAUTHORIZED)?;
        meta.actor = identity.actor;
        if self.direct_sessions.is_some() {
            parts
                .extensions
                .insert(gateway::SessionOwner::new(identity.subject, jwt));
        }
        if headers.contains_key("content-encoding") {
            return Err(Code::UNSUPPORTED_MEDIA_TYPE);
        }
        if REQ_HEADERS
            .iter()
            .any(|name| *name != "accept" && headers.get_all(*name).iter().count() > 1)
        {
            return Err(Code::BAD_REQUEST);
        }
        let data = timeout(
            Duration::from_secs(15),
            Limited::new(body, 2 * 1024 * 1024).collect(),
        )
        .await
        .map_err(|_| Code::REQUEST_TIMEOUT)?
        .map_err(|e| {
            if e.is::<http_body_util::LengthLimitError>() {
                Code::PAYLOAD_TOO_LARGE
            } else {
                Code::BAD_REQUEST
            }
        })?
        .to_bytes();
        if parts.method != Method::POST && !data.is_empty() {
            return Err(Code::BAD_REQUEST);
        }
        if parts.method == Method::POST {
            meta.rpc(&data);
        } else {
            meta.method = parts.method.to_string();
        }
        Ok((parts, data))
    }

    fn prepare_direct(
        &self,
        route: &config::Route,
        parts: http::request::Parts,
        data: Bytes,
    ) -> Result<(Request<Full<Bytes>>, gateway::DirectAction), Code> {
        let (data, action) = if self.config.gateway.enabled && route.gateway.is_some() {
            gateway::guard_direct(&self.config.gateway.tools, route, &parts, data)?
        } else {
            (data, gateway::DirectAction::Forward)
        };
        let mut out = upstream_request(route, parts.method.clone(), data);
        copy_allowed(&parts.headers, out.headers_mut(), REQ_HEADERS);
        if self.config.gateway.enabled && route.gateway.is_some() {
            out.headers_mut().remove("mcp-method");
            out.headers_mut().remove("mcp-name");
            out.headers_mut().remove("last-event-id");
            if parts.method == Method::POST {
                out.headers_mut()
                    .insert("content-type", HeaderValue::from_static("application/json"));
            }
            self.direct_sessions
                .as_ref()
                .unwrap()
                .unwrap_header(&parts, &mut out, &action)?;
            if matches!(action, gateway::DirectAction::List(_)) {
                out.headers_mut().insert(
                    "accept",
                    HeaderValue::from_static("application/json, text/event-stream"),
                );
            }
        }
        Ok((out, action))
    }

    pub async fn handle<B: Body<Data = Bytes>>(&self, req: Request<B>) -> Reply
    where
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if req.uri().path() == "/healthz" && req.method() == Method::GET {
            return simple(if self.access.ready().await {
                Code::OK
            } else {
                Code::SERVICE_UNAVAILABLE
            });
        }
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return simple(Code::SERVICE_UNAVAILABLE);
        };
        self.handle_at(req, now.as_secs()).await
    }

    async fn handle_at<B: Body<Data = Bytes>>(&self, req: Request<B>, now: u64) -> Reply
    where
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let path = req.uri().path().to_owned();
        let dynamic = self.config.gateway.enabled && path == "/mcp";
        let route = self.config.routes.get(&path);
        if !dynamic && route.is_none() {
            return simple(Code::NOT_FOUND);
        }
        let started = Instant::now();
        let mut meta = Metadata::default();
        let reply = match self.validate(req, now, &mut meta).await {
            Ok((parts, data)) if dynamic => self.gateway(parts, data, &mut meta).await,
            Ok((parts, data)) => {
                let route = route.unwrap();
                let owner = parts.extensions.get::<gateway::SessionOwner>().cloned();
                match self.prepare_direct(route, parts, data) {
                    Ok((upstream, gateway::DirectAction::List(id))) => {
                        self.direct_tool_list(route, upstream, id).await
                    }
                    Ok((upstream, gateway::DirectAction::Initialize)) => {
                        let mut reply = self.forward(upstream).await;
                        match self.direct_sessions.as_ref().unwrap().wrap_header(
                            &path,
                            owner.as_ref().unwrap(),
                            &mut reply,
                        ) {
                            Ok(()) => reply,
                            Err(code) => simple(code),
                        }
                    }
                    Ok((upstream, gateway::DirectAction::Forward)) => {
                        let mut reply = self.forward(upstream).await;
                        if self.config.gateway.enabled && route.gateway.is_some() {
                            reply.headers_mut().remove(gateway::SESSION);
                        }
                        reply
                    }
                    Err(code) => simple(code),
                }
            }
            Err(code) => simple(code),
        };
        if let Some(logger) = &self.logger {
            logger.record(Event {
                ts: now,
                route: path,
                meta,
                status: reply.status().as_u16(),
                ms: started.elapsed().as_millis() as u64,
            });
        }
        reply
    }

    async fn forward(&self, upstream: Request<Full<Bytes>>) -> Reply {
        // Only time out response headers. SSE streams must remain unbuffered.
        match timeout(Duration::from_secs(120), self.client.request(upstream)).await {
            Ok(Ok(response)) => downstream(response),
            Ok(Err(_)) => simple(Code::BAD_GATEWAY),
            Err(_) => simple(Code::GATEWAY_TIMEOUT),
        }
    }
}

#[cfg(test)]
mod tests;
