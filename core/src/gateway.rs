use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use config::{Route, ToolPolicy};
use ring::{digest, hmac, rand::SystemRandom};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value, json};
use std::fmt;

const BODY_LIMIT: usize = 2 * 1024 * 1024;
const PROTOCOL: &str = "2025-03-26";
const MAX_PAGES: usize = 16;
pub(super) const SESSION: &str = "mcp-session-id";
const VERSION: &str = "mcp-protocol-version";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rpc {
    jsonrpc: String,
    method: String,
    #[serde(default)]
    id: Option<Value>,
    #[serde(default, deserialize_with = "unique_params")]
    params: Option<Map<String, Value>>,
}

fn unique_params<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Map<String, Value>>, D::Error> {
    struct Params;
    impl<'de> de::Visitor<'de> for Params {
        type Value = Map<String, Value>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an object with unique parameter names")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, mut input: M) -> Result<Self::Value, M::Error> {
            let mut params = Map::new();
            while let Some((key, value)) = input.next_entry::<String, Value>()? {
                if params.insert(key, value).is_some() {
                    return Err(de::Error::custom("duplicate JSON-RPC parameter"));
                }
            }
            Ok(params)
        }
    }
    deserializer.deserialize_map(Params).map(Some)
}

fn parse(data: &[u8]) -> Result<Rpc, Code> {
    if data.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Code::BAD_REQUEST);
    }
    let rpc: Rpc = serde_json::from_slice(data).map_err(|_| Code::BAD_REQUEST)?;
    if rpc.jsonrpc != "2.0"
        || rpc
            .id
            .as_ref()
            .is_some_and(|id| !id.is_string() && !id.is_i64() && !id.is_u64())
    {
        return Err(Code::BAD_REQUEST);
    }
    Ok(rpc)
}

fn permits(global: &ToolPolicy, route: &Route, name: &str) -> bool {
    global.permits(name) && route.gateway.as_ref().is_some_and(|p| p.permits(name))
}

fn tool_name(params: &Map<String, Value>) -> Option<&str> {
    params.get("name")?.as_str().filter(|n| !n.is_empty())
}

pub(super) enum DirectAction {
    Forward,
    Initialize,
    List(Value),
}

#[derive(Clone)]
pub(super) struct SessionOwner([u8; 32]);

impl SessionOwner {
    pub(super) fn new(subject: Option<String>, assertion: &str) -> Self {
        let mut context = digest::Context::new(&digest::SHA256);
        match subject {
            Some(subject) => {
                context.update(b"subject\0");
                context.update(subject.as_bytes());
            }
            None => {
                context.update(b"assertion\0");
                context.update(assertion.as_bytes());
            }
        }
        Self(context.finish().as_ref().try_into().unwrap())
    }
}

pub(super) struct DirectSessions(hmac::Key);

impl DirectSessions {
    pub(super) fn new() -> anyhow::Result<Self> {
        Ok(Self(
            hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
                .map_err(|_| anyhow::anyhow!("cannot initialize direct MCP session signing"))?,
        ))
    }

    fn signed_data(path: &str, owner: &SessionOwner, raw: &[u8]) -> Vec<u8> {
        // Route labels cannot contain the delimiter and the owner digest has fixed size.
        [path.as_bytes(), b"\0", &owner.0, raw].concat()
    }

    pub(super) fn unwrap_header(
        &self,
        parts: &http::request::Parts,
        request: &mut Request<Full<Bytes>>,
        action: &DirectAction,
    ) -> Result<(), Code> {
        let Some(id) = request.headers_mut().remove(SESSION) else {
            return if parts.method == Method::DELETE {
                Err(Code::NOT_FOUND)
            } else {
                Ok(())
            };
        };
        if matches!(action, DirectAction::Initialize) {
            return Err(Code::BAD_REQUEST);
        }
        let (raw, tag) = id
            .to_str()
            .ok()
            .filter(|id| id.len() <= 1410)
            .and_then(|id| id.split_once('.'))
            .ok_or(Code::NOT_FOUND)?;
        let raw = URL_SAFE_NO_PAD.decode(raw).map_err(|_| Code::NOT_FOUND)?;
        let tag = URL_SAFE_NO_PAD.decode(tag).map_err(|_| Code::NOT_FOUND)?;
        let owner = parts.extensions.get::<SessionOwner>().unwrap();
        hmac::verify(
            &self.0,
            &Self::signed_data(parts.uri.path(), owner, &raw),
            &tag,
        )
        .map_err(|_| Code::NOT_FOUND)?;
        request.headers_mut().insert(
            SESSION,
            HeaderValue::from_bytes(&raw).map_err(|_| Code::NOT_FOUND)?,
        );
        Ok(())
    }

    pub(super) fn wrap_header(
        &self,
        path: &str,
        owner: &SessionOwner,
        response: &mut Reply,
    ) -> Result<(), Code> {
        let headers = response.headers_mut();
        if headers.get_all(SESSION).iter().count() > 1 {
            return Err(Code::BAD_GATEWAY);
        }
        let Some(id) = headers.remove(SESSION) else {
            return Ok(());
        };
        if !response.status().is_success() {
            return Ok(());
        }
        let raw = id.as_bytes();
        if raw.is_empty() || raw.len() > 1024 || !raw.iter().all(u8::is_ascii_graphic) {
            return Err(Code::BAD_GATEWAY);
        }
        let tag = hmac::sign(&self.0, &Self::signed_data(path, owner, raw));
        let token = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(raw),
            URL_SAFE_NO_PAD.encode(tag)
        );
        response
            .headers_mut()
            .insert(SESSION, HeaderValue::from_str(&token).unwrap());
        Ok(())
    }
}

pub(super) fn guard_direct(
    global: &ToolPolicy,
    route: &Route,
    parts: &http::request::Parts,
    data: Bytes,
) -> Result<(Bytes, DirectAction), Code> {
    if parts.method == Method::DELETE {
        return Ok((data, DirectAction::Forward));
    }
    if parts.method != Method::POST {
        return Err(Code::METHOD_NOT_ALLOWED);
    }
    let rpc = parse(&data)?;
    let action = match (rpc.method.as_str(), &rpc.id) {
        ("tools/call", Some(_)) => {
            let params = rpc.params.as_ref().ok_or(Code::BAD_REQUEST)?;
            let name = tool_name(params).ok_or(Code::BAD_REQUEST)?;
            if params.get("arguments").is_some_and(|arg| !arg.is_object()) {
                return Err(Code::BAD_REQUEST);
            }
            if !permits(global, route, name) {
                return Err(Code::FORBIDDEN);
            }
            DirectAction::Forward
        }
        ("tools/list", Some(id)) => DirectAction::List(id.clone()),
        ("initialize", Some(_)) => DirectAction::Initialize,
        ("ping", Some(_)) | ("notifications/initialized" | "notifications/cancelled", None) => {
            DirectAction::Forward
        }
        _ => return Err(Code::FORBIDDEN),
    };
    // Forward the same parsed name that policy evaluated.
    let mut normalized = json!({"jsonrpc":"2.0","method":rpc.method});
    if let Some(id) = rpc.id {
        normalized["id"] = id;
    }
    if let Some(params) = rpc.params {
        normalized["params"] = Value::Object(params);
    }
    Ok((Bytes::from(normalized.to_string()), action))
}

fn rpc_reply(id: Value, result: Value) -> Reply {
    json_reply(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

fn rpc_error(id: Value, code: i32, message: &str) -> Reply {
    json_reply(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
}

fn json_reply(value: Value) -> Reply {
    Response::builder()
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(
            Full::new(Bytes::from(value.to_string()))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

fn definition(name: &str, description: &str, fields: Value, required: &[&str]) -> Value {
    json!({
        "name":name, "description":description,
        "inputSchema":{"type":"object","properties":fields,"required":required,
                       "additionalProperties":false}
    })
}

fn definitions() -> Value {
    let target = json!({"service":{"type":"string"},"name":{"type":"string"}});
    let mut call = target.clone();
    call["arguments"] = json!({"type":"object"});
    json!({"tools":[
        definition("list_services", "List configured gateway services.", json!({}), &[]),
        definition("search_tools", "Search tool names and descriptions across services.",
            json!({"query":{"type":"string"},"service":{"type":"string"}}), &[]),
        definition("describe_tool", "Get a tool definition.", target, &["service","name"]),
        definition("call_tool", "Execute a tool on a configured service.", call, &["service","name"])
    ]})
}

fn tool_result(value: Value) -> Value {
    json!({"content":[{"type":"text","text":value.to_string()}]})
}

enum Failure {
    Invalid,
    Denied,
    Unavailable,
    Missing,
    TooManyMatches,
}

impl Failure {
    fn result(self) -> Value {
        let message = match self {
            Self::Invalid => "Invalid tool arguments",
            Self::Denied => "Service or tool is not permitted",
            Self::Unavailable => "Service unavailable or invalid upstream response",
            Self::Missing => "Tool not found",
            Self::TooManyMatches => {
                "Search result too large. Narrow the query or specify a service."
            }
        };
        json!({"isError":true,"content":[{"type":"text","text":message}]})
    }
}

fn string_arg<'a>(args: &'a Map<String, Value>, name: &str) -> Result<&'a str, Failure> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(Failure::Invalid)
}

impl Proxy {
    pub(super) async fn gateway(
        &self,
        parts: http::request::Parts,
        data: Bytes,
        meta: &mut Metadata,
    ) -> Reply {
        if parts.method != Method::POST {
            return Response::builder()
                .status(Code::METHOD_NOT_ALLOWED)
                .header("allow", "POST")
                .header("cache-control", "no-store")
                .body(
                    Full::new(Bytes::new())
                        .map_err(|never| match never {})
                        .boxed_unsync(),
                )
                .unwrap();
        }
        if parts.headers.contains_key(SESSION) {
            return simple(Code::NOT_FOUND);
        }
        let Ok(rpc) = parse(&data) else {
            return rpc_error(Value::Null, -32600, "Expected one JSON-RPC request");
        };
        let params = rpc.params.unwrap_or_default();
        let Some(id) = rpc.id else {
            return if rpc.method.starts_with("notifications/") {
                simple(Code::ACCEPTED)
            } else {
                rpc_error(Value::Null, -32600, "Request ID required")
            };
        };
        match rpc.method.as_str() {
            "initialize" => {
                let Some(version) = params.get("protocolVersion").and_then(Value::as_str) else {
                    return rpc_error(id, -32602, "protocolVersion required");
                };
                let version = match version {
                    "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25" => version,
                    _ => PROTOCOL,
                };
                rpc_reply(
                    id,
                    json!({"protocolVersion":version,"capabilities":{"tools":{}},
                    "serverInfo":{"name":"mcp-proxy","version":env!("CARGO_PKG_VERSION")}}),
                )
            }
            "ping" => rpc_reply(id, json!({})),
            "tools/list" if !params.contains_key("cursor") => rpc_reply(id, definitions()),
            "tools/list" => rpc_error(id, -32602, "Unexpected cursor"),
            "tools/call" => {
                let Some(name) = tool_name(&params) else {
                    return rpc_error(id, -32602, "Tool name required");
                };
                let empty = Map::new();
                let args = match params.get("arguments") {
                    None => &empty,
                    Some(Value::Object(args)) => args,
                    _ => return rpc_error(id, -32602, "Arguments must be an object"),
                };
                let result = self
                    .dispatch(name, args, meta)
                    .await
                    .unwrap_or_else(Failure::result);
                rpc_reply(id, result)
            }
            _ => rpc_error(id, -32601, "Method not found"),
        }
    }

    fn services(&self) -> Vec<(&str, &Route)> {
        let mut services: Vec<_> = self
            .config
            .routes
            .iter()
            .filter(|(_, route)| route.gateway.is_some())
            .map(|(path, route)| (&path[1..], route))
            .collect();
        services.sort_unstable_by_key(|(name, _)| *name);
        services
    }

    async fn dispatch(
        &self,
        operation: &str,
        args: &Map<String, Value>,
        meta: &mut Metadata,
    ) -> Result<Value, Failure> {
        let services = self.services();
        match operation {
            "list_services" => Ok(tool_result(json!({
                "services":services.iter().map(|(name, _)| name).collect::<Vec<_>>()
            }))),
            "search_tools" => {
                let query = args
                    .get("query")
                    .map(|v| v.as_str().ok_or(Failure::Invalid))
                    .transpose()?
                    .unwrap_or("")
                    .to_lowercase();
                let selected = args
                    .get("service")
                    .map(|_| string_arg(args, "service"))
                    .transpose()?;
                let mut matches = Vec::new();
                let mut match_bytes = 0;
                let mut unavailable = Vec::new();
                let mut found = selected.is_none();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
                for (service, route) in services {
                    if selected.is_some_and(|name| name != service) {
                        continue;
                    }
                    found = true;
                    if tokio::time::Instant::now() >= deadline {
                        unavailable.push(service);
                        continue;
                    }
                    match self.operation(route, None, deadline).await {
                        Ok(tools) => {
                            for tool in tools.as_array().unwrap() {
                                let name = tool["name"].as_str().unwrap();
                                let description = tool["description"].as_str().unwrap_or("");
                                if name.to_lowercase().contains(&query)
                                    || description.to_lowercase().contains(&query)
                                {
                                    let item = json!({"service":service,"name":name,"description":description});
                                    match_bytes += item.to_string().len() + 1;
                                    if match_bytes > BODY_LIMIT {
                                        return Err(Failure::TooManyMatches);
                                    }
                                    matches.push(item);
                                }
                            }
                        }
                        Err(_) => unavailable.push(service),
                    }
                }
                if !found {
                    return Err(Failure::Denied);
                }
                Ok(tool_result(
                    json!({"tools":matches,"unavailableServices":unavailable}),
                ))
            }
            "describe_tool" | "call_tool" => {
                let service = string_arg(args, "service")?;
                let name = string_arg(args, "name")?;
                let route = services
                    .iter()
                    .find(|(candidate, _)| *candidate == service)
                    .map(|(_, route)| *route)
                    .ok_or(Failure::Denied)?;
                if !permits(&self.config.gateway.tools, route, name) {
                    return Err(Failure::Denied);
                }
                let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
                if operation == "describe_tool" {
                    let tools = self.operation(route, None, deadline).await?;
                    let tool = tools
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|tool| tool["name"] == name)
                        .ok_or(Failure::Missing)?;
                    return Ok(tool_result(tool.clone()));
                }
                let arguments = match args.get("arguments") {
                    None => json!({}),
                    Some(value) if value.is_object() => value.clone(),
                    _ => return Err(Failure::Invalid),
                };
                let data = json!({"method":"tools/call","params":{"name":name}});
                meta.rpc(data.to_string().as_bytes());
                self.operation(
                    route,
                    Some(json!({"name":name,"arguments":arguments})),
                    deadline,
                )
                .await
            }
            _ => Err(Failure::Invalid),
        }
    }

    async fn operation(
        &self,
        route: &Route,
        call: Option<Value>,
        deadline: tokio::time::Instant,
    ) -> Result<Value, Failure> {
        let mut session = Upstream {
            proxy: self,
            route,
            id: None,
            version: None,
        };
        let result = tokio::time::timeout_at(deadline, session.run(call)).await;
        if session.id.is_some() {
            let _ = timeout(Duration::from_secs(1), session.close()).await;
        }
        result.map_err(|_| Failure::Unavailable)?
    }

    pub(super) async fn direct_tool_list(
        &self,
        route: &Route,
        request: Request<Full<Bytes>>,
        id: Value,
    ) -> Reply {
        let result = timeout(Duration::from_secs(15), async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|_| Failure::Unavailable)?;
            if !response.status().is_success() {
                return Ok::<_, Failure>(simple(if response.status().is_client_error() {
                    response.status()
                } else {
                    Code::BAD_GATEWAY
                }));
            }
            let mut envelope = read_rpc(response, &id).await?;
            if envelope.get("error").is_some() {
                return Ok(rpc_error(id, -32603, "Upstream tool listing failed"));
            }
            let tools = envelope["result"]["tools"]
                .as_array_mut()
                .ok_or(Failure::Unavailable)?;
            tools.retain(|tool| {
                tool["name"]
                    .as_str()
                    .is_some_and(|name| permits(&self.config.gateway.tools, route, name))
            });
            let mut result = json!({"tools":std::mem::take(tools)});
            if let Some(cursor) = envelope["result"].get("nextCursor") {
                let cursor = cursor.as_str().ok_or(Failure::Unavailable)?;
                result["nextCursor"] = json!(cursor);
            }
            Ok(rpc_reply(id, result))
        })
        .await;
        match result {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) => simple(Code::BAD_GATEWAY),
            Err(_) => simple(Code::GATEWAY_TIMEOUT),
        }
    }
}

struct Upstream<'a> {
    proxy: &'a Proxy,
    route: &'a Route,
    id: Option<HeaderValue>,
    version: Option<HeaderValue>,
}

impl Upstream<'_> {
    async fn request(
        &self,
        method: Method,
        message: Option<Value>,
    ) -> Result<Response<hyper::body::Incoming>, Failure> {
        let mut req = upstream_request(
            self.route,
            method,
            message.map_or_else(Bytes::new, |value| Bytes::from(value.to_string())),
        );
        let headers = req.headers_mut();
        headers.insert(
            "accept",
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        if let Some(id) = &self.id {
            headers.insert(SESSION, id.clone());
        }
        if let Some(version) = &self.version {
            headers.insert(VERSION, version.clone());
        }
        let response = self
            .proxy
            .client
            .request(req)
            .await
            .map_err(|_| Failure::Unavailable)?;
        if !response.status().is_success() {
            return Err(Failure::Unavailable);
        }
        Ok(response)
    }

    async fn close(&self) -> Result<(), Failure> {
        self.request(Method::DELETE, None).await?;
        Ok(())
    }

    async fn run(&mut self, call: Option<Value>) -> Result<Value, Failure> {
        let response = self
            .request(
                Method::POST,
                Some(json!({
                    "jsonrpc":"2.0","id":1,"method":"initialize","params":{
                        "protocolVersion":PROTOCOL,"capabilities":{},
                        "clientInfo":{"name":"mcp-proxy","version":env!("CARGO_PKG_VERSION")}
                    }
                })),
            )
            .await?;
        let ids = response.headers().get_all(SESSION);
        if ids.iter().count() > 1 {
            return Err(Failure::Unavailable);
        }
        self.id = ids.iter().next().cloned();
        let initialized = read_rpc(response, &json!(1)).await?;
        let version = initialized["result"]["protocolVersion"]
            .as_str()
            .ok_or(Failure::Unavailable)?;
        if !matches!(
            version,
            "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25"
        ) {
            return Err(Failure::Unavailable);
        }
        self.version = HeaderValue::from_str(version).ok();
        self.request(
            Method::POST,
            Some(json!({
                "jsonrpc":"2.0","method":"notifications/initialized"
            })),
        )
        .await?;
        if let Some(params) = call {
            let result = self.rpc(2, "tools/call", params).await?;
            return if result["content"].is_array() {
                Ok(result)
            } else {
                Err(Failure::Unavailable)
            };
        }
        let mut tools = Vec::new();
        let mut params = json!({});
        let mut cursors = std::collections::HashSet::new();
        let mut bytes = 0;
        for page in 0..MAX_PAGES {
            let mut result = self.rpc(page + 2, "tools/list", params).await?;
            let items = result["tools"].as_array_mut().ok_or(Failure::Unavailable)?;
            for tool in items.drain(..) {
                if tool["name"]
                    .as_str()
                    .is_some_and(|name| permits(&self.proxy.config.gateway.tools, self.route, name))
                {
                    bytes += tool.to_string().len();
                    if bytes > BODY_LIMIT {
                        return Err(Failure::Unavailable);
                    }
                    tools.push(tool);
                }
            }
            let Some(cursor) = result.get("nextCursor") else {
                return Ok(Value::Array(tools));
            };
            let cursor = cursor.as_str().ok_or(Failure::Unavailable)?;
            if !cursors.insert(cursor.to_owned()) {
                return Err(Failure::Unavailable);
            }
            params = json!({"cursor":cursor});
        }
        Err(Failure::Unavailable)
    }

    async fn rpc(&self, id: usize, method: &str, params: Value) -> Result<Value, Failure> {
        let response = self
            .request(
                Method::POST,
                Some(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})),
            )
            .await?;
        let mut envelope = read_rpc(response, &json!(id)).await?;
        match envelope.get_mut("result").map(Value::take) {
            Some(result) if result.is_object() && envelope.get("error").is_none() => Ok(result),
            _ => Err(Failure::Unavailable),
        }
    }
}

async fn read_rpc(response: Response<hyper::body::Incoming>, id: &Value) -> Result<Value, Failure> {
    let mime = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim);
    match mime {
        Some("text/event-stream") => read_sse(response.into_body(), id).await,
        Some("application/json") => {
            let bytes = Limited::new(response.into_body(), BODY_LIMIT)
                .collect()
                .await
                .map_err(|_| Failure::Unavailable)?
                .to_bytes();
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(rpc) if matching(&rpc, id) => Ok(rpc),
                _ => Err(Failure::Unavailable),
            }
        }
        _ => Err(Failure::Unavailable),
    }
}

fn matching(rpc: &Value, id: &Value) -> bool {
    rpc["jsonrpc"] == "2.0"
        && rpc.get("id") == Some(id)
        && rpc.get("method").is_none()
        && (rpc.get("result").is_some() ^ rpc.get("error").is_some())
}

async fn read_sse(mut body: hyper::body::Incoming, id: &Value) -> Result<Value, Failure> {
    let mut line = Vec::new();
    let mut event = Vec::new();
    let mut bytes = 0;
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame.map_err(|_| Failure::Unavailable)?.into_data() else {
            continue;
        };
        bytes += data.len();
        if bytes > BODY_LIMIT {
            return Err(Failure::Unavailable);
        }
        for byte in data {
            if byte != b'\n' {
                line.push(byte);
                continue;
            }
            let field = line.strip_suffix(b"\r").unwrap_or(&line);
            if field.is_empty() {
                if let Ok(rpc) = serde_json::from_slice::<Value>(&event)
                    && matching(&rpc, id)
                {
                    return Ok(rpc);
                }
                event.clear();
            } else if let Some(value) = field.strip_prefix(b"data:") {
                event.extend_from_slice(value.strip_prefix(b" ").unwrap_or(value));
                event.push(b'\n');
            }
            line.clear();
        }
    }
    Err(Failure::Unavailable)
}
