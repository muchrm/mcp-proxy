use anyhow::{Context, Result, ensure};
use http::{HeaderName, HeaderValue, Uri};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    env, fs,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub(crate) routes: HashMap<String, RouteConfig>,
    pub(crate) public_origin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RouteConfig {
    upstream: String,
    host_header: Option<String>,
    audience_env: String,
    token_env: Option<String>,
    token_file: Option<String>,
    token_header: Option<String>,
}

pub(crate) struct Route {
    pub uri: Uri,
    pub host: HeaderValue,
    pub audience: String,
    pub name: HeaderName,
    pub secret: HeaderValue,
}
pub struct Settings {
    pub(crate) issuer: String,
    pub(crate) origin: String,
    pub(crate) routes: HashMap<String, Route>,
}
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

impl Config {
    pub fn load(self) -> Result<Settings> {
        self.resolve(|key| env::var(key).ok())
    }
    pub(crate) fn resolve(self, var: impl Fn(&str) -> Option<String>) -> Result<Settings> {
        let team = var("CF_TEAM").context("CF_TEAM missing")?;
        ensure!(label(&team), "invalid Cloudflare team slug");
        let domain = self
            .public_origin
            .strip_prefix("https://")
            .context("public_origin requires https")?;
        ensure!(
            domain.split('.').all(label),
            "expected HTTPS hostname without path"
        );
        ensure!(!self.routes.is_empty(), "no routes");
        let mut routes = HashMap::new();
        let mut audiences = HashSet::new();
        let mut secrets = HashSet::new();
        for (path, r) in self.routes {
            ensure!(
                label(&path) && path != "healthz",
                "invalid or reserved route"
            );
            let uri: Uri = r.upstream.parse().context("bad upstream URI")?;
            let authority = uri
                .authority()
                .context("missing upstream authority")?
                .as_str();
            ensure!(
                uri.scheme_str() == Some("http")
                    && !authority.contains('@')
                    && uri.query().is_none()
                    && !r.upstream.contains('#')
                    && uri.host().is_some_and(|h| !h.is_empty()),
                "expected private http endpoint on /{path}"
            );
            let host = r.host_header.as_deref().unwrap_or(authority);
            ensure!(
                !host.contains('@') && host.parse::<http::uri::Authority>().is_ok(),
                "invalid Host on /{path}"
            );
            let host = HeaderValue::from_str(host)?;
            let audience = var(&r.audience_env).context(format!("missing audience on /{path}"))?;
            ensure!(
                audience.len() == 64
                    && audience.bytes().all(|c| c.is_ascii_hexdigit())
                    && audiences.insert(audience.clone()),
                "invalid or repeated Access AUD on /{path}"
            );
            let token = match (r.token_env, r.token_file) {
                (Some(key), None) => var(&key).context(format!("missing secret on /{path}"))?,
                (None, Some(file)) => fs::read_to_string(file)
                    .context(format!("unreadable secret on /{path}"))?
                    .trim_end_matches(['\r', '\n'])
                    .to_owned(),
                _ => anyhow::bail!("specify token_env or token_file on /{path}"),
            };
            ensure!(
                !token.is_empty()
                    && token.bytes().all(|b| b.is_ascii_graphic())
                    && secrets.insert(token.clone()),
                "invalid or reused secret on /{path}"
            );
            let name: HeaderName = r
                .token_header
                .as_deref()
                .unwrap_or("authorization")
                .parse()?;
            ensure!(
                name == "authorization"
                    || name.as_str().starts_with("x-")
                        && !name.as_str().starts_with("x-forwarded-"),
                "expected Authorization or X- credential header"
            );
            let mut secret = if name == "authorization" {
                HeaderValue::from_str(&format!("Bearer {token}"))?
            } else {
                HeaderValue::from_str(&token)?
            };
            secret.set_sensitive(true);
            routes.insert(
                format!("/{path}"),
                Route {
                    uri,
                    host,
                    audience,
                    name,
                    secret,
                },
            );
        }
        Ok(Settings {
            issuer: format!("https://{team}.cloudflareaccess.com"),
            origin: self.public_origin,
            routes,
        })
    }
}
