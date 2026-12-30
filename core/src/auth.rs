use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::Deserialize;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::RwLock;

#[derive(Deserialize)]
pub(crate) struct Jwks {
    keys: Vec<Key>,
}
#[derive(Deserialize)]
struct Key {
    kid: String,
    kty: String,
    alg: Option<String>,
    n: String,
    e: String,
    #[serde(rename = "use")]
    usage: Option<String>,
}
#[derive(Deserialize)]
struct Header {
    kid: String,
    alg: String,
    crit: Option<Vec<String>>,
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Vec<String>,
    exp: u64,
    iat: u64,
    nbf: Option<u64>,
    #[serde(rename = "type")]
    kind: String,
    email: Option<String>,
    sub: Option<String>,
}

fn actor(email: Option<String>, sub: Option<String>) -> String {
    [email, sub]
        .into_iter()
        .flatten()
        .find(|v| (1..=254).contains(&v.len()) && v.bytes().all(|c| c.is_ascii_graphic()))
        .unwrap_or_else(|| "verified".into())
}

pub(crate) struct Identity {
    pub actor: String,
    pub subject: Option<String>,
}

impl Jwks {
    fn check(&self, jwt: &str, issuer: &str, audience: &str, now: u64) -> Option<Identity> {
        if jwt.len() > 16384 {
            return None;
        }
        let (signed, signature) = jwt.rsplit_once('.')?;
        let (header, payload) = signed.split_once('.')?;
        let h: Header = serde_json::from_slice(&B64.decode(header).ok()?).ok()?;
        if h.alg != "RS256" || h.kid.is_empty() || h.crit.is_some() {
            return None;
        }
        let k = self.keys.iter().find(|k| k.kid == h.kid)?;
        if k.kty != "RSA"
            || k.alg.as_ref().is_some_and(|a| a != "RS256")
            || k.usage.as_ref().is_some_and(|s| s != "sig")
        {
            return None;
        }
        let key = RsaPublicKeyComponents {
            n: B64.decode(&k.n).ok()?,
            e: B64.decode(&k.e).ok()?,
        };
        key.verify(
            &RSA_PKCS1_2048_8192_SHA256,
            signed.as_bytes(),
            &B64.decode(signature).ok()?,
        )
        .ok()?;
        let c: Claims = serde_json::from_slice(&B64.decode(payload).ok()?).ok()?;
        (c.kind == "app"
            && c.iss == issuer
            && c.aud.iter().any(|a| a == audience)
            && c.exp > now
            && c.iat <= now
            && c.nbf.is_none_or(|t| t <= now))
        .then(|| Identity {
            actor: actor(c.email, c.sub.clone()),
            subject: c.sub.filter(|s| !s.is_empty()),
        })
    }
}

async fn fetch(client: &reqwest::Client, url: &str) -> Result<Jwks> {
    let mut response = client.get(url).send().await?;
    ensure!(
        response.status().is_success(),
        "Access key server unavailable"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(body.len() + chunk.len() <= 262144, "oversized JWKS");
        body.extend_from_slice(&chunk);
    }
    let jwks: Jwks = serde_json::from_slice(&body)?;
    ensure!(!jwks.keys.is_empty(), "empty JWKS");
    Ok(jwks)
}

// Refresh independently of client input. Unrecognized kids never trigger outbound requests.
#[derive(Clone)]
pub(crate) struct Access {
    issuer: String,
    cache: Arc<RwLock<(Instant, Jwks)>>,
}

impl Access {
    pub(crate) async fn start(issuer: String) -> Result<Self> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?;
        let url = format!("{issuer}/cdn-cgi/access/certs");
        let access = Self::new(issuer, fetch(&client, &url).await?);
        let cache = Arc::downgrade(&access.cache);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(300)).await;
                let Some(cache) = cache.upgrade() else { break };
                match fetch(&client, &url).await {
                    Ok(keys) => *cache.write().await = (Instant::now(), keys),
                    Err(_) => eprintln!("Access key refresh failed"),
                }
            }
        });
        Ok(access)
    }
    pub(crate) fn new(issuer: String, jwks: Jwks) -> Self {
        Self {
            issuer,
            cache: Arc::new(RwLock::new((Instant::now(), jwks))),
        }
    }
    pub(crate) async fn ready(&self) -> bool {
        self.cache.read().await.0.elapsed() < Duration::from_secs(3600)
    }
    pub(crate) async fn identity(&self, token: &str, aud: &str, now: u64) -> Option<Identity> {
        let state = self.cache.read().await;
        if state.0.elapsed() >= Duration::from_secs(3600) {
            return None;
        }
        state.1.check(token, &self.issuer, aud, now)
    }
}

#[test]
fn expired_cache_denies_valid_jwt() {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let vectors: serde_json::Value =
                serde_json::from_str(include_str!("test-vectors.json")).unwrap();
            let state = Access::new(
                "https://team.cloudflareaccess.com".into(),
                serde_json::from_value(vectors.clone()).unwrap(),
            );
            state.cache.write().await.0 -= Duration::from_secs(3601);
            assert!(!state.ready().await);
            assert!(
                state
                    .identity(vectors["shared"].as_str().unwrap(), &"a".repeat(64), 1500)
                    .await
                    .is_none()
            );
        })
}

#[test]
fn verified_actor_prefers_email_and_falls_back_safely() {
    assert_eq!(
        actor(Some("dev@example.org".into()), Some("id".into())),
        "dev@example.org"
    );
    assert_eq!(actor(Some("x\nInjected".into()), Some("id".into())), "id");
    assert_eq!(actor(None, Some("x".repeat(255))), "verified");
}
