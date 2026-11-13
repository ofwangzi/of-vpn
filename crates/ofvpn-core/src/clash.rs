//! Minimal client for sing-box's clash_api (loopback only, bearer secret).

use crate::error::{Error, Result};
use crate::secrets::Secret;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::time::Duration;

pub struct ClashClient {
    base: String,
    secret: Secret,
    agent: ureq::Agent,
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq)]
pub struct Traffic {
    /// bytes in the last second
    pub up: u64,
    pub down: u64,
}

#[derive(Debug, Deserialize)]
struct ProxyInfo {
    #[serde(default)]
    now: Option<String>,
    #[serde(default)]
    history: Vec<History>,
}

#[derive(Debug, Deserialize)]
struct History {
    #[serde(default)]
    delay: u32,
}

#[derive(Debug, Deserialize)]
struct Proxies {
    proxies: HashMap<String, ProxyInfo>,
}

impl ClashClient {
    /// `listen` like "127.0.0.1:9090"; refuses non-loopback.
    pub fn new(listen: &str, secret: Secret) -> Result<Self> {
        let addr: std::net::SocketAddr = listen.parse().map_err(|_| Error::Invalid("bad clash address".into()))?;
        if !addr.ip().is_loopback() {
            return Err(Error::Invalid("clash api must be loopback".into()));
        }
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(12)).redirects(0).build();
        Ok(ClashClient { base: format!("http://{addr}"), secret, agent })
    }

    fn auth(&self) -> String {
        format!("Bearer {}", self.secret.expose())
    }

    fn get(&self, path: &str) -> Result<ureq::Response> {
        self.agent.get(&format!("{}{}", self.base, path)).set("Authorization", &self.auth()).call().map_err(map_err)
    }

    pub fn alive(&self) -> bool {
        self.get("/version").is_ok()
    }

    /// Currently selected member of a group (selector `proxy` or urltest `auto`).
    pub fn now(&self, group: &str) -> Result<Option<String>> {
        let info: ProxyInfo = self.get(&format!("/proxies/{}", enc(group)))?.into_json()?;
        Ok(info.now)
    }

    /// Last urltest delay per outbound tag (0 = failed / untested), from `/proxies`.
    pub fn last_delays(&self) -> Result<HashMap<String, u32>> {
        let p: Proxies = self.get("/proxies")?.into_json()?;
        Ok(p.proxies.into_iter().map(|(k, v)| (k, v.history.last().map(|h| h.delay).unwrap_or(0))).collect())
    }

    pub fn select(&self, group: &str, tag: &str) -> Result<()> {
        self.agent
            .put(&format!("{}/proxies/{}", self.base, enc(group)))
            .set("Authorization", &self.auth())
            .send_json(serde_json::json!({ "name": tag }))
            .map_err(map_err)?;
        Ok(())
    }

    /// Tests every member of a group; returns tag → delay ms (failed members are absent / 0).
    pub fn group_delay(&self, group: &str, url: &str, timeout_ms: u32) -> Result<HashMap<String, u32>> {
        let path = format!("/group/{}/delay?url={}&timeout={timeout_ms}", enc(group), enc(url));
        Ok(self.get(&path)?.into_json()?)
    }

    /// Streams per-second traffic until `f` returns false or the connection ends.
    pub fn stream_traffic(&self, mut f: impl FnMut(Traffic) -> bool) -> Result<()> {
        let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(3)).build();
        let resp =
            agent.get(&format!("{}/traffic", self.base)).set("Authorization", &self.auth()).call().map_err(map_err)?;
        for line in BufReader::new(resp.into_reader()).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(t) = serde_json::from_str::<Traffic>(&line) {
                if !f(t) {
                    break;
                }
            }
        }
        Ok(())
    }
}

fn enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

fn map_err(e: ureq::Error) -> Error {
    match e {
        ureq::Error::Status(c, _) => Error::Http(format!("clash api HTTP {c}")),
        ureq::Error::Transport(t) => Error::Http(format!("clash api unreachable ({:?})", t.kind())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loopback_only() {
        assert!(ClashClient::new("0.0.0.0:9090", Secret::random_hex32()).is_err());
        assert!(ClashClient::new("127.0.0.1:9090", Secret::random_hex32()).is_ok());
        assert_eq!(enc("美国-优选1"), "%E7%BE%8E%E5%9B%BD%2D%E4%BC%98%E9%80%891");
    }
}
