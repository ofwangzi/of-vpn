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
    all: Vec<String>,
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

/// One live connection from `GET /connections`.
///
/// sing-box sends `sourcePort` / `destinationPort` as strings, older clash builds send numbers —
/// both are accepted. `start` is RFC3339 (nanosecond precision, with offset).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct Connection {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub start: String,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub rule: String,
    #[serde(rename = "rulePayload", default)]
    pub rule_payload: String,
    #[serde(default)]
    pub metadata: Metadata,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Metadata {
    /// "tcp" | "udp"
    #[serde(default)]
    pub network: String,
    /// "http" | "socks" | "tun" | ...
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(rename = "sourceIP", default)]
    pub source_ip: String,
    #[serde(rename = "destinationIP", default)]
    pub destination_ip: String,
    /// Hostname when the connection was sniffed / dialled by name, else empty.
    #[serde(default)]
    pub host: String,
    #[serde(rename = "destinationPort", default)]
    pub destination_port: Port,
    /// Full path of the process that opened it (Windows).
    #[serde(rename = "processPath", default)]
    pub process_path: String,
}

impl Connection {
    /// Destination as the user sees it: the hostname if known, otherwise the IP.
    pub fn host(&self) -> &str {
        if !self.metadata.host.is_empty() {
            &self.metadata.host
        } else {
            &self.metadata.destination_ip
        }
    }
    /// `host:port` (bracketed for IPv6).
    pub fn dest(&self) -> String {
        let h = self.host();
        if h.is_empty() {
            return String::new();
        }
        if h.contains(':') && !h.starts_with('[') {
            format!("[{h}]:{}", self.metadata.destination_port.0)
        } else {
            format!("{h}:{}", self.metadata.destination_port.0)
        }
    }
    /// Seconds since the connection started, 0 if `start` cannot be parsed.
    pub fn age_secs(&self, now: u64) -> u64 {
        rfc3339_secs(&self.start).map_or(0, |t| now.saturating_sub(t.max(0) as u64))
    }
}

/// Port as a number, from either a JSON number or a string (see [`Metadata`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Port(pub u16);

impl<'de> Deserialize<'de> for Port {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = Port;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a port number or a string containing one")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Port, E> {
                Ok(Port(u16::try_from(v).unwrap_or(0)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Port, E> {
                Ok(Port(u16::try_from(v).unwrap_or(0)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Port, E> {
                Ok(Port(v.trim().parse().unwrap_or(0)))
            }
        }
        d.deserialize_any(V)
    }
}

/// RFC3339 → Unix seconds (UTC). Fractional seconds are truncated; the offset is applied.
/// Returns None for anything unparseable (the UI then shows the connection without a duration).
pub fn rfc3339_secs(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse().ok() };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    // tail: optional fraction, then "Z" / "+hh:mm" / "-hh:mm" (missing = UTC)
    let mut rest = &s[19..];
    if let Some(f) = rest.strip_prefix('.') {
        let n = f.find(|c: char| !c.is_ascii_digit()).unwrap_or(f.len());
        rest = &f[n..];
    }
    let off = match rest.as_bytes().first() {
        None | Some(b'Z') | Some(b'z') => 0,
        Some(sign @ (b'+' | b'-')) => {
            let t = rest.get(1..)?;
            // Byte indexing here used to panic on multi-byte characters (`+€a`): a `&str` slice
            // must fall on char boundaries, and only ASCII digits may be parsed anyway.
            let (oh, om) = match t.len() {
                5 if t.as_bytes()[2] == b':' => (t.get(0..2)?.parse::<i64>().ok()?, t.get(3..5)?.parse::<i64>().ok()?),
                4 => {
                    let (h, m) = t.split_at_checked(2)?;
                    (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
                }
                2 => (t.get(0..2)?.parse::<i64>().ok()?, 0),
                _ => return None,
            };
            let secs = oh * 3600 + om * 60;
            if *sign == b'-' {
                -secs
            } else {
                secs
            }
        }
        _ => return None,
    };
    Some(days_from_civil(y, mo as u32, d as u32) * 86_400 + h * 3600 + mi * 60 + se - off)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Debug, Deserialize)]
struct ConnectionList {
    #[serde(default)]
    connections: Vec<Connection>,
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

    /// A real core answers `/version` with `{"version": …}`. Requiring that field (not just any
    /// 2xx) keeps a foreign listener squatting the loopback port from passing as alive.
    pub fn alive(&self) -> bool {
        self.agent
            .get(&format!("{}/version", self.base))
            .timeout(Duration::from_millis(500))
            .set("Authorization", &self.auth())
            .call()
            .ok()
            .and_then(|r| r.into_json::<serde_json::Value>().ok())
            .and_then(|v| v.get("version").and_then(|s| s.as_str()).map(|s| !s.is_empty()))
            .unwrap_or(false)
    }

    /// Currently selected member of a group (selector `proxy` or urltest `auto`).
    pub fn now(&self, group: &str) -> Result<Option<String>> {
        let info: ProxyInfo = self.get(&format!("/proxies/{}", enc(group)))?.into_json()?;
        Ok(info.now)
    }

    /// 查询策略组在内核中当前实际包含的成员列表（顺序与内核 selector 一致）。
    pub fn group_members(&self, group: &str) -> Result<Vec<String>> {
        let info: ProxyInfo = self.get(&format!("/proxies/{}", enc(group)))?.into_json()?;
        Ok(info.all)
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

    /// Live delay in ms. Zero denotes an unsuccessful URL test, Err an inconclusive API call.
    pub fn proxy_delay(&self, tag: &str, url: &str, timeout_ms: u32) -> Result<u32> {
        #[derive(serde::Deserialize)]
        struct D { delay: u32 }
        #[derive(serde::Deserialize)]
        struct Failure { message: String }
        let path = format!("/proxies/{}/delay?url={}&timeout={timeout_ms}", enc(tag), enc(url));
        let response = self.agent.get(&format!("{}{}", self.base, path)).set("Authorization", &self.auth()).call();
        match response {
            Ok(r) => Ok(r.into_json::<D>()?.delay),
            // sing-box 1.14.7 getProxyDelay returns 504 on deadline, or this exact 503
            // for a failed URL test (e.g. EOF). A generic 503 is still an API failure.
            Err(ureq::Error::Status(status @ (503 | 504), r)) => {
                let failed = status == 504 || r.into_json::<Failure>()
                    .is_ok_and(|e| e.message == "An error occurred in the delay test");
                if failed && self.alive() {
                    Ok(0)
                } else {
                    Err(Error::Http(format!("clash api HTTP {status}")))
                }
            }
            Err(e) => Err(map_err(e)),
        }
    }

    /// Every live connection the core is tracking (`GET /connections`).
    /// Unlike UI telemetry, a missing list, chain or id is not proof of zero connections.
    pub fn cage_connection_ids(&self, tag: &str) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct Entry { id: String, chains: Vec<String> }
        #[derive(Deserialize)]
        struct Snapshot { connections: Vec<Entry> }
        let snapshot = self.get("/connections")?.into_json::<Snapshot>()?;
        Ok(snapshot.connections.into_iter()
            .filter(|c| c.chains.iter().any(|t| t == tag)).map(|c| c.id).collect())
    }

    pub fn connections(&self) -> Result<Vec<Connection>> {
        Ok(self.get("/connections")?.into_json::<ConnectionList>()?.connections)
    }

    /// Conservative quick check before an automatic reconfiguration. Unlike a traffic counter,
    /// a live connection remains busy even if it has not transferred data for a while.
    pub fn has_active_connections(&self) -> Result<bool> {
        #[derive(Deserialize)]
        struct Activity {
            connections: Vec<serde::de::IgnoredAny>,
        }
        let snapshot: Activity = self.agent.get(&format!("{}/connections", self.base))
            .timeout(Duration::from_secs(1))
            .set("Authorization", &self.auth())
            .call().map_err(map_err)?.into_json()?;
        Ok(!snapshot.connections.is_empty())
    }

    /// Closes one connection by id (`DELETE /connections/{id}`).
    pub fn close_connection(&self, id: &str) -> Result<()> {
        self.agent
            .delete(&format!("{}/connections/{}", self.base, enc(id)))
            .set("Authorization", &self.auth())
            .call()
            .map_err(map_err)?;
        Ok(())
    }

    /// Closes every connection (`DELETE /connections`).
    pub fn close_all(&self) -> Result<()> {
        self.agent.delete(&format!("{}/connections", self.base)).set("Authorization", &self.auth()).call().map_err(map_err)?;
        Ok(())
    }

    /// Streams per-second traffic until `f` returns false or the connection ends.
    pub fn stream_traffic(&self, mut f: impl FnMut(Traffic) -> bool) -> Result<()> {        let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(3)).build();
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

    #[test]
    fn rfc3339_timestamps() {
        assert_eq!(rfc3339_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(rfc3339_secs("2024-05-01T00:00:00Z"), Some(1_714_521_600));
        // offset applied, fractional seconds truncated
        assert_eq!(rfc3339_secs("2024-05-01T12:00:00.123456789+08:00"), Some(1_714_536_000));
        assert_eq!(rfc3339_secs("2024-05-01T00:00:00-05:00"), Some(1_714_539_600));
        // no offset = UTC (sing-box always sends one, be lenient anyway)
        assert_eq!(rfc3339_secs("2024-05-01T00:00:00"), Some(1_714_521_600));
        for bad in ["", "x", "2024-13-01T00:00:00Z", "2024-05-01 00:00", "2024-05-01T00:00:00+8"] {
            assert_eq!(rfc3339_secs(bad), None, "{bad}");
        }
        // multi-byte characters in the offset must be refused, not sliced in half (`+€a` used to
        // panic: byte 2 is inside the 3-byte character)
        for bad in ["2024-05-01T00:00:00+€a", "2024-05-01T00:00:00+é", "2024-05-01T00:00:00+中"] {
            assert_eq!(rfc3339_secs(bad), None, "{bad}");
        }
    }

    #[test]
    fn connection_parsing() {
        // sing-box sends ports as strings; older clash builds send numbers
        let c: Connection = serde_json::from_str(
            r#"{"id":"1","upload":10,"download":20,"start":"2024-05-01T00:00:00Z",
                "chains":["proxy","auto","n1"],"rule":"geosite-cn","rulePayload":"",
                "metadata":{"network":"tcp","type":"tun","sourceIP":"172.19.0.2","destinationIP":"1.1.1.1",
                            "destinationPort":"443","host":"example.com","processPath":"C:\\a\\b.exe"}}"#,
        )
        .unwrap();
        assert_eq!(c.metadata.destination_port.0, 443);
        assert_eq!(c.host(), "example.com");
        assert_eq!(c.dest(), "example.com:443");
        assert_eq!(c.age_secs(1_714_521_600 + 65), 65);
        let n: Connection = serde_json::from_str(r#"{"metadata":{"destinationPort":8080}}"#).unwrap();
        assert_eq!(n.metadata.destination_port.0, 8080);
        assert_eq!(n.dest(), ""); // no host and no IP: nothing to show
        let v6: Connection = serde_json::from_str(
            r#"{"metadata":{"destinationIP":"2001:db8::1","destinationPort":"8443"}}"#,
        )
        .unwrap();
        assert_eq!(v6.dest(), "[2001:db8::1]:8443");
    }
}
