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
    #[serde(default)]
    time: String,
}

/// Latest delay observation for a proxy from `/proxies` (`delay == 0` with non-empty history means
/// the last probe failed / timed out, distinct from a proxy with empty history that was never probed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelayHistorySample {
    pub delay: u32,
    pub time: String,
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
        match rfc3339_secs(&self.start) {
            Some(t) if t < 0 => now.saturating_add(t.unsigned_abs()),
            Some(t) => now.saturating_sub(t as u64),
            None => 0,
        }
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
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<Port, E> {
                // serde_json also uses f64 for integers outside the u64/i64 range.
                Ok(Port(0))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Port, E> {
                Ok(Port(crate::node::parse_port(v.trim()).unwrap_or(0)))
            }
        }
        d.deserialize_any(V)
    }
}

/// RFC3339 → Unix seconds (UTC). Fractional seconds are truncated; the offset is applied.
/// Returns None for anything unparseable (the UI then shows the connection without a duration).
pub fn rfc3339_secs(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let field = s.get(r)?;
        if !field.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        field.parse().ok()
    };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let last_day = match mo {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=last_day).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    // tail: optional fraction, then "Z" / "+hh:mm" / "-hh:mm" (missing = UTC)
    let mut rest = &s[19..];
    if let Some(f) = rest.strip_prefix('.') {
        let n = f.find(|c: char| !c.is_ascii_digit()).unwrap_or(f.len());
        if n == 0 {
            return None;
        }
        rest = &f[n..];
    }
    let off = match rest.as_bytes().first() {
        None => 0,
        Some(b'Z' | b'z') if rest.len() == 1 => 0,
        Some(sign @ (b'+' | b'-')) => {
            let t = rest.get(1..)?;
            if !t.bytes().all(|b| b.is_ascii_digit() || b == b':') {
                return None;
            }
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
            if oh > 23 || om > 59 {
                return None;
            }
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
        if addr.port() == 0 {
            return Err(Error::Invalid("clash api requires a nonzero port".into()));
        }
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(12)).redirects(0).build();
        Ok(ClashClient { base: format!("http://{addr}"), secret, agent })
    }

    fn auth(&self) -> String {
        format!("Bearer {}", self.secret.expose())
    }

    fn get(&self, path: &str) -> Result<ureq::Response> {
        let resp = self.agent.get(&format!("{}{}", self.base, path)).set("Authorization", &self.auth()).call();
        checked(resp)
    }

    /// A real core answers `/version` with `{"version": …}`. Requiring that field (not just any
    /// 2xx) keeps a foreign listener squatting the loopback port from passing as alive — the
    /// 504-means-line-dead reading in `probe_ok` depends on this answer being genuine.
    pub fn alive(&self) -> bool {
        self.agent
            .get(&format!("{}/version", self.base))
            .timeout(Duration::from_millis(500))
            .set("Authorization", &self.auth())
            .call()
            .ok()
            .filter(|r| r.status() == 200)
            .and_then(|r| r.into_json::<serde_json::Value>().ok())
            .and_then(|v| v.get("version").and_then(|s| s.as_str()).map(|s| !s.trim().is_empty()))
            .unwrap_or(false)
    }

    /// Currently selected member of a group (selector `proxy` or urltest `auto`).
    pub fn now(&self, group: &str) -> Result<Option<String>> {
        let info: ProxyInfo = self.get(&format!("/proxies/{}", segment(group)?))?.into_json()?;
        Ok(info.now)
    }

    /// 查询策略组在内核中当前实际包含的成员列表（顺序与内核 selector 一致）。
    pub fn group_members(&self, group: &str) -> Result<Vec<String>> {
        let info: ProxyInfo = self.get(&format!("/proxies/{}", segment(group)?))?.into_json()?;
        Ok(info.all)
    }

    /// Last urltest delay per outbound tag (0 = failed / untested), from `/proxies`.
    pub fn last_delays(&self) -> Result<HashMap<String, u32>> {
        let samples = self.last_delay_samples()?;
        Ok(samples.into_iter().map(|(k, v)| (k, v.map_or(0, |h| h.delay))).collect())
    }

    /// Latest probe history sample per outbound tag from `/proxies`.
    /// Returns `None` for proxies with empty history (never probed) and `Some(DelayHistorySample)`
    /// for proxies that have at least one probe result (`delay == 0` = failed probe).
    pub fn last_delay_samples(&self) -> Result<HashMap<String, Option<DelayHistorySample>>> {
        let p: Proxies = self.get("/proxies")?.into_json()?;
        Ok(p.proxies
            .into_iter()
            .map(|(k, v)| {
                let sample = v.history.last().map(|h| DelayHistorySample { delay: h.delay, time: h.time.clone() });
                (k, sample)
            })
            .collect())
    }

    pub fn select(&self, group: &str, tag: &str) -> Result<()> {
        let resp = self
            .agent
            .put(&format!("{}/proxies/{}", self.base, segment(group)?))
            .set("Authorization", &self.auth())
            .send_json(serde_json::json!({ "name": tag }));
        checked(resp)?;
        Ok(())
    }

    /// Tests every member of a group; returns tag → delay ms (failed members are absent / 0).
    pub fn group_delay(&self, group: &str, url: &str, timeout_ms: u32) -> Result<HashMap<String, u32>> {
        let path = format!("/group/{}/delay?url={}&timeout={timeout_ms}", segment(group)?, enc(url));
        Ok(self.get(&path)?.into_json()?)
    }

    /// Live delay of one outbound (manual lines have no urltest history, so the monitor
    /// probes the active tag directly). Err = untested / unreachable API, never "failed line".
    pub fn proxy_delay(&self, tag: &str, url: &str, timeout_ms: u32) -> Result<u32> {
        #[derive(serde::Deserialize)]
        struct D {
            delay: u32,
        }
        let path = format!("/proxies/{}/delay?url={}&timeout={timeout_ms}", segment(tag)?, enc(url));
        Ok(self.get(&path)?.into_json::<D>()?.delay)
    }

    /// Every live connection the core is tracking (`GET /connections`).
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
        let resp = self
            .agent
            .get(&format!("{}/connections", self.base))
            .timeout(Duration::from_secs(1))
            .set("Authorization", &self.auth())
            .call();
        let snapshot: Activity = checked(resp)?.into_json()?;
        Ok(!snapshot.connections.is_empty())
    }

    /// Closes one connection by id (`DELETE /connections/{id}`).
    pub fn close_connection(&self, id: &str) -> Result<()> {
        let resp = self
            .agent
            .delete(&format!("{}/connections/{}", self.base, segment(id)?))
            .set("Authorization", &self.auth())
            .call();
        checked(resp)?;
        Ok(())
    }

    /// Closes every connection (`DELETE /connections`).
    pub fn close_all(&self) -> Result<()> {
        let resp = self.agent.delete(&format!("{}/connections", self.base)).set("Authorization", &self.auth()).call();
        checked(resp)?;
        Ok(())
    }

    /// Streams per-second traffic until `f` returns false or the connection ends.
    pub fn stream_traffic(&self, mut f: impl FnMut(Traffic) -> bool) -> Result<()> {
        // The stream itself is long-lived, but a silent controller must release the worker
        // so it can check its connection generation and reconnect or exit.
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(3))
            .timeout_read(Duration::from_secs(5))
            .redirects(0)
            .build();
        let resp =
            agent.get(&format!("{}/traffic", self.base)).set("Authorization", &self.auth()).call().map_err(map_err)?;
        if resp.status() != 200 {
            return Err(Error::Http(format!("clash api HTTP {}", resp.status())));
        }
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

fn segment(s: &str) -> Result<String> {
    // URL parsing folds even percent-encoded dot segments into the parent path.
    if s.trim().is_empty() || matches!(s, "." | "..") {
        return Err(Error::Invalid("invalid clash path segment".into()));
    }
    Ok(enc(s))
}

// With redirects disabled ureq returns 3xx as Ok. A redirect did not carry out the
// requested action. Successful PUT and DELETE requests may have no body (204).
fn checked(response: std::result::Result<ureq::Response, ureq::Error>) -> Result<ureq::Response> {
    let resp = response.map_err(map_err)?;
    if !(200..300).contains(&resp.status()) {
        return Err(Error::Http(format!("clash api HTTP {}", resp.status())));
    }
    Ok(resp)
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
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    // Closing with unread request bytes can reset the connection and discard the last chunk.
    fn accept_request(listener: &TcpListener) -> TcpStream {
        read_request(listener).0
    }

    fn read_request(listener: &TcpListener) -> (TcpStream, String, Vec<u8>) {
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let conn = loop {
            match listener.accept() {
                Ok((conn, _)) => break conn,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < deadline, "mock clash server timed out waiting for client");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("mock clash server accept failed: {e}"),
            }
        };
        conn.set_nonblocking(false).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut reader = BufReader::new(conn);
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        let mut length = 0;
        for line in reader.by_ref().lines() {
            let line = line.unwrap();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap();
                }
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        (reader.into_inner(), request.trim_end().to_owned(), body)
    }

    fn controller() -> (ClashClient, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client =
            ClashClient::new(&listener.local_addr().unwrap().to_string(), Secret::new("alpha-pass".to_owned()))
                .unwrap();
        (client, listener)
    }

    #[test]
    fn invalid_controller_addresses_and_path_segments_are_refused_locally() {
        for addr in ["127.0.0.1:0", "[::1]:0", "192.0.2.1:9090", "[2001:db8::1]:9090"] {
            assert!(ClashClient::new(addr, Secret::new("alpha-pass".to_owned())).is_err());
        }
        let client = ClashClient::new("[::1]:9090", Secret::new("alpha-pass".to_owned())).unwrap();
        assert_eq!(client.base, "http://[::1]:9090");
        let (client, listener) = controller();
        for bad in ["", " ", ".", ".."] {
            assert!(matches!(client.now(bad), Err(Error::Invalid(_))));
            assert!(matches!(client.group_members(bad), Err(Error::Invalid(_))));
            assert!(matches!(client.select(bad, "demo"), Err(Error::Invalid(_))));
            assert!(matches!(client.group_delay(bad, "test", 1), Err(Error::Invalid(_))));
            assert!(matches!(client.proxy_delay(bad, "test", 1), Err(Error::Invalid(_))));
            assert!(matches!(client.close_connection(bad), Err(Error::Invalid(_))));
        }
        listener.set_nonblocking(true).unwrap();
        assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }

    fn reply(listener: &TcpListener, status: &str, response: &str) -> (String, Vec<u8>) {
        let (mut conn, request, body) = read_request(listener);
        write!(conn, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len())
            .unwrap();
        (request, body)
    }

    #[test]
    fn names_are_single_path_segments_and_selection_uses_json() {
        let (client, listener) = controller();
        let server = std::thread::spawn(move || {
            let name = "demo%20%2F%20%E8%8A%82%E7%82%B9%3F%23%25";
            let query = "url=https%3A%2F%2Ftest%2Fok%3Fa%3D1%26b%3D2&timeout=42";
            let (request, _) = reply(&listener, "200 OK", r#"{"now":"demo-node"}"#);
            assert_eq!(request, format!("GET /proxies/{name} HTTP/1.1"));
            let (request, _) = reply(&listener, "200 OK", r#"{"all":["demo-node"]}"#);
            assert_eq!(request, format!("GET /proxies/{name} HTTP/1.1"));
            let (request, body) = reply(&listener, "204 No Content", "");
            assert_eq!(request, format!("PUT /proxies/{name} HTTP/1.1"));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({"name":"demo / 节点?#%"})
            );
            let (request, _) = reply(&listener, "200 OK", r#"{"demo-node":12}"#);
            assert_eq!(request, format!("GET /group/{name}/delay?{query} HTTP/1.1"));
            let (request, _) = reply(&listener, "200 OK", r#"{"delay":13}"#);
            assert_eq!(request, format!("GET /proxies/{name}/delay?{query} HTTP/1.1"));
            let (request, _) = reply(&listener, "204 No Content", "");
            assert_eq!(request, "DELETE /connections/demo%2Fid HTTP/1.1");
        });
        let name = "demo / 节点?#%";
        let url = "https://test/ok?a=1&b=2";
        assert_eq!(client.now(name).unwrap().as_deref(), Some("demo-node"));
        assert_eq!(client.group_members(name).unwrap(), ["demo-node"]);
        client.select(name, name).unwrap();
        assert_eq!(client.group_delay(name, url, 42).unwrap()["demo-node"], 12);
        assert_eq!(client.proxy_delay(name, url, 42).unwrap(), 13);
        client.close_connection("demo/id").unwrap();
        server.join().unwrap();
    }

    fn with_response<T>(status: &str, body: &str, request: impl FnOnce(&ClashClient) -> T) -> T {
        let (client, listener) = controller();
        std::thread::scope(|scope| {
            scope.spawn(|| reply(&listener, status, body));
            request(&client)
        })
    }

    #[test]
    fn response_fields_and_http_failures_remain_distinct() {
        assert!(!with_response("200 OK", r#"{"version":" "}"#, ClashClient::alive));
        assert!(!with_response("200 OK", "{}", ClashClient::alive));
        assert!(with_response("200 OK", r#"{"version":"demo"}"#, ClashClient::alive));
        let history = r#"{"proxies":{"a":{},"b":{"history":[{"delay":10},{}]},"c":{"history":[{"delay":11}]}}}"#;
        let delays = with_response("200 OK", history, ClashClient::last_delays).unwrap();
        assert_eq!((delays["a"], delays["b"], delays["c"]), (0, 0, 11));
        let delay = |client: &ClashClient| client.proxy_delay("demo", "test", 5);
        for body in ["{}", r#"{"delay":-1}"#, r#"{"delay":4294967296}"#] {
            assert!(with_response("200 OK", body, delay).is_err(), "{body}");
        }
        assert_eq!(with_response("200 OK", r#"{"delay":4294967295}"#, delay).unwrap(), u32::MAX);
        assert!(with_response("200 OK", r#"{"demo":-1}"#, |c| c.group_delay("demo", "test", 5)).is_err());
        assert!(with_response("200 OK", "{}", ClashClient::has_active_connections).is_err());
        assert!(with_response("200 OK", "bad-json", ClashClient::connections).is_err());
        for code in [404, 504, 500] {
            let result = with_response(&format!("{code} Error"), r#"{"delay":1}"#, delay);
            assert!(matches!(result, Err(Error::Http(e)) if e.contains(&code.to_string())));
        }
    }

    #[test]
    fn numeric_boundaries_do_not_wrap_or_discard_other_connections() {
        for raw in ["-1", "65536", r#""-1""#, r#""+1""#, r#""65536""#, "18446744073709551616"] {
            let json = format!(r#"{{"metadata":{{"destinationPort":{raw}}}}}"#);
            let c: Connection = serde_json::from_str(&json).unwrap();
            assert_eq!(c.metadata.destination_port, Port(0), "{raw}");
        }
        for raw in ["65535", r#"" 65535 ""#] {
            assert_eq!(serde_json::from_str::<Port>(raw).unwrap(), Port(u16::MAX));
        }
        let c: Connection = serde_json::from_str("{}").unwrap();
        assert_eq!((c.upload, c.download, c.metadata.destination_port), (0, 0, Port(0)));
        for raw in [r#"{"upload":-1}"#, r#"{"download":18446744073709551616}"#] {
            assert!(serde_json::from_str::<Connection>(raw).is_err());
        }
        let c = Connection { start: "1969-12-31T23:59:59Z".into(), ..Connection::default() };
        assert_eq!(c.age_secs(0), 1);
        assert_eq!(c.age_secs(u64::MAX), u64::MAX);
        let future = Connection { start: "1970-01-01T00:00:01Z".into(), ..Connection::default() };
        assert_eq!(future.age_secs(0), 0);
    }

    #[test]
    fn traffic_skips_invalid_samples_without_wrapping() {
        let body = concat!(
            "{\"up\":-1,\"down\":0}\n",
            "{\"up\":1}\n",
            "{\"up\":18446744073709551616,\"down\":1}\n",
            "{\"up\":18446744073709551615,\"down\":2}\n"
        );
        let mut samples = Vec::new();
        with_response("200 OK", body, |client| {
            client.stream_traffic(|t| {
                samples.push(t);
                true
            })
        })
        .unwrap();
        assert_eq!(samples, [Traffic { up: u64::MAX, down: 2 }]);
    }

    #[test]
    fn loopback_only() {
        assert!(ClashClient::new("0.0.0.0:9090", Secret::random_hex32()).is_err());
        assert!(ClashClient::new("127.0.0.1:9090", Secret::random_hex32()).is_ok());
        assert_eq!(enc("美国-优选1"), "%E7%BE%8E%E5%9B%BD%2D%E4%BC%98%E9%80%891");
    }

    #[test]
    fn healthy_chunked_traffic_outlives_the_read_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = ClashClient::new(&listener.local_addr().unwrap().to_string(), Secret::random_hex32()).unwrap();
        let server = std::thread::spawn(move || {
            let mut conn = accept_request(&listener);
            conn.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
            for up in 0..7 {
                if up > 0 {
                    std::thread::sleep(Duration::from_secs(1));
                }
                let line = format!("{{\"up\":{up},\"down\":2}}\n");
                write!(conn, "{:x}\r\n{line}\r\n", line.len()).unwrap();
            }
            conn.write_all(b"0\r\n\r\n").unwrap();
        });
        let mut samples = Vec::new();
        client
            .stream_traffic(|t| {
                samples.push(t.up);
                true
            })
            .unwrap();
        server.join().unwrap();
        assert_eq!(samples, [0, 1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn redirects_are_not_successful_controller_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = ClashClient::new(&listener.local_addr().unwrap().to_string(), Secret::random_hex32()).unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..4 {
                accept_request(&listener)
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
            }
            for _ in 0..3 {
                accept_request(&listener).write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").unwrap();
            }
        });
        for result in [
            client.stream_traffic(|_| panic!("unexpected sample")),
            client.select("proxy", "line"),
            client.close_all(),
            client.close_connection("test"),
        ] {
            assert!(matches!(result, Err(Error::Http(ref e)) if e.contains("302")), "{result:?}");
        }
        client.select("proxy", "line").unwrap();
        client.close_all().unwrap();
        client.close_connection("test").unwrap();
        server.join().unwrap();
    }

    #[test]
    fn stalled_traffic_stream_returns_so_the_worker_can_reconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = ClashClient::new(&listener.local_addr().unwrap().to_string(), Secret::random_hex32()).unwrap();
        let (done, wait) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let mut conn = accept_request(&listener);
            conn.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"up\":1,\"down\":2}\n").unwrap();
            wait.recv_timeout(Duration::from_secs(8)).is_ok()
        });
        let mut samples = Vec::new();
        let result = client.stream_traffic(|t| {
            samples.push(t);
            true
        });
        let _ = done.send(());
        assert!(server.join().unwrap(), "the worker was blocked until the server closed the stream");
        assert_eq!(samples, [Traffic { up: 1, down: 2 }]);
        assert!(result.is_err());
    }

    #[test]
    fn malformed_start_times_do_not_create_connection_ages() {
        assert!(rfc3339_secs("2024-02-29T00:00:00Z").is_some());
        for bad in [
            "2023-02-29T00:00:00Z",
            "2024-04-31T00:00:00Z",
            "2024-01-01T-1:00:00Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00Zextra",
            "2024-01-01T00:00:00+24:00",
            "2024-01-01T00:00:00-12:60",
            "2024-01-01T00:00:00+-1",
        ] {
            assert_eq!(rfc3339_secs(bad), None, "{bad}");
        }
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
        let v6: Connection =
            serde_json::from_str(r#"{"metadata":{"destinationIP":"2001:db8::1","destinationPort":"8443"}}"#).unwrap();
        assert_eq!(v6.dest(), "[2001:db8::1]:8443");
    }

    #[test]
    fn last_delay_samples_distinguishes_untested_failed_and_measured_nodes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = ClashClient::new(&listener.local_addr().unwrap().to_string(), Secret::random_hex32()).unwrap();
        let server = std::thread::spawn(move || {
            let mut conn = accept_request(&listener);
            let body = r#"{
                "proxies": {
                    "node-ok": {"history": [{"time": "2026-01-01T00:00:00Z", "delay": 42}]},
                    "node-fail": {"history": [{"time": "2026-01-01T00:01:00Z", "delay": 0}]},
                    "node-untested": {"history": []}
                }
            }"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            conn.write_all(resp.as_bytes()).unwrap();
        });

        let samples = client.last_delay_samples().unwrap();
        server.join().unwrap();

        assert_eq!(
            samples.get("node-ok"),
            Some(&Some(DelayHistorySample { delay: 42, time: "2026-01-01T00:00:00Z".into() }))
        );
        assert_eq!(
            samples.get("node-fail"),
            Some(&Some(DelayHistorySample { delay: 0, time: "2026-01-01T00:01:00Z".into() }))
        );
        assert_eq!(samples.get("node-untested"), Some(&None));
    }
}
