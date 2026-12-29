//! WireGuard nodes: share links ("wireguard://" / "wg://") and Clash "type: wireguard" proxies.

use crate::error::{Error, Result};
use crate::links::b64_any;
use crate::node::{parse_port, parse_server, Node, NodeKind};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::net::IpAddr;

/// One WireGuard peer (remote endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireguardPeer {
    pub server: String,
    pub port: u16,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<String>,
    /// Empty = default route (0.0.0.0/0, ::/0).
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// Cloudflare-style reserved bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved: Option<[u8; 3]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
}

pub const DEFAULT_ALLOWED_IPS: [&str; 2] = ["0.0.0.0/0", "::/0"];

fn perr(msg: &str) -> Error {
    Error::Parse(format!("wireguard {msg}"))
}

/// Normalizes a WireGuard key (standard or URL-safe base64, padded or not) to padded standard
/// base64. Errors never echo the key.
pub fn normalize_key(raw: &str, what: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() {
        return Err(perr(&format!("missing {what}")));
    }
    let bytes = b64_any(t).ok_or_else(|| perr(&format!("invalid {what}")))?;
    if bytes.len() != 32 {
        return Err(perr(&format!("{what} must be 32 bytes")));
    }
    Ok(STANDARD.encode(bytes))
}

/// Local interface address: bare IP gets /32 or /128; a prefix must fit the family.
pub fn normalize_address(raw: &str) -> Result<String> {
    let t = raw.trim().trim_start_matches('[').trim_end_matches(']');
    let (ip, prefix) = match t.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (t, None),
    };
    let ip: IpAddr = ip.parse().map_err(|_| perr("invalid local address"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        None => max,
        Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(|| perr("invalid local address prefix"))?,
    };
    Ok(format!("{ip}/{prefix}"))
}

/// Allowed IP entry: must be a CIDR (bare IPs get a host prefix).
pub fn normalize_cidr(raw: &str) -> Result<String> {
    normalize_address(raw).map_err(|_| perr("invalid allowed-ips"))
}

/// reserved: "1,2,3" / "[1, 2, 3]" / base64 of 3 bytes.
pub fn parse_reserved_str(raw: &str) -> Result<[u8; 3]> {
    let t = raw.trim().trim_start_matches('[').trim_end_matches(']').trim();
    if t.contains(',') {
        let parts: Vec<&str> = t.split(',').map(str::trim).collect();
        if parts.len() == 3 {
            let mut out = [0u8; 3];
            for (i, p) in parts.iter().enumerate() {
                out[i] = p.parse::<u8>().map_err(|_| perr("reserved must be three bytes"))?;
            }
            return Ok(out);
        }
        return Err(perr("reserved must be three bytes"));
    }
    let bytes = b64_any(t).ok_or_else(|| perr("reserved must be three bytes"))?;
    bytes.try_into().map_err(|_| perr("reserved must be three bytes"))
}

pub fn parse_mtu(raw: &str) -> Result<u32> {
    raw.trim().parse::<u32>().ok().filter(|m| (576..=65535).contains(m)).ok_or_else(|| perr("mtu must be 576-65535"))
}

pub fn parse_keepalive(raw: &str) -> Result<u16> {
    raw.trim().parse::<u16>().ok().filter(|k| *k > 0).ok_or_else(|| perr("keepalive must be 1-65535"))
}

fn pct(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn split_list(raw: &str) -> Vec<String> {
    raw.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

/// Parses "wireguard://" or "wg://" share links.
///
/// "wireguard://<percent-encoded private key>@host:port?publickey=..&address=..&presharedkey=..&reserved=..&mtu=..#name"
/// The query is split by hand so that a literal '+' inside a base64 key is kept (URL query
/// decoding would turn it into a space).
pub fn parse_link(link: &str) -> Result<Node> {
    let (_, rest) = link.split_once("://").ok_or_else(|| perr("not a link"))?;
    let (rest, fragment) = match rest.split_once('#') {
        Some((r, f)) => (r, pct(f)),
        None => (rest, String::new()),
    };
    let (authority, query) = match rest.split_once('?') {
        Some((a, q)) => (a, q),
        None => (rest, ""),
    };
    let authority = authority.trim_end_matches('/');
    let at = authority.rfind('@').ok_or_else(|| perr("missing private key"))?;
    let private_key = normalize_key(&pct(&authority[..at]), "private key")?;
    let hostport = &authority[at + 1..];
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let (h, p) = h.split_once(']').ok_or_else(|| perr("invalid IPv6 server"))?;
        let p = p.strip_prefix(':').ok_or_else(|| perr("missing port"))?;
        (h, p)
    } else {
        hostport.rsplit_once(':').ok_or_else(|| perr("missing port"))?
    };
    let server = parse_server(host)?;
    let port = parse_port(port)?;

    let mut public_key = None;
    let mut pre_shared_key = None;
    let mut addresses = Vec::new();
    let mut allowed_ips = Vec::new();
    let mut reserved = None;
    let mut mtu = None;
    let mut keepalive = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key: String = pct(k).chars().filter(|c| *c != '-' && *c != '_').flat_map(char::to_lowercase).collect();
        let val = pct(v);
        if val.trim().is_empty() {
            continue;
        }
        match key.as_str() {
            "publickey" | "peerpublickey" | "pk" | "peer" => public_key = Some(val),
            "presharedkey" | "psk" => pre_shared_key = Some(val),
            "address" | "addresses" | "localaddress" | "ip" => addresses.extend(split_list(&val)),
            "ipv6" => addresses.extend(split_list(&val)),
            "allowedips" => allowed_ips.extend(split_list(&val)),
            "reserved" => reserved = Some(parse_reserved_str(&val)?),
            "mtu" => mtu = Some(parse_mtu(&val)?),
            "keepalive" | "persistentkeepalive" => keepalive = Some(parse_keepalive(&val)?),
            _ => {}
        }
    }
    let public_key = normalize_key(&public_key.ok_or_else(|| perr("missing public key"))?, "public key")?;
    let pre_shared_key = pre_shared_key.map(|k| normalize_key(&k, "pre-shared key")).transpose()?;
    if addresses.is_empty() {
        return Err(perr("missing local address"));
    }
    let local_address = addresses.iter().map(|a| normalize_address(a)).collect::<Result<Vec<_>>>()?;
    let allowed_ips = allowed_ips.iter().map(|a| normalize_cidr(a)).collect::<Result<Vec<_>>>()?;
    let name = fragment.trim().to_string();
    Ok(Node {
        name,
        server: server.clone(),
        port,
        kind: NodeKind::Wireguard {
            private_key,
            local_address,
            mtu,
            peers: vec![WireguardPeer {
                server,
                port,
                public_key,
                pre_shared_key,
                allowed_ips,
                reserved,
                persistent_keepalive: keepalive,
            }],
        },
        source: String::new(),
    })
}

fn ys(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        match v.get(*k) {
            Some(Value::String(x)) if !x.trim().is_empty() => return Some(x.trim().to_string()),
            Some(Value::Number(n)) => return Some(n.to_string()),
            _ => {}
        }
    }
    None
}

fn yl(v: &Value, keys: &[&str]) -> Vec<String> {
    for k in keys {
        match v.get(*k) {
            Some(Value::Sequence(a)) => {
                return a
                    .iter()
                    .filter_map(|i| match i {
                        Value::String(x) if !x.trim().is_empty() => Some(x.trim().to_string()),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    })
                    .collect()
            }
            Some(Value::String(x)) => return split_list(x),
            Some(Value::Number(n)) => return vec![n.to_string()],
            _ => {}
        }
    }
    Vec::new()
}

fn yreserved(v: &Value) -> Result<Option<[u8; 3]>> {
    match v.get("reserved") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Sequence(a)) => {
            if a.is_empty() {
                return Ok(None);
            }
            if a.len() != 3 {
                return Err(perr("reserved must be three bytes"));
            }
            let mut out = [0u8; 3];
            for (i, x) in a.iter().enumerate() {
                out[i] = x
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))
                    .ok_or_else(|| perr("reserved must be three bytes"))?;
            }
            Ok(Some(out))
        }
        Some(Value::String(x)) if x.trim().is_empty() => Ok(None),
        Some(Value::String(x)) => parse_reserved_str(x).map(Some),
        Some(_) => Err(perr("reserved must be three bytes")),
    }
}

fn ykeepalive(v: &Value) -> Result<Option<u16>> {
    match ys(v, &["persistent-keepalive", "persistent_keepalive", "keepalive"]) {
        None => Ok(None),
        Some(s) if s == "0" => Ok(None),
        Some(s) => parse_keepalive(&s).map(Some),
    }
}

fn peer_from(v: &Value, fallback: Option<&Value>, top_reserved: Option<[u8; 3]>) -> Result<WireguardPeer> {
    let get = |keys: &[&str]| ys(v, keys).or_else(|| fallback.and_then(|f| ys(f, keys)));
    let server = get(&["server"]).ok_or_else(|| perr("missing server"))?;
    let server = parse_server(server.trim_start_matches('[').trim_end_matches(']'))?;
    let port = get(&["port"]).ok_or_else(|| perr("missing port"))?;
    let port = parse_port(&port)?;
    let public_key = get(&["public-key", "public_key", "publickey"]).ok_or_else(|| perr("missing public key"))?;
    let public_key = normalize_key(&public_key, "public key")?;
    let pre_shared_key = get(&["pre-shared-key", "pre_shared_key", "presharedkey", "preshared-key"])
        .map(|k| normalize_key(&k, "pre-shared key"))
        .transpose()?;
    let mut allowed = yl(v, &["allowed-ips", "allowed_ips"]);
    if allowed.is_empty() {
        if let Some(f) = fallback {
            allowed = yl(f, &["allowed-ips", "allowed_ips"]);
        }
    }
    let allowed_ips = allowed.iter().map(|a| normalize_cidr(a)).collect::<Result<Vec<_>>>()?;
    let reserved = match yreserved(v)? {
        Some(r) => Some(r),
        None => top_reserved,
    };
    let persistent_keepalive = match ykeepalive(v)? {
        Some(k) => Some(k),
        None => fallback.map(ykeepalive).transpose()?.flatten(),
    };
    Ok(WireguardPeer { server, port, public_key, pre_shared_key, allowed_ips, reserved, persistent_keepalive })
}

/// Parses a Clash / mihomo "type: wireguard" proxy (flat form or "peers:" list).
pub fn parse_clash(p: &Value) -> Result<Node> {
    let name = ys(p, &["name"]).unwrap_or_default();
    let private_key = ys(p, &["private-key", "private_key"]).ok_or_else(|| perr("missing private key"))?;
    let private_key = normalize_key(&private_key, "private key")?;
    let mut addresses = Vec::new();
    if let Some(ip) = ys(p, &["ip"]) {
        addresses.push(ip);
    }
    if let Some(ip) = ys(p, &["ipv6"]) {
        addresses.push(ip);
    }
    if addresses.is_empty() {
        addresses = yl(p, &["address", "local-address"]);
    }
    if addresses.is_empty() {
        return Err(perr("missing local address"));
    }
    let local_address = addresses.iter().map(|a| normalize_address(a)).collect::<Result<Vec<_>>>()?;
    let mtu = ys(p, &["mtu"]).map(|m| parse_mtu(&m)).transpose()?;
    let top_reserved = yreserved(p)?;
    let peers = match p.get("peers").and_then(Value::as_sequence).filter(|a| !a.is_empty()) {
        Some(list) => {
            if list.len() > 16 {
                return Err(perr("too many peers"));
            }
            list.iter().map(|peer| peer_from(peer, Some(p), top_reserved)).collect::<Result<Vec<_>>>()?
        }
        None => vec![peer_from(p, None, None)?],
    };
    let first = peers[0].clone();
    Ok(Node {
        name,
        server: first.server,
        port: first.port,
        kind: NodeKind::Wireguard { private_key, local_address, mtu, peers },
        source: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Obviously fake keys: 32 repeated bytes, never real key material.
    #[allow(non_snake_case)]
    fn PRIV() -> &'static str {
        crate::test_fixtures::fx("[[fake:key-0]]")
    }
    #[allow(non_snake_case)]
    fn PUB() -> &'static str {
        crate::test_fixtures::fx("[[fake:key-1]]")
    }
    #[allow(non_snake_case)]
    fn PSK() -> &'static str {
        crate::test_fixtures::fx("[[fake:key-2]]")
    }

    fn wg(n: &Node) -> (&String, &Vec<String>, &Option<u32>, &Vec<WireguardPeer>) {
        match &n.kind {
            NodeKind::Wireguard { private_key, local_address, mtu, peers } => (private_key, local_address, mtu, peers),
            _ => panic!("not wireguard"),
        }
    }

    #[test]
    fn parses_wireguard_and_wg_links() {
        let link = format!(
            "wireguard://{}@wg.example.test:51820?publickey={}&address=10.0.0.2/32,fd00::2/128&presharedkey={}&reserved=1,2,3&mtu=1408&keepalive=25#WG%20One",
            pct_encode(PRIV()),
            pct_encode(PUB()),
            pct_encode(PSK())
        );
        let n = parse_link(&link).unwrap();
        assert_eq!((n.name.as_str(), n.server.as_str(), n.port), ("WG One", "wg.example.test", 51820));
        let (priv_key, addr, mtu, peers) = wg(&n);
        assert_eq!(priv_key, PRIV());
        assert_eq!(addr, &vec!["10.0.0.2/32".to_string(), "fd00::2/128".to_string()]);
        assert_eq!(*mtu, Some(1408));
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].public_key, PUB());
        assert_eq!(peers[0].pre_shared_key.as_deref(), Some(PSK()));
        assert_eq!(peers[0].reserved, Some([1, 2, 3]));
        assert_eq!(peers[0].persistent_keepalive, Some(25));
        assert_eq!(n.protocol(), "wireguard");
        assert_eq!(n.group(), "WireGuard");

        let short = format!(
            "wg://{fx_priv}@[2001:db8::1]:2408?publicKey={fx_pub}&ip=172.16.0.2&reserved={}",
            pct_encode("AQID"),
            fx_priv = PRIV(),
            fx_pub = PUB()
        );
        let n = parse_link(&short).unwrap();
        assert_eq!((n.server.as_str(), n.port), ("2001:db8::1", 2408));
        let (_, addr, _, peers) = wg(&n);
        assert_eq!(addr, &vec!["172.16.0.2/32".to_string()]);
        assert_eq!(peers[0].reserved, Some([1, 2, 3]));
    }

    fn pct_encode(s: &str) -> String {
        s.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D")
    }

    #[test]
    fn literal_plus_in_key_is_kept_and_url_safe_keys_normalize() {
        // 32 bytes whose standard base64 contains '+' and '/'
        let raw = [0xfb_u8; 32];
        let std = STANDARD.encode(raw);
        assert!(std.contains('+'));
        let link = format!("wireguard://{std}@h.example.test:1?publickey={}&address=10.0.0.2", std.replace('+', "%2B"));
        let n = parse_link(&link).unwrap();
        assert_eq!(wg(&n).0, &std);
        let urlsafe = std.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
        let link = format!("wireguard://{urlsafe}@h.example.test:1?publickey={urlsafe}&address=10.0.0.2");
        let n = parse_link(&link).unwrap();
        assert_eq!(wg(&n).0, &std);
        assert_eq!(wg(&n).3[0].public_key, std);
    }

    #[test]
    fn rejects_bad_links_without_echoing_keys() {
        for bad in [
            format!("wireguard://{}@h.example.test:1?address=10.0.0.2", pct_encode(PRIV())),
            format!("wireguard://{}@h.example.test:1?publickey={fx_pub}", pct_encode(PRIV()), fx_pub = PUB()),
            "wireguard://short@h.example.test:1?publickey=x&address=10.0.0.2".to_string(),
            format!(
                "wireguard://{}@h.example.test?publickey={fx_pub}&address=10.0.0.2",
                pct_encode(PRIV()),
                fx_pub = PUB()
            ),
        ] {
            let e = parse_link(&bad).unwrap_err().to_string();
            assert!(!e.contains("AAAA"), "{e}");
        }
    }

    #[test]
    fn parses_clash_flat_and_peers_forms() {
        let flat: Value = serde_yaml::from_str(&format!(
            "name: wg-flat\ntype: wireguard\nserver: 203.0.113.7\nport: 51820\nip: 10.0.0.2\nipv6: fd00::2\nprivate-key: {fx_priv}\npublic-key: {fx_pub}\npre-shared-key: {fx_psk}\nreserved: [0, 1, 2]\nmtu: 1280\nudp: true\n", fx_priv = PRIV(), fx_pub = PUB(), fx_psk = PSK()
        ))
        .unwrap();
        let n = parse_clash(&flat).unwrap();
        let (_, addr, mtu, peers) = wg(&n);
        assert_eq!((n.server.as_str(), n.port), ("203.0.113.7", 51820));
        assert_eq!(addr.len(), 2);
        assert_eq!(*mtu, Some(1280));
        assert_eq!(peers[0].reserved, Some([0, 1, 2]));
        assert_eq!(peers[0].pre_shared_key.as_deref(), Some(PSK()));

        let multi: Value = serde_yaml::from_str(&format!(
            "name: wg-peers\ntype: wireguard\nip: 10.0.0.3/32\nprivate-key: {fx_priv}\npeers:\n  - server: a.example.test\n    port: 51820\n    public-key: {fx_pub}\n    allowed-ips: [0.0.0.0/0]\n  - server: b.example.test\n    port: 51821\n    public-key: {fx_psk}\n", fx_priv = PRIV(), fx_pub = PUB(), fx_psk = PSK()
        ))
        .unwrap();
        let n = parse_clash(&multi).unwrap();
        assert_eq!((n.server.as_str(), n.port), ("a.example.test", 51820));
        let peers = wg(&n).3;
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].allowed_ips, vec!["0.0.0.0/0".to_string()]);
        assert!(peers[1].allowed_ips.is_empty());
    }
}
