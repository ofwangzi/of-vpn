//! WireGuard nodes: share links ("wireguard://" / "wg://") and Clash "type: wireguard" proxies.

use crate::error::{Error, Result};
use crate::links::b64_any;
use crate::node::{parse_port, parse_server, Node, NodeKind};
use crate::secrets::SecretBytes;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

/// One WireGuard peer (remote endpoint).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl std::fmt::Debug for WireguardPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireguardPeer")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("allowed_ips", &self.allowed_ips)
            .field("reserved", &self.reserved)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish_non_exhaustive()
    }
}

pub const DEFAULT_ALLOWED_IPS: [&str; 2] = ["0.0.0.0/0", "::/0"];
pub const MTU_RANGE: std::ops::RangeInclusive<u32> = 576..=65535;
pub const MAX_PEERS: usize = 16;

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
    // b64_any also handles wrapped subscription bodies. A single key cannot contain whitespace.
    if t.contains(char::is_whitespace) {
        return Err(perr(&format!("invalid {what}")));
    }
    // A key has a fixed decoded length. Decode directly into one wiping
    // buffer, including on partial writes by a rejected alphabet.
    let mut bytes = SecretBytes([0u8; 32]);
    let len = [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| e.decode_slice(t, &mut bytes.0).ok())
        .ok_or_else(|| perr(&format!("invalid {what}")))?;
    if len != bytes.0.len() {
        return Err(perr(&format!("{what} must be 32 bytes")));
    }
    Ok(STANDARD.encode(bytes.0.as_slice()))
}

fn ip_prefix(raw: &str) -> Result<(IpAddr, u8)> {
    let t = raw.trim();
    let (ip, prefix) = match t.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (t, None),
    };
    let ip: IpAddr = match ip.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(v6) => IpAddr::V6(v6.parse().map_err(|_| perr("invalid local address"))?),
        None => ip.parse().map_err(|_| perr("invalid local address"))?,
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        None => max,
        Some(p) => p
            .parse::<u8>()
            .ok()
            .filter(|n| !p.starts_with('+') && *n <= max)
            .ok_or_else(|| perr("invalid local address prefix"))?,
    };
    Ok((ip, prefix))
}

fn local_prefix(raw: &str) -> Result<(IpAddr, u8)> {
    let (ip, prefix) = ip_prefix(raw)?;
    if ip == Ipv4Addr::BROADCAST {
        return Err(perr("invalid local broadcast address"));
    }
    Ok((ip, prefix))
}

/// Local interface address: bare IP gets /32 or /128; a prefix must fit the family.
pub fn normalize_address(raw: &str) -> Result<String> {
    let (ip, prefix) = local_prefix(raw)?;
    Ok(format!("{ip}/{prefix}"))
}

/// sing-box registers each interface IP once, even when two prefixes differ.
pub fn normalize_local_addresses(addresses: &[String]) -> Result<Vec<String>> {
    if addresses.is_empty() {
        return Err(perr("missing local address"));
    }
    let mut normalized = Vec::with_capacity(addresses.len());
    let mut seen = HashSet::new();
    for address in addresses {
        let (ip, prefix) = local_prefix(address)?;
        if !seen.insert(ip) {
            return Err(perr("duplicate local address"));
        }
        normalized.push(format!("{ip}/{prefix}"));
    }
    Ok(normalized)
}

/// Allowed IP entry: must be a CIDR (bare IPs get a host prefix).
pub fn normalize_cidr(raw: &str) -> Result<String> {
    let (ip, prefix) = ip_prefix(raw).map_err(|_| perr("invalid allowed-ips"))?;
    Ok(format!("{ip}/{prefix}"))
}

fn reserved_byte(s: &str) -> Result<u8> {
    let t = s.trim();
    t.parse().ok().filter(|_| !t.starts_with('+')).ok_or_else(|| perr("reserved must be three bytes"))
}

/// reserved: "1,2,3" / "[1, 2, 3]" / base64 of 3 bytes.
pub fn parse_reserved_str(raw: &str) -> Result<[u8; 3]> {
    let t = raw.trim();
    if t.contains(',') {
        let mut parts = t.strip_prefix('[').and_then(|v| v.strip_suffix(']')).unwrap_or(t).split(',');
        if let (Some(a), Some(b), Some(c), None) = (parts.next(), parts.next(), parts.next(), parts.next()) {
            return Ok([reserved_byte(a)?, reserved_byte(b)?, reserved_byte(c)?]);
        }
        return Err(perr("reserved must be three bytes"));
    }
    if t.len() != 4 {
        return Err(perr("reserved must be three bytes"));
    }
    let bytes = b64_any(t).ok_or_else(|| perr("reserved must be three bytes"))?;
    bytes.try_into().map_err(|_| perr("reserved must be three bytes"))
}

pub fn parse_mtu(raw: &str) -> Result<u32> {
    let t = raw.trim();
    t.parse::<u32>()
        .ok()
        .filter(|m| !t.starts_with('+') && MTU_RANGE.contains(m))
        .ok_or_else(|| perr("mtu must be 576-65535"))
}

/// Zero explicitly disables keepalives and must override a top-level Clash default.
pub fn parse_keepalive(raw: &str) -> Result<u16> {
    let t = raw.trim();
    t.parse::<u16>().ok().filter(|_| !t.starts_with('+')).ok_or_else(|| perr("keepalive must be 0-65535"))
}

fn pct(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn split_list(raw: &str) -> Vec<String> {
    // Keep empty items for validation. Dropping every item would enable the default routes.
    raw.split(',').map(|s| s.trim().to_string()).collect()
}

/// Parses "wireguard://" or "wg://" share links.
///
/// "wireguard://<percent-encoded private key>@host:port?publickey=..&address=..&presharedkey=..&reserved=..&mtu=..#name"
/// The query is split by hand so that a literal '+' inside a base64 key is kept (URL query
/// decoding would turn it into a space).
pub fn parse_link(link: &str) -> Result<Node> {
    let (_, rest) = link
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("wg") || scheme.eq_ignore_ascii_case("wireguard"))
        .ok_or_else(|| perr("not a link"))?;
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
    let (host, port) = hostport.rsplit_once(':').ok_or_else(|| perr("missing port"))?;
    // An unbracketed IPv6 address can end with a decimal hextet that looks like a port.
    if host.contains(':') && !host.starts_with('[') {
        return Err(perr("IPv6 server must be bracketed"));
    }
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
        // Blank optional parameters mean absent. Nonblank lists still validate every item.
        if val.trim().is_empty() {
            continue;
        }
        match key.as_str() {
            "publickey" | "peerpublickey" | "pk" | "peer" => public_key = Some(val),
            "presharedkey" | "psk" => pre_shared_key = Some(val),
            "address" | "addresses" | "localaddress" | "ip" | "ipv6" => addresses.extend(split_list(&val)),
            "allowedips" => allowed_ips.extend(split_list(&val)),
            "reserved" => reserved = Some(parse_reserved_str(&val)?),
            "mtu" => mtu = Some(parse_mtu(&val)?),
            "keepalive" | "persistentkeepalive" => keepalive = Some(parse_keepalive(&val)?).filter(|&k| k != 0),
            _ => {}
        }
    }
    let public_key = normalize_key(&public_key.ok_or_else(|| perr("missing public key"))?, "public key")?;
    let pre_shared_key = pre_shared_key.map(|k| normalize_key(&k, "pre-shared key")).transpose()?;
    let local_address = normalize_local_addresses(&addresses)?;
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

fn field<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    // Skip unset aliases before applying peer defaults. Wrong types still reach
    // validation, including empty sequences in scalar fields such as keepalive.
    keys.iter().find_map(|key| {
        v.get(*key).filter(|value| match value {
            Value::Null => false,
            Value::String(s) => !s.trim().is_empty(),
            Value::Sequence(items) if matches!(*key, "allowed-ips" | "allowed_ips" | "address" | "local-address") => {
                !items.is_empty()
            }
            _ => true,
        })
    })
}

fn scalar(value: Option<&Value>) -> Result<Option<String>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(x)) if x.trim().is_empty() => Ok(None),
        Some(Value::String(x)) => Ok(Some(x.trim().to_string())),
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        Some(_) => Err(perr("expected a string or number")),
    }
}

fn address_list(value: Option<&Value>) -> Result<Vec<String>> {
    match value {
        None => Ok(Vec::new()),
        Some(Value::Sequence(items)) if !items.is_empty() => items
            .iter()
            .map(|item| item.as_str().map(str::to_string).ok_or_else(|| perr("invalid address list entry")))
            .collect(),
        Some(Value::String(x)) => Ok(split_list(x)),
        Some(_) => Err(perr("invalid address list")),
    }
}

fn yreserved(v: &Value) -> Result<Option<[u8; 3]>> {
    match v.get("reserved") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Sequence(a)) if a.is_empty() => Ok(None),
        Some(Value::Sequence(a)) if a.len() == 3 => {
            let mut out = [0u8; 3];
            for (byte, x) in out.iter_mut().zip(a) {
                *byte = match x {
                    Value::String(s) => reserved_byte(s)?,
                    _ => x
                        .as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(|| perr("reserved must be three bytes"))?,
                };
            }
            Ok(Some(out))
        }
        Some(Value::String(x)) if x.trim().is_empty() => Ok(None),
        Some(Value::String(x)) => parse_reserved_str(x).map(Some),
        Some(_) => Err(perr("reserved must be three bytes")),
    }
}

fn peer_from(v: &Value, fallback: Option<&Value>, top_reserved: Option<[u8; 3]>) -> Result<WireguardPeer> {
    if v.as_mapping().is_none_or(|m| m.is_empty()) {
        return Err(perr("expected a peer mapping"));
    }
    // Resolve inherited fields before parsing. Invalid overrides must not disappear into
    // defaults, and an explicit zero keepalive must override a nonzero parent value.
    let get = |keys: &[&str]| field(v, keys).or_else(|| fallback.and_then(|f| field(f, keys)));
    let server = scalar(get(&["server"]))?.ok_or_else(|| perr("missing server"))?;
    let server = parse_server(&server)?;
    let port = scalar(get(&["port"]))?.ok_or_else(|| perr("missing port"))?;
    let port = parse_port(&port)?;
    let public_key =
        scalar(get(&["public-key", "public_key", "publickey"]))?.ok_or_else(|| perr("missing public key"))?;
    let public_key = normalize_key(&public_key, "public key")?;
    let pre_shared_key = scalar(get(&["pre-shared-key", "pre_shared_key", "presharedkey", "preshared-key"]))?
        .map(|k| normalize_key(&k, "pre-shared key"))
        .transpose()?;
    let allowed = address_list(get(&["allowed-ips", "allowed_ips"]))?;
    let allowed_ips = allowed.iter().map(|a| normalize_cidr(a)).collect::<Result<Vec<_>>>()?;
    let reserved = yreserved(v)?.or(top_reserved);
    let persistent_keepalive = scalar(get(&["persistent-keepalive", "persistent_keepalive", "keepalive"]))?
        .map(|k| parse_keepalive(&k))
        .transpose()?
        .filter(|&k| k != 0);
    Ok(WireguardPeer { server, port, public_key, pre_shared_key, allowed_ips, reserved, persistent_keepalive })
}

/// Parses a Clash / mihomo "type: wireguard" proxy (flat form or "peers:" list).
pub fn parse_clash(p: &Value) -> Result<Node> {
    let name = scalar(p.get("name"))?.unwrap_or_default();
    let private_key = scalar(field(p, &["private-key", "private_key"]))?.ok_or_else(|| perr("missing private key"))?;
    let private_key = normalize_key(&private_key, "private key")?;
    let mut addresses = Vec::new();
    for key in ["ip", "ipv6"] {
        if let Some(ip) = scalar(p.get(key))? {
            addresses.push(ip);
        }
    }
    if addresses.is_empty() {
        addresses = address_list(field(p, &["address", "local-address"]))?;
    }
    let local_address = normalize_local_addresses(&addresses)?;
    // Clash exports zero for the default MTU. Let sing-box choose its default too.
    let mtu = scalar(p.get("mtu"))?.filter(|m| m != "0").map(|m| parse_mtu(&m)).transpose()?;
    let peers = match p.get("peers") {
        Some(Value::Sequence(list)) if !list.is_empty() => {
            if list.len() > MAX_PEERS {
                return Err(perr("too many peers"));
            }
            let top_reserved = yreserved(p)?;
            list.iter().map(|peer| peer_from(peer, Some(p), top_reserved)).collect::<Result<Vec<_>>>()?
        }
        None | Some(Value::Null | Value::Sequence(_)) => vec![peer_from(p, None, None)?],
        Some(_) => return Err(perr("expected a peers list")),
    };
    let first = &peers[0];
    Ok(Node {
        name,
        server: first.server.clone(),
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
        assert!(priv_key == PRIV());
        assert_eq!(addr, &vec!["10.0.0.2/32".to_string(), "fd00::2/128".to_string()]);
        assert_eq!(*mtu, Some(1408));
        assert_eq!(peers.len(), 1);
        assert!(peers[0].public_key == PUB());
        assert!(peers[0].pre_shared_key.as_deref() == Some(PSK()));
        assert_eq!(peers[0].reserved, Some([1, 2, 3]));
        assert_eq!(peers[0].persistent_keepalive, Some(25));
        assert_eq!(n.protocol(), "wireguard");
        assert_eq!(n.group(), "WireGuard");

        let short = format!(
            "wg://{fx_priv}@[2001:db8::1]:2408?publicKey={fx_pub}&ip=172.16.0.2&reserved={}",
            pct_encode(&STANDARD.encode([1, 2, 3])),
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

    fn link(endpoint: &str, address: &str) -> String {
        format!("wg://{}@{endpoint}?publickey={}&address={address}", PRIV(), PUB())
    }

    fn flat() -> Value {
        serde_yaml::from_str(&format!(
            "type: wireguard\nserver: 192.0.2.1\nport: 51820\nip: 10.0.0.2\nprivate-key: {}\npublic-key: {}",
            PRIV(),
            PUB()
        ))
        .unwrap()
    }

    #[test]
    fn wireguard_ipv6_brackets_and_ports_are_unambiguous() {
        let mut proxy = flat();
        proxy["server"] = "[2001:0db8::1]".into();
        proxy["ipv6"] = "[fd00::2]/64".into();
        let n = parse_clash(&proxy).unwrap();
        assert_eq!(n.endpoint(), "[2001:db8::1]:51820");
        assert_eq!(wg(&n).1[1], "fd00::2/64");
        proxy["server"] = "2001:db8::1".into();
        assert!(parse_clash(&proxy).unwrap() == n);
        assert!(parse_link(&link("[::1]:1", "10.0.0.2").replace("wg://", "other://")).is_err());
        for bad in ["[host.test]", "[192.0.2.1]", "[2001:db8::1", "2001:db8::1]", "[[::1]]"] {
            proxy["server"] = bad.into();
            assert!(parse_clash(&proxy).is_err());
            assert!(parse_link(&link(&format!("{bad}:443"), "10.0.0.2")).is_err());
        }
        for bad in ["[::1]", "[::1]:0", "[::1]:65536", "2001:db8::1:2", "host.test:443:80"] {
            assert!(parse_link(&link(bad, "10.0.0.2")).is_err());
        }
        for bad in ["[fd00::2", "fd00::2]", "[[fd00::2]]", "fd00::2/129", "10.0.0.2/33", "10.0.0.2/+1"] {
            assert!(normalize_address(bad).is_err());
            assert!(normalize_cidr(bad).is_err());
        }
    }

    #[test]
    fn wireguard_rejects_local_addresses_that_break_sing_box() {
        for bad in ["10.0.0.2,10.0.0.2/24", "fd00::1/128,fd00:0::1/64", "255.255.255.255"] {
            assert!(parse_link(&link("192.0.2.1:1", bad)).is_err());
            let mut proxy = flat();
            proxy.as_mapping_mut().unwrap().remove("ip");
            proxy["address"] = bad.into();
            assert!(parse_clash(&proxy).is_err());
        }
        assert!(parse_link(&link("192.0.2.1:1", "10.0.0.1/24,10.0.0.2/24")).is_ok());
        assert!(normalize_cidr("255.255.255.255").is_ok());
    }

    #[test]
    fn wireguard_reserved_requires_three_bytes_and_balanced_brackets() {
        let bytes = [251, 255, 1];
        let encoded = STANDARD.encode(bytes);
        for raw in ["251,255,1", "[251, 255, 1]", &encoded] {
            assert!(parse_reserved_str(raw).unwrap() == bytes);
        }
        for raw in ["[1,2,3", "1,2,3]", "[[1,2,3]]", "1,2,3,4", "1,2,256", "1,2,-1", "1,+2,3"] {
            assert!(parse_reserved_str(raw).is_err());
        }
        let mut proxy = flat();
        proxy["reserved"] = serde_yaml::from_str("[0, '2', 255]").unwrap();
        assert_eq!(wg(&parse_clash(&proxy).unwrap()).3[0].reserved, Some([0, 2, 255]));
        for raw in ["[0, 1]", "[0, 1, 256]", "[0, 1, false]", "[0, 1, 2, 3]"] {
            proxy["reserved"] = serde_yaml::from_str(raw).unwrap();
            assert!(parse_clash(&proxy).is_err());
        }
    }

    #[test]
    fn wireguard_link_optional_fields_do_not_silently_change_routes() {
        let base = link("[2001:db8::1]:51820", "10.0.0.2");
        for bad in [
            "allowedips=,",
            "allowed-ips=10.0.0.2,,::/0",
            "allowedips=fd00::1/129",
            "mtu=575",
            "mtu=65536",
            "mtu=+1408",
            "keepalive=65536",
            "keepalive=+1",
            "psk=invalid",
        ] {
            assert!(parse_link(&format!("{base}&{bad}")).is_err(), "{bad}");
        }
        let n = parse_link(&format!("{base}&allowed_ips=192.0.2.1%2Cfd00%3A%3A%2F64&keepalive=0&mtu=576")).unwrap();
        assert_eq!(wg(&n).3[0].persistent_keepalive, None);
        assert_eq!(wg(&n).3[0].allowed_ips, ["192.0.2.1/32", "fd00::/64"]);
        assert_eq!(*wg(&n).2, Some(576));
        let n = parse_link(&format!("{base}&ipv6=&reserved=&psk=&mtu=65535&keepalive=65535")).unwrap();
        assert_eq!(*wg(&n).2, Some(65535));
        assert_eq!(wg(&n).3[0].persistent_keepalive, Some(65535));
        for blank in ["allowedips=", "allowed_ips=%20", "allowed-ips"] {
            assert!(parse_link(&format!("{base}&{blank}")).unwrap() == parse_link(&base).unwrap());
            let n = parse_link(&format!("{base}&allowed_ips=192.0.2.1&{blank}")).unwrap();
            assert_eq!(wg(&n).3[0].allowed_ips, ["192.0.2.1/32"]);
        }
    }

    #[test]
    fn wireguard_blank_clash_aliases_and_peer_overrides_preserve_defaults() {
        let mut proxy = flat();
        let expected = parse_clash(&proxy).unwrap();
        proxy["private-key"] = Value::Null;
        proxy["private_key"] = PRIV().into();
        proxy["public-key"] = "  ".into();
        proxy["public_key"] = PUB().into();
        proxy["peers"] = Value::Null;
        proxy["mtu"] = 0.into();
        proxy["allowed-ips"] = Value::Sequence(vec![]);
        assert!(parse_clash(&proxy).unwrap() == expected);
        proxy["mtu"] = "0".into();
        proxy["allowed_ips"] = "192.0.2.1/32".into();
        proxy["pre-shared-key"] = PSK().into();
        proxy["keepalive"] = 25.into();
        let inherited = parse_clash(&proxy).unwrap();
        assert_eq!(wg(&inherited).3[0].allowed_ips, ["192.0.2.1/32"]);
        for blank in ["null", "''", "'  '"] {
            proxy["peers"] = serde_yaml::from_str(&format!(
                "- server: {blank}\n  port: {blank}\n  public-key: {blank}\n  pre-shared-key: {blank}\n  allowed-ips: {blank}\n  keepalive: {blank}"
            )).unwrap();
            assert!(parse_clash(&proxy).unwrap() == inherited);
        }
        proxy["peers"] = serde_yaml::from_str("[{allowed-ips: []}]").unwrap();
        assert!(parse_clash(&proxy).unwrap() == inherited);
        proxy["peers"] = serde_yaml::from_str("[{allowed-ips: [false]}]").unwrap();
        assert!(parse_clash(&proxy).is_err());
    }

    #[test]
    fn wireguard_clash_does_not_ignore_malformed_fields_or_peers() {
        for field in ["private-key", "public-key", "server", "port", "ip"] {
            let mut proxy = flat();
            proxy.as_mapping_mut().unwrap().remove(field);
            assert!(parse_clash(&proxy).is_err(), "{field}");
        }
        for (field, value) in [
            ("mtu", "false"),
            ("mtu", "65536"),
            ("keepalive", "[]"),
            ("keepalive", "-1"),
            ("pre-shared-key", "[false]"),
            ("ipv6", "{}"),
            ("allowed-ips", "true"),
            ("allowed-ips", "[null]"),
            ("allowed-ips", "[10.0.0.1, false]"),
            ("allowed-ips", "' , '"),
            ("peers", "{}"),
            ("peers", "[{}]"),
            ("peers", "[null]"),
            ("peers", "[false]"),
            ("peers", "[{port: false}]"),
            ("peers", "[{allowed-ips: [null]}]"),
        ] {
            let mut proxy = flat();
            proxy[field] = serde_yaml::from_str(value).unwrap();
            assert!(parse_clash(&proxy).is_err(), "{field} {value}");
        }
        let mut proxy = flat();
        proxy["peers"] = Value::Sequence(vec![flat(); MAX_PEERS + 1]);
        assert!(parse_clash(&proxy).is_err());
    }

    #[test]
    fn wireguard_clash_report_skips_a_bad_second_peer_without_echoing_keys() {
        let psk = STANDARD.encode([251; 31]);
        let mut proxy = flat();
        let mut second = flat();
        second["pre-shared-key"] = psk.clone().into();
        proxy["peers"] = Value::Sequence(vec![flat(), second]);
        let mut doc = Value::Mapping(Default::default());
        doc["proxies"] = Value::Sequence(vec![proxy, flat()]);
        let report = crate::clash_yaml::parse(&serde_yaml::to_string(&doc).unwrap()).unwrap();
        assert_eq!(report.nodes.len(), 1);
        assert_eq!(report.skipped, ["WireGuard"]);
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("pre-shared key"));
        let debug = format!("{report:#?}");
        assert!(!debug.contains(PRIV()) && !debug.contains(&psk));
    }

    #[test]
    fn wireguard_peer_zero_keepalive_overrides_inherited_value() {
        let mut proxy = flat();
        proxy["persistent-keepalive"] = 25.into();
        proxy["reserved"] = serde_yaml::from_str("[1, 2, 3]").unwrap();
        proxy["peers"] = serde_yaml::from_str(&format!(
            "- server: '[2001:db8::1]'\n  keepalive: 0\n  public-key: {}\n  reserved: [3, 2, 1]\n- server: 192.0.2.2",
            PSK()
        ))
        .unwrap();
        let n = parse_clash(&proxy).unwrap();
        assert_eq!(n.endpoint(), "[2001:db8::1]:51820");
        let peers = wg(&n).3;
        assert_eq!(peers[0].persistent_keepalive, None);
        assert_eq!(peers[1].persistent_keepalive, Some(25));
        assert_eq!(peers[0].reserved, Some([3, 2, 1]));
        assert_eq!(peers[1].reserved, Some([1, 2, 3]));
    }

    #[test]
    fn literal_plus_in_key_is_kept_and_url_safe_keys_normalize() {
        // 32 bytes whose standard base64 contains '+' and '/'
        let raw = [0xfb_u8; 32];
        let std = STANDARD.encode(raw);
        assert!(std.contains('+'));
        let urlsafe = std.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
        for key in [&std, &pct_encode(&std), &urlsafe] {
            let link = format!("WireGuard://{key}@h.example.test:1?publickey={key}&psk={key}&address=10.0.0.2");
            let report = crate::subscription::parse_subscription(&STANDARD.encode(link)).unwrap();
            assert_eq!(report.nodes.len(), 1);
            let (private, _, _, peers) = wg(&report.nodes[0]);
            assert!(private == &std && peers[0].public_key == std && peers[0].pre_shared_key.as_ref() == Some(&std));
        }
        let mut malformed = std.clone();
        malformed.insert(2, ' ');
        assert!(normalize_key(&malformed, "private key").is_err());
        assert!(normalize_key(&STANDARD.encode([1; 33]), "private key").is_err());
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
            assert!(!e.contains(PRIV()) && !e.contains(&pct_encode(PRIV())));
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
        assert!(peers[0].pre_shared_key.as_deref() == Some(PSK()));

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
