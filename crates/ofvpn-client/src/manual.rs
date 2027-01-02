//! Local manual nodes. Stored as the body of the reserved inline source `"manual"`,
//! prefixed so cached loading and encrypted backup restore keep all protocol fields
//! without a lossy share-link round trip.

use ofvpn_core::links::{SS_METHODS, VMESS_CIPHERS};
use ofvpn_core::node::{Node, NodeKind, Tls, Transport, VlessSecurity};
use ofvpn_core::subscription::{parse_link, ParseReport};

pub const MANUAL_SOURCE: &str = "manual";
pub const MANUAL_PREFIX: &str = "ofvpn-manual-nodes-v1\n";
pub const MAX_MANUAL: usize = 200;

pub fn is_manual_body(body: &str) -> bool {
    body.starts_with(MANUAL_PREFIX)
}

fn manual_entries<T: serde::de::DeserializeOwned>(body: &str) -> Result<Vec<T>, String> {
    let json = body.strip_prefix(MANUAL_PREFIX).ok_or_else(|| "不是手动节点数据".to_string())?;
    let nodes: Vec<T> = serde_json::from_str(json).map_err(|_| "手动节点数据损坏".to_string())?;
    if nodes.len() > MAX_MANUAL {
        return Err("手动节点最多 200 个".into());
    }
    Ok(nodes)
}

/// The optional identity lives only in the editable body. Old v1 readers
/// ignore it, and runtime nodes (including downloaded nodes) never need it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ManualRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_id: Option<String>,
    #[serde(flatten)]
    pub node: Node,
}

pub fn decode_records(body: &str) -> Result<Vec<ManualRecord>, String> {
    // Keep the editable list all-or-nothing so saving cannot silently erase a bad entry.
    let mut names = std::collections::HashSet::new();
    manual_entries::<ManualRecord>(body)?
        .into_iter()
        .map(|mut record| {
            record.node = normalize_node(record.node)?;
            if !names.insert(record.node.name.clone()) {
                return Err(bad("手动节点数据包含重名节点"));
            }
            Ok(record)
        })
        .collect()
}

pub fn encode_records(records: &[ManualRecord]) -> String {
    encode_entries(records)
}

// Size the single, prefixed allocation before writing any credential bytes.
// Growing a Vec during serialization can leave un-wiped copies behind.
fn encode_entries<T: serde::Serialize>(entries: &[T]) -> String {
    struct Size(usize);
    impl std::io::Write for Size {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut size = Size(MANUAL_PREFIX.len());
    serde_json::to_writer(&mut size, entries).expect("serializable manual records");
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(size.0));
    bytes.extend_from_slice(MANUAL_PREFIX.as_bytes());
    serde_json::to_writer(&mut *bytes, entries).expect("serializable manual records");
    String::from_utf8(std::mem::take(&mut bytes)).expect("JSON is UTF-8")
}

pub fn decode_manual(body: &str) -> Result<Vec<Node>, String> {
    Ok(decode_records(body)?.into_iter().map(|r| r.node).collect())
}

pub fn encode_manual(nodes: &[Node]) -> String {
    encode_entries(nodes)
}

pub fn manual_report(body: &str) -> Result<ParseReport, String> {
    // Read-only loading can still use the other nodes if an older WireGuard entry
    // has an invalid field, including a value that fails typed deserialization.
    let mut report = ParseReport::default();
    for (i, item) in manual_entries::<serde_json::Value>(body)?.into_iter().enumerate() {
        let wireguard = item["kind"]["protocol"] == "wireguard";
        match serde_json::from_value(item).map_err(|_| bad("手动节点数据损坏")).and_then(normalize_node) {
            Ok(node) => report.nodes.push(node),
            Err(e) if wireguard => {
                report.warnings.push(format!("manual node {}: skipped: {e}", i + 1));
                report.skipped.push("WireGuard".into());
            }
            Err(e) => return Err(e),
        }
    }
    Ok(report)
}

pub fn parse_single_share_link(raw: &str) -> Result<Node, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请粘贴一条分享链接".into());
    }
    if trimmed.lines().filter(|l| !l.trim().is_empty()).count() != 1 {
        return Err("请只粘贴一条分享链接".into());
    }
    parse_link(trimmed).map_err(|_| "无法识别这条分享链接".into())
}

pub fn make_duplicate_name(base: &str, existing: &[Node]) -> String {
    let clean = base.trim();
    let suffix = " 副本";
    let base_trimmed: String = clean.chars().take(64 - suffix.chars().count() - 6).collect();
    let base_trimmed = base_trimmed.trim_end();
    let first = format!("{base_trimmed}{suffix}");
    if !existing.iter().any(|x| x.name == first) {
        return first;
    }
    for n in 2..1000 {
        let candidate = format!("{base_trimmed}{suffix} {n}");
        if !existing.iter().any(|x| x.name == candidate) {
            return candidate;
        }
    }
    format!("{base_trimmed} copy")
}

fn bad(msg: &str) -> String {
    msg.to_string()
}

fn clean_opt(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn host_ok(server: &str) -> bool {
    if server.is_empty() || server.len() > 253 {
        return false;
    }
    if server.contains(':') {
        return server.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !server
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '?' | '#' | '%' | '[' | ']'))
}

fn secret_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control)
}

fn opt_secret_ok(s: &Option<String>) -> bool {
    s.as_deref().is_none_or(|v| v.len() <= 512 && !v.chars().any(char::is_control))
}

fn token_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn uuid_ok(s: &str) -> bool {
    s.len() == 36
        && s.chars().enumerate().all(
            |(i, c)| {
                if [8, 13, 18, 23].contains(&i) {
                    c == '-'
                } else {
                    c.is_ascii_hexdigit()
                }
            },
        )
}

fn tls_ok(tls: &Tls) -> Result<(), String> {
    if tls.sni.as_deref().is_some_and(|s| !token_ok(s, 253)) {
        return Err(bad("SNI 域名无效"));
    }
    if tls.fingerprint.as_deref().is_some_and(|s| !token_ok(s, 64)) {
        return Err(bad("TLS 指纹无效"));
    }
    if tls.alpn.len() > 8 || tls.alpn.iter().any(|a| !token_ok(a, 64)) {
        return Err(bad("ALPN 参数无效"));
    }
    Ok(())
}

fn clean_tls(mut tls: Tls) -> Tls {
    tls.sni = clean_opt(tls.sni);
    tls.fingerprint = clean_opt(tls.fingerprint);
    tls.alpn = tls.alpn.into_iter().map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
    tls
}

fn clean_transport(t: Transport) -> Transport {
    match t {
        Transport::Tcp => Transport::Tcp,
        Transport::Ws { path, host, max_early_data } => {
            let p = path.trim();
            Transport::Ws {
                path: if p.is_empty() { "/".into() } else { p.to_string() },
                host: clean_opt(host),
                max_early_data,
            }
        }
        Transport::HttpUpgrade { path, host } => {
            let p = path.trim();
            Transport::HttpUpgrade {
                path: if p.is_empty() { "/".into() } else { p.to_string() },
                host: clean_opt(host),
            }
        }
        Transport::Grpc { service_name } => Transport::Grpc { service_name: service_name.trim().to_string() },
    }
}

fn transport_ok(t: &Transport) -> Result<(), String> {
    match t {
        Transport::Tcp => Ok(()),
        Transport::Ws { path, host, .. } | Transport::HttpUpgrade { path, host } => {
            if path.len() > 512 || path.chars().any(char::is_control) {
                return Err(bad("传输路径无效"));
            }
            if host.as_deref().is_some_and(|h| !token_ok(h, 253)) {
                return Err(bad("传输 Host 无效"));
            }
            Ok(())
        }
        Transport::Grpc { service_name } => {
            if service_name.len() > 256 || service_name.chars().any(char::is_control) {
                return Err(bad("gRPC 服务名无效"));
            }
            Ok(())
        }
    }
}

pub fn validate_node(n: &Node) -> Result<(), String> {
    let name = n.name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(bad("名称需为 1–64 个字"));
    }
    if !host_ok(n.server.trim()) {
        return Err(bad("服务器地址无效"));
    }
    if n.port == 0 {
        return Err(bad("端口需为 1–65535"));
    }
    match &n.kind {
        NodeKind::Shadowsocks { method, password } => {
            if !SS_METHODS.contains(&method.as_str()) {
                return Err(bad("不支持的加密方式"));
            }
            if !secret_ok(password) {
                return Err(bad("密码不能为空"));
            }
        }
        NodeKind::Vmess { uuid, cipher, tls, transport, .. } => {
            if !uuid_ok(uuid) {
                return Err(bad("UUID 格式无效"));
            }
            if !VMESS_CIPHERS.contains(&cipher.as_str()) {
                return Err(bad("不支持的加密方式"));
            }
            if let Some(t) = tls {
                tls_ok(t)?;
            }
            transport_ok(transport)?;
        }
        NodeKind::Vless { uuid, flow, security, transport } => {
            if !uuid_ok(uuid) {
                return Err(bad("UUID 格式无效"));
            }
            if flow.as_deref().is_some_and(|f| !token_ok(f, 64)) {
                return Err(bad("VLESS flow 参数无效"));
            }
            match security {
                VlessSecurity::None => {}
                VlessSecurity::Tls { sni, fingerprint, alpn, .. } => {
                    tls_ok(&Tls {
                        sni: sni.clone(),
                        fingerprint: fingerprint.clone(),
                        alpn: alpn.clone(),
                        insecure: false,
                    })?;
                }
                VlessSecurity::Reality { sni, public_key, short_id, fingerprint } => {
                    if !token_ok(sni, 253) {
                        return Err(bad("Reality SNI 不能为空"));
                    }
                    if !token_ok(public_key, 256) {
                        return Err(bad("Reality 公钥不能为空"));
                    }
                    if !short_id.is_empty() && !token_ok(short_id, 64) {
                        return Err(bad("Reality Short ID 无效"));
                    }
                    if !fingerprint.is_empty() && !token_ok(fingerprint, 64) {
                        return Err(bad("Reality 指纹无效"));
                    }
                }
            }
            transport_ok(transport)?;
        }
        NodeKind::Trojan { password, tls, transport } => {
            if !secret_ok(password) {
                return Err(bad("密码不能为空"));
            }
            tls_ok(tls)?;
            transport_ok(transport)?;
        }
        NodeKind::Hysteria2 { password, sni, obfs_password, server_ports, hop_interval, .. } => {
            if !secret_ok(password) {
                return Err(bad("密码不能为空"));
            }
            if sni.as_deref().is_some_and(|s| !token_ok(s, 253)) {
                return Err(bad("SNI 域名无效"));
            }
            if !opt_secret_ok(obfs_password) {
                return Err(bad("混淆密码无效"));
            }
            if server_ports.len() > 16 || server_ports.iter().any(|p| !token_ok(p, 32)) {
                return Err(bad("端口跳跃范围无效"));
            }
            if hop_interval.as_deref().is_some_and(|h| !token_ok(h, 32)) {
                return Err(bad("端口跳跃间隔无效"));
            }
        }
        NodeKind::Tuic { uuid, password, congestion_control, udp_relay_mode, tls } => {
            if !uuid_ok(uuid) {
                return Err(bad("UUID 格式无效"));
            }
            if !secret_ok(password) {
                return Err(bad("密码不能为空"));
            }
            if congestion_control.as_deref().is_some_and(|c| !matches!(c, "cubic" | "new_reno" | "bbr")) {
                return Err(bad("不支持的拥塞控制算法"));
            }
            if udp_relay_mode.as_deref().is_some_and(|m| !matches!(m, "native" | "quic")) {
                return Err(bad("不支持的 UDP 转发模式"));
            }
            tls_ok(tls)?;
        }
        NodeKind::Anytls { password, tls, .. } => {
            if !secret_ok(password) {
                return Err(bad("密码不能为空"));
            }
            tls_ok(tls)?;
        }
        NodeKind::Wireguard { private_key, local_address, mtu, peers } => {
            use ofvpn_core::wireguard as wg;
            wg::normalize_key(private_key, "private key")
                .map(zeroize::Zeroizing::new)
                .map_err(|_| bad("WireGuard 私钥无效（需为 32 字节 Base64）"))?;
            if local_address.is_empty() || local_address.len() > 8 {
                return Err(bad("WireGuard 本地地址需为 1–8 个"));
            }
            wg::normalize_local_addresses(local_address).map_err(|_| bad("WireGuard 本地地址无效或重复"))?;
            if mtu.is_some_and(|m| !wg::MTU_RANGE.contains(&m)) {
                return Err(bad("WireGuard MTU 需为 576–65535"));
            }
            if peers.is_empty() || peers.len() > wg::MAX_PEERS {
                return Err(bad("WireGuard 至少需要一个对端"));
            }
            for pr in peers {
                if !host_ok(pr.server.trim()) {
                    return Err(bad("服务器地址无效"));
                }
                if pr.port == 0 {
                    return Err(bad("端口需为 1–65535"));
                }
                wg::normalize_key(&pr.public_key, "public key")
                    .map_err(|_| bad("WireGuard 对端公钥无效（需为 32 字节 Base64）"))?;
                if let Some(k) = pr.pre_shared_key.as_deref().filter(|k| !k.trim().is_empty()) {
                    wg::normalize_key(k, "pre-shared key")
                        .map(zeroize::Zeroizing::new)
                        .map_err(|_| bad("WireGuard 预共享密钥无效（需为 32 字节 Base64）"))?;
                }
                if pr.allowed_ips.len() > 64 {
                    return Err(bad("WireGuard AllowedIPs 无效"));
                }
                for a in &pr.allowed_ips {
                    wg::normalize_cidr(a).map_err(|_| bad("WireGuard AllowedIPs 无效"))?;
                }
            }
        }
    }
    Ok(())
}

pub fn normalize_node(mut n: Node) -> Result<Node, String> {
    n.name = n.name.trim().to_string();
    let clean_server = |raw: &str| {
        let s = raw.trim();
        s.strip_prefix('[')
            .and_then(|ip| ip.strip_suffix(']'))
            .filter(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok())
            .unwrap_or(s)
            .to_string()
    };
    n.server = clean_server(&n.server);
    n.source = MANUAL_SOURCE.into();
    use std::mem::{replace, take};
    use zeroize::Zeroize;
    let trim_id = |value: &mut String| {
        if value.len() != value.trim().len() {
            let trimmed = value.trim().to_string();
            replace(value, trimmed).zeroize();
        }
    };
    let transport = |t: &mut Transport| *t = clean_transport(replace(t, Transport::Tcp));
    match &mut n.kind {
        NodeKind::Shadowsocks { method, .. } => *method = method.trim().to_ascii_lowercase(),
        NodeKind::Vmess { uuid, cipher, tls, transport: t, .. } => {
            trim_id(uuid);
            *cipher = cipher.trim().to_ascii_lowercase();
            *tls = tls.take().map(clean_tls);
            transport(t);
        }
        NodeKind::Vless { uuid, flow, security, transport: t } => {
            trim_id(uuid);
            *flow = clean_opt(flow.take());
            *security = match replace(security, VlessSecurity::None) {
                VlessSecurity::None => VlessSecurity::None,
                VlessSecurity::Tls { sni, fingerprint, alpn, insecure } => {
                    let t = clean_tls(Tls { sni, fingerprint, alpn, insecure });
                    VlessSecurity::Tls { sni: t.sni, fingerprint: t.fingerprint, alpn: t.alpn, insecure: t.insecure }
                }
                VlessSecurity::Reality { sni, public_key, short_id, fingerprint } => VlessSecurity::Reality {
                    sni: sni.trim().to_string(),
                    public_key: public_key.trim().to_string(),
                    short_id: short_id.trim().to_string(),
                    fingerprint: clean_opt(Some(fingerprint)).unwrap_or_else(|| "chrome".into()),
                },
            };
            transport(t);
        }
        NodeKind::Trojan { tls, transport: t, .. } => {
            *tls = clean_tls(take(tls));
            transport(t);
        }
        NodeKind::Hysteria2 {
            sni,
            certificate_sha256,
            public_key_sha256,
            obfs_password,
            server_ports,
            hop_interval,
            ..
        } => {
            *sni = clean_opt(sni.take());
            *certificate_sha256 = clean_opt(certificate_sha256.take());
            *public_key_sha256 = clean_opt(public_key_sha256.take());
            if obfs_password.as_ref().is_some_and(String::is_empty) {
                obfs_password.zeroize();
            }
            *server_ports = server_ports.iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
            *hop_interval = clean_opt(hop_interval.take());
        }
        NodeKind::Tuic { uuid, congestion_control, udp_relay_mode, tls, .. } => {
            trim_id(uuid);
            *congestion_control = clean_opt(congestion_control.take()).map(|v| v.to_ascii_lowercase());
            *udp_relay_mode = clean_opt(udp_relay_mode.take()).map(|v| v.to_ascii_lowercase());
            *tls = clean_tls(take(tls));
        }
        NodeKind::Anytls { tls, idle_session_check_interval, idle_session_timeout, .. } => {
            *tls = clean_tls(take(tls));
            *idle_session_check_interval = clean_opt(idle_session_check_interval.take());
            *idle_session_timeout = clean_opt(idle_session_timeout.take());
        }
        NodeKind::Wireguard { private_key, local_address, peers, .. } => {
            use ofvpn_core::wireguard as wg;
            let key = |k: &mut String, what: &str| {
                let normalized = wg::normalize_key(k, what).unwrap_or_else(|_| k.trim().to_string());
                replace(k, normalized).zeroize();
            };
            key(private_key, "private key");
            for pr in peers.iter_mut() {
                pr.server = clean_server(&pr.server);
                key(&mut pr.public_key, "public key");
                if let Some(k) = &mut pr.pre_shared_key {
                    if k.trim().is_empty() {
                        pr.pre_shared_key.zeroize();
                    } else {
                        key(k, "pre-shared key");
                    }
                }
                pr.persistent_keepalive = pr.persistent_keepalive.filter(|&k| k != 0);
                // A malformed list must not collapse to the empty (default route) sentinel.
                pr.allowed_ips = pr
                    .allowed_ips
                    .iter()
                    .map(|a| wg::normalize_cidr(a).unwrap_or_else(|_| a.trim().to_string()))
                    .collect();
            }
            if let Some(first) = peers.first_mut() {
                first.server.clone_from(&n.server);
                first.port = n.port;
            }
            *local_address = local_address
                .iter()
                .flat_map(|a| a.split(','))
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .map(|a| wg::normalize_address(a).unwrap_or_else(|_| a.to_string()))
                .collect();
        }
    }
    validate_node(&n)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wg_node() -> Node {
        let private = ofvpn_core::test_fixtures::fx("[[fake:key-7]]");
        let public = ofvpn_core::test_fixtures::fx("[[fake:key-1]]");
        parse_single_share_link(&format!("wg://{private}@[2001:db8::1]:51820?pk={public}&ip=10.0.0.2#manual")).unwrap()
    }

    #[test]
    fn wireguard_manual_report_isolates_bad_entries_without_rewriting_storage() {
        let good = wg_node();
        let mut bad = good.clone();
        bad.name = "duplicate-address".into();
        let NodeKind::Wireguard { local_address, .. } = &mut bad.kind else { unreachable!() };
        local_address.push("10.0.0.2/24".into());
        let mut malformed = serde_json::to_value(&good).unwrap();
        malformed["kind"]["peers"][0]["reserved"] = serde_json::json!([1, 2]);
        let body = format!("{MANUAL_PREFIX}{}", serde_json::json!([bad, good, malformed]));
        let report = manual_report(&body).unwrap();
        assert_eq!(report.nodes.len(), 1);
        assert_eq!(report.nodes[0].name, "manual");
        assert_eq!(report.skipped, ["WireGuard", "WireGuard"]);
        assert_eq!(report.warnings.len(), 2);
        assert!(!format!("{report:?}").contains(ofvpn_core::test_fixtures::fx("[[fake:key-7]]")));
        assert!(decode_manual(&body).is_err());
    }

    #[test]
    fn wireguard_manual_checks_the_whole_address_list() {
        let mut n = wg_node();
        let NodeKind::Wireguard { local_address, .. } = &mut n.kind else { unreachable!() };
        local_address.push("10.0.0.2/24".into());
        assert!(validate_node(&n).is_err());
        assert!(normalize_node(n).is_err());
    }

    #[test]
    fn wireguard_manual_does_not_drop_invalid_allowed_ips() {
        let mut n = wg_node();
        let NodeKind::Wireguard { peers, .. } = &mut n.kind else { unreachable!() };
        peers[0].allowed_ips.push(" ".into());
        assert!(normalize_node(n).is_err());
    }

    #[test]
    fn wireguard_manual_brackets_must_enclose_ipv6() {
        let mut n = wg_node();
        n.server = "[example.test]".into();
        assert!(normalize_node(n).is_err());
        let mut n = wg_node();
        let NodeKind::Wireguard { peers, .. } = &mut n.kind else { unreachable!() };
        peers.push(peers[0].clone());
        peers[1].server = "[192.0.2.1]".into();
        assert!(normalize_node(n).is_err());
    }

    #[test]
    fn wireguard_manual_zero_keepalive_means_disabled() {
        let mut n = wg_node();
        n.server = "[2001:db8::2]".into();
        let NodeKind::Wireguard { peers, .. } = &mut n.kind else { unreachable!() };
        peers[0].persistent_keepalive = Some(0);
        let n = normalize_node(n).unwrap();
        let NodeKind::Wireguard { peers, .. } = &n.kind else { unreachable!() };
        assert_eq!(peers[0].server, "2001:db8::2");
        assert_eq!(peers[0].persistent_keepalive, None);
    }
}
