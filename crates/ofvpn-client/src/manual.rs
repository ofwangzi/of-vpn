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

pub fn decode_manual(body: &str) -> Result<Vec<Node>, String> {
    let json = body.strip_prefix(MANUAL_PREFIX).ok_or_else(|| "不是手动节点数据".to_string())?;
    let nodes: Vec<Node> = serde_json::from_str(json).map_err(|_| "手动节点数据损坏".to_string())?;
    if nodes.len() > MAX_MANUAL {
        return Err("手动节点最多 200 个".into());
    }
    let mut out = Vec::with_capacity(nodes.len());
    for n in nodes {
        out.push(normalize_node(n)?);
    }
    Ok(out)
}

pub fn encode_manual(nodes: &[Node]) -> String {
    format!("{MANUAL_PREFIX}{}", serde_json::to_string(nodes).unwrap_or_else(|_| "[]".into()))
}

pub fn manual_report(body: &str) -> Result<ParseReport, String> {
    let nodes = decode_manual(body)?;
    Ok(ParseReport { nodes, ..ParseReport::default() })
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
                .map_err(|_| bad("WireGuard 私钥无效（需为 32 字节 Base64）"))?;
            if local_address.is_empty() || local_address.len() > 8 {
                return Err(bad("WireGuard 本地地址不能为空"));
            }
            for a in local_address {
                wg::normalize_address(a).map_err(|_| bad("WireGuard 本地地址无效"))?;
            }
            if mtu.is_some_and(|m| !(576..=65535).contains(&m)) {
                return Err(bad("WireGuard MTU 需为 576–65535"));
            }
            if peers.is_empty() || peers.len() > 16 {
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
                        .map_err(|_| bad("WireGuard 预共享密钥无效（需为 32 字节 Base64）"))?;
                }
                if pr.allowed_ips.len() > 64 {
                    return Err(bad("WireGuard AllowedIPs 无效"));
                }
                for a in &pr.allowed_ips {
                    wg::normalize_cidr(a).map_err(|_| bad("WireGuard AllowedIPs 无效"))?;
                }
                if pr.persistent_keepalive == Some(0) {
                    return Err(bad("WireGuard 保活间隔无效"));
                }
            }
        }
    }
    Ok(())
}

pub fn normalize_node(mut n: Node) -> Result<Node, String> {
    n.name = n.name.trim().to_string();
    let srv = n.server.trim();
    n.server = srv.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(srv).to_string();
    n.source = MANUAL_SOURCE.into();
    n.kind = match n.kind {
        NodeKind::Shadowsocks { method, password } => {
            NodeKind::Shadowsocks { method: method.trim().to_ascii_lowercase(), password }
        }
        NodeKind::Vmess { uuid, alter_id, cipher, tls, transport } => NodeKind::Vmess {
            uuid: uuid.trim().to_string(),
            alter_id,
            cipher: cipher.trim().to_ascii_lowercase(),
            tls: tls.map(clean_tls),
            transport: clean_transport(transport),
        },
        NodeKind::Vless { uuid, flow, security, transport } => NodeKind::Vless {
            uuid: uuid.trim().to_string(),
            flow: clean_opt(flow),
            security: match security {
                VlessSecurity::None => VlessSecurity::None,
                VlessSecurity::Tls { sni, fingerprint, alpn, insecure } => {
                    let t = clean_tls(Tls { sni, fingerprint, alpn, insecure });
                    VlessSecurity::Tls { sni: t.sni, fingerprint: t.fingerprint, alpn: t.alpn, insecure: t.insecure }
                }
                VlessSecurity::Reality { sni, public_key, short_id, fingerprint } => VlessSecurity::Reality {
                    sni: sni.trim().to_string(),
                    public_key: public_key.trim().to_string(),
                    short_id: short_id.trim().to_string(),
                    fingerprint: {
                        let fp = fingerprint.trim();
                        if fp.is_empty() {
                            "chrome".into()
                        } else {
                            fp.to_string()
                        }
                    },
                },
            },
            transport: clean_transport(transport),
        },
        NodeKind::Trojan { password, tls, transport } => {
            NodeKind::Trojan { password, tls: clean_tls(tls), transport: clean_transport(transport) }
        }
        NodeKind::Hysteria2 {
            password,
            sni,
            certificate_sha256,
            public_key_sha256,
            obfs_password,
            insecure,
            default_up_mbps,
            default_down_mbps,
            server_ports,
            hop_interval,
        } => NodeKind::Hysteria2 {
            password,
            sni: clean_opt(sni),
            certificate_sha256: clean_opt(certificate_sha256),
            public_key_sha256: clean_opt(public_key_sha256),
            obfs_password: clean_opt(obfs_password),
            insecure,
            default_up_mbps,
            default_down_mbps,
            server_ports: server_ports.into_iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect(),
            hop_interval: clean_opt(hop_interval),
        },
        NodeKind::Tuic { uuid, password, congestion_control, udp_relay_mode, tls } => NodeKind::Tuic {
            uuid: uuid.trim().to_string(),
            password,
            congestion_control: clean_opt(congestion_control).map(|v| v.to_ascii_lowercase()),
            udp_relay_mode: clean_opt(udp_relay_mode).map(|v| v.to_ascii_lowercase()),
            tls: clean_tls(tls),
        },
        NodeKind::Anytls { password, tls, idle_session_check_interval, idle_session_timeout, min_idle_session } => {
            NodeKind::Anytls {
                password,
                tls: clean_tls(tls),
                idle_session_check_interval: clean_opt(idle_session_check_interval),
                idle_session_timeout: clean_opt(idle_session_timeout),
                min_idle_session,
            }
        }
        NodeKind::Wireguard { private_key, local_address, mtu, peers } => {
            use ofvpn_core::wireguard as wg;
            let key = |k: &str, what: &str| wg::normalize_key(k, what).unwrap_or_else(|_| k.trim().to_string());
            let mut peers: Vec<_> = peers
                .into_iter()
                .map(|mut pr| {
                    let srv = pr.server.trim();
                    pr.server = srv.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(srv).to_string();
                    pr.public_key = key(&pr.public_key, "public key");
                    pr.pre_shared_key =
                        pr.pre_shared_key.filter(|k| !k.trim().is_empty()).map(|k| key(&k, "pre-shared key"));
                    pr.allowed_ips = pr
                        .allowed_ips
                        .iter()
                        .map(|a| wg::normalize_cidr(a).unwrap_or_else(|_| a.trim().to_string()))
                        .filter(|a| !a.is_empty())
                        .collect();
                    pr
                })
                .collect();
            // The node address shown in the UI is the first peer.
            if let Some(first) = peers.first_mut() {
                first.server = n.server.clone();
                first.port = n.port;
            }
            NodeKind::Wireguard {
                private_key: key(&private_key, "private key"),
                local_address: local_address
                    .iter()
                    .flat_map(|a| {
                        a.split(',').map(str::trim).filter(|a| !a.is_empty()).map(str::to_string).collect::<Vec<_>>()
                    })
                    .map(|a| wg::normalize_address(&a).unwrap_or(a))
                    .collect(),
                mtu,
                peers,
            }
        }
    };
    validate_node(&n)?;
    Ok(n)
}
