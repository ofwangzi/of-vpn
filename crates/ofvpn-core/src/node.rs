//! Parsed proxy node model (protocol-level, independent of sing-box JSON).

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    /// Display name / sing-box outbound tag (from URL fragment, percent-decoded).
    pub name: String,
    /// Server address (domain or IP literal, without brackets).
    pub server: String,
    pub port: u16,
    pub kind: NodeKind,
    /// Subscription source id. Empty = our own (ofVPN) subscription.
    #[serde(default)]
    pub source: String,
}

/// Client TLS options shared by vmess / trojan / tuic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Tls {
    pub sni: Option<String>,
    pub fingerprint: Option<String>,
    pub alpn: Vec<String>,
    /// The link asked to skip certificate verification. Such nodes are flagged, excluded from
    /// automatic selection, and only generated when the user allowed insecure for that source.
    pub insecure: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase")]
pub enum NodeKind {
    Vless {
        uuid: String,
        flow: Option<String>,
        security: VlessSecurity,
        transport: Transport,
    },
    Hysteria2 {
        password: String,
        sni: Option<String>,
        /// Base64 SHA-256 of the server's DER certificate (sing-box `tls.certificate_sha256`, 1.15+).
        certificate_sha256: Option<String>,
        /// Base64 SHA-256 of the server's SPKI (`tls.certificate_public_key_sha256`, 1.13+), from
        /// the `pinPubSha256` link parameter. Our subscription adds it only in the `?fmt=ofvpn`
        /// output (Shadowrocket links are unchanged). Takes precedence over
        /// `certificate_sha256`; a pinned node is never `insecure`.
        #[serde(default)]
        public_key_sha256: Option<String>,
        obfs_password: Option<String>,
        #[serde(default)]
        insecure: bool,
        /// 订阅下发的默认上行 Brutal 带宽（Mbps），优先级低于本地手动设置。
        #[serde(default)]
        default_up_mbps: Option<u32>,
        /// 订阅下发的默认下行 Brutal 带宽（Mbps），优先级低于本地手动设置。
        #[serde(default)]
        default_down_mbps: Option<u32>,
        /// Hysteria2 UDP 端口跳跃区间列表（如 `["20000:50000"]`），与 `server_port` 互斥。
        #[serde(default)]
        server_ports: Vec<String>,
        /// Hysteria2 端口跳跃间隔（如 `"30s"`）。
        #[serde(default)]
        hop_interval: Option<String>,
    },
    Vmess {
        uuid: String,
        alter_id: u32,
        /// cipher, e.g. "auto", "aes-128-gcm", "chacha20-poly1305", "none"
        cipher: String,
        tls: Option<Tls>,
        transport: Transport,
    },
    Trojan {
        password: String,
        tls: Tls,
        transport: Transport,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
    Tuic {
        uuid: String,
        password: String,
        congestion_control: Option<String>,
        udp_relay_mode: Option<String>,
        tls: Tls,
    },
    Anytls {
        password: String,
        tls: Tls,
        #[serde(default)]
        idle_session_check_interval: Option<String>,
        #[serde(default)]
        idle_session_timeout: Option<String>,
        #[serde(default)]
        min_idle_session: Option<u32>,
    },
    /// WireGuard tunnel (sing-box 1.14 "endpoints" entry, not an outbound).
    Wireguard {
        private_key: String,
        /// Local interface addresses with prefix, e.g. "10.0.0.2/32".
        local_address: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mtu: Option<u32>,
        /// At least one peer; `server`/`port` of the node mirror the first peer.
        peers: Vec<crate::wireguard::WireguardPeer>,
    },
}

// Protect all owners, including parsed reports, temporary runtime copies,
// rejected manual edits and nodes held by a transaction that rolls back.
impl Drop for NodeKind {
    fn drop(&mut self) {
        use crate::secrets::wipe;
        match self {
            Self::Vless { uuid, .. } | Self::Vmess { uuid, .. } => wipe(uuid),
            Self::Tuic { uuid, password, .. } => {
                wipe(uuid);
                wipe(password);
            }
            Self::Hysteria2 { password, obfs_password, .. } => {
                wipe(password);
                if let Some(value) = obfs_password {
                    wipe(value);
                }
            }
            Self::Trojan { password, .. } | Self::Shadowsocks { password, .. } | Self::Anytls { password, .. } => {
                wipe(password);
            }
            Self::Wireguard { private_key, peers, .. } => {
                wipe(private_key);
                for peer in peers {
                    if let Some(value) = &mut peer.pre_shared_key {
                        wipe(value);
                    }
                }
            }
        }
    }
}

// Every protocol carries credentials. Keep the variant visible in node and report
// diagnostics without formatting the private key, passwords or other authentication data.
impl std::fmt::Debug for NodeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let variant = match self {
            Self::Vless { .. } => "Vless",
            Self::Hysteria2 { .. } => "Hysteria2",
            Self::Vmess { .. } => "Vmess",
            Self::Trojan { .. } => "Trojan",
            Self::Shadowsocks { .. } => "Shadowsocks",
            Self::Tuic { .. } => "Tuic",
            Self::Anytls { .. } => "Anytls",
            Self::Wireguard { .. } => "Wireguard",
        };
        f.debug_struct(variant).finish_non_exhaustive()
    }
}

/// Why a node counts as insecure (see [`Node::insecure_reason`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insecure {
    /// TLS certificate verification disabled (`insecure` / `allowInsecure` / `skip-cert-verify`).
    SkipVerify,
    /// No encryption at all (VLESS without TLS/Reality).
    Plaintext,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum VlessSecurity {
    /// No TLS/Reality (also what a link without `security` means). Plaintext → insecure.
    None,
    Tls {
        sni: Option<String>,
        fingerprint: Option<String>,
        alpn: Vec<String>,
        #[serde(default)]
        insecure: bool,
    },
    Reality {
        sni: String,
        public_key: String,
        short_id: String,
        fingerprint: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Ws {
        path: String,
        host: Option<String>,
        /// `?ed=N` in the path → sing-box max_early_data.
        max_early_data: Option<u32>,
    },
    Grpc {
        service_name: String,
    },
    HttpUpgrade {
        path: String,
        host: Option<String>,
    },
}

/// Node fields store bare IPs. A colon is only valid as part of an IPv6 literal,
/// never as a second port embedded in the host.
pub(crate) fn parse_server(host: &str) -> Result<String> {
    if host.contains(['[', ']', ':']) {
        let ip = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
        return ip
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| Error::Parse("invalid IPv6 server".into()));
    }
    if host.is_empty()
        || host.contains(['/', '\\', '@', '?', '#', '%'])
        || host.contains(char::is_whitespace)
        || host.contains(char::is_control)
    {
        return Err(Error::Parse("invalid server".into()));
    }
    Ok(host.to_string())
}

pub(crate) fn parse_port(raw: &str) -> Result<u16> {
    raw.parse::<u16>()
        .ok()
        .filter(|p| *p != 0 && !raw.starts_with('+'))
        .ok_or_else(|| Error::Parse("invalid server port".into()))
}

impl Node {
    pub fn endpoint(&self) -> String {
        if self.server.contains(':') {
            format!("[{}]:{}", self.server, self.port)
        } else {
            format!("{}:{}", self.server, self.port)
        }
    }

    /// Local bandwidth overrides follow the same endpoint within the same subscription.
    pub fn hy2_bandwidth_key(&self) -> Option<String> {
        if !matches!(&self.kind, NodeKind::Hysteria2 { .. }) {
            return None;
        }
        let identity = serde_json::json!([self.source, self.name, self.server, self.port]);
        Some(hex::encode(Sha256::digest(identity.to_string().as_bytes())))
    }

    pub fn is_own(&self) -> bool {
        self.source.is_empty()
    }

    /// Whether this node can be fronted by Cloudflare (VLESS over WS/HTTPUpgrade/gRPC with TLS).
    pub fn is_cf_capable(&self) -> bool {
        matches!(
            &self.kind,
            NodeKind::Vless {
                security: VlessSecurity::Tls { .. },
                transport: Transport::Ws { .. } | Transport::HttpUpgrade { .. } | Transport::Grpc { .. },
                ..
            }
        )
    }

    pub fn server_is_ip(&self) -> bool {
        self.server.parse::<std::net::IpAddr>().is_ok()
    }

    /// Why the node is not safe to use automatically (None = secure). Insecure nodes are skipped
    /// unless the user allowed insecure nodes for that third-party source, never generated for
    /// our own subscription, and never part of `auto`.
    pub fn insecure_reason(&self) -> Option<Insecure> {
        let skip = |b: bool| b.then_some(Insecure::SkipVerify);
        match &self.kind {
            // VLESS has no encryption of its own: without TLS/Reality (`security` missing or
            // `none`) the UUID and all traffic cross the network in clear text.
            NodeKind::Vless { security: VlessSecurity::None, .. } => Some(Insecure::Plaintext),
            NodeKind::Vless { security: VlessSecurity::Tls { insecure, .. }, .. } => skip(*insecure),
            NodeKind::Hysteria2 { insecure, certificate_sha256, public_key_sha256, .. } => {
                skip(*insecure && certificate_sha256.is_none() && public_key_sha256.is_none())
            }
            NodeKind::Vmess { tls: Some(t), .. }
            | NodeKind::Trojan { tls: t, .. }
            | NodeKind::Tuic { tls: t, .. }
            | NodeKind::Anytls { tls: t, .. } => skip(t.insecure),
            NodeKind::Wireguard { .. } => None,
            _ => None,
        }
    }

    /// True if the node disables certificate verification or is not encrypted at all.
    pub fn is_insecure(&self) -> bool {
        self.insecure_reason().is_some()
    }

    pub fn protocol(&self) -> &'static str {
        match self.kind {
            NodeKind::Vless { .. } => "vless",
            NodeKind::Hysteria2 { .. } => "hysteria2",
            NodeKind::Vmess { .. } => "vmess",
            NodeKind::Trojan { .. } => "trojan",
            NodeKind::Shadowsocks { .. } => "shadowsocks",
            NodeKind::Tuic { .. } => "tuic",
            NodeKind::Anytls { .. } => "anytls",
            NodeKind::Wireguard { .. } => "wireguard",
        }
    }

    /// UI group label.
    pub fn group(&self) -> &'static str {
        match &self.kind {
            NodeKind::Vless { security: VlessSecurity::Reality { .. }, .. } => "REALITY",
            NodeKind::Vless { transport: Transport::Ws { .. }, .. } => "CF WS",
            NodeKind::Vless { transport: Transport::HttpUpgrade { .. }, .. } => "CF HTTPUpgrade",
            NodeKind::Vless { transport: Transport::Grpc { .. }, .. } => "CF gRPC",
            NodeKind::Vless { .. } => "VLESS",
            NodeKind::Hysteria2 { .. } => "Hysteria2",
            NodeKind::Vmess { .. } => "VMess",
            NodeKind::Trojan { .. } => "Trojan",
            NodeKind::Shadowsocks { .. } => "Shadowsocks",
            NodeKind::Tuic { .. } => "TUIC",
            NodeKind::Anytls { .. } => "AnyTLS",
            NodeKind::Wireguard { .. } => "WireGuard",
        }
    }
}
