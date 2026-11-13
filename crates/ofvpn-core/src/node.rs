//! Parsed proxy node model (protocol-level, independent of sing-box JSON).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    /// Display name / sing-box outbound tag (from URL fragment, percent-decoded).
    pub name: String,
    /// Server address (domain or IP literal, without brackets).
    pub server: String,
    pub port: u16,
    pub kind: NodeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        /// Base64 SHA-256 of the server's DER certificate (sing-box `tls.certificate_sha256`).
        certificate_sha256: Option<String>,
        obfs_password: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum VlessSecurity {
    None,
    Tls { sni: Option<String>, fingerprint: Option<String>, alpn: Vec<String> },
    Reality { sni: String, public_key: String, short_id: String, fingerprint: String },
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
}

impl Node {
    /// Whether this node can be fronted by Cloudflare (VLESS over WS/gRPC with TLS).
    pub fn is_cf_capable(&self) -> bool {
        matches!(
            &self.kind,
            NodeKind::Vless {
                security: VlessSecurity::Tls { .. },
                transport: Transport::Ws { .. } | Transport::Grpc { .. },
                ..
            }
        )
    }

    pub fn server_is_ip(&self) -> bool {
        self.server.parse::<std::net::IpAddr>().is_ok()
    }
}
