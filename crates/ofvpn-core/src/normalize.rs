//! Last step of importing a node: every value the core validates is checked here first.
//!
//! The core refuses a whole configuration when one outbound has an invalid key or an unknown
//! option, so a single bad line in a subscription would make every other line unusable. Values
//! that only tune our side fall back to a default; anything the server depends on makes the node
//! invalid, and the importer skips it.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, SsPlugin, Transport, VlessSecurity};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

/// uTLS names of the pinned core.
const FINGERPRINTS: &[&str] = &[
    "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized", "chrome_psk",
    "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk",
];

pub(crate) fn normalize(node: &mut Node) -> Result<()> {
    match &mut node.kind {
        NodeKind::Vless { security, transport, .. } => match security {
            VlessSecurity::None => check_transport(transport, false, None)?,
            VlessSecurity::Tls { fingerprint, alpn, .. } => {
                fix_fingerprint(fingerprint);
                check_transport(transport, true, Some(alpn))?;
            }
            VlessSecurity::Reality { public_key, short_id, fingerprint, .. } => {
                let mut fp = Some(std::mem::take(fingerprint));
                fix_fingerprint(&mut fp);
                *fingerprint = fp.unwrap_or_else(|| "chrome".into());
                check_reality(public_key, short_id, transport)?;
                check_transport(transport, true, None)?;
            }
        },
        NodeKind::Vmess { tls, transport, .. } => match tls {
            Some(t) => check_tls(t, transport)?,
            None => check_transport(transport, false, None)?,
        },
        NodeKind::Trojan { tls, transport, .. } => check_tls(tls, transport)?,
        NodeKind::AnyTls { tls, .. } => check_tls(tls, &Transport::Tcp)?,
        NodeKind::Tuic { congestion_control, udp_relay_mode, tls, .. } => {
            no_reality(tls)?;
            // Both only choose how this side sends; the server does not have to agree.
            *congestion_control = match congestion_control.take().map(|c| c.to_ascii_lowercase()).as_deref() {
                Some("reno" | "new_reno" | "newreno") => Some("new_reno".into()),
                Some(c @ ("cubic" | "bbr")) => Some(c.into()),
                _ => None,
            };
            *udp_relay_mode = udp_relay_mode
                .take()
                .map(|m| m.to_ascii_lowercase())
                .filter(|m| matches!(m.as_str(), "native" | "quic"));
        }
        NodeKind::Hysteria { tls, .. } => no_reality(tls)?,
        NodeKind::Hysteria2 { .. } => {}
        NodeKind::Shadowsocks { method, password, plugin } => {
            check_ss_password(method, password)?;
            match plugin {
                Some(SsPlugin::Obfs { host, .. }) => check_host(host.as_deref())?,
                Some(SsPlugin::V2ray { host, path, .. }) => {
                    check_host(host.as_deref())?;
                    check_path(path)?;
                }
                None => {}
            }
        }
    }
    Ok(())
}

fn fix_fingerprint(fp: &mut Option<String>) {
    let Some(raw) = fp.take().map(|f| f.trim().to_ascii_lowercase()) else { return };
    *fp = match raw.as_str() {
        "" | "none" => None,
        f if FINGERPRINTS.contains(&f) => Some(raw),
        // Versioned names of other clients ("hellofirefox_120"): the browser is what matters.
        f => Some(["firefox", "safari", "edge", "ios", "android"].into_iter().find(|b| f.contains(b)).unwrap_or("chrome").into()),
    };
}

fn check_tls(tls: &mut crate::node::Tls, transport: &Transport) -> Result<()> {
    fix_fingerprint(&mut tls.fingerprint);
    if let Some(r) = &mut tls.reality {
        tls.fingerprint.get_or_insert_with(|| "chrome".into());
        check_reality(&mut r.public_key, &r.short_id, transport)?;
    }
    check_transport(transport, true, Some(&mut tls.alpn))
}

fn no_reality(tls: &crate::node::Tls) -> Result<()> {
    if tls.reality.is_some() {
        return Err(Error::Unsupported("reality over QUIC".into()));
    }
    Ok(())
}

fn check_reality(public_key: &mut String, short_id: &str, transport: &Transport) -> Result<()> {
    if !matches!(transport, Transport::Tcp | Transport::Grpc { .. }) {
        return Err(Error::Unsupported("reality over this transport".into()));
    }
    // The core reads unpadded URL-safe base64 only; exporters also write the other forms.
    let key = crate::links::b64_any(public_key)
        .filter(|k| k.len() == 32)
        .ok_or_else(|| Error::Parse("reality public key is not a 32-byte key".into()))?;
    *public_key = URL_SAFE_NO_PAD.encode(key);
    if short_id.len() > 16 || hex::decode(short_id).is_err() {
        return Err(Error::Parse("reality short id must be up to 8 bytes of hex".into()));
    }
    Ok(())
}

fn check_transport(transport: &Transport, tls: bool, alpn: Option<&mut Vec<String>>) -> Result<()> {
    // These two only work when TLS negotiates exactly this protocol.
    let mut required = None;
    match transport {
        Transport::Tcp | Transport::Grpc { .. } => {}
        Transport::Ws { path, host, .. } => {
            check_host(host.as_deref())?;
            check_path(path)?;
        }
        Transport::HttpUpgrade { path, host } => {
            check_host(host.as_deref())?;
            check_path(path)?;
            required = Some("http/1.1");
        }
        Transport::H2 { path, hosts } => {
            if !tls {
                return Err(Error::Unsupported("HTTP/2 without TLS".into()));
            }
            hosts.iter().try_for_each(|h| check_host(Some(h)))?;
            check_path(path)?;
            required = Some("h2");
        }
    }
    if let Some(alpn) = alpn {
        alpn.retain(|a| !a.is_empty());
        if let (Some(p), false) = (required, alpn.is_empty()) {
            *alpn = vec![p.into()];
        }
    }
    Ok(())
}

fn check_host(host: Option<&str>) -> Result<()> {
    if host.is_some_and(|h| h.chars().any(|c| c.is_control() || c.is_whitespace())) {
        return Err(Error::Parse("invalid Host header".into()));
    }
    Ok(())
}

/// The core parses the path as a URL path: a stray `%` or a control character is an error.
fn check_path(path: &str) -> Result<()> {
    let b = path.as_bytes();
    let bad_escape = b.iter().enumerate().any(|(i, c)| {
        *c == b'%' && !b.get(i + 1..i + 3).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    });
    if bad_escape || path.chars().any(char::is_control) {
        return Err(Error::Parse("invalid transport path".into()));
    }
    Ok(())
}

fn check_ss_password(method: &str, password: &str) -> Result<()> {
    if password.is_empty() {
        return Err(Error::Parse("ss password is empty".into()));
    }
    let key_len = match method {
        "2022-blake3-aes-128-gcm" => 16,
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
        _ => return Ok(()),
    };
    let keys: Vec<&str> = password.split(':').collect();
    let valid = keys.iter().all(|k| STANDARD.decode(k).is_ok_and(|k| k.len() == key_len))
        && (keys.len() == 1 || method != "2022-blake3-chacha20-poly1305");
    if !valid {
        return Err(Error::Parse("ss 2022 key has the wrong length or encoding".into()));
    }
    Ok(())
}
