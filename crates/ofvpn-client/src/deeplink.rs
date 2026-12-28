//! `clash://` / `ofvpn://` deep links: one click on a provider's page adds its subscription.
//!
//! The link is **never imported by itself**. It arrives from a web page, so anyone can craft one;
//! [`crate::ctl::Ctl::offer_link`] only turns it into a prompt, and the user confirms before a
//! subscription (and with it a set of servers) is added.
//!
//! Accepted shape, matching what Clash clients already use:
//!
//! ```text
//! clash://install-config?url=https%3A%2F%2Fsub.example%2Fapi%3Ftoken%3D…&name=家里
//! ofvpn://import?url=…&own=1
//! ```
//!
//! * the scheme is `clash`, `clash-verge` or `ofvpn` (case-insensitive);
//! * the action segment (`install-config`, `import`, …) is not interpreted — only `url` matters;
//! * `url` must decode to `http(s)://…`; anything else (a share link, a `file://`, a bare token) is
//!   refused here instead of being handed to the importer;
//! * `name` is optional and only a suggestion (clamped, control characters stripped);
//! * `own=1|true|yes` marks it as the own (ofVPN) subscription — the only thing a link can do
//!   differently, because replacing the own subscription is a real consequence.
//!
//! `+` is **not** decoded to a space: subscription tokens legitimately contain `+`, and a literal
//! space is never valid inside a URL. Only `%XX` is decoded.

use std::fmt;

/// Schemes we answer to. `clash` is what provider pages emit; `ofvpn` is our own.
pub const SCHEMES: &[&str] = &["clash", "clash-verge", "ofvpn"];

/// Longest link we accept. Real ones are ~200 bytes; a huge one is either broken or an attack on
/// the dialog (a 100 KB "name" would otherwise be rendered).
pub const MAX_LINK: usize = 4096;
/// Longest accepted `name` suggestion (characters).
pub const MAX_NAME: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeepLink {
    /// subscription URL, already percent-decoded
    pub url: String,
    /// display name the page suggested, if any
    pub name: Option<String>,
    /// the link asks for the own (ofVPN) subscription instead of a third-party one
    pub own: bool,
}

impl fmt::Display for DeepLink {
    /// What goes in the log and in the dialog: never the token.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", host_of(&self.url), if self.own { "own" } else { "third-party" })
    }
}

/// Does this argument look like one of our links? Cheap check for argv scanning.
pub fn looks_like(arg: &str) -> bool {
    let a = arg.trim().trim_matches('"').to_ascii_lowercase();
    SCHEMES.iter().any(|s| a.starts_with(s) && a[s.len()..].starts_with("://"))
}

pub fn parse(arg: &str) -> Option<DeepLink> {
    let a = arg.trim().trim_matches('"');
    if a.is_empty() || a.len() > MAX_LINK {
        return None;
    }
    let (scheme, rest) = a.split_once("://")?;
    if !SCHEMES.contains(&scheme.to_ascii_lowercase().as_str()) {
        return None;
    }
    // `install-config?url=…` — the action is not interpreted, but a link without a query has no url
    let (_, query) = rest.split_once('?')?;
    let query = query.split('#').next().unwrap_or(query);
    let mut url = None;
    let mut name = None;
    let mut own = false;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k).to_ascii_lowercase();
        let v = percent_decode(v);
        match k.as_str() {
            "url" if url.is_none() => url = Some(v),
            "name" if name.is_none() => name = Some(v),
            "own" => own = matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
            _ => {}
        }
    }
    let url = url?;
    if url.len() > MAX_LINK || url.contains(|c: char| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let parsed = url::Url::parse(&url).ok()?;
    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none_or(str::is_empty) {
        return None;
    }
    let name = name
        .map(|n| n.chars().filter(|c| !c.is_control()).take(MAX_NAME).collect::<String>())
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty());
    Some(DeepLink { url, name, own })
}

/// The host for the dialog ("要添加 sub.example.com 吗？"), retaining IPv6 brackets but no port or userinfo.
pub fn host_of(url: &str) -> String {
    url::Url::parse(url).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_else(|| "这个链接".into())
}

/// `%XX` → byte. Everything else is kept as-is (see the module note about `+`).
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clash_link_from_a_provider_page_is_understood() {
        let l = parse("clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fapi%3Ftoken%3Dabc%26flag%3Dclash&name=%E5%AE%B6%E9%87%8C").unwrap();
        assert_eq!(l.url, "https://sub.example.com/api?token=abc&flag=clash");
        assert_eq!(l.name.as_deref(), Some("家里"));
        assert!(!l.own);
        assert_eq!(host_of(&l.url), "sub.example.com");
        assert_eq!(l.to_string(), "sub.example.com (third-party)");
    }

    #[test]
    fn own_is_opt_in_and_parsed_from_several_spellings() {
        for v in ["1", "true", "yes", "on", "TRUE"] {
            let l = parse(&format!("ofvpn://import?url=https%3A%2F%2Fa.example%2Fapi&own={v}")).unwrap();
            assert!(l.own, "{v} must mean own");
        }
        assert!(!parse("ofvpn://import?url=https%3A%2F%2Fa.example%2Fapi&own=0").unwrap().own);
        assert!(!parse("ofvpn://import?url=https%3A%2F%2Fa.example%2Fapi").unwrap().own, "default is third-party");
    }

    #[test]
    fn only_http_links_are_accepted() {
        // a share link or a file path in `url` is not a subscription
        assert!(parse("clash://install-config?url=vless%3A%2F%2Fabc%401.2.3.4%3A443").is_none());
        assert!(parse("clash://install-config?url=file%3A%2F%2F%2Fetc%2Fpasswd").is_none());
        assert!(parse("clash://install-config?url=sub.example.com%2Fapi").is_none());
        assert!(parse("clash://install-config?url=https%3A%2F%2Fa.example%2Fapi").is_some());
        assert!(parse("clash://install-config?url=http%3A%2F%2Fa.example%2Fapi").is_some());
    }

    #[test]
    fn foreign_or_broken_links_are_refused() {
        assert!(parse("").is_none());
        assert!(parse("https://sub.example.com/api").is_none(), "a plain URL is not a deep link");
        assert!(parse("vless://abc@1.2.3.4:443").is_none());
        assert!(parse("clash://install-config").is_none(), "no query, no url");
        assert!(parse("clash://install-config?name=x").is_none(), "no url");
        assert!(parse("clash://install-config?url=").is_none(), "empty url");
        assert!(parse("clash://install-config?url=https%3A%2F%2Fa.example%2Fapi&url=https%3A%2F%2Fb.example%2F").is_some());
        let long = format!("clash://install-config?url=https%3A%2F%2Fa.example%2F{}", "x".repeat(MAX_LINK));
        assert!(parse(&long).is_none(), "oversized links are refused");
    }

    #[test]
    fn the_first_url_wins_and_unknown_parameters_are_ignored() {
        let l = parse("clash://install-config?url=https%3A%2F%2Fa.example%2Fone&foo=bar&url=https%3A%2F%2Fb.example%2Ftwo").unwrap();
        assert_eq!(l.url, "https://a.example/one");
    }

    /// The name is shown in a dialog and later stored, so it is clamped and cleaned here rather
    /// than in three places downstream.
    #[test]
    fn names_are_cleaned_and_clamped() {
        let n = "长".repeat(MAX_NAME + 5);
        let l = parse(&format!("clash://install-config?url=https%3A%2F%2Fa.example%2F&name={n}")).unwrap();
        assert_eq!(l.name.unwrap().chars().count(), MAX_NAME);
        let l = parse("clash://install-config?url=https%3A%2F%2Fa.example%2F&name=%20%20").unwrap();
        assert_eq!(l.name, None, "a blank name is no name");
        let l = parse("clash://install-config?url=https%3A%2F%2Fa.example%2F&name=a%0Ab").unwrap();
        assert_eq!(l.name.as_deref(), Some("ab"), "control characters are stripped");
    }

    #[test]
    fn plus_is_not_a_space() {
        // tokens contain '+'; decoding it to ' ' would corrupt the subscription URL
        let l = parse("clash://install-config?url=https%3A%2F%2Fa.example%2Fapi%3Ft%3Da+b").unwrap();
        assert_eq!(l.url, "https://a.example/api?t=a+b");
        assert_eq!(percent_decode("100%"), "100%", "a lone % is left alone");
        assert_eq!(percent_decode("%E4%B8%AD"), "中");
    }

    #[test]
    fn looks_like_is_cheap_and_case_insensitive() {
        assert!(looks_like("clash://install-config?url=x"));
        assert!(looks_like("  CLASH://x"));
        assert!(looks_like("ofvpn://import"));
        assert!(looks_like("clash-verge://install-config"));
        assert!(!looks_like("--tray"));
        assert!(!looks_like("https://a.example"));
        assert!(!looks_like("clashx://a"), "a lookalike scheme is not ours");
    }

    #[test]
    fn hosts_are_extracted_without_userinfo_or_port() {
        assert_eq!(host_of("https://u:p@Sub.Example.com:8443/api"), "sub.example.com");
        assert_eq!(host_of("https://a.example.com"), "a.example.com");
        assert_eq!(host_of("https://[::1]/"), "[::1]");
        assert_eq!(host_of("https://u:p@[2001:DB8::1]:8443/api?q=1"), "[2001:db8::1]");
        assert_eq!(host_of("https://"), "这个链接");
    }

    #[test]
    fn fragments_are_stripped_and_hostless_or_whitespace_urls_are_rejected() {
        let l = parse("ofvpn://import?url=https%3A%2F%2Fa.example%2Fapi&own=1#section").unwrap();
        assert_eq!(l.url, "https://a.example/api");
        assert!(l.own, "trailing #fragment must not corrupt the last query parameter");

        let l2 = parse("clash://install-config?url=https%3A%2F%2Fa.example%2Fapi#top").unwrap();
        assert_eq!(l2.url, "https://a.example/api");

        assert!(parse("clash://install-config?url=https%3A%2F%2F").is_none(), "empty host must be rejected");
        assert!(parse("clash://install-config?url=http%3A%2F%2F%3A80%2Fapi").is_none(), "missing host must be rejected");
        assert!(parse("clash://install-config?url=https%3A%2F%2Fa.example%2Fbad%20path").is_none(), "whitespace in url must be rejected");
    }
}
