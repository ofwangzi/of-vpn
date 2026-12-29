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

fn link_body(arg: &str) -> Option<&str> {
    let a = arg.trim();
    let a = a.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(a);
    let (scheme, body) = a.split_once("://")?;
    SCHEMES.iter().any(|s| scheme.eq_ignore_ascii_case(s)).then_some(body)
}

/// Does this argument look like one of our links? Cheap check for argv scanning.
pub fn looks_like(arg: &str) -> bool {
    link_body(arg).is_some()
}

/// The URL parser repairs inputs such as "https:host" and "https:///path".
/// Require an explicit authority and reject characters it would silently discard.
pub(crate) fn parse_http_url(s: &str) -> Option<url::Url> {
    let (scheme, rest) = s.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        || authority.is_empty()
        || authority.ends_with(':')
        || s.contains(|c: char| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '"'))
    {
        return None;
    }
    let url = url::Url::parse(s).ok()?;
    (url.has_host() && url.port() != Some(0)).then_some(url)
}

pub fn parse(arg: &str) -> Option<DeepLink> {
    if arg.trim().len() > MAX_LINK {
        return None;
    }
    let rest = link_body(arg)?;
    // A fragment may itself contain '?' or '&'. It is never part of the outer query.
    let (action, query) = rest.split('#').next()?.split_once('?')?;
    if action.contains(|c: char| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let mut url = None;
    let mut name = None;
    let mut own = None;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = decode(k, true)?.to_ascii_lowercase();
        match k.as_str() {
            "url" if url.is_none() => url = Some(decode(v, true)?),
            "name" if name.is_none() => name = Some(decode(v, true)?),
            "own" if own.is_none() => {
                let value = decode(v, true)?.to_ascii_lowercase();
                own = Some(matches!(value.as_str(), "1" | "true" | "yes" | "on"));
            }
            _ => {}
        }
    }
    let url = url?;
    parse_http_url(&url)?;
    let name = name
        .map(|n| n.chars().filter(|c| !c.is_control()).collect::<String>())
        .map(|n| n.trim().chars().take(MAX_NAME).collect::<String>().trim_end().to_string())
        .filter(|n| !n.is_empty());
    Some(DeepLink { url, name, own: own.unwrap_or(false) })
}

/// The host for the dialog ("要添加 sub.example.com 吗？"), retaining IPv6 brackets but no port or userinfo.
pub fn host_of(url: &str) -> String {
    url::Url::parse(url).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_else(|| "这个链接".into())
}

/// `%XX` → byte. Everything else is kept as-is (see the module note about `+`).
pub fn percent_decode(s: &str) -> String {
    decode(s, false).unwrap_or_else(|| s.to_owned())
}

// Keep the standalone decoder tolerant of literal '%' while refusing to repair a
// malformed link into a different subscription URL.
fn decode(s: &str, strict: bool) -> Option<String> {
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
        if strict && b[i] == b'%' {
            return None;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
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
        assert!(
            parse("clash://install-config?url=https%3A%2F%2Fa.example%2Fapi&url=https%3A%2F%2Fb.example%2F").is_some()
        );
        let long = format!("clash://install-config?url=https%3A%2F%2Fa.example%2F{}", "x".repeat(MAX_LINK));
        assert!(parse(&long).is_none(), "oversized links are refused");
    }

    #[test]
    fn the_first_url_wins_and_unknown_parameters_are_ignored() {
        let l =
            parse("clash://install-config?url=https%3A%2F%2Fa.example%2Fone&foo=bar&url=https%3A%2F%2Fb.example%2Ftwo")
                .unwrap();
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
    fn query_stops_at_the_first_fragment_and_decodes_exactly_once() {
        assert!(parse("ofvpn://import#note?url=https://test-host").is_none());
        let link =
            parse(r#""ClAsH-VeRgE://import?&%55rL=HTTPS://test-host/a%2520b%23part&&own=0&OWN=yes#&own=1""#).unwrap();
        assert_eq!(link.url, "HTTPS://test-host/a%20b#part");
        assert!(!link.own, "a duplicate must not silently opt in");
        let padded = format!("{}{}", " ".repeat(MAX_NAME), "字".repeat(MAX_NAME + 1));
        let link = parse(&format!("OFVPN://import?url=http://[::1]:80&name={padded}")).unwrap();
        assert_eq!(link.name, Some("字".repeat(MAX_NAME)));
    }

    #[test]
    fn invalid_escapes_utf8_and_implicit_authorities_are_not_repaired() {
        for suffix in ["%", "%a", "%gg", "%ff", "%c3%28", "%00", "%09", "%E3%80%80"] {
            assert!(parse(&format!("ofvpn://import?url=https://test-host/{suffix}")).is_none(), "{suffix}");
        }
        for url in [
            "https:test-host",
            "https:/test-host",
            "https:///test-host",
            "http://test-host:",
            "https://test-host:0",
            r"https://test-host\path",
        ] {
            assert!(parse(&format!("ofvpn://import?url={url}")).is_none(), "{url}");
        }
        assert!(parse("ofvpn://import?url=https://test-host&name=%ff").is_none());
        assert!(parse("ofvpn://im\nport?url=https://test-host").is_none());
        assert_eq!(percent_decode("%ff"), "%ff");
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
        assert!(
            parse("clash://install-config?url=http%3A%2F%2F%3A80%2Fapi").is_none(),
            "missing host must be rejected"
        );
        assert!(
            parse("clash://install-config?url=https%3A%2F%2Fa.example%2Fbad%20path").is_none(),
            "whitespace in url must be rejected"
        );
    }
}
