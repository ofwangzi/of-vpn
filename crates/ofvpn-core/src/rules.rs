//! User-editable routing rules (P0-1).
//!
//! * Stored in `settings.json` (`routing`: `cnDirect` + ordered `rules`); not secret.
//! * Order = priority: the first enabled rule that matches wins. User rules come after the fixed
//!   system rules (DNS hijack, private/LAN direct, the app's own speed-test bypass) and before
//!   the switchable system rule 国内直连 (geosite-cn / geoip-cn → direct). `route.final` stays
//!   `proxy` / `isp-exit`; switching 国内直连 off = global mode. `direct` never joins a group.
//! * Domain rules are mirrored into DNS rules in the same order, so a name the user sends
//!   direct is resolved by the CN resolver and a name the user sends through the proxy is never
//!   resolved outside the tunnel (even if it is in geosite-cn).
//! * Leak guards ([`check_direct`]) refuse direct rules that would (a) amount to "everything
//!   direct" (very broad CIDRs, 1–2 character keywords, generic TLDs), (b) send fake-IP / TUN
//!   addresses direct, or (c) let apps reach public DNS-over-HTTPS resolvers outside the tunnel.
//!   Rules naming ofVPN's own processes are refused. The same checks run again in
//!   `killswitch::audit` on every generated config (defence in depth in the service).
//! * Node servers and the internal DNS servers are dialed by sing-box itself (outbound / DNS
//!   transport dialers), which never pass through route rules, so a user rule cannot redirect
//!   them; DNS from apps is hijacked before any user rule is evaluated.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_RULES: usize = 2000;
pub const MAX_VALUE: usize = 253;
pub const MAX_GROUPS: usize = 32;
pub const MAX_GROUP_MEMBERS: usize = 100;
pub const MAX_GROUP_NAME: usize = 40;
pub const MAX_MEMBER_TAG: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    ProcessName,
    ProcessPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleAction {
    Direct,
    Proxy,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupKind {
    Auto,
    Fallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyGroup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_id: Option<String>,
    pub id: String,
    /// Subscription that may refresh this group. Absent on user-created groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_subscription: Option<String>,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: GroupKind,
    /// Ordered node tags. Fallback uses this order; auto uses latency.
    pub members: Vec<String>,
    /// User-pinned member: pauses fallback until cleared.
    #[serde(default)]
    pub manual_member: Option<String>,
    /// Reject matching traffic if this group or its pinned member is unavailable.
    #[serde(default)]
    pub fail_closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_id: Option<String>,
    pub id: String,
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleAction,
    /// Named policy group; only valid with `Proxy`. None keeps the built-in proxy selector.
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Routing {
    /// System rule 国内直连 (geosite-cn / geoip-cn → direct). Off = global mode.
    pub cn_direct: bool,
    /// Ordered: first enabled match wins.
    pub rules: Vec<UserRule>,
    #[serde(default)]
    pub groups: Vec<PolicyGroup>,
    /// Curated GEOSITE categories. Stored order is ignored; generation uses catalog order.
    /// Absent on older settings, which keeps every category off.
    #[serde(default)]
    pub rule_sets: Vec<CuratedRuleSet>,
}

/// One bundled category the user can toggle without writing rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CuratedRuleSet {
    pub id: String,
    #[serde(default)]
    pub enabled: bool,
    pub action: RuleAction,
    /// Named policy group; only valid with Proxy.
    #[serde(default)]
    pub group: Option<String>,
}

/// Fixed catalog. files are bundled local .srs names under the rules directory.
pub struct CuratedDef {
    pub id: &'static str,
    pub files: &'static [&'static str],
}

pub const CURATED: &[CuratedDef] = &[
    CuratedDef { id: "ads", files: &["geosite-category-ads-all.srs"] },
    CuratedDef { id: "netflix", files: &["geosite-netflix.srs"] },
    CuratedDef { id: "youtube", files: &["geosite-youtube.srs"] },
    CuratedDef { id: "disney", files: &["geosite-disney.srs"] },
    CuratedDef { id: "ai", files: &["geosite-openai.srs", "geosite-anthropic.srs", "geosite-google-gemini.srs"] },
    CuratedDef { id: "telegram", files: &["geosite-telegram.srs"] },
    CuratedDef { id: "apple", files: &["geosite-apple.srs"] },
    CuratedDef { id: "microsoft", files: &["geosite-microsoft.srs"] },
    CuratedDef { id: "games", files: &["geosite-category-games.srs"] },
];

pub fn curated_def(id: &str) -> Option<&'static CuratedDef> {
    CURATED.iter().find(|d| d.id == id)
}

/// Map a Clash GEOSITE name to a curated category, or cn for the existing 国内直连 switch.
pub fn clash_geosite_category(name: &str) -> Option<&'static str> {
    let n = name.trim().to_ascii_lowercase();
    let n = n.split('@').next().unwrap_or(&n);
    Some(match n {
        "category-ads-all" | "category-ads" => "ads",
        "netflix" => "netflix",
        "youtube" => "youtube",
        "disney" => "disney",
        "openai" | "anthropic" | "google-gemini" | "category-ai-!cn" | "category-ai" => "ai",
        "telegram" => "telegram",
        "apple" => "apple",
        "microsoft" => "microsoft",
        "category-games" | "category-games-!cn" => "games",
        "cn" => "cn",
        _ => return None,
    })
}

impl Default for Routing {
    fn default() -> Self {
        Routing { cn_direct: true, rules: Vec::new(), groups: Vec::new(), rule_sets: Vec::new() }
    }
}

/// Address ranges of public DNS-over-HTTPS / DoT resolvers (foreign and mainland): apps must not
/// reach them outside the tunnel. A direct CIDR rule must not overlap any of them, and the
/// generator routes them (ports 443 / 853) into the tunnel before user rules and the CN split.
pub const PUBLIC_DNS_NETS: &[&str] = &[
    // Cloudflare (1.1.1.1, cloudflare-dns.com, mozilla.cloudflare-dns.com)
    "1.1.1.0/24",
    "1.0.0.0/24",
    "104.16.248.0/23",
    "162.159.36.0/24",
    "162.159.46.0/24",
    "162.159.61.0/24",
    "172.64.41.0/24",
    "2606:4700:4700::/48",
    "2606:4700::6810:f800/120",
    // Google
    "8.8.8.0/24",
    "8.8.4.0/24",
    "2001:4860:4860::/48",
    // Quad9
    "9.9.9.0/24",
    "149.112.112.0/24",
    "2620:fe::/48",
    // OpenDNS / Cisco
    "208.67.216.0/21",
    "146.112.41.0/24",
    "2620:119:35::/48",
    "2620:119:53::/48",
    // AdGuard
    "94.140.14.0/23",
    "2a10:50c0::/32",
    // DNS.SB, NextDNS, CleanBrowsing, Mullvad, Control D
    "185.222.222.0/24",
    "45.11.45.0/24",
    "45.90.28.0/22",
    "185.228.168.0/22",
    "194.242.2.0/24",
    "76.76.2.0/24",
    "76.76.10.0/24",
    // mainland: AliDNS, DNSPod, 114DNS, Baidu
    "223.5.5.0/24",
    "223.6.6.0/24",
    "2400:3200::/32",
    "1.12.12.0/24",
    "120.53.53.0/24",
    "119.29.29.0/24",
    "119.28.28.0/24",
    "114.114.114.0/24",
    "114.114.115.0/24",
    "180.76.76.0/24",
];
/// Processes whose traffic is (other apps') DNS: a direct rule for them would let every app's
/// lookups bypass the tunnel (Windows DNS Client runs in svchost.exe and does DoH itself).
pub const DNS_PROCESSES: &[&str] = &[
    "svchost.exe",
    "system",
    "dns.exe",
    "dnscrypt-proxy.exe",
    "cloudflared.exe",
    "adguardhome.exe",
    "stubby.exe",
    "unbound.exe",
    "coredns.exe",
    "acrylicservice.exe",
    "simplednscrypt.exe",
];
pub const PUBLIC_DOH_HOSTS: &[&str] = &[
    "dns.alidns.com",
    "doh.pub",
    "dns.pub",
    "dns.sb",
    "doh.sb",
    "dns.mullvad.net",
    "freedns.controld.com",
    "dns.adguard.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "dns.google",
    "dns.google.com",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard-dns.com",
    "doh.cleanbrowsing.org",
    "dns.nextdns.io",
];
/// Fake-IP and TUN ranges of the generated config.
pub const TUNNEL_INTERNAL_NETS: &[&str] = &["198.18.0.0/15", "fc00::/18", "172.19.0.0/30", "fdfe:dcba:9876::/126"];
/// One-label suffixes too broad for a direct rule ("cn" stays allowed: that is the CN split).
const GENERIC_TLDS: &[&str] = &[
    "com", "net", "org", "info", "io", "co", "me", "app", "dev", "xyz", "top", "biz", "tv", "cc", "us", "uk", "jp",
    "hk", "tw", "sg", "de", "arpa",
];
/// ofVPN's own executables (lower case): never subject to user rules.
pub const RESERVED_PROCESSES: &[&str] = &["sing-box.exe", "ofvpn.exe", "ofvpn-app.exe", "ofvpn-service.exe"];

/// An address prefix, normalized to its network address. Prefixes within the
/// IPv4-mapped IPv6 block use the equivalent IPv4 address and prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Cidr> {
        let (a, p) = match s.trim().split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s.trim(), None),
        };
        let addr: IpAddr = a.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = match p {
            Some(p) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => p.parse().ok()?,
            Some(_) => return None,
            None => max,
        };
        Cidr { addr, prefix }.normalized()
    }

    // The fields are public, so callers can also supply an unmasked or invalid prefix.
    fn normalized(self) -> Option<Self> {
        let prefix = self.prefix;
        let addr = match self.addr {
            IpAddr::V4(a) if prefix <= 32 => {
                let m = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
            }
            IpAddr::V6(a) if prefix <= 128 => {
                // Only prefixes wholly inside ::ffff:0:0/96 are aliases of IPv4 networks.
                if let (Some(v4), Some(prefix)) = (a.to_ipv4_mapped(), prefix.checked_sub(96)) {
                    return Cidr { addr: v4.into(), prefix }.normalized();
                }
                let m = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
            }
            _ => return None,
        };
        Some(Cidr { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.normalized().is_some_and(|net| net.covers(ip))
    }

    // Compare against an already normalized network.
    fn covers(self, ip: IpAddr) -> bool {
        let addr = if self.addr.is_ipv4() { ip.to_canonical() } else { ip };
        (Cidr { addr, ..self }).normalized() == Some(self)
    }

    pub fn overlaps(&self, o: &Cidr) -> bool {
        let (Some(a), Some(b)) = (self.normalized(), o.normalized()) else { return false };
        if a.prefix <= b.prefix {
            a.covers(b.addr)
        } else {
            b.covers(a.addr)
        }
    }
}

impl Cidr {
    fn halves(&self) -> Option<(Cidr, Cidr)> {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix >= max {
            return None;
        }
        let p = self.prefix + 1;
        let hi = match self.addr {
            IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) | (1u32 << (32 - p)))),
            IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) | (1u128 << (128 - p)))),
        };
        Some((Cidr { addr: self.addr, prefix: p }, Cidr { addr: hi, prefix: p }))
    }
}

/// `nets` minus `minus`, as a list of CIDRs (splitting where needed). Used to keep the app's own
/// speed-test bypass off public DNS ranges.
pub fn subtract(nets: &[Cidr], minus: &[Cidr]) -> Vec<Cidr> {
    fn go(n: Cidr, minus: &[Cidr], out: &mut Vec<Cidr>) {
        let Some(norm) = n.normalized() else { return };
        // Splitting an IPv6 prefix down to ::ffff:0:0/96 crosses into the IPv4-mapped block,
        // which normalizes to IPv4 0.0.0.0/0; never leak an IPv4 CIDR out of an IPv6 subtraction.
        if norm.addr.is_ipv4() != n.addr.is_ipv4() {
            return;
        }
        let hits: Vec<Cidr> = minus.iter().copied().filter(|m| m.overlaps(&norm)).collect();
        if hits.is_empty() {
            out.push(norm);
        } else if hits.iter().any(|m| m.prefix <= norm.prefix) {
            // fully covered: drop
        } else if let Some((a, b)) = norm.halves() {
            go(a, &hits, out);
            go(b, &hits, out);
        }
    }
    let mut out = Vec::new();
    let minus: Vec<_> = minus.iter().copied().filter_map(Cidr::normalized).collect();
    for n in nets.iter().copied().filter_map(Cidr::normalized) {
        go(n, &minus, &mut out);
    }
    out
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// `matches(host)` for a domain-type matcher.
fn domain_matches(kind: RuleKind, v: &str, host: &str) -> bool {
    match kind {
        RuleKind::Domain => host == v,
        RuleKind::DomainSuffix => host == v || host.ends_with(&format!(".{v}")),
        RuleKind::DomainKeyword => host.contains(v),
        _ => false,
    }
}

fn normalize_domain(kind: RuleKind, raw: &str) -> Result<String, String> {
    let mut v = raw.trim();
    if kind != RuleKind::DomainKeyword {
        v = v.strip_suffix('.').unwrap_or(v);
    }
    if kind == RuleKind::DomainSuffix {
        v = v.strip_prefix("*.").or_else(|| v.strip_prefix('.')).unwrap_or(v);
    }
    check_domain(v, kind == RuleKind::DomainKeyword)?;
    Ok(v.to_ascii_lowercase())
}

/// Leak guard for anything routed `direct`. `None` = fine. Used for user rules and, through
/// [`check_direct_matcher`], by `killswitch::audit` on generated configs.
pub fn check_direct(kind: RuleKind, v: &str) -> Option<String> {
    match kind {
        RuleKind::IpCidr => {
            let Some(c) = Cidr::parse(v) else { return Some("IP/CIDR 格式不对".into()) };
            let min = if c.addr.is_ipv4() { 8 } else { 16 };
            if c.prefix < min {
                return Some(format!("{v} 范围太大（短于 /{min}），相当于全部直连"));
            }
            // A broader IPv6 network can cover the entire mapped block even after masking.
            if c.addr.is_ipv6() && c.contains(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().into()) {
                return Some(format!("{v} 范围太大，包含全部 IPv4 映射地址"));
            }
            if TUNNEL_INTERNAL_NETS.iter().filter_map(|n| Cidr::parse(n)).any(|n| n.overlaps(&c)) {
                return Some(format!("{v} 与隧道内部地址（虚拟 IP / TUN）重叠"));
            }
            if let Some(n) = PUBLIC_DNS_NETS.iter().filter_map(|n| Cidr::parse(n)).find(|n| n.overlaps(&c)) {
                return Some(format!("{v} 和公共 DNS 的地址段 {n} 重叠，直连会让应用的加密 DNS 绕过隧道"));
            }
            None
        }
        RuleKind::Domain | RuleKind::DomainSuffix | RuleKind::DomainKeyword => {
            let value = match normalize_domain(kind, v) {
                Ok(value) => value,
                Err(e) => return Some(e),
            };
            let v = value.as_str();
            if kind == RuleKind::DomainKeyword && v.chars().count() < 3 {
                return Some("直连的关键词至少 3 个字符，太短会匹配几乎所有网站".into());
            }
            if kind == RuleKind::DomainSuffix && !v.contains('.') && GENERIC_TLDS.contains(&v) {
                return Some(format!("后缀 {v} 太宽，相当于大部分网站直连"));
            }
            if let Some(h) = PUBLIC_DOH_HOSTS.iter().find(|h| domain_matches(kind, v, h)) {
                return Some(format!("会匹配公共加密 DNS（{h}），直连会让应用的 DNS 绕过隧道"));
            }
            None
        }
        RuleKind::ProcessName | RuleKind::ProcessPath => {
            let file = file_name_of(v.trim());
            let name = file.to_ascii_lowercase();
            DNS_PROCESSES
                .contains(&name.as_str())
                .then(|| format!("{file} 负责系统或其他程序的 DNS，直连会让所有应用的 DNS 绕过隧道"))
        }
    }
}

/// [`check_direct`] for one key/value of a sing-box route rule (`ip_cidr`, `domain`, ...).
pub fn check_direct_matcher(key: &str, v: &str) -> Option<String> {
    let kind = match key {
        "ip_cidr" => RuleKind::IpCidr,
        "domain" => RuleKind::Domain,
        "domain_suffix" => RuleKind::DomainSuffix,
        "domain_keyword" => RuleKind::DomainKeyword,
        "process_name" => RuleKind::ProcessName,
        "process_path" => RuleKind::ProcessPath,
        _ => return None,
    };
    check_direct(kind, v)
}

pub(crate) fn check_domain(v: &str, allow_partial: bool) -> Result<(), String> {
    if v.is_empty() {
        return Err("请填写域名".into());
    }
    if !v.is_ascii() {
        return Err("域名只能用英文字母、数字和 -（中文域名请写成 xn-- 形式）".into());
    }
    if !v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
        return Err("域名里有不支持的字符（不要带 http://、路径、端口或 *）".into());
    }
    if v.len() > MAX_VALUE
        || v.contains("..")
        || v.split('.')
            .any(|l| l.len() > 63 || (!allow_partial && (l.is_empty() || l.starts_with('-') || l.ends_with('-'))))
    {
        return Err("域名格式不对".into());
    }
    Ok(())
}

fn file_name_of(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Validates and normalizes one rule (Chinese error messages, shown in the UI).
pub fn normalize(r: &UserRule) -> Result<UserRule, String> {
    let mut r = r.clone();
    if r.id.is_empty() || r.id.len() > 64 || !r.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("规则 id 无效".into());
    }
    r.note = r.note.trim_start().chars().take(100).collect();
    r.note.truncate(r.note.trim_end().len());
    let raw = r.value.trim();
    if raw.chars().count() > MAX_VALUE + 7 {
        return Err("内容太长".into());
    }
    r.value = match r.kind {
        RuleKind::Domain | RuleKind::DomainSuffix | RuleKind::DomainKeyword => normalize_domain(r.kind, raw)?,
        RuleKind::IpCidr => Cidr::parse(raw).ok_or("IP/CIDR 格式不对（例如 10.0.0.0/8 或 192.168.1.20）")?.to_string(),
        RuleKind::ProcessName => {
            if raw.is_empty() || raw.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
                return Err("进程名只写文件名，例如 WeChat.exe（要按完整路径请选「进程路径」）".into());
            }
            raw.to_string()
        }
        RuleKind::ProcessPath => {
            let b = raw.as_bytes();
            let drive = b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
            if !drive || raw.contains(['/', '*', '?', '"', '<', '>', '|']) || raw.split('\\').any(|p| p == "..") {
                return Err("进程路径要写完整路径，例如 C:\\Program Files\\App\\app.exe".into());
            }
            raw.to_string()
        }
    };
    // An explicit reject may narrow a corporate DNS suffix delegated to the private resolver.
    if r.action != RuleAction::Reject && matches!(r.kind, RuleKind::Domain | RuleKind::DomainSuffix) {
        if let Some(sfx) =
            crate::singbox::PRIVATE_DNS_SUFFIXES.iter().find(|p| r.value == **p || r.value.ends_with(&format!(".{p}")))
        {
            return Err(format!(
                "以 .{sfx} 结尾的局域网名字由 ofVPN 在本机直接答复「不存在」（防止发到公网 DNS），这条规则不会生效。局域网设备请用 IP 访问，局域网地址本来就直连"
            ));
        }
    }
    if matches!(r.kind, RuleKind::ProcessName | RuleKind::ProcessPath) {
        let name = file_name_of(&r.value).to_ascii_lowercase();
        if name.is_empty() {
            return Err("进程名不能为空".into());
        }
        if RESERVED_PROCESSES.contains(&name.as_str()) {
            return Err("这是 ofVPN 自己的进程，不能加规则".into());
        }
    }
    if r.action == RuleAction::Direct {
        if let Some(e) = check_direct(r.kind, &r.value) {
            return Err(e);
        }
    }
    Ok(r)
}

/// Validates the whole table (ids unique, no exact duplicates, size limit) and returns it
/// normalized. Errors name the rule's position (1-based).
pub fn validate(routing: &Routing) -> Result<Routing, String> {
    if routing.rules.len() > MAX_RULES {
        return Err(format!("规则最多 {MAX_RULES} 条"));
    }
    if routing.groups.len() > MAX_GROUPS {
        return Err("策略组最多 32 个".into());
    }
    let mut out = Vec::with_capacity(routing.rules.len());
    let mut groups = Vec::with_capacity(routing.groups.len());
    for (i, g) in routing.groups.iter().enumerate() {
        if g.id.is_empty()
            || g.id.len() > 48
            || !g.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!("第 {} 个策略组：id 无效", i + 1));
        }
        if groups.iter().any(|x: &PolicyGroup| x.id == g.id) {
            return Err(format!("第 {} 个策略组：id 重复", i + 1));
        }
        let name = g.name.trim();
        if name.is_empty() || name.chars().count() > MAX_GROUP_NAME {
            return Err(format!("第 {} 个策略组：名称需为 1–40 个字", i + 1));
        }
        if g.members.is_empty() || g.members.len() > MAX_GROUP_MEMBERS {
            return Err(format!("策略组 {}：需选择 1–100 条线路", name));
        }
        let mut seen = std::collections::HashSet::new();
        for m in &g.members {
            let m = m.trim();
            if m.is_empty() || m.chars().count() > MAX_MEMBER_TAG || !seen.insert(m) {
                return Err(format!("策略组 {}：成员为空或重复", name));
            }
        }
        let manual_member = g.manual_member.as_ref().map(|m| m.trim().to_string()).filter(|m| !m.is_empty());
        if let Some(pin) = manual_member.as_deref() {
            if g.kind == GroupKind::Auto {
                return Err(format!("策略组 {}：自动组不能固定成员", name));
            }
            // A removed strict pin must remain unavailable until the user explicitly changes it.
            if pin.chars().count() > MAX_MEMBER_TAG || (!g.fail_closed && !seen.contains(pin)) {
                return Err(format!("策略组 {}：固定成员不在组内", name));
            }
        }
        groups.push(PolicyGroup {
            sync_id: g.sync_id.clone(),
            id: g.id.clone(),
            source_subscription: g.source_subscription.clone(),
            name: name.to_string(),
            kind: g.kind,
            members: g.members.iter().map(|m| m.trim().to_string()).collect(),
            manual_member,
            fail_closed: g.fail_closed,
        });
    }
    for (i, r) in routing.rules.iter().enumerate() {
        let n = normalize(r).map_err(|e| format!("第 {} 条规则：{e}", i + 1))?;
        if let Some(gid) = &n.group {
            if n.action != RuleAction::Proxy {
                return Err(format!("第 {} 条规则：只有「走代理」规则可以选择策略组", i + 1));
            }
            if !groups.iter().any(|g| &g.id == gid) {
                return Err(format!("第 {} 条规则：策略组不存在", i + 1));
            }
        }
        if out.iter().any(|x: &UserRule| x.id == n.id) {
            return Err(format!("第 {} 条规则：id 重复", i + 1));
        }
        if out.iter().any(|x: &UserRule| x.kind == n.kind && x.value.eq_ignore_ascii_case(&n.value)) {
            return Err(format!("第 {} 条规则：和前面的规则重复", i + 1));
        }
        out.push(n);
    }
    let mut rule_sets = Vec::with_capacity(routing.rule_sets.len());
    for (i, c) in routing.rule_sets.iter().enumerate() {
        let id = c.id.trim().to_ascii_lowercase();
        if curated_def(&id).is_none() {
            return Err(format!("第 {} 个分类规则集：未知分类", i + 1));
        }
        if rule_sets.iter().any(|x: &CuratedRuleSet| x.id == id) {
            return Err(format!("第 {} 个分类规则集：分类重复", i + 1));
        }
        let group = c.group.as_ref().map(|g| g.trim().to_string()).filter(|g| !g.is_empty());
        if let Some(gid) = &group {
            if c.action != RuleAction::Proxy {
                return Err(format!("分类规则集 {id}：只有「走代理」可以选择策略组"));
            }
            if !groups.iter().any(|g| &g.id == gid) {
                return Err(format!("分类规则集 {id}：策略组不存在"));
            }
        }
        rule_sets.push(CuratedRuleSet { id, enabled: c.enabled, action: c.action, group });
    }
    Ok(Routing { cn_direct: routing.cn_direct, rules: out, groups, rule_sets })
}

pub(crate) fn enabled_curated(sets: &[CuratedRuleSet]) -> impl Iterator<Item = (&'static CuratedDef, &CuratedRuleSet)> {
    CURATED.iter().filter_map(|def| sets.iter().find(|c| c.enabled && c.id == def.id).map(|c| (def, c)))
}

pub(crate) fn curated_tags(def: &CuratedDef) -> Vec<&'static str> {
    def.files.iter().map(|f| f.trim_end_matches(".srs")).collect()
}

/// Logical DNS matchers can contain exactly one complete category, including all three AI files.
pub fn is_curated_matcher(tags: &Value) -> bool {
    tags.as_array().is_some_and(|tags| {
        CURATED.iter().any(|def| {
            tags.len() == def.files.len()
                && tags.iter().zip(def.files).all(|(tag, file)| tag.as_str() == file.strip_suffix(".srs"))
        })
    })
}

/// Enabled curated categories in catalog order, placed after user rules and before 国内直连.
pub fn curated_route_rules(sets: &[CuratedRuleSet], proxy_out: &str, direct_out: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for (def, c) in enabled_curated(sets) {
        let tags = curated_tags(def);
        let mut o = serde_json::Map::new();
        o.insert("rule_set".into(), json!(tags));
        match c.action {
            RuleAction::Direct => {
                o.insert("outbound".into(), json!(direct_out));
            }
            RuleAction::Proxy => {
                let target = c.group.as_ref().map(|g| format!("group-{g}")).unwrap_or_else(|| proxy_out.to_string());
                o.insert("outbound".into(), json!(target));
            }
            RuleAction::Reject => {
                o.insert("action".into(), json!("reject"));
            }
        }
        out.push(Value::Object(o));
    }
    out
}

/// DNS mirror for curated categories. Direct categories are intentionally not sent to the CN
/// resolver: the connection still goes direct, while the name is resolved through the tunnel.
pub fn curated_dns_rules(
    sets: &[CuratedRuleSet],
    fakeip: &str,
    remote_dns: &str,
    real_ip: Option<&Value>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for (def, c) in enabled_curated(sets) {
        let tags = curated_tags(def);
        match c.action {
            RuleAction::Reject => out.push(json!({ "rule_set": tags, "action": "predefined", "rcode": "NXDOMAIN" })),
            // Claim the name even for direct traffic. Falling through could select a later
            // category's NXDOMAIN or the CN resolver. FakeIP preserves the name for routing.
            RuleAction::Direct | RuleAction::Proxy => {
                if let Some(real_ip) = real_ip {
                    out.push(json!({
                        "type": "logical",
                        "mode": "and",
                        "rules": [{ "rule_set": tags }, real_ip],
                        "action": "route",
                        "server": remote_dns,
                    }));
                }
                out.push(json!({ "rule_set": tags, "query_type": ["A", "AAAA"], "server": fakeip }));
                out.push(json!({ "rule_set": tags, "server": remote_dns }));
            }
        }
    }
    out
}

/// Local rule-set files referenced by enabled curated categories.
pub fn curated_rule_files(sets: &[CuratedRuleSet]) -> Vec<&'static str> {
    enabled_curated(sets).flat_map(|(def, _)| def.files.iter().copied()).collect()
}

fn matcher(r: &UserRule) -> (&'static str, Value) {
    let key = match r.kind {
        RuleKind::Domain => "domain",
        RuleKind::DomainSuffix => "domain_suffix",
        RuleKind::DomainKeyword => "domain_keyword",
        RuleKind::IpCidr => "ip_cidr",
        RuleKind::ProcessName => "process_name",
        RuleKind::ProcessPath => "process_path",
    };
    (key, json!([r.value]))
}

/// sing-box route rules for the enabled user rules, in order (first pass, placed BEFORE the CN
/// split). `proxy_out` is `proxy` or `isp-exit` (a 代理 rule follows the same exit as `final`).
///
/// * A direct *domain* rule resolves its own names through `cn_dns` (`resolve`, same matcher —
///   exactly the names its DNS mirror sends there). Everything else that ends up `direct`
///   (process rules, IP rules) is resolved by the `direct` outbound's resolver, which is the
///   tunnel's (`dns-remote`), so a process rule never sends other names to the CN resolver.
/// * Nothing is resolved here: IP/CIDR rules in this pass only match connections to a literal
///   IP. Connections made by name get a second chance in [`ip_rules_by_name`], AFTER the CN
///   split — resolving every connection through the tunnel first would make mainland sites
///   unreachable whenever the tunnel is down (security review round 3, item 3).
pub fn route_rules(rules: &[UserRule], proxy_out: &str, direct_out: &str, cn_dns: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for r in rules.iter().filter(|r| r.enabled) {
        let domain = matches!(r.kind, RuleKind::Domain | RuleKind::DomainSuffix | RuleKind::DomainKeyword);
        if domain && r.action == RuleAction::Direct {
            let (k, v) = matcher(r);
            out.push(json!({ k: v, "action": "resolve", "server": cn_dns }));
        }
        out.push(route_rule(r, proxy_out, direct_out));
    }
    out
}

/// Second pass for IP/CIDR rules, placed AFTER the CN split and before `final`: connections made
/// by name that matched no domain rule and no 国内直连 rule are resolved through `remote_dns`
/// (the tunnel's resolver — never the CN one, never 223.5.5.5) and the enabled IP rules are
/// checked again, in order, against the real addresses. Empty when there is no enabled IP rule.
///
/// Resulting behaviour (shown in the UI hint): an IP rule cannot take a name away from a domain
/// rule or from 国内直连 — to send a mainland site through the proxy, add a domain rule.
pub fn ip_rules_by_name(rules: &[UserRule], proxy_out: &str, direct_out: &str, remote_dns: &str) -> Vec<Value> {
    let ip: Vec<&UserRule> = rules.iter().filter(|r| r.enabled && r.kind == RuleKind::IpCidr).collect();
    if ip.is_empty() {
        return Vec::new();
    }
    let mut out = vec![json!({ "action": "resolve", "server": remote_dns })];
    out.extend(ip.into_iter().map(|r| route_rule(r, proxy_out, direct_out)));
    out
}

fn route_rule(r: &UserRule, proxy_out: &str, direct_out: &str) -> Value {
    let (k, v) = matcher(r);
    let mut o = serde_json::Map::new();
    o.insert(k.into(), v);
    match r.action {
        RuleAction::Direct => o.insert("outbound".into(), json!(direct_out)),
        RuleAction::Proxy => {
            let target = r.group.as_ref().map(|g| format!("group-{g}")).unwrap_or_else(|| proxy_out.to_string());
            o.insert("outbound".into(), json!(target))
        }
        RuleAction::Reject => o.insert("action".into(), json!("reject")),
    };
    Value::Object(o)
}

/// DNS rules mirroring the enabled *domain* user rules, in order: direct → `cn_dns`, proxy →
/// fake-IP for A/AAAA and `remote_dns` (through the tunnel) for the rest, reject → NXDOMAIN.
pub fn dns_rules(rules: &[UserRule], cn_dns: &str, fakeip: &str, remote_dns: &str) -> Vec<Value> {
    dns_rules_with_real_ip(rules, cn_dns, fakeip, remote_dns, None)
}

pub(crate) fn dns_rules_with_real_ip(
    rules: &[UserRule],
    cn_dns: &str,
    fakeip: &str,
    remote_dns: &str,
    real_ip: Option<&Value>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for r in rules.iter().filter(|r| r.enabled) {
        if !matches!(r.kind, RuleKind::Domain | RuleKind::DomainSuffix | RuleKind::DomainKeyword) {
            continue;
        }
        let (k, v) = matcher(r);
        match r.action {
            RuleAction::Direct => out.push(json!({ k: v, "server": cn_dns })),
            RuleAction::Proxy => {
                if let Some(real_ip) = real_ip {
                    // Intersect with this particular rule before taking its FakeIP branch.
                    // The surrounding rule order still decides which user action wins.
                    out.push(json!({
                        "type": "logical",
                        "mode": "and",
                        "rules": [{ k: v.clone() }, real_ip],
                        "action": "route",
                        "server": remote_dns,
                    }));
                }
                out.push(json!({ k: v.clone(), "query_type": ["A", "AAAA"], "server": fakeip }));
                out.push(json!({ k: v, "server": remote_dns }));
            }
            RuleAction::Reject => out.push(json!({ k: v, "action": "predefined", "rcode": "NXDOMAIN" })),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(kind: RuleKind, value: &str, action: RuleAction) -> UserRule {
        UserRule {
            sync_id: None,
            id: "r1".into(),
            kind,
            value: value.into(),
            action,
            group: None,
            enabled: true,
            note: String::new(),
        }
    }
    fn ok(kind: RuleKind, value: &str, action: RuleAction) -> String {
        normalize(&rule(kind, value, action)).unwrap().value
    }
    fn err(kind: RuleKind, value: &str, action: RuleAction) -> String {
        normalize(&rule(kind, value, action)).unwrap_err()
    }
    use RuleAction::*;
    use RuleKind::*;

    #[test]
    fn cidr_family_and_prefix_boundaries() {
        let net = |s| Cidr::parse(s).unwrap();
        let v4 = net(" 192.0.2.7/0 ");
        let v6 = net("2001:db8::7/0");
        assert_eq!(v4.to_string(), "0.0.0.0/0");
        assert_eq!(v6.to_string(), "::/0");
        assert!(!v4.overlaps(&v6));
        for (all, pair, host, other) in [
            (v4, "192.0.2.7/31", "192.0.2.7/32", "192.0.2.6"),
            (v6, "2001:db8::7/127", "2001:db8::7/128", "2001:db8::6"),
        ] {
            let (pair, host, other) = (net(pair), net(host), net(other));
            assert!(all.contains(host.addr) && pair.contains(other.addr));
            assert!(pair.overlaps(&host) && host.overlaps(&pair));
            assert!(!host.overlaps(&other));
            assert_eq!(subtract(&[pair], &[host]), [other]);
            assert!(subtract(&[host], &[all]).is_empty());
            assert_eq!(Cidr::parse(&host.addr.to_string()), Some(host));
            let invalid = Cidr { prefix: host.prefix + 1, ..host };
            assert!(!invalid.contains(host.addr));
            assert!(!all.overlaps(&invalid));
        }
        for s in ["::/129", "::/-1", "::/+1", "::/256", "::/1/2", "192.0.2.1/", "192.0.2.1/ 8"] {
            assert!(Cidr::parse(s).is_none(), "{s}");
            assert!(check_direct_matcher("ip_cidr", s).is_some(), "{s}");
        }
    }

    #[test]
    fn every_prefix_splits_into_disjoint_halves_and_subtracts_exactly() {
        for literal in ["192.0.2.7", "2001:db8::7"] {
            let host = Cidr::parse(literal).unwrap();
            assert_eq!(host.halves(), None);
            let all = Cidr::parse(&format!("{literal}/0")).unwrap();
            let remainder = subtract(&[all], &[host]);
            assert_eq!(remainder.len(), host.prefix as usize);
            for prefix in 0..host.prefix {
                let net = Cidr::parse(&format!("{literal}/{prefix}")).unwrap();
                let (a, b) = net.halves().unwrap();
                assert!(net.contains(a.addr) && net.contains(b.addr));
                assert!(!a.overlaps(&b));
                assert_ne!(a.contains(host.addr), b.contains(host.addr));
                let sibling = if a.contains(host.addr) { b } else { a };
                assert!(remainder.contains(&sibling));
            }
        }
    }

    #[test]
    fn mapped_ipv4_uses_the_same_network_and_direct_checks() {
        let net = |s| Cidr::parse(s).unwrap();
        for (mapped, plain) in [
            ("::ffff:127.0.0.1", "127.0.0.1/32"),
            ("::ffff:10.1.2.3/104", "10.0.0.0/8"),
            ("::ffff:192.0.2.7/120", "192.0.2.0/24"),
        ] {
            assert_eq!(ok(IpCidr, mapped, Direct), plain);
            assert!(net(plain).contains(mapped.split('/').next().unwrap().parse().unwrap()));
            assert!(net(mapped).overlaps(&net(plain)));
        }
        assert_eq!(net("::ffff:0:0/96"), net("0.0.0.0/0"));
        assert_ne!(net("::1"), net("0.0.0.1"));
        assert_eq!(subtract(&[net("192.0.2.0/31")], &[net("::ffff:192.0.2.1/128")]), [net("192.0.2.0/32")]);
        // Splitting ::fffe:0:0/95 around ::fffe:0:0/96 must never leak an IPv4 0.0.0.0/0 remainder.
        let v6_split = subtract(&[net("::fffe:0:0/95")], &[net("::fffe:0:0/96")]);
        assert!(v6_split.iter().all(|c| c.normalized() == Some(*c) && c.addr.is_ipv6()));
        assert!(v6_split.iter().all(|c| !c.contains(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))));
        for s in [
            "::ffff:8.8.8.8",
            "::ffff:101:101/128",
            "::ffff:198.18.0.1/120",
            "::ffff:172.19.0.2",
            "::ffff:0:0/96",
            "::fffe:0:0/95",
        ] {
            assert!(check_direct_matcher("ip_cidr", s).is_some(), "{s}");
            assert!(normalize(&rule(IpCidr, s, Direct)).is_err(), "{s}");
        }
        let mut second = rule(IpCidr, "::ffff:192.0.2.8/120", Proxy);
        second.id = "second".into();
        let rules = vec![rule(IpCidr, "192.0.2.1/24", Proxy), second];
        assert!(validate(&Routing { rules, ..Routing::default() }).unwrap_err().contains("重复"));
    }

    #[test]
    fn domain_markers_and_direct_matchers_preserve_label_boundaries() {
        for (kind, value) in [
            (Domain, "demo.test.."),
            (DomainSuffix, "..demo.test"),
            (DomainSuffix, "*.*.demo.test"),
            (DomainSuffix, "*..demo.test"),
            (DomainKeyword, "demo..test"),
        ] {
            assert!(normalize(&rule(kind, value, Proxy)).is_err(), "{value}");
        }
        assert_eq!(ok(DomainKeyword, " .DeMo- ", Proxy), ".demo-");
        assert!(normalize(&rule(DomainKeyword, &"x".repeat(MAX_VALUE + 1), Proxy)).is_err());
        assert_eq!(ok(DomainSuffix, "NotDns.Google.", Direct), "notdns.google");
        assert_eq!(ok(Domain, "Google.", Direct), "google");
        for (key, value) in [
            ("domain", " DNS.Google. "),
            ("domain_suffix", "*.GOOGLE."),
            ("domain_suffix", ".CoM"),
            ("domain_keyword", "DNS.Goo"),
        ] {
            assert!(check_direct_matcher(key, value).is_some(), "{value}");
        }
    }

    #[test]
    fn normalization_is_stable_at_note_and_domain_length_limits() {
        let label = "a".repeat(63);
        let domain = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(domain.len(), MAX_VALUE);
        let mut user = rule(DomainSuffix, &format!(" *.{domain}. "), Proxy);
        user.note = format!("  {} tail ", "字".repeat(99));
        let normalized = normalize(&user).unwrap();
        assert_eq!(normalized.note, "字".repeat(99));
        assert_eq!(normalized.value, domain);
        assert_eq!(normalize(&normalized).unwrap(), normalized);
        for kind in [Domain, DomainSuffix, DomainKeyword] {
            assert!(normalize(&rule(kind, &format!("{domain}a"), Proxy)).is_err());
            assert!(normalize(&rule(kind, &format!("{label}a.test"), Proxy)).is_err());
        }
        assert!(check_direct_matcher("process_name", "  SvcHost.Exe ").is_some());
    }

    #[test]
    fn normalizes_values() {
        assert_eq!(ok(DomainSuffix, " *.Corp.Example.COM. ", Direct), "corp.example.com");
        assert_eq!(ok(DomainSuffix, ".lan.example", Direct), "lan.example");
        assert_eq!(ok(Domain, "WWW.example.com", Proxy), "www.example.com");
        assert_eq!(ok(DomainKeyword, "Intranet", Direct), "intranet");
        assert_eq!(ok(IpCidr, "10.1.2.3/8", Direct), "10.0.0.0/8");
        assert_eq!(ok(IpCidr, "192.168.1.20", Direct), "192.168.1.20/32");
        assert_eq!(ok(IpCidr, "2001:db8::1/32", Proxy), "2001:db8::/32");
        assert_eq!(ok(ProcessName, " WeChat.exe ", Direct), "WeChat.exe");
        assert_eq!(ok(ProcessPath, r"C:\Program Files\Game\game.exe", Direct), r"C:\Program Files\Game\game.exe");
    }

    #[test]
    fn rejects_malformed() {
        for (k, v) in [
            (Domain, ""),
            (Domain, "https://example.com/x"),
            (Domain, "exa mple.com"),
            (Domain, "例子.com"),
            (Domain, "a..b"),
            (DomainSuffix, "*"),
            (IpCidr, "10.0.0.0/33"),
            (IpCidr, "10.0.0"),
            (IpCidr, "10.0.0.0/abc"),
            (ProcessName, r"C:\x\app.exe"),
            (ProcessName, ""),
            (ProcessPath, "app.exe"),
            (ProcessPath, r"C:\x\..\app.exe"),
        ] {
            assert!(normalize(&rule(k, v, Proxy)).is_err(), "{k:?} {v}");
        }
    }

    #[test]
    fn leak_guards_for_direct() {
        // effectively "everything direct"
        assert!(err(IpCidr, "0.0.0.0/0", Direct).contains("范围太大"));
        assert!(err(IpCidr, "64.0.0.0/2", Direct).contains("范围太大"));
        assert!(err(IpCidr, "::/0", Direct).contains("范围太大"));
        assert!(err(DomainKeyword, "co", Direct).contains("至少 3"));
        assert!(err(DomainSuffix, "com", Direct).contains("太宽"));
        // tunnel internals
        assert!(err(IpCidr, "198.18.0.0/16", Direct).contains("隧道内部"));
        assert!(err(IpCidr, "172.19.0.2", Direct).contains("隧道内部"));
        // public DoH resolvers (apps' encrypted DNS would bypass the tunnel)
        assert!(err(IpCidr, "1.1.1.1", Direct).contains("公共 DNS"));
        assert!(err(IpCidr, "8.0.0.0/8", Direct).contains("公共 DNS"));
        // whole provider ranges, not just the well-known addresses (review round 2 item 5)
        for v in [
            "104.16.0.0/12",
            "104.16.249.249",
            "162.159.0.0/16",
            "9.9.9.10",
            "223.5.5.5",
            "1.12.12.12",
            "2606:4700::/32",
            "94.140.14.140",
        ] {
            assert!(err(IpCidr, v, Direct).contains("公共 DNS"), "{v}");
        }
        assert!(err(DomainSuffix, "alidns.com", Direct).contains("加密 DNS"));
        assert!(err(Domain, "doh.pub", Direct).contains("加密 DNS"));
        // processes doing DNS for everyone (review round 2 item 1)
        assert!(err(ProcessName, "svchost.exe", Direct).contains("DNS"));
        assert!(err(ProcessPath, r"C:\Windows\System32\svchost.exe", Direct).contains("DNS"));
        assert!(err(ProcessName, "cloudflared.exe", Direct).contains("DNS"));
        assert!(normalize(&rule(ProcessName, "svchost.exe", Proxy)).is_ok());
        // Unassigned LAN names remain local. Reject also applies inside assigned private DNS suffixes.
        for v in ["nas.lan", "printer.local", "home.arpa", "x.home.arpa", "lan"] {
            for a in [Direct, Proxy] {
                assert!(err(DomainSuffix, v, a).contains("局域网"), "{v}");
            }
            assert!(normalize(&rule(DomainSuffix, v, Reject)).is_ok());
        }
        assert!(normalize(&rule(DomainSuffix, "lan.example", Direct)).is_ok());
        assert!(err(DomainSuffix, "dns.google", Direct).contains("加密 DNS"));
        assert!(err(DomainSuffix, "google", Direct).contains("加密 DNS"));
        assert!(err(DomainKeyword, "cloudflare-dns", Direct).contains("加密 DNS"));
        // the same targets are fine through the proxy or blocked
        for a in [Proxy, Reject] {
            assert!(normalize(&rule(IpCidr, "0.0.0.0/0", a)).is_ok());
            assert!(normalize(&rule(DomainSuffix, "dns.google", a)).is_ok());
        }
        // normal direct rules stay allowed (CN suffix included)
        for (k, v) in
            [(DomainSuffix, "cn"), (DomainSuffix, "corp.example"), (IpCidr, "10.0.0.0/8"), (ProcessName, "game.exe")]
        {
            assert!(normalize(&rule(k, v, Direct)).is_ok(), "{v}");
        }
        // ofVPN's own processes are never subject to user rules
        assert!(err(ProcessName, "sing-box.exe", Proxy).contains("ofVPN"));
        assert!(err(ProcessPath, r"C:\Program Files\ofVPN\ofVPN.exe", Direct).contains("ofVPN"));
    }

    #[test]
    fn ui_lists_match() {
        let ts = include_str!("../../../ui/src/screens/rulesModel.ts");
        for x in PUBLIC_DNS_NETS
            .iter()
            .chain(PUBLIC_DOH_HOSTS)
            .chain(DNS_PROCESSES)
            .chain(crate::singbox::PRIVATE_DNS_SUFFIXES)
        {
            assert!(ts.contains(&format!("'{x}'")), "ui/src/screens/rulesModel.ts lacks {x}");
        }
    }

    #[test]
    fn subtract_splits_ranges() {
        let c = |v: &str| Cidr::parse(v).unwrap();
        let r = subtract(&[c("104.16.0.0/13")], &[c("104.16.248.0/23")]);
        assert!(!r.iter().any(|n| n.overlaps(&c("104.16.248.0/23"))));
        assert!(r.iter().any(|n| n.contains("104.16.1.1".parse().unwrap())));
        assert!(r.iter().any(|n| n.contains("104.23.255.1".parse().unwrap())));
        assert_eq!(r.len(), 13 - 4 + 1, "one split chain from /13 down to /23");
        assert_eq!(subtract(&[c("10.0.0.0/8")], &[c("8.8.8.0/24")]), vec![c("10.0.0.0/8")]);
        assert!(subtract(&[c("8.8.8.0/24")], &[c("8.8.0.0/16")]).is_empty());
        let v6 = subtract(&[c("2606:4700::/32")], &[c("2606:4700:4700::/48")]);
        assert!(!v6.iter().any(|n| n.overlaps(&c("2606:4700:4700::/48"))) && v6.len() == 16);
    }

    #[test]
    fn table_validation() {
        let mut a = rule(DomainSuffix, "a.example", Direct);
        let mut b = rule(DomainSuffix, "A.EXAMPLE", Proxy);
        b.id = "r2".into();
        let r =
            Routing { cn_direct: true, rules: vec![a.clone(), b.clone()], groups: Vec::new(), rule_sets: Vec::new() };
        assert!(validate(&r).unwrap_err().contains("第 2 条"));
        b.value = "b.example".into();
        b.id = "r1".into();
        assert!(validate(&Routing {
            cn_direct: true,
            rules: vec![a.clone(), b.clone()],
            groups: Vec::new(),
            rule_sets: Vec::new()
        })
        .unwrap_err()
        .contains("id"));
        a.id = "bad id!".into();
        assert!(
            validate(&Routing { cn_direct: true, rules: vec![a], groups: Vec::new(), rule_sets: Vec::new() }).is_err()
        );
        let many = Routing {
            cn_direct: true,
            rules: vec![rule(Domain, "x.example", Proxy); MAX_RULES + 1],
            groups: Vec::new(),
            rule_sets: Vec::new(),
        };
        assert!(validate(&many).is_err());
        // defaults: CN direct on, no rules
        let d: Routing = serde_json::from_str("{}").unwrap();
        assert!(d.cn_direct && d.rules.is_empty());
    }

    #[test]
    fn generated_rules_keep_order_and_skip_disabled() {
        let mut rs = vec![
            rule(DomainSuffix, "corp.example", Direct),
            rule(IpCidr, "10.0.0.0/8", Proxy),
            rule(ProcessName, "game.exe", Reject),
            rule(DomainKeyword, "ads", Reject),
            rule(Domain, "x.example", Proxy),
        ];
        rs[4].enabled = false;
        let r = route_rules(&rs, "isp-exit", "direct", "dns-cn");
        assert_eq!(r.len(), 5);
        // a direct domain rule resolves exactly its own names via the CN resolver
        assert_eq!(r[0], json!({ "domain_suffix": ["corp.example"], "action": "resolve", "server": "dns-cn" }));
        assert_eq!(r[1], json!({ "domain_suffix": ["corp.example"], "outbound": "direct" }));
        // first pass: nothing is resolved (IP rules only see literal-IP destinations here)
        assert_eq!(r[2], json!({ "ip_cidr": ["10.0.0.0/8"], "outbound": "isp-exit" }));
        assert_eq!(r[3], json!({ "process_name": ["game.exe"], "action": "reject" }));
        assert!(!r.iter().any(|x| x["server"] == "dns-remote"));
        // second pass (after the CN split): resolve in the tunnel once, then the IP rules again
        let late = ip_rules_by_name(&rs, "isp-exit", "direct", "dns-remote");
        assert_eq!(
            late,
            vec![
                json!({ "action": "resolve", "server": "dns-remote" }),
                json!({ "ip_cidr": ["10.0.0.0/8"], "outbound": "isp-exit" })
            ]
        );
        // no IP rule → no second pass; one resolve however many IP rules, order kept
        assert!(ip_rules_by_name(&rs[2..], "proxy", "direct", "dns-remote").is_empty());
        let two = [rule(IpCidr, "10.0.0.0/8", Proxy), rule(IpCidr, "203.0.113.0/24", Direct)];
        let late = ip_rules_by_name(&two, "proxy", "direct", "dns-remote");
        assert_eq!(late.iter().filter(|x| x["action"] == "resolve").count(), 1);
        assert_eq!(late[2], json!({ "ip_cidr": ["203.0.113.0/24"], "outbound": "direct" }));
        let mut off = two.clone();
        off[0].enabled = false;
        off[1].enabled = false;
        assert!(ip_rules_by_name(&off, "proxy", "direct", "dns-remote").is_empty());
        let d = dns_rules(&rs, "dns-cn", "dns-fakeip", "dns-remote");
        assert_eq!(
            d,
            vec![
                json!({ "domain_suffix": ["corp.example"], "server": "dns-cn" }),
                json!({ "domain_keyword": ["ads"], "action": "predefined", "rcode": "NXDOMAIN" }),
            ]
        );
        let p = dns_rules(&[rule(Domain, "x.example", Proxy)], "dns-cn", "dns-fakeip", "dns-remote");
        assert_eq!(p[0]["server"], "dns-fakeip");
        assert_eq!(p[1]["server"], "dns-remote");
    }

    #[test]
    fn policy_group_fail_closed_defaults_off_and_round_trips() {
        let mut group: PolicyGroup = serde_json::from_value(json!({
            "id": "work", "name": " Work ", "type": "fallback", "members": [" east "]
        }))
        .unwrap();
        assert!(!group.fail_closed);
        assert!(group.source_subscription.is_none());
        assert!(serde_json::to_value(&group).unwrap().get("sourceSubscription").is_none());
        group.source_subscription = Some("sub-alpha".into());
        group.fail_closed = true;
        group.manual_member = Some(" east ".into());
        let routing = validate(&Routing { groups: vec![group], ..Routing::default() }).unwrap();
        let value = serde_json::to_value(&routing).unwrap();
        let group = &value["groups"][0];
        assert_eq!(group["failClosed"], true);
        assert_eq!(group["sourceSubscription"], "sub-alpha");
        assert_eq!(group["manualMember"], "east");
        assert_eq!(group["members"], json!(["east"]));
        assert_eq!(serde_json::from_value::<Routing>(value).unwrap(), routing);
    }

    #[test]
    fn strict_group_keeps_a_removed_pin_but_still_validates_members_and_targets() {
        let mut routing: Routing = serde_json::from_value(json!({
            "groups": [{
                "id": "sample", "name": " sample-group ", "type": "fallback",
                "sourceSubscription": "sample-source", "members": [" demo-node "],
                "manualMember": " old-node ", "failClosed": true
            }],
            "rules": [{"id": "demo", "kind": "domain", "value": "demo.test", "action": "proxy", "group": "sample"}]
        }))
        .unwrap();
        let normalized = validate(&routing).unwrap();
        let group = &normalized.groups[0];
        assert_eq!(group.name, "sample-group");
        assert_eq!(group.source_subscription.as_deref(), Some("sample-source"));
        assert_eq!(group.manual_member.as_deref(), Some("old-node"));
        assert_eq!(group.members, ["demo-node"]);
        assert_eq!(validate(&normalized).unwrap(), normalized);
        for members in [vec![], vec![" "], vec!["demo-node", " demo-node "]] {
            let mut invalid = routing.clone();
            invalid.groups[0].members = members.into_iter().map(String::from).collect();
            assert!(validate(&invalid).is_err());
        }
        routing.groups[0].fail_closed = false;
        assert!(validate(&routing).is_err());
        routing.groups[0].fail_closed = true;
        routing.groups[0].kind = GroupKind::Auto;
        assert!(validate(&routing).is_err());
        routing.groups[0].manual_member = None;
        routing.rules[0].group = Some("unknown".into());
        assert!(validate(&routing).is_err());
    }

    #[test]
    fn policy_groups_validate_and_route_like_proxy() {
        let group = PolicyGroup {
            sync_id: None,
            id: "ai".into(),
            name: "AI 出口".into(),
            kind: GroupKind::Fallback,
            source_subscription: None,
            members: vec!["RAKsmart REALITY".into(), "RAKsmart Hy2".into()],
            manual_member: None,
            fail_closed: false,
        };
        let mut r = rule(DomainSuffix, "anthropic.com", Proxy);
        r.group = Some("ai".into());
        let routing = Routing { cn_direct: true, rules: vec![r.clone()], groups: vec![group], rule_sets: Vec::new() };
        let v = validate(&routing).unwrap();
        assert_eq!(v.groups[0].name, "AI 出口");
        let routes = route_rules(&v.rules, "proxy", "direct", "dns-cn");
        assert_eq!(routes[0]["outbound"], "group-ai");
        let dns = dns_rules(&v.rules, "dns-cn", "dns-fakeip", "dns-remote");
        assert_eq!(dns[0]["server"], "dns-fakeip");
        assert_eq!(dns[1]["server"], "dns-remote");
        let mut bad = routing.clone();
        bad.groups[0].members.clear();
        assert!(validate(&bad).is_err());
        bad = routing.clone();
        bad.rules[0].group = Some("missing".into());
        assert!(validate(&bad).is_err());
        bad = routing.clone();
        bad.rules[0].action = Direct;
        assert!(validate(&bad).is_err());
        bad = routing.clone();
        bad.groups[0].manual_member = Some("not in group".into());
        assert!(validate(&bad).is_err());
        bad = routing;
        bad.groups[0].kind = GroupKind::Auto;
        bad.groups[0].manual_member = Some("RAKsmart Hy2".into());
        assert!(validate(&bad).is_err(), "auto groups pick by latency, a pin is meaningless");
    }

    #[test]
    fn curated_categories_validate_and_compile_in_catalog_order() {
        let set = |id: &str, action: RuleAction| CuratedRuleSet { id: id.into(), enabled: true, action, group: None };
        let routing = Routing {
            rule_sets: vec![
                set("games", RuleAction::Direct),
                set("ads", RuleAction::Reject),
                set("ai", RuleAction::Proxy),
            ],
            ..Routing::default()
        };
        let v = validate(&routing).unwrap();
        let routes = curated_route_rules(&v.rule_sets, "proxy", "direct");
        assert_eq!(routes[0], json!({ "rule_set": ["geosite-category-ads-all"], "action": "reject" }));
        assert_eq!(
            routes[1],
            json!({ "rule_set": ["geosite-openai", "geosite-anthropic", "geosite-google-gemini"], "outbound": "proxy" })
        );
        assert_eq!(routes[2], json!({ "rule_set": ["geosite-category-games"], "outbound": "direct" }));
        let dns = curated_dns_rules(&v.rule_sets, "dns-fakeip", "dns-remote", None);
        assert_eq!(
            dns[0],
            json!({ "rule_set": ["geosite-category-ads-all"], "action": "predefined", "rcode": "NXDOMAIN" })
        );
        assert!(dns.iter().all(|d| d["server"] != "dns-cn"), "direct categories must not use the CN resolver");
        assert_eq!(dns.last().unwrap(), &json!({"rule_set": ["geosite-category-games"], "server": "dns-remote"}));
        assert_eq!(
            curated_rule_files(&v.rule_sets),
            vec![
                "geosite-category-ads-all.srs",
                "geosite-openai.srs",
                "geosite-anthropic.srs",
                "geosite-google-gemini.srs",
                "geosite-category-games.srs"
            ]
        );
        let old: Routing = serde_json::from_str(r#"{"cnDirect":false,"rules":[]}"#).unwrap();
        assert!(old.rule_sets.is_empty());
        assert!(validate(&Routing { rule_sets: vec![set("unknown", Proxy)], ..Routing::default() }).is_err());
        assert!(validate(&Routing { rule_sets: vec![set("ads", Proxy), set("ads", Direct)], ..Routing::default() })
            .is_err());
        let mut grouped = set("netflix", Direct);
        grouped.group = Some("g".into());
        assert!(validate(&Routing { rule_sets: vec![grouped], ..Routing::default() }).is_err());
    }

    #[test]
    fn clash_geosite_names_map_to_curated_categories() {
        assert_eq!(clash_geosite_category("NETFLIX"), Some("netflix"));
        assert_eq!(clash_geosite_category("openai@cn"), Some("ai"));
        assert_eq!(clash_geosite_category("category-ads-all"), Some("ads"));
        assert_eq!(clash_geosite_category("cn"), Some("cn"));
        assert_eq!(clash_geosite_category("google"), None);
    }
}
