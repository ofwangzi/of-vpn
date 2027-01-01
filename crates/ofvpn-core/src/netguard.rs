//! 纯 Rust、与操作系统无关的网络环境冲突检测与企业 VPN 分流识别模块。
//!
//! 职责边界：
//! - 仅基于传入的 [`NetworkSnapshot`] 快照做确定性分析，不直接调用任何系统 API。
//! - 识别接管默认路由的第三方代理/全隧道企业 VPN，以及接管系统代理的外部代理。
//! - 识别分流模式（split-tunnel）的企业 VPN，提取内网网段、DNS 服务器、DNS 后缀与物理网卡上的网关端点路由。
//! - 提供 CIDR 归一化与安全排除校验辅助函数。

use crate::rules::Cidr;
use crate::split_tunnel::SplitTunnelSettings;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 默认的 ofVPN TUN 接口名称。
const DEFAULT_OUR_TUN_NAME: &str = "ofVPN";

/// 不允许加入排除路由的保留网段（环回地址与 ofVPN 自身 TUN 地址段）。
const UNSAFE_EXCLUDE_CIDRS: &[&str] = &["127.0.0.0/8", "::1/128", "172.19.0.0/30", "fdfe:dcba:9876::/126"];

/// Only an active RAS connection identified by its entry GUID can prove PPPoE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PppKind {
    Pppoe,
    Other,
}

/// 网络适配器快照信息。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub index: u32,
    pub luid: u64,
    pub alias: String,
    pub description: String,
    pub oper_up: bool,
    /// Interface type reported by Windows, independent of the editable alias.
    #[serde(default)]
    pub tunnel: bool,
    /// For IF_TYPE_PPP both names can be the editable phonebook entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppp: Option<PppKind>,
    /// Known proxy associated with this shared adapter, never a global process hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_owner: Option<String>,
    pub dns_servers: Vec<IpAddr>,
    pub dns_suffixes: Vec<String>,
    pub unicast_addrs: Vec<IpAddr>,
}

/// 系统路由表项快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    pub interface_index: u32,
    pub interface_luid: u64,
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub next_hop: IpAddr,
    pub metric: u32,
}

/// 系统代理设置快照。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SystemProxyInfo {
    pub enabled: bool,
    pub server: String,
}

/// 完整的网络状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub adapters: Vec<AdapterInfo>,
    pub routes: Vec<RouteEntry>,
    pub system_proxy: Option<SystemProxyInfo>,
}

/// 网络冲突类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConflictKind {
    DefaultRouteTakeover,
    FullTunnelCorpVpn,
    SystemProxyTakeover,
}

/// 检测到的网络冲突详情。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictInfo {
    pub kind: ConflictKind,
    pub program: String,
    pub adapter: Option<String>,
    pub detail: String,
    pub message: String,
}

/// 检测到的分流模式企业 VPN 信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedCorpVpn {
    pub name: String,
    pub interface: String,
    pub subnets: Vec<String>,
    pub dns_servers: Vec<String>,
    pub dns_suffixes: Vec<String>,
    pub endpoint_ips: Vec<String>,
}

impl DetectedCorpVpn {
    /// 生成供界面展示的中文摘要文案。
    pub fn summary_zh(&self) -> String {
        if self.dns_suffixes.is_empty() {
            format!("检测到公司 VPN（{}），内网 {} 个网段已自动绕开", self.name, self.subnets.len())
        } else {
            format!(
                "检测到公司 VPN（{}），内网 {} 个网段、{} 已自动绕开",
                self.name,
                self.subnets.len(),
                self.dns_suffixes.join("、")
            )
        }
    }
}

/// 用户手动补充的企业 VPN 绕过覆盖项。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorpVpnManualOverrides {
    #[serde(default)]
    pub extra_cidrs: Vec<String>,
    #[serde(default)]
    pub extra_domains: Vec<String>,
}

/// 网络检测总报告。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetGuardReport {
    pub conflict: Option<ConflictInfo>,
    pub corp_vpns: Vec<DetectedCorpVpn>,
}

/// 分析网络快照，识别冲突程序（默认路由接管、全隧道企业 VPN、外部系统代理）与分流企业 VPN。
pub fn analyze_network(
    snapshot: &NetworkSnapshot,
    our_tun_name: &str,
    our_proxy_port: Option<u16>,
    check_sysproxy: bool,
) -> NetGuardReport {
    analyze_network_with_split(snapshot, our_tun_name, our_proxy_port, check_sysproxy, None)
}

/// Manual exceptions must cover the actual routes. A process list cannot establish
/// which application owns a shared driver.
pub fn analyze_network_with_split(
    snapshot: &NetworkSnapshot,
    our_tun_name: &str,
    our_proxy_port: Option<u16>,
    check_sysproxy: bool,
    split: Option<&SplitTunnelSettings>,
) -> NetGuardReport {
    let allowed = split.and_then(|settings| settings.normalized().ok());
    let mut conflicts: Vec<(u32, u32, ConflictInfo)> = Vec::new();
    let mut corp_vpns = Vec::new();
    let mut corporate_routes = Vec::new();
    let physical_endpoints = detect_physical_endpoint_ips(snapshot, our_tun_name);

    for adapter in &snapshot.adapters {
        if !adapter.oper_up {
            continue;
        }
        let InterfaceRole::Candidate(product) = interface_role(adapter) else { continue };
        let owner = adapter.proxy_owner.as_ref().filter(|_| matches!(product, AdapterKind::Wintun | AdapterKind::Tap));
        if is_our_tun(adapter, our_tun_name) && owner.is_none() && !matches!(product, AdapterKind::Proxy(_)) {
            continue;
        }

        let adapter_routes: Vec<&RouteEntry> =
            snapshot.routes.iter().filter(|r| route_matches_adapter(r, adapter)).collect();

        if adapter_routes.is_empty() {
            // 仅安装或无任何活跃路由的虚拟网卡不构成冲突，也不属于分流 VPN。
            continue;
        }

        let name = owner.cloned().unwrap_or_else(|| adapter_name(product, &adapter.alias, &adapter.description));
        let iface_label = adapter_display_interface(adapter);
        if let AdapterKind::Corporate(program) = product {
            corporate_routes.extend(adapter_routes.iter().map(|&route| (route, adapter, program)));
        } else {
            let manual = allowed.as_ref().filter(|settings| {
                owner.is_none()
                    && matches!(product, AdapterKind::Unknown | AdapterKind::Wintun | AdapterKind::Tap)
                    && is_allowed_split_interface(&adapter.alias, Some(&settings.interface))
            });
            let takeover = adapter_routes
                .iter()
                .filter_map(|route| {
                    let (net, prefix) = normalize_route(route.destination, route.prefix_len)?;
                    if prefix > 1 && should_exclude_specific_route(adapter, net, prefix) {
                        return None;
                    }
                    if manual.is_some_and(|settings| settings.covers(Cidr { addr: net, prefix })) {
                        return None;
                    }
                    Some((route.metric, format!("{net}/{prefix}")))
                })
                .min();
            if let Some((metric, detail)) = takeover {
                conflicts.push((
                    metric,
                    adapter.index,
                    ConflictInfo {
                        kind: ConflictKind::DefaultRouteTakeover,
                        message: format!("{name} 正在接管网络，请先关闭"),
                        program: name,
                        adapter: Some(iface_label),
                        detail,
                    },
                ));
                continue;
            }
            if manual.is_none() || !matches!(product, AdapterKind::Wintun | AdapterKind::Tap) {
                continue;
            }
        }
        let subnets = collect_specific_subnets(adapter, &adapter_routes);
        if subnets.is_empty() {
            continue;
        }

        let dns_servers = collect_dns_servers(&adapter.dns_servers);
        let dns_suffixes = normalize_dns_suffixes(&adapter.dns_suffixes);

        corp_vpns.push(DetectedCorpVpn {
            name,
            interface: iface_label,
            subnets,
            dns_servers,
            dns_suffixes,
            endpoint_ips: physical_endpoints.clone(),
        });
    }

    // Multiple corporate interfaces can jointly install the Internet routes.
    // Never combine them with the physical default, our TUN or idle interfaces.
    if let Some((metric, adapter, program, detail)) = inspect_default_route(&corporate_routes) {
        corp_vpns.clear();
        conflicts.push((
            metric,
            adapter.index,
            ConflictInfo {
                kind: ConflictKind::FullTunnelCorpVpn,
                program: program.into(),
                adapter: Some(adapter_display_interface(adapter)),
                detail: detail.into(),
                message: format!("公司 VPN（{program}）正在接管全部流量，请先断开它"),
            },
        ));
    }

    // 多个路由冲突时，优先报告 metric 最小（优先级最高）的适配器，保证结果确定性。
    conflicts.sort_by_key(|(metric, index, _)| (*metric, *index));
    let mut conflict = conflicts.into_iter().next().map(|(_, _, info)| info);

    if conflict.is_none() && check_sysproxy {
        if let Some(sysproxy) = snapshot.system_proxy.as_ref() {
            conflict = check_system_proxy_conflict(sysproxy, our_proxy_port);
        }
    }

    NetGuardReport { conflict, corp_vpns }
}

/// A manual exception names a single non-empty interface.
pub fn is_allowed_split_interface(alias: &str, allowed_interface: Option<&str>) -> bool {
    let alias = alias.trim();
    !alias.is_empty() && allowed_interface.is_some_and(|allowed| alias.to_lowercase() == allowed.trim().to_lowercase())
}

/// Wintun 是共享驱动，产品名优先于驱动名。未知网卡不能仅凭路由获得企业 VPN 绕过权限。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterKind {
    Corporate(&'static str),
    Proxy(&'static str),
    Wintun,
    Tap,
    Unknown,
}

pub fn adapter_kind(alias: &str, description: &str) -> AdapterKind {
    let alias_lower = alias.trim().to_ascii_lowercase();
    let description_lower = description.trim().to_ascii_lowercase();
    // A user-editable alias, generic TAP/Wintun driver or vendor alone cannot
    // confer automatic route/DNS exceptions. Require a product-specific description.
    for (keys, name) in [
        (&["globalprotect", "pangp"][..], "GlobalProtect"),
        (&["anyconnect", "cisco secure client"], "Cisco AnyConnect"),
        (&["forticlient", "fortinet ssl vpn", "fortissl", "fortinet virtual ethernet"], "FortiClient"),
        (&["pulse secure", "ivanti secure", "juniper networks virtual"], "Pulse Secure"),
        (&["easyconnect", "sangfor ssl vpn", "atrust"], "EasyConnect"),
        (&["wireguard"], "WireGuard"),
        (&["openvpn"], "OpenVPN"),
        (&["tailscale"], "Tailscale"),
        (&["zerotier"], "ZeroTier"),
        (&["softether"], "SoftEther VPN"),
        (&["checkpoint", "check point"], "Check Point VPN"),
        (&["big-ip", "f5 networks"], "F5 BIG-IP"),
        (&["sonicwall", "netextender"], "SonicWall"),
        (&["hillstone"], "Hillstone VPN"),
    ] {
        if keys.iter().any(|key| {
            description_lower.match_indices(key).any(|(offset, _)| {
                !description_lower[..offset].ends_with(|c: char| c.is_ascii_alphanumeric())
                    && !description_lower[offset + key.len()..].starts_with(|c: char| c.is_ascii_alphabetic())
            })
        }) {
            return AdapterKind::Corporate(name);
        }
    }

    let combined = format!("{alias_lower} {description_lower}");

    let word = |key: &str| contains_word(&combined, key);
    let pair = |first: &str, second: &str| {
        [alias_lower.as_str(), description_lower.as_str()].iter().any(|field| {
            let words = field.split(|c: char| !c.is_ascii_alphanumeric()).filter(|s| !s.is_empty());
            words.clone().zip(words.skip(1)).any(|(a, b)| a == first && b == second)
        })
    };
    if word("clashparty") || pair("clash", "party") {
        return AdapterKind::Proxy("Clash Party");
    }
    if word("mihomosmart") || pair("mihomo", "smart") {
        return AdapterKind::Proxy("Mihomo Smart");
    }
    if word("clashverge") || pair("clash", "verge") || word("vergemihomo") {
        return AdapterKind::Proxy("Clash Verge");
    }
    if word("flclash") {
        return AdapterKind::Proxy("FlClash");
    }
    let meta = |field: &str| {
        field == "meta"
            || has_interface_prefix(field, "metatun")
            || has_interface_prefix(field, "meta tunnel")
            || has_interface_prefix(field, "meta-tun")
            || has_interface_prefix(field, "meta tun")
            || has_interface_prefix(field, "meta wintun")
            || field.strip_prefix("meta").is_some_and(|suffix| suffix.starts_with(|c: char| c.is_ascii_digit()))
    };
    let numbered = |brand: &str| {
        [alias_lower.as_str(), description_lower.as_str()].iter().any(|field| {
            field.strip_prefix(brand).is_some_and(|suffix| suffix.starts_with(|c: char| c.is_ascii_digit()))
        })
    };
    if word("mihomo")
        || word("clash")
        || word("metacubex")
        || word("metatun")
        || numbered("mihomo")
        || numbered("clash")
        || word("clashtun")
        || word("mihomotun")
        || meta(&alias_lower)
        || meta(&description_lower)
    {
        return AdapterKind::Proxy("Clash / Mihomo");
    }
    for (keys, name) in [
        (&["v2rayn", "v2ray"][..], "v2rayN"),
        (&["nekoray", "nekobox"], "Nekoray"),
        (&["hiddify"], "Hiddify"),
        (&["sing-box", "singbox"], "sing-box"),
        (&["shadowsocks"], "Shadowsocks"),
        (&["cloudflare warp", "cloudflarewarp"], "Cloudflare WARP"),
        (&["karing"], "Karing"),
    ] {
        if keys.iter().any(|key| combined.contains(key)) {
            return AdapterKind::Proxy(name);
        }
    }

    if combined.contains("wintun") {
        return AdapterKind::Wintun;
    }
    if combined.contains("tap-win") || combined.contains("wintap") {
        return AdapterKind::Tap;
    }
    AdapterKind::Unknown
}

fn adapter_name(kind: AdapterKind, alias: &str, description: &str) -> String {
    match kind {
        AdapterKind::Corporate(name) | AdapterKind::Proxy(name) => name.into(),
        AdapterKind::Wintun => "Wintun".into(),
        AdapterKind::Tap => "TAP".into(),
        AdapterKind::Unknown if !alias.trim().is_empty() => alias.trim().into(),
        AdapterKind::Unknown if !description.trim().is_empty() => description.trim().into(),
        AdapterKind::Unknown => "未知隧道".into(),
    }
}

/// 根据网卡别名和描述推断友好的产品名称，并返回该产品是否属于企业/传统 VPN。
pub fn friendly_adapter_name(alias: &str, description: &str) -> (String, bool) {
    let kind = adapter_kind(alias, description);
    (adapter_name(kind, alias, description), matches!(kind, AdapterKind::Corporate(_)))
}

/// 归一化 CIDR 字符串（将主机位清零为网络地址；单个 IP 会补全为 `/32` 或 `/128`）。
pub fn normalize_cidr(raw: &str) -> Option<String> {
    Cidr::parse(raw).map(|c| c.to_string())
}

/// 校验给定 CIDR 是否可以安全地加入排除路由（`route_exclude_address`）。
///
/// 拒绝无效格式、`/0` 与 `/1` 宽泛路由、环回地址（`127.0.0.0/8`、`::1/128`）
/// 以及 ofVPN 自身 TUN 网段（`172.19.0.0/30`、`fdfe:dcba:9876::/126`）及其重叠前缀。
pub fn is_safe_exclude_cidr(raw: &str) -> bool {
    let Some(cidr) = Cidr::parse(raw) else {
        return false;
    };
    if cidr.prefix <= 1 {
        return false;
    }
    !UNSAFE_EXCLUDE_CIDRS
        .iter()
        .filter_map(|s| Cidr::parse(s))
        .any(|reserved| cidr.addr.is_ipv4() == reserved.addr.is_ipv4() && cidr.overlaps(&reserved))
}

/// 探测物理网卡上指向公网 IP 的 `/32` 端点主机路由（用于识别企业 VPN 网关直连路由）。
pub fn detect_physical_endpoint_ips(snapshot: &NetworkSnapshot, our_tun_name: &str) -> Vec<String> {
    let physical_adapters: Vec<&AdapterInfo> = snapshot
        .adapters
        .iter()
        .filter(|adapter| {
            adapter.oper_up
                && !is_our_tun(adapter, our_tun_name)
                && matches!(interface_role(adapter), InterfaceRole::Uplink)
        })
        .collect();

    if physical_adapters.is_empty() {
        return Vec::new();
    }

    let mut endpoints = BTreeSet::new();
    for route in &snapshot.routes {
        if route.prefix_len != 32 || route.next_hop.is_unspecified() {
            continue;
        }
        let IpAddr::V4(dest_v4) = route.destination else {
            continue;
        };
        if !is_public_ipv4(dest_v4) {
            continue;
        }
        if physical_adapters.iter().any(|adapter| route_matches_adapter(route, adapter)) {
            endpoints.insert(dest_v4.to_string());
        }
    }

    endpoints.into_iter().collect()
}

/// 判断适配器是否为 ofVPN 自身创建的 TUN 接口。
pub fn is_our_tun(adapter: &AdapterInfo, our_tun_name: &str) -> bool {
    adapter.ppp.is_none()
        && !our_tun_name.is_empty()
        && adapter.alias.trim().eq_ignore_ascii_case(our_tun_name)
        && adapter.luid != 0
        && adapter.unicast_addrs.contains(&IpAddr::from([172, 19, 0, 1]))
}

enum InterfaceRole {
    Uplink,
    System,
    Candidate(AdapterKind),
}

/// Conflict detection and endpoint discovery must agree about physical uplinks.
fn interface_role(adapter: &AdapterInfo) -> InterfaceRole {
    // For PPP even Description can be an editable RAS entry name, including
    // "WAN Miniport (PPPoE)" or the name of a trusted corporate driver.
    match adapter.ppp {
        Some(PppKind::Pppoe) => return InterfaceRole::Uplink,
        Some(PppKind::Other) => return InterfaceRole::Candidate(AdapterKind::Unknown),
        None => {}
    }
    match adapter_kind(&adapter.alias, &adapter.description) {
        AdapterKind::Unknown if is_system_interface(adapter) => InterfaceRole::System,
        AdapterKind::Unknown if !adapter.tunnel && !looks_virtual(adapter) => InterfaceRole::Uplink,
        product => InterfaceRole::Candidate(product),
    }
}

/// Match driver descriptions only. In particular, neither an alias like "WSL"
/// nor an arbitrary WAN Miniport (e.g. L2TP) is evidence of a system interface.
fn is_system_interface(adapter: &AdapterInfo) -> bool {
    let desc = adapter.description.trim().to_ascii_lowercase();
    [
        "software loopback",
        "loopback pseudo-interface",
        "microsoft loopback adapter",
        "microsoft km-test loopback",
        "npcap loopback",
        "hyper-v virtual ethernet",
        "vmware virtual ethernet",
        "virtualbox host-only",
        "microsoft teredo tunneling",
        "teredo tunneling",
        "microsoft ip-https",
        "microsoft iphttps",
        "ip-https platform interface",
        "iphttpsinterface",
        "iphttpstunnel",
        "microsoft 6to4",
        "6to4 adapter",
        "microsoft isatap",
        "isatap adapter",
        "microsoft wi-fi direct",
        "microsoft kernel debug",
    ]
    .iter()
    .any(|driver| desc.starts_with(driver))
}

/// 补充识别没有匹配到产品名称的虚拟接口。
fn looks_virtual(adapter: &AdapterInfo) -> bool {
    let alias = adapter.alias.trim().to_ascii_lowercase();
    let desc = adapter.description.trim().to_ascii_lowercase();
    let combined = format!("{alias} {desc}");

    const VPN_KEYWORDS: &[&str] = &[
        "nordlynx",
        "mullvad",
        "protonvpn",
        "expressvpn",
        "openvpn",
        "wireguard",
        "globalprotect",
        "anyconnect",
        "forticlient",
        "tailscale",
        "zerotier",
        "softether",
        "easyconnect",
    ];

    if alias.eq_ignore_ascii_case(DEFAULT_OUR_TUN_NAME) || VPN_KEYWORDS.iter().any(|kw| combined.contains(kw)) {
        return true;
    }

    if has_interface_prefix(&alias, "utun")
        || has_interface_prefix(&alias, "tun")
        || has_interface_prefix(&alias, "wg")
        || has_interface_prefix(&alias, "tap")
        || has_interface_prefix(&alias, "ppp")
        || has_interface_prefix(&alias, "zt")
    {
        return true;
    }

    // 独立词匹配，防止误命中普通物理网卡名称。
    contains_word(&combined, "tun")
        || contains_word(&combined, "tap")
        || contains_word(&combined, "vpn")
        || contains_word(&desc, "tunnel")
}

/// 匹配类 Unix 或通用虚拟接口前缀（如 `tun0`、`utun3`、`wg0`、`wg-corp`），避免误伤普通英文单词。
fn has_interface_prefix(alias_lower: &str, prefix: &str) -> bool {
    let Some(rest) = alias_lower.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '-' | '_' | ' '))
}

/// 按非字母数字边界检查独立词是否出现。
fn contains_word(haystack: &str, word: &str) -> bool {
    haystack.split(|c: char| !c.is_ascii_alphanumeric()).any(|part| part == word)
}

/// 返回用于报告展示的适配器名称（优先 alias，回退 description）。
fn adapter_display_interface(adapter: &AdapterInfo) -> String {
    let alias = adapter.alias.trim();
    if !alias.is_empty() {
        alias.to_string()
    } else {
        adapter.description.trim().to_string()
    }
}

/// 判断路由表项是否属于指定适配器（同时有非零 LUID 时优先按 LUID 匹配，否则按 index 匹配）。
fn route_matches_adapter(route: &RouteEntry, adapter: &AdapterInfo) -> bool {
    if adapter.luid != 0 && route.interface_luid != 0 {
        route.interface_luid == adapter.luid
    } else if adapter.index != 0 && route.interface_index != 0 {
        route.interface_index == adapter.index
    } else {
        false
    }
}

/// Count the union within IPv4 unicast and IPv6 global unicast separately.
/// A full Internet tunnel can leave LAN, reserved and gateway holes. Requiring
/// 90% of the unicast space still distinguishes a partial set of quarters.
fn inspect_default_route<'a>(
    routes: &[(&RouteEntry, &'a AdapterInfo, &'static str)],
) -> Option<(u32, &'a AdapterInfo, &'static str, &'static str)> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for (i, (route, _, _)) in routes.iter().enumerate() {
        let Some((net, prefix)) = normalize_route(route.destination, route.prefix_len) else {
            continue;
        };
        match net {
            IpAddr::V4(ip) => {
                let start = u128::from(u32::from(ip));
                v4.push((start, start + (1 << (32 - prefix)), i));
            }
            IpAddr::V6(ip) => {
                let start = u128::from(ip);
                // Clip to 2000::/3 below, so saturating the exclusive end is safe even for ::/0.
                let size = 1_u128.checked_shl((128 - prefix).into()).unwrap_or(u128::MAX);
                v6.push((start, start.saturating_add(size), i));
            }
        }
    }
    let mut defaults = Vec::new();
    for (mut intervals, low, high, detail) in
        [(v4, 1 << 24, 224 << 24, "0.0.0.0/0"), (v6, 1 << 125, 1 << 126, "2000::/3")]
    {
        intervals.sort_unstable_by_key(|&(start, end, i)| {
            let (route, adapter, _) = routes[i];
            (start, std::cmp::Reverse(end), route.metric, adapter.index)
        });
        let mut next = low;
        let mut covered = 0;
        let mut largest = None;
        for (start, end, i) in intervals {
            let start = start.max(next);
            let end = end.min(high);
            if start >= end {
                continue;
            }
            covered += end - start;
            next = end;
            let (route, adapter, _) = routes[i];
            let contribution = (std::cmp::Reverse(end - start), route.metric, adapter.index, i);
            if largest.is_none_or(|best| contribution < best) {
                largest = Some(contribution);
            }
        }
        if covered >= (high - low) - (high - low) / 10 {
            // Name a major contributor, never an unrelated low-metric host route.
            if let Some((_, metric, index, i)) = largest {
                defaults.push((metric, index, i, detail));
            }
        }
    }
    defaults.into_iter().min().map(|(metric, _, i, detail)| (metric, routes[i].1, routes[i].2, detail))
}

/// 收集适配器上的特定非默认路由（已归一化网络地址、去重、排序）。
fn collect_specific_subnets(adapter: &AdapterInfo, routes: &[&RouteEntry]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for route in routes {
        let Some((net_addr, prefix)) = normalize_route(route.destination, route.prefix_len) else {
            continue;
        };
        // A corporate address need not be private. Keep specific office prefixes,
        // never turn a partial set of Internet aggregates into broad WFP permits.
        if net_addr.is_unspecified() || should_exclude_specific_route(adapter, net_addr, prefix) {
            continue;
        }
        let cidr = format!("{net_addr}/{prefix}");
        if is_safe_exclude_cidr(&cidr) && crate::rules::check_direct_matcher("ip_cidr", &cidr).is_none() {
            out.insert(cidr);
        }
    }
    out.into_iter().collect()
}

/// 将 `(IpAddr, prefix_len)` 的主机位清零并校验前缀长度合法性。
fn normalize_route(addr: IpAddr, prefix_len: u8) -> Option<(IpAddr, u8)> {
    match addr {
        IpAddr::V4(v4) if prefix_len <= 32 => {
            let mask = if prefix_len == 0 { 0 } else { u32::MAX << (32 - prefix_len) };
            Some((IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)), prefix_len))
        }
        IpAddr::V6(v6) if prefix_len <= 128 => {
            let mask = if prefix_len == 0 { 0 } else { u128::MAX << (128 - prefix_len) };
            Some((IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)), prefix_len))
        }
        _ => None,
    }
}

/// 判断单条归一化后的路由是否应从分流内网网段列表中排除。
fn should_exclude_specific_route(adapter: &AdapterInfo, net_addr: IpAddr, prefix_len: u8) -> bool {
    // 排除默认路由（/0）与半区路由（/1）。
    if prefix_len <= 1 {
        return true;
    }

    match net_addr {
        IpAddr::V4(v4) => {
            // 环回 127.0.0.0/8
            if prefix_len >= 8 && v4.is_loopback() {
                return true;
            }
            // 链路本地 169.254.0.0/16
            if prefix_len >= 16 && v4.is_link_local() {
                return true;
            }
            // 多播 224.0.0.0/4
            if prefix_len >= 4 && v4.is_multicast() {
                return true;
            }
            // 广播 255.255.255.255/32
            if prefix_len == 32 && v4.is_broadcast() {
                return true;
            }
            // 适配器自身的 /32 单播 IP 路由
            if prefix_len == 32 && adapter.unicast_addrs.contains(&IpAddr::V4(v4)) {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            // 环回 ::1/128
            if prefix_len == 128 && v6.is_loopback() {
                return true;
            }
            // 链路本地 fe80::/10
            if prefix_len >= 10 && is_ipv6_link_local(v6) {
                return true;
            }
            // 多播 ff00::/8
            if prefix_len >= 8 && v6.is_multicast() {
                return true;
            }
            // 适配器自身的 /128 单播 IP 路由
            if prefix_len == 128 && adapter.unicast_addrs.contains(&IpAddr::V6(v6)) {
                return true;
            }
            false
        }
    }
}

/// 判断 IPv6 地址是否属于 `fe80::/10` 链路本地范围（稳定版 Rust 兼容实现）。
fn is_ipv6_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

/// 判断 IPv4 地址是否为可路由的公网地址（不排除 RFC 5737 文档测试网段，便于测试与通用识别）。
fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_unspecified()
    {
        return false;
    }
    // 0.0.0.0/8（当前网络）
    if a == 0 {
        return false;
    }
    // 100.64.0.0/10（CGNAT / 运营商共享地址）
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 198.18.0.0/15（基准测试 / FakeIP 常用池）
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 240.0.0.0/4（保留地址）
    if a >= 240 {
        return false;
    }
    true
}

/// 收集非环回、非未指定的 DNS 服务器地址并保序去重。
fn collect_dns_servers(servers: &[IpAddr]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for ip in servers {
        let ip = ip.to_canonical();
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || match ip {
                IpAddr::V4(addr) => {
                    addr.is_broadcast() || addr.is_link_local() || addr.octets()[0] == 0 || addr.octets()[0] >= 240
                }
                IpAddr::V6(addr) => is_ipv6_link_local(addr),
            }
        {
            continue;
        }
        let s = ip.to_string();
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    out
}

/// 归一化 DNS 后缀：小写化、去除首尾点号、丢弃空项及裸 `.local`/`.lan`、保序去重。
fn normalize_dns_suffixes(suffixes: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in suffixes {
        let normalized = raw.trim().trim_matches('.').to_ascii_lowercase();
        if normalized.is_empty() || normalized == "local" || normalized == "lan" {
            continue;
        }
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

/// 检测外部系统代理接管冲突。
fn check_system_proxy_conflict(sysproxy: &SystemProxyInfo, our_proxy_port: Option<u16>) -> Option<ConflictInfo> {
    if !sysproxy.enabled {
        return None;
    }
    let server = sysproxy.server.trim();
    if server.is_empty() {
        return None;
    }

    let endpoints = parse_proxy_endpoints(server);
    if endpoints.is_empty() {
        return None;
    }

    // 所有代理端点都指向本机环回且端口与 ofVPN 自身代理端口一致时，不视为冲突。
    if let Some(our_port) = our_proxy_port {
        if endpoints.iter().all(|(host, port)| is_loopback_host(host) && *port == Some(our_port)) {
            return None;
        }
    }

    // 优先使用非自身端口来推断外部代理软件名称。
    let inferred_port = endpoints
        .iter()
        .find_map(|(host, port)| {
            if let Some(our_port) = our_proxy_port {
                if is_loopback_host(host) && *port == Some(our_port) {
                    return None;
                }
            }
            *port
        })
        .or_else(|| endpoints.iter().find_map(|(_, port)| *port));

    let name = infer_proxy_program_name(inferred_port);
    Some(ConflictInfo {
        kind: ConflictKind::SystemProxyTakeover,
        program: name.to_string(),
        adapter: None,
        detail: server.to_string(),
        message: format!("{name}（{server}）正在接管系统代理，请先关闭"),
    })
}

/// 解析 Windows `ProxyServer` 字符串（支持 `host:port`、`http://host:port`、`http=host:port;https=host:port` 等格式）。
fn parse_proxy_endpoints(server: &str) -> Vec<(String, Option<u16>)> {
    let mut endpoints = Vec::new();
    for part in server.split(';') {
        let entry = part.trim();
        if entry.is_empty() {
            continue;
        }
        // 处理 `http=127.0.0.1:7890` 这类按协议分项的格式。
        let value = match entry.split_once('=') {
            Some((_, rhs)) => rhs.trim(),
            None => entry,
        };
        if value.is_empty() {
            continue;
        }
        // 去除可选 scheme 前缀与尾部路径。
        let without_scheme = match value.split_once("://") {
            Some((_, rest)) => rest,
            None => value,
        };
        let authority = without_scheme.split('/').next().unwrap_or("").trim();
        if authority.is_empty() {
            continue;
        }

        if let Some(rest) = authority.strip_prefix('[') {
            if let Some((host, after_bracket)) = rest.split_once(']') {
                let port = after_bracket.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
                endpoints.push((host.to_string(), port));
                continue;
            }
        }

        if let Some((host, port_str)) = authority.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                endpoints.push((host.to_string(), Some(port)));
                continue;
            }
        }

        endpoints.push((authority.to_string(), None));
    }
    endpoints
}

/// 判断主机名或 IP 字面量是否为本机环回地址。
fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// 根据常见代理端口推断软件名称。
fn infer_proxy_program_name(port: Option<u16>) -> &'static str {
    match port {
        Some(7890 | 7897) => "Clash",
        Some(10808 | 10809) => "v2rayN",
        Some(2080 | 2081) => "Nekoray",
        _ => "外部代理",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    fn adapter(index: u32, alias: &str, description: &str, oper_up: bool) -> AdapterInfo {
        AdapterInfo {
            index,
            luid: u64::from(index) * 1000,
            alias: alias.to_string(),
            description: description.to_string(),
            oper_up,
            tunnel: false,
            ppp: None,
            proxy_owner: None,
            dns_servers: Vec::new(),
            dns_suffixes: Vec::new(),
            unicast_addrs: Vec::new(),
        }
    }

    fn route(index: u32, destination: IpAddr, prefix_len: u8, next_hop: IpAddr, metric: u32) -> RouteEntry {
        RouteEntry {
            interface_index: index,
            interface_luid: u64::from(index) * 1000,
            destination,
            prefix_len,
            next_hop,
            metric,
        }
    }

    #[test]
    fn empty_and_physical_only_snapshot_has_no_conflicts() {
        let report = analyze_network(&NetworkSnapshot::default(), "ofVPN", Some(17890), true);
        assert_eq!(report, NetGuardReport::default());

        let snap = NetworkSnapshot {
            adapters: vec![
                adapter(1, "Loopback Pseudo-Interface 1", "Software Loopback Interface 1", true),
                adapter(2, "Ethernet", "Intel(R) Ethernet Connection I219-V", true),
                adapter(3, "Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz", true),
                adapter(4, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", true),
                adapter(5, "DockerNAT", "Hyper-V Virtual Ethernet Adapter #2", true),
                adapter(6, "VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter for VMnet8", true),
                adapter(7, "VirtualBox Host-Only Network", "VirtualBox Host-Only Ethernet Adapter", true),
            ],
            routes: vec![
                route(2, v4(0, 0, 0, 0), 0, v4(192, 168, 1, 1), 25),
                route(3, v4(0, 0, 0, 0), 0, v4(192, 168, 1, 1), 35),
                route(4, v4(172, 24, 0, 0), 20, v4(0, 0, 0, 0), 10),
                route(5, v4(172, 17, 0, 0), 16, v4(0, 0, 0, 0), 10),
                route(6, v4(192, 168, 152, 0), 24, v4(0, 0, 0, 0), 10),
                route(7, v4(192, 168, 56, 0), 24, v4(0, 0, 0, 0), 10),
            ],
            system_proxy: None,
        };

        let report = analyze_network(&snap, "ofVPN", Some(17890), true);
        assert!(report.conflict.is_none());
        assert!(report.corp_vpns.is_empty());
    }

    #[test]
    fn windows_system_interfaces_are_not_vpns_or_uplinks() {
        for (alias, desc) in [
            ("Teredo", "Microsoft Teredo Tunneling Adapter"),
            ("Teredo", "Teredo Tunneling Pseudo-Interface"),
            ("IPHTTPSInterface", "Microsoft IP-HTTPS Platform Interface"),
            ("IPHTTPSInterface", "IPHTTPSInterface"),
            ("6TO4", "Microsoft 6to4 Adapter"),
            ("ISATAP", "Microsoft ISATAP Adapter #2"),
            ("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter"),
            ("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter #2"),
            ("Loopback", "Software Loopback Interface 1"),
            ("Npcap", "Npcap Loopback Adapter"),
        ] {
            let mut a = adapter(7, alias, desc, true);
            a.tunnel = true;
            let snap = NetworkSnapshot {
                adapters: vec![a],
                routes: vec![
                    route(7, v4(0, 0, 0, 0), 0, v4(10, 0, 0, 1), 1),
                    route(7, v4(203, 0, 113, 9), 32, v4(10, 0, 0, 1), 1),
                    route(7, v6("2001::"), 32, v6("::"), 1),
                ],
                ..Default::default()
            };
            assert_eq!(analyze_network(&snap, "", None, true), NetGuardReport::default(), "{desc}");
            assert!(detect_physical_endpoint_ips(&snap, "").is_empty());
        }
    }

    #[test]
    fn ppp_identity_and_hyper_v_guest_nic_determine_uplink_and_endpoint_discovery() {
        let mut snap = NetworkSnapshot {
            routes: vec![
                route(7, v4(0, 0, 0, 0), 0, v4(10, 0, 0, 1), 1),
                route(7, v4(203, 0, 113, 9), 32, v4(10, 0, 0, 1), 1),
            ],
            ..Default::default()
        };
        for name in [
            "宽带连接",
            "Broadband Connection",
            "中国电信",
            "PPP 1",
            "WAN Miniport (PPPoE)",
            "Hyper-V Virtual Ethernet Adapter",
        ] {
            let mut a = adapter(7, name, name, true);
            a.tunnel = true;
            a.ppp = Some(PppKind::Pppoe);
            snap.adapters = vec![a];
            assert_eq!(analyze_network(&snap, "", None, true), NetGuardReport::default(), "{name}");
            assert_eq!(detect_physical_endpoint_ips(&snap, ""), ["203.0.113.9"]);

            snap.adapters[0].ppp = Some(PppKind::Other);
            let conflict = analyze_network(&snap, "", None, true).conflict.unwrap();
            assert_eq!(conflict.kind, ConflictKind::DefaultRouteTakeover, "{name}");
            assert!(detect_physical_endpoint_ips(&snap, "").is_empty());
        }
        snap.adapters = vec![adapter(7, "Ethernet", "Microsoft Hyper-V Network Adapter", true)];
        assert_eq!(analyze_network(&snap, "", None, true), NetGuardReport::default());
        assert_eq!(detect_physical_endpoint_ips(&snap, ""), ["203.0.113.9"]);
        snap.adapters[0].description = "Hyper-V Virtual Ethernet Adapter".into();
        assert_eq!(analyze_network(&snap, "", None, true), NetGuardReport::default());
        assert!(detect_physical_endpoint_ips(&snap, "").is_empty());
    }

    #[test]
    fn only_the_expected_tun_with_our_address_is_exempt() {
        let mut snap = NetworkSnapshot {
            adapters: vec![adapter(10, "ofvpn", "Wintun Userspace Tunnel", true)],
            routes: vec![route(10, v4(0, 0, 0, 0), 0, v4(0, 0, 0, 0), 1)],
            ..Default::default()
        };
        assert!(analyze_network(&snap, "ofVPN", None, false).conflict.is_some());
        snap.adapters[0].unicast_addrs.push(v4(172, 19, 0, 1));
        assert!(analyze_network(&snap, "ofVPN", None, false).conflict.is_none());
        assert!(analyze_network(&snap, "", None, false).conflict.is_some());
        snap.adapters[0].description = "Mihomo Wintun".into();
        assert!(analyze_network(&snap, "ofVPN", None, false).conflict.is_some());
    }

    #[test]
    fn mere_installation_without_active_routes_is_never_a_conflict() {
        let mut down_clash = adapter(10, "Clash", "Wintun Userspace Tunnel", false);
        down_clash.unicast_addrs.push(v4(198, 18, 0, 1));

        let mut idle_gp = adapter(11, "Ethernet 2", "PANGP Virtual Ethernet Adapter", true);
        idle_gp.unicast_addrs.push(v4(10, 99, 0, 5));

        let snap = NetworkSnapshot {
            adapters: vec![down_clash, idle_gp],
            routes: vec![
                // 已停用网卡上的路由应被忽略。
                route(10, v4(0, 0, 0, 0), 0, v4(0, 0, 0, 0), 1),
                // 仅有自身主机路由/链路本地/多播/广播时，不算有效分流路由。
                route(11, v4(10, 99, 0, 5), 32, v4(0, 0, 0, 0), 1),
                route(11, v4(127, 0, 0, 1), 32, v4(0, 0, 0, 0), 1),
                route(11, v4(169, 254, 0, 0), 16, v4(0, 0, 0, 0), 1),
                route(11, v4(224, 0, 0, 0), 4, v4(0, 0, 0, 0), 1),
                route(11, v4(255, 255, 255, 255), 32, v4(0, 0, 0, 0), 1),
            ],
            system_proxy: None,
        };

        let report = analyze_network(&snap, "ofVPN", None, true);
        assert!(report.conflict.is_none());
        assert!(report.corp_vpns.is_empty());
    }

    #[test]
    fn detects_third_party_proxy_default_route_takeover() {
        let snap = NetworkSnapshot {
            adapters: vec![
                adapter(2, "Ethernet", "Realtek PCIe GbE Family Controller", true),
                adapter(12, "Mihomo", "Wintun Userspace Tunnel", true),
            ],
            routes: vec![
                route(2, v4(0, 0, 0, 0), 0, v4(192, 168, 1, 1), 25),
                route(12, v4(0, 0, 0, 0), 0, v4(0, 0, 0, 0), 1),
            ],
            system_proxy: None,
        };

        let report = analyze_network(&snap, "ofVPN", None, true);
        let conflict = report.conflict.expect("应检测到第三方代理默认路由冲突");
        assert_eq!(conflict.kind, ConflictKind::DefaultRouteTakeover);
        assert_eq!(conflict.program, "Clash / Mihomo");
        assert_eq!(conflict.adapter.as_deref(), Some("Mihomo"));
        assert_eq!(conflict.message, "Clash / Mihomo 正在接管网络，请先关闭");
        assert!(report.corp_vpns.is_empty());
    }

    #[test]
    fn detects_full_tunnel_corp_vpn_via_default_and_half_routes() {
        // IPv4 双 /1 半区路由（0.0.0.0/1 + 128.0.0.0/1）
        let snap_v4_halves = NetworkSnapshot {
            adapters: vec![adapter(20, "Ethernet 2", "PANGP Virtual Ethernet Adapter", true)],
            routes: vec![
                route(20, v4(0, 0, 0, 0), 1, v4(10, 0, 0, 1), 5),
                route(20, v4(128, 0, 0, 0), 1, v4(10, 0, 0, 1), 5),
            ],
            system_proxy: None,
        };
        let report = analyze_network(&snap_v4_halves, "ofVPN", None, true);
        let conflict = report.conflict.expect("应检测到全隧道企业 VPN");
        assert_eq!(conflict.kind, ConflictKind::FullTunnelCorpVpn);
        assert_eq!(conflict.program, "GlobalProtect");
        assert_eq!(conflict.message, "公司 VPN（GlobalProtect）正在接管全部流量，请先断开它");

        // IPv6 ::/0 默认路由
        let snap_v6_default = NetworkSnapshot {
            adapters: vec![adapter(
                21,
                "Cisco",
                "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter",
                true,
            )],
            routes: vec![route(21, v6("::"), 0, v6("::"), 2)],
            system_proxy: None,
        };
        let report_v6 = analyze_network(&snap_v6_default, "ofVPN", None, true);
        let conflict_v6 = report_v6.conflict.expect("应检测到 IPv6 ::/0 全隧道企业 VPN");
        assert_eq!(conflict_v6.kind, ConflictKind::FullTunnelCorpVpn);
        assert_eq!(conflict_v6.program, "Cisco AnyConnect");

        // IPv6 双 /1 半区路由（::/1 + 8000::/1）
        let snap_v6_halves = NetworkSnapshot {
            adapters: vec![adapter(22, "FlClash", "Wintun Userspace Tunnel", true)],
            routes: vec![route(22, v6("::"), 1, v6("::"), 2), route(22, v6("8000::"), 1, v6("::"), 2)],
            system_proxy: None,
        };
        let report_v6_halves = analyze_network(&snap_v6_halves, "ofVPN", None, true);
        let conflict_v6_halves = report_v6_halves.conflict.expect("应检测到 IPv6 半区默认路由冲突");
        assert_eq!(conflict_v6_halves.kind, ConflictKind::DefaultRouteTakeover);
        assert_eq!(conflict_v6_halves.program, "FlClash");
        assert_eq!(conflict_v6_halves.message, "FlClash 正在接管网络，请先关闭");

        // An unknown tunnel with even a single /1 owns routed traffic.
        let snap_single_half = NetworkSnapshot {
            adapters: vec![adapter(23, "utun3", "", true)],
            routes: vec![route(23, v4(0, 0, 0, 0), 1, v4(0, 0, 0, 0), 5)],
            system_proxy: None,
        };
        let report_single = analyze_network(&snap_single_half, "ofVPN", None, true);
        assert!(report_single.conflict.is_some());
        assert!(report_single.corp_vpns.is_empty());
    }

    #[test]
    fn clash_split_routes_are_conflicts_not_exclusions() {
        for (alias, description, program) in [
            ("Mihomo", "Wintun Userspace Tunnel", "Clash / Mihomo"),
            ("Clash", "", "Clash / Mihomo"),
            ("Clash0", "", "Clash / Mihomo"),
            ("Mihomo1", "WSL", "Clash / Mihomo"),
            ("Meta", "Wintun Userspace Tunnel", "Clash / Mihomo"),
            ("Ethernet 5", "Meta Tunnel", "Clash / Mihomo"),
            ("Ethernet 5", "MetaTUN #2", "Clash / Mihomo"),
            ("Ethernet 5", "Meta Wintun Userspace Tunnel", "Clash / Mihomo"),
            ("Meta", "", "Clash / Mihomo"),
            ("MetaCubeX", "TUN", "Clash / Mihomo"),
            ("cLaSh-pArTy", "Wintun Userspace Tunnel", "Clash Party"),
            ("Ethernet 3", "CLASH PARTY", "Clash Party"),
            ("tun0", "mihomo-smart", "Mihomo Smart"),
            ("Clash Verge", "Wintun Userspace Tunnel", "Clash Verge"),
            ("FlClash", "", "FlClash"),
        ] {
            let mut tun = adapter(7, alias, description, true);
            tun.dns_servers.push(v4(10, 0, 0, 53));
            tun.dns_suffixes.push("example.invalid".into());
            let snap = NetworkSnapshot {
                adapters: vec![tun],
                routes: (0..64).map(|n| route(7, v4(10, n, 0, 0), 16, v4(0, 0, 0, 0), 5)).collect(),
                ..Default::default()
            };
            let report = analyze_network(&snap, "ofVPN", None, true);
            assert!(report.corp_vpns.is_empty(), "{alias} / {description}");
            let conflict = report.conflict.unwrap_or_else(|| panic!("{alias} / {description}"));
            assert_eq!(conflict.program, program);
            assert_eq!(conflict.kind, ConflictKind::DefaultRouteTakeover);
            assert_eq!(conflict.adapter.as_deref(), Some(alias));
            assert_eq!(conflict.message, format!("{program} 正在接管网络，请先关闭"));
        }
    }

    #[test]
    fn manual_coexistence_is_scoped_to_the_configured_private_routes() {
        let split = SplitTunnelSettings {
            interface: "office".into(),
            cidrs: vec!["10.4.0.0/16".into()],
            dns_server: None,
            dns_suffixes: vec![],
        };
        let mut snap = NetworkSnapshot {
            adapters: vec![adapter(7, "Office", "Wintun Userspace Tunnel", true)],
            ..Default::default()
        };
        let check = |s: &NetworkSnapshot| analyze_network_with_split(s, "ofVPN", None, true, Some(&split));
        assert_eq!(check(&snap), NetGuardReport::default());
        snap.routes.push(route(7, v4(224, 0, 0, 0), 4, v4(0, 0, 0, 0), 1));
        assert_eq!(check(&snap), NetGuardReport::default());
        snap.routes.push(route(7, v4(10, 4, 0, 0), 16, v4(0, 0, 0, 0), 5));
        assert_eq!(analyze_network(&snap, "ofVPN", None, true).conflict.unwrap().program, "Wintun");
        let allowed = check(&snap);
        assert!(allowed.conflict.is_none());
        assert_eq!(allowed.corp_vpns[0].subnets, ["10.4.0.0/16"]);
        snap.adapters[0].description = "Mihomo Wintun".into();
        assert_eq!(check(&snap).conflict.unwrap().program, "Clash / Mihomo");
        snap.adapters[0].description = "TAP-Windows Adapter V9".into();
        assert_eq!(check(&snap).corp_vpns[0].subnets, ["10.4.0.0/16"]);
        snap.routes[1].prefix_len = 15;
        assert!(check(&snap).conflict.is_some());
        snap.routes[1].prefix_len = 0;
        assert!(check(&snap).conflict.is_some());
    }

    #[test]
    fn a_known_proxy_owner_vetoes_a_shared_driver_exception_only_when_routed() {
        let split = SplitTunnelSettings {
            interface: "Office".into(),
            cidrs: vec!["10.20.0.0/16".into()],
            dns_server: None,
            dns_suffixes: vec![],
        };
        let check = |s: &NetworkSnapshot| analyze_network_with_split(s, "", None, true, Some(&split));
        for desc in ["Wintun Userspace Tunnel", "TAP-Windows Adapter V9"] {
            let mut office = adapter(7, "Office", desc, true);
            office.proxy_owner = Some("Mihomo Smart".into());
            let mut snap = NetworkSnapshot { adapters: vec![office], ..Default::default() };
            assert_eq!(check(&snap), NetGuardReport::default());
            snap.routes.push(route(7, v4(10, 20, 0, 0), 16, v4(0, 0, 0, 0), 2));
            let report = check(&snap);
            assert_eq!(report.conflict.unwrap().program, "Mihomo Smart");
            assert!(report.corp_vpns.is_empty());
            snap.adapters[0].proxy_owner = None;
            assert!(check(&snap).conflict.is_none());
            assert_eq!(check(&snap).corp_vpns[0].subnets, ["10.20.0.0/16"]);
        }
    }

    #[test]
    fn unknown_and_renamed_tunnels_never_gain_automatic_exclusions() {
        for (alias, desc, tunnel) in [
            ("Office", "TAP-Windows Adapter V9", false),
            ("Office OpenVPN", "Wintun Userspace Tunnel", true),
            ("Cisco", "sing-box Wintun", true),
            ("Office", "Userspace Tunnel", false),
            ("WSL", "Userspace Tunnel", false),
            ("Loopback", "Adapter", true),
            ("WAN Miniport (PPPoE)", "WAN Miniport (L2TP)", true),
            ("vEthernet (Default Switch)", "Wintun Userspace Tunnel", true),
            ("Teredo", "TAP-Windows Adapter V9", true),
            ("Karing", "", false),
            ("Ethernet", "Adapter", true),
            ("Mihomo", "WSL Tunnel", false),
            ("Clash", "ofVPN Virtual Adapter", false),
        ] {
            let mut a = adapter(7, alias, desc, true);
            a.tunnel = tunnel;
            a.dns_servers.push(v4(10, 0, 0, 53));
            let mut snap = NetworkSnapshot { adapters: vec![a], ..Default::default() };
            for r in [route(7, v6("2001:db8::"), 48, v6("::"), 1), route(7, v4(10, 1, 0, 0), 16, v4(0, 0, 0, 0), 1)] {
                snap.routes = vec![r];
                let report = analyze_network(&snap, "ofVPN", None, true);
                assert!(report.conflict.is_some() && report.corp_vpns.is_empty(), "{alias}/{desc}");
            }
        }
    }

    #[test]
    fn aggregate_routes_by_family_and_detect_gaps() {
        let mut snap =
            NetworkSnapshot { adapters: vec![adapter(7, "Office", "Cisco AnyConnect", true)], ..Default::default() };
        for v6_family in [false, true] {
            let quarter = |n: u8| {
                let addr =
                    if v6_family { IpAddr::from((u128::from(n) << 126).to_be_bytes()) } else { v4(n * 64, 0, 0, 0) };
                route(7, addr, 2, if v6_family { v6("::") } else { v4(0, 0, 0, 0) }, 1)
            };
            snap.routes = vec![quarter(0), quarter(1), quarter(1), quarter(3)];
            // The first IPv6 quarter already includes the whole global 2000::/3.
            if v6_family {
                snap.routes[0] = quarter(2);
            }
            let partial = analyze_network(&snap, "ofVPN", None, false);
            assert_eq!(partial, NetGuardReport::default());
            snap.routes.push(quarter(if v6_family { 0 } else { 2 }));
            let report = analyze_network(&snap, "ofVPN", None, false);
            assert_eq!(report.conflict.unwrap().kind, ConflictKind::FullTunnelCorpVpn);
            assert!(report.corp_vpns.is_empty());
            snap.routes[0].prefix_len = 1;
            assert!(analyze_network(&snap, "ofVPN", None, false).conflict.is_some());
        }
    }

    #[test]
    fn internet_routes_with_lan_holes_or_global_ipv6_are_full_tunnels() {
        for desc in ["WireGuard Tunnel", "Tailscale Tunnel", "Cisco AnyConnect", "PANGP Virtual Ethernet Adapter"] {
            let mut snap = NetworkSnapshot {
                adapters: vec![adapter(7, "Office", desc, true)],
                // Omit even the containing /8s for private, CGNAT and link-local networks.
                routes: (1..224)
                    .filter(|a| ![10, 100, 127, 169, 172, 192].contains(a))
                    .map(|a| route(7, v4(a, 0, 0, 0), 8, v4(0, 0, 0, 0), 5))
                    .collect(),
                ..Default::default()
            };
            snap.routes.push(route(7, v4(100, 64, 0, 0), 10, v4(0, 0, 0, 0), 5));
            for ipv6 in [false, true] {
                if ipv6 {
                    snap.routes = vec![route(7, v6("2000::"), 3, v6("::"), 5)];
                }
                let report = analyze_network(&snap, "", None, false);
                assert_eq!(report.conflict.unwrap().kind, ConflictKind::FullTunnelCorpVpn, "{desc}");
                assert!(report.corp_vpns.is_empty());
            }
        }
    }

    #[test]
    fn corporate_coverage_is_unioned_across_active_interfaces_only() {
        let mut snap = NetworkSnapshot {
            adapters: vec![
                adapter(7, "Office", "Cisco AnyConnect", true),
                adapter(8, "Work", "WireGuard Tunnel", true),
            ],
            ..Default::default()
        };
        for routes in [
            vec![
                route(7, v4(0, 0, 0, 0), 2, v4(0, 0, 0, 0), 3),
                route(7, v4(128, 0, 0, 0), 2, v4(0, 0, 0, 0), 3),
                route(8, v4(64, 0, 0, 0), 2, v4(0, 0, 0, 0), 5),
                route(8, v4(192, 0, 0, 0), 2, v4(0, 0, 0, 0), 5),
            ],
            vec![route(7, v6("2000::"), 4, v6("::"), 3), route(8, v6("3000::"), 4, v6("::"), 5)],
        ] {
            snap.routes = routes;
            snap.adapters[1].oper_up = false;
            assert!(analyze_network(&snap, "", None, true).conflict.is_none());
            snap.adapters[1].oper_up = true;
            let report = analyze_network(&snap, "", None, true);
            assert_eq!(report.conflict.unwrap().kind, ConflictKind::FullTunnelCorpVpn);
            assert!(report.corp_vpns.is_empty());
        }
    }

    #[test]
    fn office_networks_and_resolvers_can_be_public_unicast() {
        let mut office = adapter(8, "Office", "Cisco AnyConnect", true);
        office.dns_servers = vec![
            v4(203, 0, 113, 53),
            v6("2001:db8:1::53"),
            v4(203, 0, 113, 53),
            v4(255, 255, 255, 255),
            v4(224, 0, 0, 1),
            v6("ff02::1"),
            v6("::"),
            v6("::ffff:127.0.0.1"),
        ];
        let snap = NetworkSnapshot {
            adapters: vec![office],
            routes: vec![
                route(8, v4(203, 0, 113, 1), 24, v4(0, 0, 0, 0), 1),
                route(8, v6("2001:db8:1::1"), 48, v6("::"), 1),
                route(8, v4(172, 19, 0, 0), 30, v4(0, 0, 0, 0), 1),
            ],
            ..Default::default()
        };
        let report = analyze_network(&snap, "", None, true);
        assert!(report.conflict.is_none());
        assert_eq!(report.corp_vpns[0].subnets, ["2001:db8:1::/48", "203.0.113.0/24"]);
        assert_eq!(report.corp_vpns[0].dns_servers, ["203.0.113.53", "2001:db8:1::53"]);
    }

    #[test]
    fn split_vpns_keep_only_their_own_routes() {
        for (alias, description, program) in [
            ("Ethernet 2", "Cisco AnyConnect Secure Mobility Client", "Cisco AnyConnect"),
            ("GlobalProtect", "PANGP Virtual Ethernet Adapter", "GlobalProtect"),
            ("fortissl", "Fortinet SSL VPN Virtual Ethernet Adapter", "FortiClient"),
            ("Office", "OpenVPN Wintun", "OpenVPN"),
            ("Office", "OpenVPN Data Channel Offload", "OpenVPN"),
            ("Meta Office", "Cisco AnyConnect", "Cisco AnyConnect"),
            ("Clash VPN", "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter", "Cisco AnyConnect"),
            ("Meta", "PANGP Virtual Ethernet Adapter", "GlobalProtect"),
            ("Clash VPN", "Fortinet SSL VPN Virtual Ethernet Adapter", "FortiClient"),
            ("Clashroom", "PANGP Virtual Ethernet Adapter", "GlobalProtect"),
        ] {
            let mut vpn = adapter(8, alias, description, true);
            vpn.dns_servers.push(v4(10, 1, 0, 53));
            let mut snap = NetworkSnapshot {
                adapters: vec![vpn, adapter(7, "Mihomo", "Wintun Userspace Tunnel", true)],
                routes: vec![route(8, v4(10, 1, 0, 0), 16, v4(0, 0, 0, 0), 5)],
                ..Default::default()
            };
            let idle = analyze_network(&snap, "ofVPN", None, true);
            assert!(idle.conflict.is_none());
            assert_eq!(idle.corp_vpns.len(), 1);
            assert_eq!(idle.corp_vpns[0].name, program);
            assert_eq!(idle.corp_vpns[0].subnets, ["10.1.0.0/16"]);
            assert_eq!(idle.corp_vpns[0].dns_servers, ["10.1.0.53"]);
            snap.routes.push(route(7, v6("2001:db8::"), 48, v6("::"), 3));
            let both = analyze_network(&snap, "ofVPN", None, true);
            assert_eq!(both.conflict.unwrap().program, "Clash / Mihomo");
            assert_eq!(both.corp_vpns, idle.corp_vpns);
        }
    }

    #[test]
    fn system_proxy_conflict_detection_and_exclusions() {
        // Clash 端口 7890
        let snap_clash = NetworkSnapshot {
            system_proxy: Some(SystemProxyInfo { enabled: true, server: "127.0.0.1:7890".into() }),
            ..Default::default()
        };
        let rep = analyze_network(&snap_clash, "ofVPN", Some(17890), true);
        let c = rep.conflict.expect("应检测到 Clash 系统代理冲突");
        assert_eq!(c.kind, ConflictKind::SystemProxyTakeover);
        assert_eq!(c.program, "Clash");
        assert_eq!(c.adapter, None);
        assert_eq!(c.message, "Clash（127.0.0.1:7890）正在接管系统代理，请先关闭");

        // check_sysproxy = false 时不报告系统代理冲突
        assert!(analyze_network(&snap_clash, "ofVPN", Some(17890), false).conflict.is_none());

        // http=...;https=... 多协议格式 + v2rayN 端口 10809
        let snap_v2ray = NetworkSnapshot {
            system_proxy: Some(SystemProxyInfo {
                enabled: true,
                server: "http=127.0.0.1:10809;https=127.0.0.1:10809".into(),
            }),
            ..Default::default()
        };
        let c_v2ray = analyze_network(&snap_v2ray, "ofVPN", Some(17890), true).conflict.unwrap();
        assert_eq!(c_v2ray.program, "v2rayN");
        assert_eq!(c_v2ray.message, "v2rayN（http=127.0.0.1:10809;https=127.0.0.1:10809）正在接管系统代理，请先关闭");

        // Nekoray 端口 2080
        let snap_neko = NetworkSnapshot {
            system_proxy: Some(SystemProxyInfo { enabled: true, server: "http://localhost:2080".into() }),
            ..Default::default()
        };
        let c_neko = analyze_network(&snap_neko, "ofVPN", None, true).conflict.unwrap();
        assert_eq!(c_neko.program, "Nekoray");

        // 未知端口 -> 外部代理
        let snap_other = NetworkSnapshot {
            system_proxy: Some(SystemProxyInfo { enabled: true, server: "proxy.corp.com:8080".into() }),
            ..Default::default()
        };
        let c_other = analyze_network(&snap_other, "ofVPN", Some(17890), true).conflict.unwrap();
        assert_eq!(c_other.program, "外部代理");
        assert_eq!(c_other.message, "外部代理（proxy.corp.com:8080）正在接管系统代理，请先关闭");

        // 自身代理端口（127.0.0.1 / localhost / [::1] / 多协议格式）均不应冲突
        for self_server in
            ["127.0.0.1:17890", "localhost:17890", "[::1]:17890", "http=127.0.0.1:17890;https=localhost:17890"]
        {
            let snap_self = NetworkSnapshot {
                system_proxy: Some(SystemProxyInfo { enabled: true, server: self_server.into() }),
                ..Default::default()
            };
            assert!(
                analyze_network(&snap_self, "ofVPN", Some(17890), true).conflict.is_none(),
                "自身代理 {self_server} 不应触发冲突"
            );
        }

        // 非环回地址即使端口相同也视为外部代理冲突
        let snap_non_loopback = NetworkSnapshot {
            system_proxy: Some(SystemProxyInfo { enabled: true, server: "192.168.1.9:17890".into() }),
            ..Default::default()
        };
        assert!(analyze_network(&snap_non_loopback, "ofVPN", Some(17890), true).conflict.is_some());

        // 未启用或 server 为空不冲突
        let snap_disabled = NetworkSnapshot {
            system_proxy: Some(SystemProxyInfo { enabled: false, server: "127.0.0.1:7890".into() }),
            ..Default::default()
        };
        assert!(analyze_network(&snap_disabled, "ofVPN", None, true).conflict.is_none());

        let snap_empty = NetworkSnapshot {
            system_proxy: Some(SystemProxyInfo { enabled: true, server: "   ".into() }),
            ..Default::default()
        };
        assert!(analyze_network(&snap_empty, "ofVPN", None, true).conflict.is_none());

        // 默认路由冲突优先于系统代理冲突
        let snap_both = NetworkSnapshot {
            adapters: vec![adapter(30, "Clash Verge", "Wintun Userspace Tunnel", true)],
            routes: vec![route(30, v4(0, 0, 0, 0), 0, v4(0, 0, 0, 0), 1)],
            system_proxy: Some(SystemProxyInfo { enabled: true, server: "127.0.0.1:7897".into() }),
        };
        let both_conflict = analyze_network(&snap_both, "ofVPN", Some(17890), true).conflict.unwrap();
        assert_eq!(both_conflict.kind, ConflictKind::DefaultRouteTakeover);
        assert_eq!(both_conflict.program, "Clash Verge");
    }

    #[test]
    fn route_matching_supports_luid_only_and_index_only() {
        let mut by_luid = adapter(0, "WireGuard", "WireGuard Tunnel", true);
        by_luid.luid = 999_001;

        let mut by_index = adapter(42, "Tailscale", "Tailscale Tunnel", true);
        by_index.luid = 0;

        let snap = NetworkSnapshot {
            adapters: vec![by_luid, by_index],
            routes: vec![
                RouteEntry {
                    interface_index: 0,
                    interface_luid: 999_001,
                    destination: v4(10, 20, 0, 0),
                    prefix_len: 16,
                    next_hop: v4(10, 20, 0, 1),
                    metric: 5,
                },
                RouteEntry {
                    interface_index: 42,
                    interface_luid: 0,
                    destination: v4(100, 64, 0, 0),
                    prefix_len: 10,
                    next_hop: v4(0, 0, 0, 0),
                    metric: 5,
                },
            ],
            system_proxy: None,
        };

        let report = analyze_network(&snap, "ofVPN", None, false);
        assert!(report.conflict.is_none());
        assert_eq!(report.corp_vpns.len(), 2);
        assert_eq!(report.corp_vpns[0].name, "WireGuard");
        assert_eq!(report.corp_vpns[0].subnets, vec!["10.20.0.0/16"]);
        assert_eq!(report.corp_vpns[1].name, "Tailscale");
        assert_eq!(report.corp_vpns[1].subnets, vec!["100.64.0.0/10"]);
    }

    #[test]
    fn detects_split_tunnel_corp_vpn_with_normalization_and_endpoint_ips() {
        let phys = adapter(2, "Ethernet", "Intel(R) Ethernet Connection I219-V", true);

        let mut gp = adapter(15, "Ethernet 2", "PANGP Virtual Ethernet Adapter", true);
        gp.unicast_addrs = vec![v4(10, 88, 0, 2), v6("fd00:88::2")];
        gp.dns_servers = vec![v4(127, 0, 0, 1), v4(10, 50, 0, 53), v4(10, 50, 0, 53), v6("::1"), v6("fd00:50::53")];
        gp.dns_suffixes = vec![
            " .Corp.Com. ".into(),
            ".local".into(),
            "LAN".into(),
            "".into(),
            "corp.com".into(),
            "internal.corp.local.".into(),
        ];

        let snap = NetworkSnapshot {
            adapters: vec![phys, gp],
            routes: vec![
                // 物理网卡默认路由与 VPN 公网网关 /32 路由
                route(2, v4(0, 0, 0, 0), 0, v4(192, 168, 1, 1), 25),
                route(2, v4(203, 0, 113, 10), 32, v4(192, 168, 1, 1), 5),
                // next_hop 为 unspecified 或私有地址的 /32 路由不应被当作公网网关端点
                route(2, v4(198, 51, 100, 2), 32, v4(0, 0, 0, 0), 5),
                route(2, v4(192, 168, 1, 50), 32, v4(192, 168, 1, 1), 5),
                // GlobalProtect 分流内网路由（含非规范主机位与重复项）
                route(15, v4(10, 50, 1, 99), 16, v4(10, 88, 0, 1), 10),
                route(15, v4(10, 50, 2, 1), 16, v4(10, 88, 0, 1), 10),
                route(15, v4(172, 22, 3, 4), 24, v4(10, 88, 0, 1), 10),
                route(15, v6("fd00:50::abcd"), 48, v6("::"), 10),
                // 应被排除的噪声路由
                route(15, v4(10, 88, 0, 2), 32, v4(0, 0, 0, 0), 1),
                route(15, v6("fd00:88::2"), 128, v6("::"), 1),
                route(15, v4(127, 0, 0, 0), 8, v4(0, 0, 0, 0), 1),
                route(15, v6("::1"), 128, v6("::"), 1),
                route(15, v4(169, 254, 0, 0), 16, v4(0, 0, 0, 0), 1),
                route(15, v6("fe80::1"), 64, v6("::"), 1),
                route(15, v4(224, 0, 0, 0), 4, v4(0, 0, 0, 0), 1),
                route(15, v6("ff02::1"), 128, v6("::"), 1),
                route(15, v4(255, 255, 255, 255), 32, v4(0, 0, 0, 0), 1),
                route(15, v4(0, 0, 0, 0), 1, v4(0, 0, 0, 0), 1),
            ],
            system_proxy: None,
        };

        let report = analyze_network(&snap, "ofVPN", Some(17890), true);
        assert!(report.conflict.is_none());
        assert_eq!(report.corp_vpns.len(), 1);

        let vpn = &report.corp_vpns[0];
        assert_eq!(vpn.name, "GlobalProtect");
        assert_eq!(vpn.interface, "Ethernet 2");
        assert_eq!(vpn.subnets, vec!["10.50.0.0/16", "172.22.3.0/24", "fd00:50::/48"]);
        assert_eq!(vpn.dns_servers, vec!["10.50.0.53", "fd00:50::53"]);
        assert_eq!(vpn.dns_suffixes, vec!["corp.com", "internal.corp.local"]);
        assert_eq!(vpn.endpoint_ips, vec!["203.0.113.10"]);
        assert_eq!(
            vpn.summary_zh(),
            "检测到公司 VPN（GlobalProtect），内网 3 个网段、corp.com、internal.corp.local 已自动绕开"
        );
    }

    #[test]
    fn summary_zh_formats_with_and_without_suffixes() {
        let with_one = DetectedCorpVpn {
            name: "GlobalProtect".into(),
            interface: "Ethernet 2".into(),
            subnets: vec!["10.0.0.0/8".into(), "172.20.0.0/16".into(), "192.168.100.0/24".into()],
            dns_servers: vec!["10.0.0.53".into()],
            dns_suffixes: vec!["corp.com".into()],
            endpoint_ips: Vec::new(),
        };
        assert_eq!(with_one.summary_zh(), "检测到公司 VPN（GlobalProtect），内网 3 个网段、corp.com 已自动绕开");

        let without = DetectedCorpVpn { dns_suffixes: Vec::new(), ..with_one };
        assert_eq!(without.summary_zh(), "检测到公司 VPN（GlobalProtect），内网 3 个网段已自动绕开");
    }

    #[test]
    fn friendly_adapter_name_covers_known_products_and_fallbacks() {
        let cases = [
            ("Ethernet 2", "PANGP Virtual Ethernet Adapter", "GlobalProtect", true),
            ("GlobalProtect", "", "GlobalProtect", false),
            ("Ethernet 3", "Cisco AnyConnect Secure Mobility Client", "Cisco AnyConnect", true),
            ("fortissl", "Fortinet SSL VPN Virtual Ethernet Adapter", "FortiClient", true),
            ("Pulse", "Ivanti Secure Access", "Pulse Secure", true),
            ("EasyConnect", "Sangfor SSL VPN", "EasyConnect", true),
            ("Clash Verge", "Wintun Userspace Tunnel", "Clash Verge", false),
            ("FlClash", "Wintun Userspace Tunnel", "FlClash", false),
            ("Mihomo", "Wintun Userspace Tunnel", "Clash / Mihomo", false),
            ("Clash", "Wintun Userspace Tunnel", "Clash / Mihomo", false),
            ("v2rayN", "Wintun Userspace Tunnel", "v2rayN", false),
            ("wg0", "WireGuard Tunnel", "WireGuard", true),
            ("Ethernet 4", "TAP-Windows Adapter V9", "TAP", false),
            ("Tailscale", "Tailscale Tunnel", "Tailscale", true),
            ("ZeroTier One", "ZeroTier Virtual Port", "ZeroTier", true),
            ("utun5", "", "utun5", false),
            ("", "Custom Virtual Adapter", "Custom Virtual Adapter", false),
        ];

        for (alias, desc, expected_name, expected_corp) in cases {
            assert_eq!(
                friendly_adapter_name(alias, desc),
                (expected_name.to_string(), expected_corp),
                "alias={alias:?}, desc={desc:?}"
            );
        }
    }

    #[test]
    fn normalize_cidr_and_safe_exclude_validation() {
        assert_eq!(normalize_cidr("10.1.2.3/8").as_deref(), Some("10.0.0.0/8"));
        assert_eq!(normalize_cidr(" 192.168.1.42/24 ").as_deref(), Some("192.168.1.0/24"));
        assert_eq!(normalize_cidr("10.0.0.1").as_deref(), Some("10.0.0.1/32"));
        assert_eq!(normalize_cidr("2001:db8:1::9/48").as_deref(), Some("2001:db8:1::/48"));
        assert_eq!(normalize_cidr("10.0.0.1/33"), None);
        assert_eq!(normalize_cidr("2001:db8::/129"), None);
        assert_eq!(normalize_cidr("invalid"), None);
        assert_eq!(normalize_cidr(""), None);

        // 安全排除项应返回 true
        for safe in ["10.0.0.0/8", "172.20.0.0/16", "192.168.100.5/24", "203.0.113.10/32", "fd00:1234::/48"] {
            assert!(is_safe_exclude_cidr(safe), "{safe} 应当被允许");
        }

        // 危险或无效项应返回 false
        for unsafe_cidr in [
            "",
            "not-a-cidr",
            "0.0.0.0/0",
            "0.0.0.0/1",
            "128.0.0.0/1",
            "::/0",
            "::/1",
            "8000::/1",
            "127.0.0.0/8",
            "127.0.0.1/32",
            "::1/128",
            "172.19.0.0/30",
            "172.19.0.1/32",
            "172.19.0.0/24",
            "fdfe:dcba:9876::/126",
            "fdfe:dcba:9876::1/128",
        ] {
            assert!(!is_safe_exclude_cidr(unsafe_cidr), "{unsafe_cidr} 应当被拒绝");
        }
    }

    #[test]
    fn serde_camel_case_and_defaults() {
        let overrides: CorpVpnManualOverrides = serde_json::from_str("{}").unwrap();
        assert!(overrides.extra_cidrs.is_empty());
        assert!(overrides.extra_domains.is_empty());

        let report = NetGuardReport {
            conflict: Some(ConflictInfo {
                kind: ConflictKind::FullTunnelCorpVpn,
                program: "GlobalProtect".into(),
                adapter: Some("Ethernet 2".into()),
                detail: "0.0.0.0/0".into(),
                message: "公司 VPN（GlobalProtect）正在接管全部流量，请先断开它".into(),
            }),
            corp_vpns: vec![DetectedCorpVpn {
                name: "WireGuard".into(),
                interface: "wg0".into(),
                subnets: vec!["10.10.0.0/16".into()],
                dns_servers: vec!["10.10.0.1".into()],
                dns_suffixes: vec!["corp.example".into()],
                endpoint_ips: vec!["203.0.113.5".into()],
            }],
        };

        let val = serde_json::to_value(&report).unwrap();
        assert_eq!(val["conflict"]["kind"], "fullTunnelCorpVpn");
        assert_eq!(val["corpVpns"][0]["dnsServers"][0], "10.10.0.1");
        assert_eq!(val["corpVpns"][0]["dnsSuffixes"][0], "corp.example");
        assert_eq!(val["corpVpns"][0]["endpointIps"][0], "203.0.113.5");
    }
}
