use ofvpn_core::split_tunnel::DATA_TAG;
use serde_json::Value;
use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

/// 校验 Windows 网卡别名（UTF-16 NUL 结尾缓冲区）与目标名称在大小写不敏感语义下完全一致。
fn alias_matches_utf16(alias_buf: &[u16], name: &str) -> bool {
    let len = alias_buf.iter().position(|&c| c == 0).unwrap_or(alias_buf.len());
    let actual = String::from_utf16_lossy(&alias_buf[..len]);
    actual.eq_ignore_ascii_case(name) || actual.to_lowercase() == name.to_lowercase()
}

/// The binder enforces the alias at every dial. Refuse a cold apply before touching the old
/// core if Windows already knows the configured interface is unavailable.
pub(super) fn verify(config: &Value) -> Result<(), String> {
    let Some(name) = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|o| o["tag"] == DATA_TAG)
        .and_then(|o| o["bind_interface"].as_str())
    else {
        return Ok(());
    };
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: MIB_IF_ROW2 is a plain Win32 struct. Its inputs are a zero-initialized row and
    // a valid NET_LUID obtained from the null-terminated alias.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    let alias = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut row.InterfaceLuid) };
    if alias != 0
        || unsafe { GetIfEntry2(&mut row) } != 0
        || row.OperStatus != IfOperStatusUp
        || !alias_matches_utf16(&row.Alias, name)
    {
        return Err(format!("共存网卡「{name}」不存在或未连接"));
    }
    // IF_TYPE_SOFTWARE_LOOPBACK from ifdef.h. Its alias can differ from the usual name.
    if row.Type == 24 {
        return Err("不能使用环回网卡作为共存网卡".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::alias_matches_utf16;

    fn buf(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = s.encode_utf16().collect();
        v.resize(257, 0);
        v
    }

    #[test]
    fn alias_matching_is_case_insensitive_and_exact() {
        assert!(alias_matches_utf16(&buf("Ethernet"), "ethernet"));
        assert!(alias_matches_utf16(&buf("Wi-Fi"), "WI-FI"));
        assert!(alias_matches_utf16(&buf("公司 VPN"), "公司 vpn"));
        assert!(!alias_matches_utf16(&buf("Ethernet 2"), "Ethernet"));
        assert!(!alias_matches_utf16(&buf("Ethernet"), "Ethernet 2"));
    }
}
