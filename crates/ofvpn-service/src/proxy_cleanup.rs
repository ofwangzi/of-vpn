//! 跨用户卸载时的系统代理特征识别与 WinINet `DefaultConnectionSettings` 清理纯函数。
//!
//! 当标准用户通过另一名管理员账户的“过肩 UAC”卸载时，`ofvpn-service.exe uninstall` 的进程令牌
//! 属于管理员账户而非原桌面用户；借助服务保存的 `OwnerSid`，可通过可测试的纯逻辑精确识别并清理
//! `HKEY_USERS\<OwnerSid>` 下仅属于 ofVPN 的残留代理设置，避免误伤第三方代理或原 PAC 配置。

const PROXY_TYPE_DIRECT: u32 = 1;
const PROXY_TYPE_PROXY: u32 = 2;
const PROXY_TYPE_AUTO_PROXY_URL: u32 = 4;
const PROXY_TYPE_AUTO_DETECT: u32 = 8;

/// 与 `ofvpn-client::sysproxy::bypass()` 完全一致的绕过列表，用于准确识别 ofVPN 写入的代理。
pub fn ofvpn_bypass() -> String {
    let mut v = vec!["localhost".to_string(), "127.*".into(), "10.*".into()];
    v.extend((16..=31).map(|i| format!("172.{i}.*")));
    v.extend([
        "192.168.*".into(),
        "169.254.*".into(),
        "[::1]".into(),
        "*.local".into(),
        "<local>".into(),
    ]);
    v.join(";")
}

/// 仅当注册表中的代理设置明确具备 ofVPN 特征（启用回环 `127.0.0.1:<port>`、绕过列表精确匹配、
/// 且未设置 PAC）时返回 `true`，防止卸载误清其他客户端的代理。
pub fn is_ofvpn_proxy_settings(
    enable: u32,
    server: Option<&str>,
    bypass: Option<&str>,
    pac_url: Option<&str>,
) -> bool {
    if enable == 0 {
        return false;
    }
    if pac_url.is_some_and(|u| !u.trim().is_empty()) {
        return false;
    }
    let port_ok = server
        .and_then(|s| s.trim().strip_prefix("127.0.0.1:"))
        .is_some_and(|p| p.parse::<u16>().is_ok_and(|port| port > 0));
    port_ok && bypass.map(str::trim) == Some(ofvpn_bypass().as_str())
}

/// 清理 WinINet `DefaultConnectionSettings` 二进制项中的 `PROXY_TYPE_PROXY` 标志位并递增版本号计数器。
///
/// 二进制头部前 12 字节为小端 `u32`：
/// - `0..4`: 结构体版本（WinINet 为 `0x46` 或兼容旧版 `0x3C`）
/// - `4..8`: 递增计数器（WinINet 据此检测变更）
/// - `8..12`: `PROXY_TYPE_*` 位掩码
///
/// 若当前包含 PAC/WPAD、未设置 `PROXY` 位、版本未知或长度不足 12 字节，则返回 `None` 保持原样。
pub fn clear_default_connection_settings_proxy_flag(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 12 {
        return None;
    }
    let version = u32::from_le_bytes(blob[0..4].try_into().ok()?);
    if !matches!(version, 0x3C | 0x46) {
        return None;
    }
    let counter = u32::from_le_bytes(blob[4..8].try_into().ok()?);
    let flags = u32::from_le_bytes(blob[8..12].try_into().ok()?);
    if flags & PROXY_TYPE_PROXY == 0 || flags & (PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT) != 0 {
        return None;
    }
    let mut out = blob.to_vec();
    out[4..8].copy_from_slice(&counter.wrapping_add(1).to_le_bytes());
    out[8..12].copy_from_slice(&((flags & !PROXY_TYPE_PROXY) | PROXY_TYPE_DIRECT).to_le_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_only_genuine_ofvpn_proxy_settings() {
        let bp = ofvpn_bypass();
        assert!(is_ofvpn_proxy_settings(1, Some("127.0.0.1:17890"), Some(&bp), None));
        assert!(is_ofvpn_proxy_settings(1, Some("127.0.0.1:20000"), Some(&bp), Some("")));
        assert!(!is_ofvpn_proxy_settings(0, Some("127.0.0.1:17890"), Some(&bp), None));
        assert!(!is_ofvpn_proxy_settings(
            1,
            Some("127.0.0.1:7890"),
            Some("<local>"),
            None
        ));
        assert!(!is_ofvpn_proxy_settings(
            1,
            Some("127.0.0.1:17890"),
            Some(&bp),
            Some("http://corp.example/proxy.pac")
        ));
        assert!(!is_ofvpn_proxy_settings(1, Some("127.0.0.1:notaport"), Some(&bp), None));
    }

    #[test]
    fn clears_proxy_flag_and_bumps_counter_in_default_connection_settings() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&0x46u32.to_le_bytes());
        blob.extend_from_slice(&7u32.to_le_bytes());
        blob.extend_from_slice(&(PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY).to_le_bytes());
        blob.extend_from_slice(&[0u8; 16]);

        let patched = clear_default_connection_settings_proxy_flag(&blob).expect("should patch");
        assert_eq!(u32::from_le_bytes(patched[4..8].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(patched[8..12].try_into().unwrap()), PROXY_TYPE_DIRECT);

        // 存在 PAC/WPAD 时必须跳过，避免破坏其他客户端或企业环境配置
        let mut pac_blob = blob.clone();
        pac_blob[8..12].copy_from_slice(&(PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY | PROXY_TYPE_AUTO_PROXY_URL).to_le_bytes());
        assert!(clear_default_connection_settings_proxy_flag(&pac_blob).is_none());

        assert!(clear_default_connection_settings_proxy_flag(&[0u8; 8]).is_none());
    }
}
