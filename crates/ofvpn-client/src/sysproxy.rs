//! Per-user Windows system proxy for the "仅系统代理" / "两者都开" takeover modes (P0-2).
//!
//! The unprivileged client — never the SYSTEM service or the core — points the current user's
//! WinINet proxy (the "LAN settings" every proxy-aware app reads) at the core's loopback mixed
//! inbound. Rules:
//! * The previous settings are saved to `sysproxy-backup.json` *before* anything is changed, so
//!   a crash can be undone on the next start; a backup that already exists is never overwritten
//!   (re-applying after drift keeps the user's original settings).
//! * Applying turns auto-detect (WPAD) and any PAC script off: both take precedence over a manual
//!   proxy in WinINet and would silently bypass ofVPN.
//! * Restoring puts the saved settings back only while the system proxy is still ours; if another
//!   program changed it meanwhile, its settings are left alone.
//! * LAN / loopback destinations bypass the proxy (they are direct in the core too).
//!
//! Windows parts NEED REAL-WINDOWS TESTING. Other OSes use an in-memory backend (dev / tests).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// WinINet per-connection flags (PROXY_TYPE_*).
pub const DIRECT: u32 = 1;
pub const PROXY: u32 = 2;
pub const AUTO_PROXY_URL: u32 = 4;
pub const AUTO_DETECT: u32 = 8;

/// Bypass list: loopback, RFC 1918, link-local names and plain host names (`<local>`).
pub fn bypass() -> String {
    let mut v = vec!["localhost".to_string(), "127.*".into(), "10.*".into()];
    v.extend((16..=31).map(|i| format!("172.{i}.*")));
    v.extend(["192.168.*".into(), "169.254.*".into(), "[::1]".into(), "*.local".into(), "<local>".into()]);
    v.join(";")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProxyState {
    pub flags: u32,
    pub server: Option<String>,
    pub bypass: Option<String>,
    pub autoconfig_url: Option<String>,
}

impl ProxyState {
    pub fn ours(port: u16) -> ProxyState {
        ProxyState { flags: DIRECT | PROXY, server: Some(format!("127.0.0.1:{port}")), bypass: Some(bypass()), autoconfig_url: None }
    }
    /// Set by ofVPN (any port): loopback manual proxy with our bypass list, no PAC / WPAD.
    fn is_ours(&self) -> bool {
        self.flags & (AUTO_PROXY_URL | AUTO_DETECT) == 0
            && self.flags & PROXY != 0
            && self.server.as_deref().is_some_and(|s| s.starts_with("127.0.0.1:"))
            && self.bypass.as_deref() == Some(bypass().as_str())
    }
}

/// Reads / writes the current user's system proxy.
pub trait ProxyBackend: Send + Sync {
    fn read(&self) -> Result<ProxyState, String>;
    fn write(&self, s: &ProxyState) -> Result<(), String>;
}

pub struct SysProxy {
    backend: Box<dyn ProxyBackend>,
    backup_path: PathBuf,
}

impl SysProxy {
    pub fn new(backend: Box<dyn ProxyBackend>, backup_path: PathBuf) -> SysProxy {
        SysProxy { backend, backup_path }
    }

    /// Platform backend (Windows: WinINet; elsewhere in-memory).
    pub fn platform(backup_path: PathBuf) -> SysProxy {
        #[cfg(all(windows, not(test)))]
        let b: Box<dyn ProxyBackend> = Box::new(win::WinInet);
        #[cfg(any(not(windows), test))]
        let b: Box<dyn ProxyBackend> = Box::new(MemoryBackend::default());
        SysProxy::new(b, backup_path)
    }

    fn displaced_backup_path(&self) -> PathBuf {
        self.backup_path.with_extension("displaced.json")
    }

    fn read_state_file(path: &std::path::Path) -> Option<ProxyState> {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok())
    }

    fn write_state_file(path: &std::path::Path, state: &ProxyState) -> Result<(), String> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("system proxy backup: {e}"))?;
        }
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
        let write_res = std::fs::write(&tmp, serde_json::to_vec(state).map_err(|e| e.to_string())?)
            .and_then(|_| std::fs::rename(&tmp, path));
        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        write_res.map_err(|e| format!("system proxy backup: {e}"))
    }

    fn backup(&self) -> Option<ProxyState> {
        Self::read_state_file(&self.backup_path)
    }

    /// A backup exists: ofVPN changed the system proxy and has not restored it yet.
    pub fn pending(&self) -> bool {
        self.backup_path.exists()
    }

    /// Points the system proxy at `127.0.0.1:port` and checks it took effect.
    pub fn apply(&self, port: u16) -> Result<(), String> {
        let displaced_path = self.displaced_backup_path();
        let created_backup = self.backup().is_none();
        if created_backup {
            let cur = self.backend.read()?;
            // 若当前仍是 ofVPN 残留且之前保留过被第三方覆盖前的快照，优先继承该原始用户配置。
            let keep = if cur.is_ours() {
                Self::read_state_file(&displaced_path)
                    .unwrap_or(ProxyState { flags: DIRECT, ..Default::default() })
            } else {
                cur
            };
            Self::write_state_file(&self.backup_path, &keep)?;
        }
        if let Err(e) = self.backend.write(&ProxyState::ours(port)) {
            if created_backup {
                let _ = std::fs::remove_file(&self.backup_path);
            }
            return Err(e);
        }
        if !self.is_applied(port) {
            if created_backup {
                let _ = std::fs::remove_file(&self.backup_path);
            }
            return Err("system proxy did not take effect".into());
        }
        if created_backup {
            let _ = std::fs::remove_file(&displaced_path);
        }
        Ok(())
    }

    /// Whether the system proxy currently points at our listener on `port`.
    pub fn is_applied(&self, port: u16) -> bool {
        self.backend.read().is_ok_and(|s| s == ProxyState::ours(port))
    }

    /// Restores the saved settings (only if the current ones are still ours). Ok(false): nothing
    /// was applied.
    pub fn restore(&self) -> Result<bool, String> {
        let Some(saved) = self.backup() else {
            let _ = std::fs::remove_file(&self.backup_path); // unreadable backup
            return Ok(false);
        };
        let displaced_path = self.displaced_backup_path();
        if self.backend.read()?.is_ours() {
            self.backend.write(&saved)?;
            let _ = std::fs::remove_file(&displaced_path);
            let _ = std::fs::remove_file(&self.backup_path);
        } else {
            // 第三方已改写系统代理。原子移动快照；失败时原备份仍在，留给下次重试。
            // 当前代理不是我们的，所以移动失败不算还原失败（否则会误导用户去关闭别人的代理）。
            match std::fs::rename(&self.backup_path, &displaced_path) {
                Ok(()) => log::warn!(
                    "system proxy changed by another app; displaced original backup to {}",
                    displaced_path.display()
                ),
                Err(e) => log::warn!("failed to preserve displaced system proxy backup: {e}"),
            }
        }
        Ok(true)
    }

    /// 卸载兜底清理：优先依据备份恢复原有系统代理；即使活跃备份已移交隔离或丢失，若当前系统代理仍明确指向
    /// ofVPN 特征配置（回环代理 + 完整 bypass 列表且无 PAC/WPAD），则优先还原隔离的原配置快照或复原为直连模式。
    pub fn restore_any_leftover(&self) -> bool {
        if self.backup().is_some() {
            return self.restore().unwrap_or(false);
        }
        let _ = std::fs::remove_file(&self.backup_path);
        let displaced_path = self.displaced_backup_path();
        if let Ok(cur) = self.backend.read() {
            if cur.is_ours() {
                let target = Self::read_state_file(&displaced_path)
                    .unwrap_or(ProxyState { flags: DIRECT, ..Default::default() });
                let ok = self.backend.write(&target).is_ok();
                if ok {
                    let _ = std::fs::remove_file(&displaced_path);
                }
                return ok;
            }
        }
        false
    }

    /// 只读检查当前系统代理是否被其他软件占用或残留了失效代理（`ofVPN` 自身代理返回 `None`）。
    pub fn external_proxy_conflict(&self) -> Option<String> {
        let cur = self.backend.read().ok()?;
        if cur.is_ours() {
            return None;
        }
        if cur.flags & PROXY != 0 {
            if let Some(server) = cur.server.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(addr) = parse_loopback_proxy_addr(server) {
                    let alive = std::net::TcpStream::connect_timeout(
                        &addr,
                        std::time::Duration::from_millis(150),
                    )
                    .is_ok();
                    return Some(if alive {
                        format!("active loopback proxy ({server})")
                    } else {
                        format!("dead loopback proxy ({server})")
                    });
                }
                return Some(format!("external proxy ({server})"));
            }
        }
        if cur.flags & AUTO_PROXY_URL != 0
            && cur.autoconfig_url.as_deref().is_some_and(|u| !u.trim().is_empty())
        {
            return Some("external PAC proxy".into());
        }
        None
    }
}

/// 从 WinINet 代理字符串（如 `127.0.0.1:7890` 或 `ftp=corp:21;http=127.0.0.1:7890`）解析回环端点。
fn parse_loopback_proxy_addr(raw: &str) -> Option<std::net::SocketAddr> {
    raw.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.split_once('=').map(|(_, v)| v.trim()).unwrap_or(s))
        .find_map(|entry| {
            let host_port = entry
                .strip_prefix("http://")
                .or_else(|| entry.strip_prefix("https://"))
                .or_else(|| entry.strip_prefix("socks5://"))
                .or_else(|| entry.strip_prefix("socks://"))
                .unwrap_or(entry);
            if let Ok(sa) = host_port.parse::<std::net::SocketAddr>() {
                return sa.ip().is_loopback().then_some(sa);
            }
            if let Some((host, port_s)) = host_port.split_once(':') {
                if host.eq_ignore_ascii_case("localhost") {
                    if let Ok(port) = port_s.parse::<u16>() {
                        return Some(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
                    }
                }
            }
            None
        })
}

/// Non-Windows development / test backend.
#[derive(Default)]
pub struct MemoryBackend(pub Mutex<ProxyState>);

impl ProxyBackend for MemoryBackend {
    fn read(&self) -> Result<ProxyState, String> {
        Ok(self.0.lock().unwrap_or_else(|p| p.into_inner()).clone())
    }
    fn write(&self, s: &ProxyState) -> Result<(), String> {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = s.clone();
        Ok(())
    }
}

impl<T: ProxyBackend> ProxyBackend for std::sync::Arc<T> {
    fn read(&self) -> Result<ProxyState, String> {
        (**self).read()
    }
    fn write(&self, s: &ProxyState) -> Result<(), String> {
        (**self).write(s)
    }
}

#[cfg(all(windows, not(test)))]
mod win {
    use super::{ProxyBackend, ProxyState};
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::Networking::WinInet::{
        InternetQueryOptionW, InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
        INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_FLAGS,
        INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_OPTION_LISTW,
        INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_PROXY_SERVER,
    };

    /// The default ("LAN") connection of the current user via WinINet per-connection options.
    pub struct WinInet;

    fn opt(id: u32) -> INTERNET_PER_CONN_OPTIONW {
        INTERNET_PER_CONN_OPTIONW { dwOption: id, Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: 0 } }
    }

    fn list(opts: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
        INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: std::ptr::null_mut(), // default / LAN connection
            dwOptionCount: opts.len() as u32,
            dwOptionError: 0,
            pOptions: opts.as_mut_ptr(),
        }
    }

    unsafe fn take_str(p: *mut u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
        GlobalFree(p as _);
        Some(s).filter(|s| !s.is_empty())
    }

    impl ProxyBackend for WinInet {
        fn read(&self) -> Result<ProxyState, String> {
            let mut opts = [
                opt(INTERNET_PER_CONN_FLAGS),
                opt(INTERNET_PER_CONN_PROXY_SERVER),
                opt(INTERNET_PER_CONN_PROXY_BYPASS),
                opt(INTERNET_PER_CONN_AUTOCONFIG_URL),
            ];
            let mut l = list(&mut opts);
            let mut size = l.dwSize;
            unsafe {
                if InternetQueryOptionW(std::ptr::null(), INTERNET_OPTION_PER_CONNECTION_OPTION, &mut l as *mut _ as _, &mut size) == 0 {
                    return Err(format!("system proxy read failed ({})", std::io::Error::last_os_error()));
                }
                Ok(ProxyState {
                    flags: opts[0].Value.dwValue,
                    server: take_str(opts[1].Value.pszValue),
                    bypass: take_str(opts[2].Value.pszValue),
                    autoconfig_url: take_str(opts[3].Value.pszValue),
                })
            }
        }

        fn write(&self, s: &ProxyState) -> Result<(), String> {
            let w = |v: &Option<String>| v.as_deref().unwrap_or("").encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
            let (mut server, mut bypass, mut pac) = (w(&s.server), w(&s.bypass), w(&s.autoconfig_url));
            let mut opts = [opt(INTERNET_PER_CONN_FLAGS), opt(INTERNET_PER_CONN_PROXY_SERVER), opt(INTERNET_PER_CONN_PROXY_BYPASS), opt(INTERNET_PER_CONN_AUTOCONFIG_URL)];
            opts[0].Value.dwValue = s.flags;
            opts[1].Value.pszValue = server.as_mut_ptr();
            opts[2].Value.pszValue = bypass.as_mut_ptr();
            opts[3].Value.pszValue = pac.as_mut_ptr();
            let l = list(&mut opts);
            unsafe {
                if InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_PER_CONNECTION_OPTION, &l as *const _ as _, l.dwSize) == 0 {
                    return Err(format!("system proxy write failed ({})", std::io::Error::last_os_error()));
                }
                // tell running WinINet apps (browsers, ...) to re-read the settings
                InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
                InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn mk(name: &str, start: ProxyState) -> (SysProxy, Arc<MemoryBackend>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("ofvpn-sysproxy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let b = Arc::new(MemoryBackend(Mutex::new(start)));
        let p = dir.join("sysproxy-backup.json");
        (SysProxy::new(Box::new(b.clone()), p.clone()), b, p)
    }

    #[test]
    fn apply_and_restore_round_trip() {
        let corp = ProxyState { flags: DIRECT | AUTO_PROXY_URL | AUTO_DETECT, server: None, bypass: None, autoconfig_url: Some("http://wpad.corp.example/proxy.pac".into()) };
        let (sp, b, path) = mk("rt", corp.clone());
        assert!(!sp.pending());
        sp.apply(17890).unwrap();
        assert!(sp.pending() && path.exists());
        let now = b.read().unwrap();
        assert_eq!(now, ProxyState::ours(17890));
        assert_eq!(now.flags & (AUTO_DETECT | AUTO_PROXY_URL), 0, "WPAD / PAC would take precedence over the manual proxy");
        assert!(now.bypass.unwrap().contains("192.168.*"));
        assert!(sp.is_applied(17890) && !sp.is_applied(17891));
        // drift + re-apply keeps the ORIGINAL backup
        b.write(&ProxyState { flags: DIRECT, ..Default::default() }).unwrap();
        assert!(!sp.is_applied(17890));
        sp.apply(17890).unwrap();
        assert!(sp.restore().unwrap());
        assert_eq!(b.read().unwrap(), corp);
        assert!(!sp.pending());
        assert!(!sp.restore().unwrap(), "nothing left to restore");
    }

    #[test]
    fn restore_leaves_someone_elses_proxy_alone() {
        let (sp, b, _) = mk("other", ProxyState { flags: DIRECT, ..Default::default() });
        sp.apply(20000).unwrap();
        let other = ProxyState { flags: DIRECT | PROXY, server: Some("127.0.0.1:7890".into()), bypass: Some("<local>".into()), autoconfig_url: None };
        b.write(&other).unwrap();
        assert!(sp.restore().unwrap());
        assert_eq!(b.read().unwrap(), other);
        assert!(!sp.pending());
    }

    #[test]
    fn stale_leftover_without_backup_restores_to_direct() {
        let (sp, b, _) = mk("stale", ProxyState::ours(17890));
        sp.apply(17890).unwrap();
        sp.restore().unwrap();
        assert_eq!(b.read().unwrap(), ProxyState { flags: DIRECT, ..Default::default() });
    }

    #[test]
    fn restore_any_leftover_cleans_without_backup_and_spares_others() {
        let (sp, b, _) = mk("leftover-ours", ProxyState::ours(17890));
        assert!(sp.restore_any_leftover());
        assert_eq!(b.read().unwrap(), ProxyState { flags: DIRECT, ..Default::default() });

        let foreign = ProxyState {
            flags: DIRECT | PROXY,
            server: Some("127.0.0.1:7890".into()),
            bypass: Some("<local>".into()),
            autoconfig_url: None,
        };
        let (sp2, b2, _) = mk("leftover-other", foreign.clone());
        assert!(!sp2.restore_any_leftover());
        assert_eq!(b2.read().unwrap(), foreign);
    }

    #[test]
    fn external_proxy_conflict_distinguishes_ours_dead_active_and_pac() {
        let (sp_direct, _, _) = mk("ext-direct", ProxyState { flags: DIRECT, ..Default::default() });
        assert_eq!(sp_direct.external_proxy_conflict(), None);

        let (sp_ours, _, _) = mk("ext-ours", ProxyState::ours(17890));
        assert_eq!(sp_ours.external_proxy_conflict(), None);

        let dead_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (sp_dead, _, _) = mk(
            "ext-dead",
            ProxyState {
                flags: DIRECT | PROXY,
                server: Some(format!("127.0.0.1:{dead_port}")),
                bypass: Some("<local>".into()),
                autoconfig_url: None,
            },
        );
        assert!(sp_dead.external_proxy_conflict().unwrap().starts_with("dead loopback proxy"));

        let live_srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = live_srv.local_addr().unwrap().port();
        let (sp_live, _, _) = mk(
            "ext-live",
            ProxyState {
                flags: DIRECT | PROXY,
                server: Some(format!("http=127.0.0.1:{live_port}")),
                bypass: None,
                autoconfig_url: None,
            },
        );
        assert!(sp_live.external_proxy_conflict().unwrap().starts_with("active loopback proxy"));
        drop(live_srv);

        let (sp_pac, _, _) = mk(
            "ext-pac",
            ProxyState {
                flags: DIRECT | AUTO_PROXY_URL,
                server: None,
                bypass: None,
                autoconfig_url: Some("http://127.0.0.1:7890/pac".into()),
            },
        );
        assert_eq!(sp_pac.external_proxy_conflict().as_deref(), Some("external PAC proxy"));
    }

    #[test]
    fn failed_displacement_keeps_the_original_backup_for_retry() {
        let original = ProxyState { flags: DIRECT | AUTO_DETECT, ..Default::default() };
        let (sp, b, path) = mk("displace-failure", original.clone());
        sp.apply(20000).unwrap();
        let other = ProxyState { flags: DIRECT, ..Default::default() };
        b.write(&other).unwrap();

        // A directory at the destination makes replacement fail on both Windows and Unix.
        let blocked = sp.displaced_backup_path();
        std::fs::create_dir(&blocked).unwrap();
        assert!(sp.restore().unwrap());
        assert_eq!(b.read().unwrap(), other);
        assert_eq!(sp.backup(), Some(original));
        std::fs::remove_dir(blocked).unwrap();
        assert!(sp.restore().unwrap());
        assert!(!sp.pending());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn restore_displaces_backup_when_overwritten_and_recovers_original_later() {
        let corp = ProxyState {
            flags: DIRECT | AUTO_PROXY_URL,
            server: None,
            bypass: None,
            autoconfig_url: Some("http://wpad.corp.example/proxy.pac".into()),
        };
        let (sp, b, path) = mk("displaced", corp.clone());
        sp.apply(20000).unwrap();

        // 第三方软件改写了系统代理
        let other = ProxyState {
            flags: DIRECT | PROXY,
            server: Some("127.0.0.1:7890".into()),
            bypass: Some("<local>".into()),
            autoconfig_url: None,
        };
        b.write(&other).unwrap();
        assert!(sp.restore().unwrap());
        assert_eq!(b.read().unwrap(), other, "不应覆盖第三方代理");
        assert!(!sp.pending(), "活跃备份已移除，pending 应为 false");
        assert!(path.with_extension("displaced.json").exists(), "应保留隔离后的原始快照");

        // 模拟随后系统代理又停留在 ofVPN 配置上，兜底清理应优先恢复原企业 PAC
        b.write(&ProxyState::ours(20000)).unwrap();
        assert!(sp.restore_any_leftover());
        assert_eq!(b.read().unwrap(), corp);
        assert!(!path.with_extension("displaced.json").exists());
    }

    #[test]
    fn failed_apply_rolls_back_fresh_backup_and_preserves_displaced_snapshot() {
        struct FailingWriteBackend(ProxyState);
        impl ProxyBackend for FailingWriteBackend {
            fn read(&self) -> Result<ProxyState, String> { Ok(self.0.clone()) }
            fn write(&self, _: &ProxyState) -> Result<(), String> { Err("wininet denied".into()) }
        }
        let dir = std::env::temp_dir().join(format!("ofvpn-sysproxy-fail-apply-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let backup = dir.join("sysproxy-backup.json");
        let displaced = backup.with_extension("displaced.json");
        let orig = ProxyState { flags: DIRECT | AUTO_DETECT, ..Default::default() };
        SysProxy::write_state_file(&displaced, &orig).unwrap();

        let sp = SysProxy::new(Box::new(FailingWriteBackend(ProxyState::ours(17890))), backup.clone());
        assert!(sp.apply(17890).is_err());
        assert!(!sp.pending(), "failed fresh apply must not leave a phantom backup");
        assert!(displaced.exists(), "displaced original snapshot must stay intact on failed apply");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_loopback_proxy_addr_scans_all_entries_and_case_insensitive_localhost() {
        assert_eq!(
            parse_loopback_proxy_addr("ftp=proxy.corp:21;http=127.0.0.1:7890"),
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 7890)))
        );
        assert_eq!(
            parse_loopback_proxy_addr("LOCALHOST:10808"),
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 10808)))
        );
        assert_eq!(
            parse_loopback_proxy_addr("[::1]:7890"),
            Some("[::1]:7890".parse().unwrap())
        );
        assert_eq!(parse_loopback_proxy_addr("http=10.0.0.2:8080"), None);
    }
}
