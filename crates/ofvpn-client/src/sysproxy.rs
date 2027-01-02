//! Per-user Windows system proxy for the "仅系统代理" / "两者都开" takeover modes (P0-2).
//!
//! The unprivileged client — never the SYSTEM service or the core — points the current user's
//! WinINet proxy (the "LAN settings" every proxy-aware app reads) at the core's loopback mixed
//! inbound. Rules:
//! * The previous settings are saved to `sysproxy-backup.json` *before* anything is changed, so
//!   a crash can be undone on the next start; the original settings are never overwritten
//!   (re-applying after drift keeps the user's original settings).
//! * Applying turns auto-detect (WPAD) and any PAC script off: both take precedence over a manual
//!   proxy in WinINet and would silently bypass ofVPN.
//! * Restoring puts the saved settings back only while the system proxy is still ours; if another
//!   program changed it meanwhile, its settings are left alone.
//! * LAN / loopback destinations bypass the proxy (they are direct in the core too).
//!
//! Windows parts NEED REAL-WINDOWS TESTING. Other OSes use an in-memory backend (dev / tests).

use ofvpn_core::netguard::SystemProxyInfo;
use ofvpn_core::traffic::Mode;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

// A backup and its corresponding WinINet change are a single operation.
static PROXY_CHANGE: Mutex<()> = Mutex::new(());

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
        ProxyState {
            flags: DIRECT | PROXY,
            server: Some(format!("127.0.0.1:{port}")),
            bypass: Some(bypass()),
            autoconfig_url: None,
        }
    }
    /// Set by ofVPN (any port): loopback manual proxy with our bypass list, no PAC / WPAD.
    fn is_ours(&self) -> bool {
        self.our_port().is_some()
    }

    fn external(&self) -> Option<SystemProxyInfo> {
        // Auto-detect alone is a Windows default, not evidence of an active proxy.
        // Never put PAC URLs, credentials or URL paths into logs or the UI.
        let server = if self.flags & AUTO_PROXY_URL != 0 {
            "PAC"
        } else if self.flags & PROXY == 0 {
            return None;
        } else {
            self.server
                .as_deref()
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 256
                        && !s.contains(['@', '?', '#', '/', '\\'])
                        && !s.contains(char::is_control)
                })
                .unwrap_or("WinINet")
        };
        Some(SystemProxyInfo { enabled: true, server: server.into() })
    }

    fn our_port(&self) -> Option<u16> {
        if self.flags != (DIRECT | PROXY) || self.autoconfig_url.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            return None;
        }
        let addr = self.server.as_deref()?.trim().parse::<std::net::SocketAddrV4>().ok()?;
        if *addr.ip() != std::net::Ipv4Addr::LOCALHOST || addr.port() == 0 {
            return None;
        }
        // WinINet may reformat separators or case. An added or missing exception
        // still means another program has changed the settings.
        let actual = self.bypass.as_deref()?.to_ascii_lowercase();
        let actual: std::collections::HashSet<_> = actual.split(';').map(str::trim).filter(|s| !s.is_empty()).collect();
        let expected = bypass();
        (actual == expected.split(';').collect()).then_some(addr.port())
    }
}

/// Reads / writes the current user's system proxy.
pub trait ProxyBackend: Send + Sync {
    fn read(&self) -> Result<ProxyState, String>;
    fn write(&self, s: &ProxyState) -> Result<(), String>;
}

// Keep the original flat ProxyState readable across upgrades. Older backups lack
// port metadata, so they still require the complete ofVPN WinINet fingerprint.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProxyBackup {
    #[serde(flatten)]
    saved: ProxyState,
    applied_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    applied_mode: Option<Mode>,
    // A crash can occur on either side of the WinINet write during a port change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pending_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending_mode: Option<Mode>,
}

impl ProxyBackup {
    fn matches_port(&self, port: u16) -> bool {
        let legacy = self.applied_port.is_none() && self.pending_port.is_none();
        legacy || self.applied_port == Some(port) || self.pending_port == Some(port)
    }

    fn verified_port(&self, current: &ProxyState) -> Option<u16> {
        current.our_port().filter(|&port| self.matches_port(port))
    }

    fn mode_for(&self, port: u16) -> Option<Mode> {
        // A same-port change (Proxy <-> Both) reaches WinINet only after the
        // new core is ready. In that case the pending mode is the newer one.
        if self.pending_port == Some(port) {
            self.pending_mode
        } else {
            self.applied_mode
        }
    }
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

    fn read_state_file(path: &std::path::Path) -> Result<Option<ProxyBackup>, String> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("system proxy backup read failed: {e}")),
        };
        let backup: ProxyBackup = serde_json::from_slice(&bytes).map_err(|_| "invalid system proxy backup")?;
        let s = &backup.saved;
        if [&s.server, &s.bypass, &s.autoconfig_url].into_iter().flatten().any(|v| v.contains('\0')) {
            return Err("invalid system proxy backup string".into());
        }
        Ok(Some(backup))
    }

    fn write_state_file(path: &std::path::Path, state: &ProxyBackup) -> Result<(), String> {
        let bytes = serde_json::to_vec(state).map_err(|e| e.to_string())?;
        crate::settings::write_atomic(path, &bytes).map_err(|e| format!("system proxy backup: {e}"))
    }

    fn backup(&self) -> Result<Option<ProxyBackup>, String> {
        Self::read_state_file(&self.backup_path)
    }

    /// A backup exists: ofVPN changed the system proxy and has not restored it yet.
    pub fn pending(&self) -> bool {
        self.backup_path.try_exists().unwrap_or(true)
    }

    /// Recover the supervised listener even if WinINet is temporarily disabled.
    /// Ownership of the current proxy is checked separately on every probe and write.
    pub(crate) fn supervised_proxy(&self) -> Result<Option<(u16, Option<Mode>)>, String> {
        let _guard = PROXY_CHANGE.lock().unwrap_or_else(|e| e.into_inner());
        let backup = self.backup()?;
        // A temporarily unreadable WinINet state must defer adoption too.
        let current = self.backend.read()?;
        let Some(backup) = backup else {
            // A live ofVPN fingerprint without its backup could be a supervised
            // listener. Defer adoption until the patrol can verify ownership.
            if current.is_ours() {
                return Err("system proxy backup unavailable".into());
            }
            return Ok(None);
        };
        // Disabled settings still retain the recorded listener for drift checks.
        let port = match (backup.applied_port, backup.pending_port) {
            (Some(port), None) => Some(port),
            // Legacy or interrupted write: only the live fingerprint can resolve it.
            _ => backup.verified_port(&current),
        };
        Ok(port.map(|port| (port, backup.mode_for(port))))
    }

    /// During adoption we cannot trust a requested port. During a restore
    /// only the retained port is a candidate. PAC and changed fingerprints
    /// remain conclusive even when ownership metadata is unavailable.
    pub(crate) fn external_during_recovery(&self, retained: Option<u16>) -> Result<Option<SystemProxyInfo>, String> {
        let _guard = PROXY_CHANGE.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.backend.read()?;
        if let Some(port) = retained {
            if current.our_port() != Some(port) {
                return Ok(current.external());
            }
            if self.backup()?.is_some_and(|b| b.matches_port(port)) {
                return Ok(None);
            }
        } else if let Some(port) = current.our_port() {
            // The backup may be readable again before service Status is.
            // It can rule out a changed port even while adoption must wait.
            if self.backup()?.is_some_and(|b| !b.matches_port(port)) {
                return Ok(current.external());
            }
        } else if let Some(external) = current.external() {
            return Ok(Some(external));
        }
        Err("system proxy ownership not yet verified".into())
    }

    pub fn external_proxy(&self, owned: Option<u16>) -> Result<Option<SystemProxyInfo>, String> {
        let _guard = PROXY_CHANGE.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.backend.read()?;
        // A PAC or mismatched listener is already conclusive even if the backup
        // is unreadable. Only a potential exemption needs disk verification.
        if let Some(port) = owned.filter(|&port| current.our_port() == Some(port)) {
            if self.backup()?.is_some_and(|b| b.matches_port(port)) {
                return Ok(None);
            }
        }
        Ok(current.external())
    }

    pub fn apply_if_free(&self, port: u16, owned: Option<u16>) -> Result<(), String> {
        self.apply_if_free_with_mode(port, None, owned)
    }

    pub(crate) fn apply_if_free_with_mode(
        &self,
        port: u16,
        mode: Option<Mode>,
        owned: Option<u16>,
    ) -> Result<(), String> {
        self.apply_inner(port, mode, |before, verified| {
            if owned.is_some() && owned == verified {
                return Ok(());
            }
            if let Some(external) = before.external() {
                return Err(format!("conflict: sysproxy: 外部代理（{}）正在接管系统代理，请先关闭", external.server));
            }
            Ok(())
        })
    }

    // Tests also construct backups created by older versions over existing manual/PAC settings.
    #[cfg(test)]
    pub(crate) fn apply(&self, port: u16) -> Result<(), String> {
        self.apply_inner(port, None, |_, _| Ok(()))
    }

    fn apply_inner(
        &self,
        port: u16,
        mode: Option<Mode>,
        check: impl FnOnce(&ProxyState, Option<u16>) -> Result<(), String>,
    ) -> Result<(), String> {
        if port == 0 {
            return Err("invalid system proxy port".into());
        }
        let _guard = PROXY_CHANGE.lock().unwrap_or_else(|e| e.into_inner());
        let displaced_path = self.displaced_backup_path();
        let previous = self.backup()?;
        let fresh = previous.is_none();
        let before = self.backend.read()?;
        let verified = previous.as_ref().and_then(|b| b.verified_port(&before));
        check(&before, verified)?;
        let saved = match &previous {
            Some(b) => b.saved.clone(),
            None if before.is_ours() => Self::read_state_file(&displaced_path)?
                .map(|b| b.saved)
                .unwrap_or(ProxyState { flags: DIRECT, ..Default::default() }),
            None => before.clone(),
        };
        let mut backup = ProxyBackup {
            saved,
            applied_port: verified,
            applied_mode: verified.and_then(|p| previous.as_ref()?.mode_for(p)),
            pending_port: Some(port),
            pending_mode: mode,
        };
        Self::write_state_file(&self.backup_path, &backup)?;
        let rollback = || match &previous {
            Some(b) => Self::write_state_file(&self.backup_path, b),
            None => self.remove_backup(),
        };
        // WinINet has no compare-and-set. Narrow the race across backup I/O, then verify the write.
        let current = self.backend.read();
        if current.as_ref() != Ok(&before) {
            rollback()?;
            current?;
            return Err("conflict: sysproxy: 其他程序正在接管系统代理，请先关闭".into());
        }
        let write = self.backend.write(&ProxyState::ours(port));
        let after = self.backend.read();
        if write.is_err() && after.as_ref() == Ok(&before) {
            rollback()?;
            return write;
        }
        if after.as_ref().is_ok_and(|s| s.our_port() == Some(port)) {
            backup.applied_port = Some(port);
            backup.applied_mode = backup.pending_mode.take();
            backup.pending_port = None;
            Self::write_state_file(&self.backup_path, &backup)?;
        } else {
            // A failed write can still change WinINet. Keep both candidates if
            // verification itself failed, so a later restore can check the OS.
            if after.as_ref() == Ok(&before) {
                rollback()?;
            }
            write?;
            after?;
            return Err("system proxy did not take effect".into());
        }
        write?;
        if fresh {
            let _ = std::fs::remove_file(&displaced_path);
        }
        Ok(())
    }

    fn remove_backup(&self) -> Result<(), String> {
        std::fs::remove_file(&self.backup_path).map_err(|e| format!("system proxy backup cleanup failed: {e}"))
    }

    fn restore_state(&self, saved: &ProxyState) -> Result<(), String> {
        self.backend.write(saved)?;
        if self.backend.read()? != *saved {
            return Err("system proxy restore did not take effect".into());
        }
        Ok(())
    }

    /// Whether the system proxy currently points at our listener on `port`.
    pub fn is_applied(&self, port: u16) -> bool {
        self.backend.read().is_ok_and(|s| s.our_port() == Some(port))
    }

    /// Restores the saved settings (only if the current ones are still ours). Ok(false): nothing
    /// was applied.
    pub fn restore(&self) -> Result<bool, String> {
        let _guard = PROXY_CHANGE.lock().unwrap_or_else(|e| e.into_inner());
        let Some(saved) = self.backup()? else { return Ok(false) };
        self.restore_saved(&saved, None)
    }

    /// Retrying a mode switch must never restore a different session's listener.
    /// A missing backup alone cannot prove that WinINet was restored.
    pub(crate) fn restore_listener(&self, port: u16) -> Result<(), String> {
        let _guard = PROXY_CHANGE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(saved) = self.backup()?.filter(|b| b.matches_port(port)) {
            self.restore_saved(&saved, Some(port))?;
        } else if self.backend.read()?.our_port() == Some(port) {
            return Err("system proxy backup unavailable".into());
        }
        Ok(())
    }

    fn restore_saved(&self, backup: &ProxyBackup, retained: Option<u16>) -> Result<bool, String> {
        let displaced_path = self.displaced_backup_path();
        let current = self.backend.read()?;
        if backup.verified_port(&current).is_some_and(|port| retained.is_none_or(|p| p == port)) {
            if self.backend.read()? != current {
                return Err("system proxy changed while restoring".into());
            }
            self.restore_state(&backup.saved)?;
            self.remove_backup()?;
            let _ = std::fs::remove_file(&displaced_path);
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
        let _guard = PROXY_CHANGE.lock().unwrap_or_else(|e| e.into_inner());
        match self.backup() {
            Ok(Some(saved)) => return self.restore_saved(&saved, None).unwrap_or(false),
            Err(_) => return false,
            Ok(None) => {}
        }
        let displaced = self.displaced_backup_path();
        let Ok(saved) = Self::read_state_file(&displaced) else { return false };
        let Ok(current) = self.backend.read() else { return false };
        let target = match saved {
            Some(b) if b.verified_port(&current).is_some() => b.saved,
            None if current.is_ours() => ProxyState { flags: DIRECT, ..Default::default() },
            _ => return false,
        };
        if self.backend.read() != Ok(current) || self.restore_state(&target).is_err() {
            return false;
        }
        let _ = std::fs::remove_file(displaced);
        true
    }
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
        INTERNET_PER_CONN_OPTIONW {
            dwOption: id,
            Value: INTERNET_PER_CONN_OPTIONW_0 { pszValue: std::ptr::null_mut() },
        }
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
                if InternetQueryOptionW(
                    std::ptr::null(),
                    INTERNET_OPTION_PER_CONNECTION_OPTION,
                    &mut l as *mut _ as _,
                    &mut size,
                ) == 0
                {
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
            let mut opts = [
                opt(INTERNET_PER_CONN_FLAGS),
                opt(INTERNET_PER_CONN_PROXY_SERVER),
                opt(INTERNET_PER_CONN_PROXY_BYPASS),
                opt(INTERNET_PER_CONN_AUTOCONFIG_URL),
            ];
            opts[0].Value.dwValue = s.flags;
            opts[1].Value.pszValue = server.as_mut_ptr();
            opts[2].Value.pszValue = bypass.as_mut_ptr();
            opts[3].Value.pszValue = pac.as_mut_ptr();
            let l = list(&mut opts);
            unsafe {
                if InternetSetOptionW(
                    std::ptr::null(),
                    INTERNET_OPTION_PER_CONNECTION_OPTION,
                    &l as *const _ as _,
                    l.dwSize,
                ) == 0
                {
                    return Err(format!("system proxy write failed ({})", std::io::Error::last_os_error()));
                }
                // tell running WinINet apps (browsers, ...) to re-read the settings
                for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
                    if InternetSetOptionW(std::ptr::null(), option, std::ptr::null(), 0) == 0 {
                        log::warn!("system proxy notification {option} failed: {}", std::io::Error::last_os_error());
                    }
                }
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
        let corp = ProxyState {
            flags: DIRECT | AUTO_PROXY_URL | AUTO_DETECT,
            server: None,
            bypass: None,
            autoconfig_url: Some("http://wpad.corp.example/proxy.pac".into()),
        };
        let (sp, b, path) = mk("rt", corp.clone());
        assert!(!sp.pending());
        sp.apply(17890).unwrap();
        assert!(sp.pending() && path.exists());
        let now = b.read().unwrap();
        assert_eq!(now, ProxyState::ours(17890));
        assert_eq!(
            now.flags & (AUTO_DETECT | AUTO_PROXY_URL),
            0,
            "WPAD / PAC would take precedence over the manual proxy"
        );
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
        let other = ProxyState {
            flags: DIRECT | PROXY,
            server: Some("127.0.0.1:7890".into()),
            bypass: Some("<local>".into()),
            autoconfig_url: None,
        };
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
    fn external_proxy_requires_a_live_owner_and_never_discloses_pac_or_credentials() {
        let (sp, backend, _) = mk("ext", ProxyState::ours(17890));
        assert!(sp.external_proxy(Some(17890)).unwrap().is_some(), "no backup");
        assert!(sp.apply_if_free(17890, None).is_err());
        backend.write(&ProxyState { flags: DIRECT | AUTO_DETECT, ..Default::default() }).unwrap();
        sp.apply_if_free(17890, None).unwrap();
        assert!(sp.external_proxy(Some(17890)).unwrap().is_none());
        assert!(sp.external_proxy(None).unwrap().is_some());
        for state in [
            ProxyState {
                flags: AUTO_PROXY_URL,
                autoconfig_url: Some("https://private/pac".into()),
                ..Default::default()
            },
            ProxyState { flags: PROXY, server: Some("user:private@host:7890".into()), ..Default::default() },
            ProxyState { flags: PROXY, ..Default::default() },
            ProxyState { bypass: None, ..ProxyState::ours(17890) },
            ProxyState::ours(17891),
        ] {
            backend.write(&state).unwrap();
            assert!(!sp.external_proxy(Some(17890)).unwrap().unwrap().server.contains("private"));
            assert!(sp.apply_if_free(17890, Some(17890)).is_err());
            assert_eq!(backend.read().unwrap(), state);
        }
        sp.restore().unwrap();
        assert_eq!(backend.read().unwrap(), ProxyState::ours(17891));
    }

    #[test]
    fn mismatched_settings_cannot_change_backup_ownership_after_a_restart() {
        let original = ProxyState { flags: DIRECT | AUTO_DETECT, ..Default::default() };
        for legacy in [false, true] {
            let (sp, backend, path) = mk("deferred-port", original.clone());
            sp.apply_if_free(17890, None).unwrap();
            if legacy {
                std::fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
            }
            let restarted = SysProxy::new(Box::new(backend.clone()), path);
            assert!(restarted.external_proxy(Some(8080)).unwrap().is_some());
            assert!(restarted.apply_if_free(8080, Some(8080)).is_err());
            assert_eq!(restarted.supervised_proxy().unwrap(), Some((17890, None)));
            assert!(restarted.external_proxy(Some(17890)).unwrap().is_none());
            assert!(restarted.restore().unwrap());
            assert_eq!(backend.read().unwrap(), original);
        }
    }

    #[test]
    fn interrupted_port_change_accepts_only_the_two_possible_listeners() {
        let saved = ProxyState { flags: DIRECT | AUTO_DETECT, ..Default::default() };
        let in_flight = ProxyBackup {
            saved: saved.clone(),
            applied_port: Some(17890),
            applied_mode: Some(Mode::Both),
            pending_port: Some(8080),
            pending_mode: Some(Mode::Proxy),
        };
        for port in [17890, 8080, 7890] {
            let (sp, backend, path) = mk("pending-port", ProxyState::ours(port));
            SysProxy::write_state_file(&path, &in_flight).unwrap();
            let ours = port != 7890;
            let mode = if port == 17890 { Mode::Both } else { Mode::Proxy };
            assert_eq!(sp.supervised_proxy().unwrap(), ours.then_some((port, Some(mode))));
            assert_eq!(sp.external_proxy(Some(port)).unwrap().is_none(), ours);
            assert!(sp.restore().unwrap());
            assert_eq!(backend.read().unwrap(), if ours { saved.clone() } else { ProxyState::ours(port) });
            assert!(!sp.pending());
        }

        let (sp, backend, path) = mk("completed-port", saved);
        sp.apply_if_free(17890, None).unwrap();
        sp.apply_if_free(8080, Some(17890)).unwrap();
        // After commit a replacement using the old port is no longer ours.
        backend.write(&ProxyState::ours(17890)).unwrap();
        let restarted = SysProxy::new(Box::new(backend.clone()), path);
        assert!(restarted.external_proxy(Some(17890)).unwrap().is_some());
        assert!(restarted.restore().unwrap());
        assert!(!restarted.restore_any_leftover());
        assert_eq!(backend.read().unwrap(), ProxyState::ours(17890));
    }

    #[test]
    fn same_port_mode_change_recovers_the_ready_core_and_keeps_the_original_settings() {
        let original = ProxyState { flags: DIRECT | AUTO_DETECT, ..Default::default() };
        let (sp, backend, path) = mk("same-port-mode", original.clone());
        sp.apply_if_free_with_mode(17890, Some(Mode::Proxy), None).unwrap();
        let mut backup = sp.backup().unwrap().unwrap();
        assert_eq!(backup.applied_mode, Some(Mode::Proxy));
        backup.pending_port = Some(17890);
        backup.pending_mode = Some(Mode::Both);
        SysProxy::write_state_file(&path, &backup).unwrap();

        let restarted = SysProxy::new(Box::new(backend.clone()), path);
        assert_eq!(restarted.supervised_proxy().unwrap(), Some((17890, Some(Mode::Both))));
        restarted.apply_if_free_with_mode(17890, Some(Mode::Both), Some(17890)).unwrap();
        assert_eq!(restarted.supervised_proxy().unwrap(), Some((17890, Some(Mode::Both))));
        assert!(restarted.restore().unwrap());
        assert_eq!(backend.read().unwrap(), original);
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
        assert_eq!(sp.backup().unwrap().map(|b| b.saved), Some(original));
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
            fn read(&self) -> Result<ProxyState, String> {
                Ok(self.0.clone())
            }
            fn write(&self, _: &ProxyState) -> Result<(), String> {
                Err("wininet denied".into())
            }
        }
        let dir = std::env::temp_dir().join(format!("ofvpn-sysproxy-fail-apply-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let backup = dir.join("sysproxy-backup.json");
        let displaced = backup.with_extension("displaced.json");
        let orig = ProxyState { flags: DIRECT | AUTO_DETECT, ..Default::default() };
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&displaced, serde_json::to_vec(&orig).unwrap()).unwrap();

        let sp = SysProxy::new(Box::new(FailingWriteBackend(ProxyState::ours(17890))), backup.clone());
        assert!(sp.apply(17890).is_err());
        assert!(!sp.pending(), "failed fresh apply must not leave a phantom backup");
        assert!(displaced.exists(), "displaced original snapshot must stay intact on failed apply");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_ownership_requires_a_single_valid_endpoint_and_complete_bypass_set() {
        let mut state = ProxyState::ours(1234);
        for flags in [PROXY, DIRECT | PROXY | AUTO_DETECT, DIRECT | PROXY | AUTO_PROXY_URL] {
            assert!(!ProxyState { flags, ..state.clone() }.is_ours());
        }
        state.bypass = Some(format!(" ; {} ; ", bypass().to_ascii_uppercase().replace(';', " ; ")));
        assert!(state.is_ours());
        for server in [
            "127.0.0.1:",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:+1",
            "127.0.0.1:1234;https=test-host:80",
            "127.0.0.2:1234",
            "localhost:1234",
        ] {
            state.server = Some(server.into());
            assert!(!state.is_ours(), "{server}");
        }
        state.server = ProxyState::ours(1234).server;
        state.bypass = Some(format!("{};test-host", bypass()));
        assert!(!state.is_ours());
        state.bypass = Some(bypass().replace("172.16.*;", ""));
        assert!(!state.is_ours());
        state.bypass = Some(bypass());
        state.autoconfig_url = Some("sample-url".into());
        assert!(!state.is_ours());
        let (sp, backend, _) = mk("zero", ProxyState::default());
        assert!(sp.apply(0).is_err());
        assert!(!sp.pending() && !sp.is_applied(0));
        assert_eq!(backend.read().unwrap(), ProxyState::default());
    }

    #[test]
    fn corrupt_backups_are_never_overwritten_or_deleted() {
        let original = ProxyState::ours(1234);
        let (sp, backend, path) = mk("corrupt", original.clone());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for bytes in [r#"{"flags":"#, r#"{"flags":3,"server":"test\u0000host"}"#] {
            std::fs::write(&path, bytes).unwrap();
            assert!(sp.external_proxy(Some(1234)).is_err());
            assert!(sp.external_proxy(Some(4321)).unwrap().is_some());
            backend.write(&ProxyState { flags: AUTO_PROXY_URL, ..Default::default() }).unwrap();
            assert_eq!(sp.external_proxy(Some(1234)).unwrap().unwrap().server, "PAC");
            backend.write(&original).unwrap();
            assert!(sp.apply(4321).is_err());
            assert!(sp.restore().is_err());
            assert!(!sp.restore_any_leftover());
            assert_eq!(backend.read().unwrap(), original);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn uncertain_apply_and_unverified_restore_preserve_the_snapshot() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct Faulty {
            state: MemoryBackend,
            fail_read: AtomicBool,
            fail_write: AtomicBool,
            ignore_write: AtomicBool,
        }

        impl ProxyBackend for Faulty {
            fn read(&self) -> Result<ProxyState, String> {
                if self.fail_read.swap(false, Ordering::SeqCst) {
                    return Err("read failed".into());
                }
                self.state.read()
            }

            fn write(&self, s: &ProxyState) -> Result<(), String> {
                if !self.ignore_write.load(Ordering::SeqCst) {
                    self.state.write(s)?;
                }
                if self.fail_write.swap(false, Ordering::SeqCst) {
                    self.fail_read.store(true, Ordering::SeqCst);
                    return Err("failed after changing proxy".into());
                }
                Ok(())
            }
        }

        let start = ProxyState { flags: AUTO_DETECT | DIRECT, ..Default::default() };
        let (_, _, path) = mk("uncertain", start.clone());
        let backend = Arc::new(Faulty {
            state: MemoryBackend(Mutex::new(start.clone())),
            fail_read: AtomicBool::new(false),
            fail_write: AtomicBool::new(true),
            ignore_write: AtomicBool::new(false),
        });
        let sp = SysProxy::new(Box::new(backend.clone()), path.clone());
        assert!(sp.apply(1234).is_err());
        assert_eq!(sp.backup().unwrap().map(|b| b.saved), Some(start.clone()));
        assert!(sp.is_applied(1234));
        backend.ignore_write.store(true, Ordering::SeqCst);
        assert!(sp.restore().is_err());
        assert!(sp.pending());
        backend.ignore_write.store(false, Ordering::SeqCst);
        assert!(sp.restore().unwrap());
        assert_eq!(backend.read().unwrap(), start);
        assert!(!sp.pending());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn proxy_change_during_backup_cancels_the_write() {
        struct RacingBackend(std::sync::atomic::AtomicBool);
        impl ProxyBackend for RacingBackend {
            fn read(&self) -> Result<ProxyState, String> {
                Ok(if self.0.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    ProxyState::ours(7890)
                } else {
                    ProxyState::default()
                })
            }
            fn write(&self, _: &ProxyState) -> Result<(), String> {
                panic!("must not overwrite concurrent change");
            }
        }
        let (_, _, path) = mk("race", ProxyState::default());
        let sp = SysProxy::new(Box::new(RacingBackend(Default::default())), path);
        let error = sp.apply_if_free(17890, None).unwrap_err();
        assert!(error.starts_with("conflict: sysproxy:"));
        assert_eq!(ofvpn_core::user_error::classify_core(&error).msg, "其他程序正在接管系统代理，请先关闭");
        assert!(!sp.pending());
    }
}
