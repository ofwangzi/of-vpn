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
use std::sync::Mutex;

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

    fn backup(&self) -> Option<ProxyState> {
        std::fs::read(&self.backup_path).ok().and_then(|b| serde_json::from_slice(&b).ok())
    }

    /// A backup exists: ofVPN changed the system proxy and has not restored it yet.
    pub fn pending(&self) -> bool {
        self.backup_path.exists()
    }

    /// Points the system proxy at `127.0.0.1:port` and checks it took effect.
    pub fn apply(&self, port: u16) -> Result<(), String> {
        if self.backup().is_none() {
            let cur = self.backend.read()?;
            // a leftover of ours without its backup (should not happen): restore to "no proxy"
            let keep = if cur.is_ours() { ProxyState { flags: DIRECT, ..Default::default() } } else { cur };
            if let Some(d) = self.backup_path.parent() {
                std::fs::create_dir_all(d).map_err(|e| format!("system proxy backup: {e}"))?;
            }
            let tmp = self.backup_path.with_extension("tmp");
            std::fs::write(&tmp, serde_json::to_vec(&keep).map_err(|e| e.to_string())?)
                .and_then(|_| std::fs::rename(&tmp, &self.backup_path))
                .map_err(|e| format!("system proxy backup: {e}"))?;
        }
        self.backend.write(&ProxyState::ours(port))?;
        if !self.is_applied(port) {
            return Err("system proxy did not take effect".into());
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
        if self.backend.read()?.is_ours() {
            self.backend.write(&saved)?;
        }
        let _ = std::fs::remove_file(&self.backup_path);
        Ok(true)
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
}
