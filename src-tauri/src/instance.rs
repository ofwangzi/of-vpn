//! Single instance + handoff of `clash://` / `ofvpn://` links to the running app.
//!
//! Why this exists: only one process may own the service pipe (the controller takes the pipe owner
//! and a second owner would fight the first for 120 s, then give up). The app also keeps running in
//! the tray when its window is closed, so "double click the shortcut" and "click a provider's
//! 一键订阅 link" both land on a *second* process that has nothing to do — except tell the first
//! one what the user asked for.
//!
//! The channel is a small JSON file in the config dir: the second process writes it and exits
//! immediately, the running app polls it (2 s) and acts. A named mutex decides who is "the first".
//! No new dependency, and nothing user-controlled crosses a privileged boundary — the file only
//! carries an argument the OS already handed us.

use std::path::{Path, PathBuf};

/// Must match `identifier` in `tauri.conf.json`: the handoff file lives in the app config dir, and
/// a second process has to find it *before* Tauri exists (see [`check_dir`]).
const APP_ID: &str = "app.ofvpn.client";
const MUTEX_NAME: &str = "Local\\ofVPN-ui";
const PENDING: &str = "pending-link.json";
/// `ERROR_ALREADY_EXISTS`
const ALREADY_EXISTS: u32 = 183;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    /// "show" (bring the window up) | "import" (a deep link to offer)
    pub cmd: String,
    #[serde(default)]
    pub link: Option<String>,
}

impl Pending {
    pub fn show() -> Pending {
        Pending { cmd: "show".into(), link: None }
    }
    pub fn import(link: impl Into<String>) -> Pending {
        Pending { cmd: "import".into(), link: Some(link.into()) }
    }
}

/// `%APPDATA%\<identifier>` — the same directory `app.path().app_config_dir()` returns.
pub fn config_dir() -> PathBuf {
    std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_default().join(APP_ID)
}

/// Startup guard for the hard-coded [`APP_ID`]: if `tauri.conf.json` ever renames the identifier,
/// the second process would write into a directory nobody watches. Say so instead of failing
/// silently.
pub fn check_dir(real: &Path) {
    let guess = config_dir();
    if guess != real {
        log::error!("handoff dir {guess:?} does not match the config dir {real:?}; update instance::APP_ID");
    }
}

/// True when this process is the one that owns the app. False → another instance is running and
/// this one must hand over and exit.
#[cfg(windows)]
pub fn claim() -> bool {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = MUTEX_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    // Never closed: the handle is the claim, and it must live as long as the process.
    let h = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
    if h.is_null() {
        // Cannot tell — starting is the less surprising failure mode.
        return true;
    }
    unsafe { GetLastError() != ALREADY_EXISTS }
}

#[cfg(not(windows))]
pub fn claim() -> bool {
    true
}

/// Writes the handoff file atomically (a half-written file must never be read by the other side).
pub fn write_pending(dir: &Path, p: &Pending) -> bool {
    let bytes = match serde_json::to_vec(p) {
        Ok(b) => b,
        Err(_) => return false,
    };
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let tmp = dir.join(format!(".{PENDING}.{}.tmp", std::process::id()));
    if std::fs::write(&tmp, &bytes).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    if std::fs::rename(&tmp, dir.join(PENDING)).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    true
}

/// Reads and removes the handoff file. The file is renamed away before it is read, so a crash
/// while handling it cannot replay the same link on every tick, and a second launch that replaces
/// `pending-link.json` between the read and the delete cannot lose the newer handoff.
pub fn take_pending(dir: &Path) -> Option<Pending> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TAKE_SEQ: AtomicU64 = AtomicU64::new(0);
    let path = dir.join(PENDING);
    let seq = TAKE_SEQ.fetch_add(1, Ordering::Relaxed);
    let taken = dir.join(format!(".{PENDING}.{}.{seq}.taken", std::process::id()));
    if std::fs::rename(&path, &taken).is_err() {
        return None;
    }
    let parsed = std::fs::read(&taken).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let _ = std::fs::remove_file(&taken);
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ofvpn-instance-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_handoff_round_trips_and_is_consumed_once() {
        let d = tmp("handoff");
        assert!(take_pending(&d).is_none(), "nothing waiting yet");
        assert!(write_pending(&d, &Pending::import("clash://install-config?url=https%3A%2F%2Fa.example%2F")));
        let p = take_pending(&d).unwrap();
        assert_eq!(p.cmd, "import");
        assert!(p.link.unwrap().starts_with("clash://"));
        assert!(take_pending(&d).is_none(), "consumed exactly once");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_broken_handoff_file_is_ignored_and_removed() {
        let d = tmp("broken");
        std::fs::write(d.join(PENDING), b"{ not json").unwrap();
        assert!(take_pending(&d).is_none());
        assert!(!d.join(PENDING).exists(), "a file that cannot be read is not retried forever");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_replaced_handoff_is_not_deleted_by_consuming_the_previous_one() {
        let d = tmp("replace");
        assert!(write_pending(&d, &Pending::show()));
        // Claim the first file the same way take_pending does, then let a newer launch replace it.
        let claimed = d.join(".pending-link.claimed");
        std::fs::rename(d.join(PENDING), &claimed).unwrap();
        assert!(write_pending(&d, &Pending::import("ofvpn://import?url=https%3A%2F%2Fb.example%2F")));
        let _ = std::fs::remove_file(&claimed);
        let p = take_pending(&d).unwrap();
        assert_eq!(p.cmd, "import");
        assert!(p.link.unwrap().starts_with("ofvpn://"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn show_carries_no_link() {
        let d = tmp("show");
        write_pending(&d, &Pending::show());
        let p = take_pending(&d).unwrap();
        assert_eq!((p.cmd.as_str(), p.link), ("show", None));
        let _ = std::fs::remove_dir_all(&d);
    }
}
