//! Single instance + handoff of `clash://` / `ofvpn://` links to the running app.
//!
//! Why this exists: only one process may own the service pipe (the controller takes the pipe owner
//! and a second owner would fight the first for 120 s, then give up). The app also keeps running in
//! the tray when its window is closed, so "double click the shortcut" and "click a provider's
//! 一键订阅 link" both land on a *second* process that has nothing to do — except tell the first
//! one what the user asked for.
//!
//! Each launch publishes one small JSON file in the config dir. The second process exits
//! immediately, the running app polls it (2 s) and acts. A named mutex decides who is "the first".
//! No new dependency, and nothing user-controlled crosses a privileged boundary — the file only
//! carries an argument the OS already handed us.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

const APP_ID: &str = "app.ofvpn.client";
const PENDING: &str = "pending-link.json";
const MAX_LINK: usize = 32 * 1024;
const MAX_HANDOFF: u64 = 2 * MAX_LINK as u64 + 128;
static SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default, PartialEq)]
pub struct Launch {
    pub tray: bool,
    pub link: Option<String>,
}

impl Launch {
    pub fn parse(args: &[OsString]) -> Self {
        let mut launch = Self::default();
        for arg in args.iter().filter_map(|a| a.to_str()) {
            if arg == "--tray" {
                launch.tray = true;
            } else if launch.link.is_none() && valid_link(arg) {
                launch.link = Some(arg.to_owned());
            }
        }
        launch
    }

    pub fn handoff(self) -> Option<Pending> {
        match self.link {
            Some(link) => Some(Pending::import(link)),
            None if self.tray => None,
            None => Some(Pending::show()),
        }
    }
}

fn valid_link(link: &str) -> bool {
    let Some((scheme, rest)) = link.split_once("://") else { return false };
    link.len() <= MAX_LINK
        && (scheme.eq_ignore_ascii_case("clash") || scheme.eq_ignore_ascii_case("ofvpn"))
        && !rest.is_empty()
        && !link.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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

    fn valid(&self) -> bool {
        match (self.cmd.as_str(), self.link.as_deref()) {
            ("show", None) => true,
            ("import", Some(link)) => valid_link(link),
            _ => false,
        }
    }
}

/// Use the same known folder as Tauri, including redirected Windows profiles and XDG.
pub fn config_dir() -> io::Result<PathBuf> {
    dirs::config_dir()
        .filter(|p| p.is_absolute())
        .map(|p| p.join(APP_ID))
        .ok_or_else(|| io::Error::other("no absolute app config directory"))
}

#[cfg(windows)]
pub struct Claim(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for Claim {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

#[cfg(windows)]
pub fn claim(_: &Path) -> io::Result<Option<Claim>> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = "Local\\ofVPN-ui".encode_utf16().chain(std::iter::once(0)).collect();
    // Object lifetime is the claim. No waiting thread needs mutex ownership.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let existing = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    Ok((!existing).then_some(Claim(handle)))
}

#[cfg(not(windows))]
pub fn claim(dir: &Path) -> io::Result<Option<File>> {
    fs::create_dir_all(dir)?;
    // Leave the file in place. Removing it would allow another process to lock a new inode.
    let file = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("instance.lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Publish only complete messages. Distinct names prevent a shortcut launch from replacing an
/// unconsumed import, even when multiple instances start inside the same poll interval.
pub fn write_pending(dir: &Path, p: &Pending) -> io::Result<()> {
    if !p.valid() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid handoff"));
    }
    let bytes = serde_json::to_vec(p)?;
    fs::create_dir_all(dir)?;
    let stamp = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let name = format!("pending-link-{stamp:020}-{}-{seq:020}", std::process::id());
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let result = file.write_all(&bytes);
    drop(file);
    let published = result.and_then(|()| fs::rename(&tmp, dir.join(format!("{name}.json"))));
    if published.is_err() {
        let _ = fs::remove_file(tmp);
    }
    published
}

fn is_pending(name: &str) -> bool {
    // The unnumbered message is from earlier builds.
    name == PENDING || name.strip_prefix("pending-link-")
        .and_then(|n| n.strip_suffix(".json"))
        .is_some_and(|id| {
            let mut fields = id.split('-');
            (0..3).all(|_| fields.next().is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())))
                && fields.next().is_none()
        })
}

fn read_pending(path: &Path) -> Option<Pending> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_HANDOFF {
        return None;
    }
    // Bound the actual read too, in case the file grows after the metadata check.
    let mut bytes = Vec::new();
    File::open(path).ok()?.take(MAX_HANDOFF + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_HANDOFF {
        return None;
    }
    serde_json::from_slice::<Pending>(&bytes).ok().filter(Pending::valid)
}

/// Claim before reading so two readers cannot both consume the same message. Never follow a
/// symlink or try to read a directory, device or FIFO as a message.
pub fn take_pending(dir: &Path) -> Option<Pending> {
    let path = fs::read_dir(dir).ok()?.flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(is_pending)
            && entry.file_type().is_ok_and(|ty| !ty.is_dir()))
        .map(|entry| entry.path())
        .min()?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let taken = dir.join(format!(".{PENDING}.{}.{seq}.taken", std::process::id()));
    fs::rename(path, &taken).ok()?;
    let parsed = read_pending(&taken);
    if let Err(e) = fs::remove_file(taken) {
        log::warn!("could not remove claimed handoff: {e}");
    }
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
        write_pending(&d, &Pending::import("clash://install-config?url=demo")).unwrap();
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
    fn launches_in_one_poll_interval_do_not_overwrite_each_other() {
        let d = tmp("queue");
        for i in 0..4 {
            write_pending(&d, &Pending::import(format!("ofvpn://import?url=demo-{i}"))).unwrap();
        }
        write_pending(&d, &Pending::show()).unwrap();
        for i in 0..4 {
            assert_eq!(take_pending(&d), Some(Pending::import(format!("ofvpn://import?url=demo-{i}"))));
        }
        assert_eq!(take_pending(&d), Some(Pending::show()));
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn show_carries_no_link() {
        let d = tmp("show");
        write_pending(&d, &Pending::show()).unwrap();
        let p = take_pending(&d).unwrap();
        assert_eq!((p.cmd.as_str(), p.link), ("show", None));
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn malformed_arguments_do_not_hide_later_links_or_force_show_on_tray_launch() {
        let mut args = vec![OsString::from("--tray")];
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            args.push(OsString::from_vec(vec![255]));
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            args.push(OsString::from_wide(&[0xd800]));
        }
        for arg in ["ofvpn://", "clash://bad\narg", "ofvpn://two words", "test-arg"] {
            args.push(arg.into());
        }
        assert_eq!(Launch::parse(&args).handoff(), None);
        args.push("OFVPN://demo".into());
        args.push("clash://later".into());
        assert_eq!(Launch::parse(&args).handoff(), Some(Pending::import("OFVPN://demo")));
        assert_eq!(Launch::parse(&[]).handoff(), Some(Pending::show()));
    }

    #[test]
    fn rejects_invalid_commands_partial_frames_and_oversize_messages() {
        let d = tmp("bounds");
        for data in [
            r#"{"cmd":"show","link":null}"#.to_string() + "trailing",
            r#"{"cmd":"show","link":"ofvpn://demo"}"#.into(),
            r#"{"cmd":"other"}"#.into(),
            r#"{"cmd":"import"}"#.into(),
            r#"{"cmd":"import","link":"test-arg"}"#.into(),
            r#"{"cmd":"show","extra":true}"#.into(),
            r#"{"cmd":"show"}"#.to_string() + &" ".repeat(MAX_HANDOFF as usize),
        ] {
            fs::write(d.join(PENDING), data).unwrap();
            assert_eq!(take_pending(&d), None);
            assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        }
        let link = format!("ofvpn://{}", "x".repeat(MAX_LINK - 8));
        let entry = Pending::import(&link);
        write_pending(&d, &entry).unwrap();
        assert_eq!(take_pending(&d), Some(entry));
        assert!(write_pending(&d, &Pending::import(link + "x")).is_err());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn concurrent_writers_and_readers_consume_each_handoff_once() {
        let d = tmp("concurrent");
        std::thread::scope(|scope| {
            for i in 0..8 {
                let path = &d;
                scope.spawn(move || write_pending(path, &Pending::import(format!("clash://demo-{i}"))).unwrap());
            }
        });
        let mut links = std::thread::scope(|scope| {
            let readers: Vec<_> = (0..8).map(|_| scope.spawn(|| {
                std::iter::from_fn(|| take_pending(&d)).map(|p| p.link.unwrap()).collect::<Vec<_>>()
            })).collect();
            readers.into_iter().flat_map(|t| t.join().unwrap()).collect::<Vec<_>>()
        });
        links.sort();
        assert_eq!(links, (0..8).map(|i| format!("clash://demo-{i}")).collect::<Vec<_>>());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn ignores_unpublished_and_unrelated_files_and_does_not_follow_links() {
        let d = tmp("unpublished");
        let target = d.join("pending-link-demo.json");
        fs::write(&target, r#"{"cmd":"show"}"#).unwrap();
        fs::write(d.join(".pending-link-1-2-3.tmp"), b"partial").unwrap();
        std::os::unix::fs::symlink(&target, d.join(PENDING)).unwrap();
        assert_eq!(take_pending(&d), None);
        assert!(target.exists());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 2);
        fs::remove_dir_all(d).unwrap();
    }

    #[cfg(not(windows))]
    #[test]
    fn single_instance_lock_releases_on_drop() {
        let d = tmp("lock");
        let guard = claim(&d).unwrap().unwrap();
        assert!(claim(&d).unwrap().is_none());
        drop(guard);
        assert!(claim(&d).unwrap().is_some());
        fs::remove_dir_all(d).unwrap();
    }
}
