//! Single instance + handoff of `clash://` / `ofvpn://` links to the running app.
//!
//! Why this exists: only one process may own the service pipe (the controller takes the pipe owner
//! and a second owner would fight the first for 120 s, then give up). The app also keeps running in
//! the tray when its window is closed, so "double click the shortcut" and "click a provider's
//! 一键订阅 link" both land on a *second* process that has nothing to do — except tell the first
//! one what the user asked for.
//!
//! Each launch publishes one small JSON file in the config dir. The second process exits
//! immediately, the running app polls it (2 s) and acts. A Windows named mutex or a file lock
//! in the app config directory decides who is "the first".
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
fn claim_named(name: &str) -> io::Result<Option<Claim>> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // Object lifetime is the claim. No waiting thread needs mutex ownership.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let existing = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    // Wrap immediately so duplicate handles are closed when another instance already owns the mutex.
    let claim = Claim(handle);
    if existing {
        drop(claim);
        Ok(None)
    } else {
        Ok(Some(claim))
    }
}

#[cfg(windows)]
pub fn claim(_: &Path) -> io::Result<Option<Claim>> {
    claim_named("Local\\ofVPN-ui")
}

#[cfg(not(windows))]
pub fn claim(dir: &Path) -> io::Result<Option<File>> {
    fs::create_dir_all(dir)?;
    // Leave the file in place. Removing it would allow another process to lock a new inode.
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.create(true).truncate(false).write(true).open(dir.join("instance.lock"))?;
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
    name == PENDING
        || name.strip_prefix("pending-link-").and_then(|n| n.strip_suffix(".json")).is_some_and(|id| {
            let mut fields = id.split('-');
            (0..3).all(|_| fields.next().is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())))
                && fields.next().is_none()
        })
}

fn read_pending_from_file(file: &mut File) -> Option<Pending> {
    // Bound the actual read too, in case the file grows after the metadata check.
    let mut bytes = Vec::new();
    file.take(MAX_HANDOFF + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_HANDOFF {
        return None;
    }
    serde_json::from_slice::<Pending>(&bytes).ok().filter(Pending::valid)
}

enum ClaimOutcome {
    /// Another reader already claimed or removed this entry; try remaining candidates.
    Skipped,
    /// Exclusively claimed and removed this entry; payload may be valid or invalid.
    Consumed(Option<Pending>),
}

#[cfg(windows)]
fn claim_and_read_pending(_dir: &Path, path: &Path) -> ClaimOutcome {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const GENERIC_READ: u32 = 0x8000_0000;
    const DELETE: u32 = 0x0001_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    // On Windows, std::fs::rename opens the source with FILE_SHARE_DELETE and calls
    // SetFileInformationByHandle(FileRenameInfo) on that handle. Two concurrent readers can both
    // open the same pending file before the first rename finishes, letting the second rename move
    // the already-claimed file again and consume the same handoff twice. Opening exclusively with
    // share_mode(0) and FILE_FLAG_DELETE_ON_CLOSE guarantees at most one reader can claim a file,
    // and NTFS unlinks it synchronously when the handle closes.
    let mut file = match OpenOptions::new()
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)
    {
        Ok(file) => file,
        Err(_) => return ClaimOutcome::Skipped,
    };

    let parsed = match file.metadata() {
        Ok(meta) => {
            let attrs = meta.file_attributes();
            if (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0
                || !meta.is_file()
                || meta.len() > MAX_HANDOFF
            {
                None
            } else {
                read_pending_from_file(&mut file)
            }
        }
        Err(_) => None,
    };
    drop(file);
    ClaimOutcome::Consumed(parsed)
}

#[cfg(not(windows))]
fn read_pending(path: &Path) -> Option<Pending> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_HANDOFF {
        return None;
    }
    let mut file = File::open(path).ok()?;
    read_pending_from_file(&mut file)
}

#[cfg(not(windows))]
fn claim_and_read_pending(dir: &Path, path: &Path) -> ClaimOutcome {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let taken = dir.join(format!(".{PENDING}.{}.{seq}.taken", std::process::id()));
    if fs::rename(path, &taken).is_err() {
        return ClaimOutcome::Skipped;
    }
    let parsed = read_pending(&taken);
    if let Err(e) = fs::remove_file(&taken) {
        log::warn!("could not remove claimed handoff: {e}");
    }
    ClaimOutcome::Consumed(parsed)
}

/// Claim before reading so two readers cannot both consume the same message. Never follow a
/// symlink or try to read a directory, device or FIFO as a message.
pub fn take_pending(dir: &Path) -> Option<Pending> {
    let mut candidates: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|entry| {
            entry.file_name().to_str().is_some_and(is_pending) && entry.file_type().is_ok_and(|ty| !ty.is_dir())
        })
        .map(|entry| entry.path())
        .collect();
    candidates.sort();
    for path in candidates {
        if let ClaimOutcome::Consumed(Some(pending)) = claim_and_read_pending(dir, &path) {
            return Some(pending);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("ofvpn-instance-{name}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_handoff_round_trips_and_is_consumed_once() {
        let d = tmp("roundtrip");
        let p = Pending::import("clash://install-config?url=https%3A%2F%2Fexample.com");
        write_pending(&d, &p).unwrap();
        assert_eq!(take_pending(&d), Some(p));
        assert_eq!(take_pending(&d), None);
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn show_carries_no_link() {
        let d = tmp("show");
        write_pending(&d, &Pending::show()).unwrap();
        assert_eq!(take_pending(&d), Some(Pending::show()));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn launches_in_one_poll_interval_do_not_overwrite_each_other() {
        let d = tmp("queue");
        let first = Pending::import("clash://install-config?url=https%3A%2F%2Fone.example");
        let second = Pending::show();
        write_pending(&d, &first).unwrap();
        write_pending(&d, &second).unwrap();
        assert_eq!(take_pending(&d), Some(first));
        assert_eq!(take_pending(&d), Some(second));
        assert_eq!(take_pending(&d), None);
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_broken_handoff_file_is_ignored_and_removed() {
        let d = tmp("broken");
        fs::write(d.join(PENDING), b"{not json").unwrap();
        assert_eq!(take_pending(&d), None);
        assert!(!d.join(PENDING).exists());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn broken_handoff_does_not_block_later_valid_handoff() {
        let d = tmp("broken-before-valid");
        fs::write(d.join("pending-link-00000000000000000001-1-00000000000000000001.json"), b"{not json").unwrap();
        let valid = Pending::import("clash://after-broken");
        write_pending(&d, &valid).unwrap();
        assert_eq!(take_pending(&d), Some(valid));
        assert_eq!(take_pending(&d), None);
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn malformed_arguments_do_not_hide_later_links_or_force_show_on_tray_launch() {
        let mut args: Vec<OsString> = vec!["--tray".into(), "http://example.com".into(), "clash://bad\nlink".into()];
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            args.push(OsString::from_wide(&[0xD800]));
        }
        assert_eq!(Launch::parse(&args), Launch { tray: true, link: None });
        assert_eq!(Launch::parse(&args).handoff(), None);

        args.push("OFVPN://install-config?url=https%3A%2F%2Fexample.com".into());
        assert_eq!(
            Launch::parse(&args).handoff(),
            Some(Pending::import("OFVPN://install-config?url=https%3A%2F%2Fexample.com")),
        );
    }

    #[test]
    fn rejects_invalid_commands_partial_frames_and_oversize_messages() {
        let d = tmp("invalid");
        assert!(write_pending(&d, &Pending::import("https://example.com")).is_err());
        assert!(write_pending(&d, &Pending::import("clash://a\nb")).is_err());
        assert!(write_pending(&d, &Pending::import(format!("clash://{}", "a".repeat(MAX_LINK)))).is_err());

        for payload in [
            r#"{"cmd":"exec","link":"clash://demo"}"#.as_bytes().to_vec(),
            r#"{"cmd":"show","link":"clash://demo"}"#.as_bytes().to_vec(),
            r#"{"cmd":"import","link":"https://example.com"}"#.as_bytes().to_vec(),
            r#"{"cmd":"show","extra":1}"#.as_bytes().to_vec(),
            br#"{"cmd":"imp"#.to_vec(),
            format!(r#"{{"cmd":"import","link":"clash://{}"}}"#, "a".repeat(MAX_HANDOFF as usize)).into_bytes(),
        ] {
            fs::write(d.join(PENDING), payload).unwrap();
            assert_eq!(take_pending(&d), None);
            assert!(!d.join(PENDING).exists());
        }
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn concurrent_writers_and_readers_consume_each_handoff_once() {
        use std::sync::Barrier;

        for round in 0..5 {
            let d = tmp(&format!("concurrent-{round}"));
            let count = 16;
            std::thread::scope(|scope| {
                for i in 0..count {
                    let path = &d;
                    scope.spawn(move || {
                        write_pending(path, &Pending::import(format!("clash://demo-{i:02}"))).unwrap();
                    });
                }
            });
            let barrier = Barrier::new(8);
            let mut links = std::thread::scope(|scope| {
                let readers: Vec<_> = (0..8)
                    .map(|_| {
                        let path = &d;
                        let barrier = &barrier;
                        scope.spawn(move || {
                            barrier.wait();
                            std::iter::from_fn(|| take_pending(path)).map(|p| p.link.unwrap()).collect::<Vec<_>>()
                        })
                    })
                    .collect();
                readers.into_iter().flat_map(|t| t.join().unwrap()).collect::<Vec<_>>()
            });
            links.sort();
            assert_eq!(links, (0..count).map(|i| format!("clash://demo-{i:02}")).collect::<Vec<_>>());
            assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
            fs::remove_dir_all(d).unwrap();
        }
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

    #[cfg(windows)]
    #[test]
    fn single_instance_mutex_releases_on_drop() {
        let name = format!("Local\\ofVPN-ui-test-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
        let guard = claim_named(&name).unwrap().unwrap();
        assert!(claim_named(&name).unwrap().is_none());
        drop(guard);
        assert!(claim_named(&name).unwrap().is_some());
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

    #[cfg(target_os = "linux")]
    #[test]
    fn second_process_uses_the_same_xdg_lock() {
        // Exercise the real config lookup without changing the other tests' environment.
        if let Some(root) = std::env::var_os("OFVPN_TEST_INSTANCE_ROOT") {
            let dir = config_dir().unwrap();
            assert_eq!(dir, PathBuf::from(root).join(APP_ID));
            assert!(claim(&dir).unwrap().is_none());
            return;
        }
        let root = tmp("xdg");
        let guard = claim(&root.join(APP_ID)).unwrap().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "instance::tests::second_process_uses_the_same_xdg_lock"])
            .env("OFVPN_TEST_INSTANCE_ROOT", &root)
            .env("XDG_CONFIG_HOME", &root)
            .status()
            .unwrap();
        assert!(status.success());
        drop(guard);
        fs::remove_dir_all(root).unwrap();
    }
}
