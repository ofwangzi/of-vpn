//! Linux desktop helpers. Pass untrusted data as a single argument or over a pipe.
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(super) fn xdg_open(target: impl AsRef<OsStr>) -> Result<(), String> {
    run_opener(Command::new("xdg-open").arg(target), Duration::from_secs(5))
}

fn run_opener(command: &mut Command, timeout: Duration) -> Result<(), String> {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start xdg-open: {e}"))?;
    // Some desktops wait for the viewer to exit.
    wait_for_success(child, "xdg-open", timeout, || true).map_err(|e| e.to_string())
}

// The process and any pipe worker must both finish within the same deadline.
fn wait_for_success(
    mut child: Child,
    program: &str,
    timeout: Duration,
    pipe_done: impl Fn() -> bool,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => {
                return Err(io::Error::other(format!("{program} exited with {status}")))
            }
            Ok(Some(_)) if pipe_done() => return Ok(()),
            Ok(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(result
                    .err()
                    .unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, format!("{program} timed out"))));
            }
        }
    }
}

fn check_identity(path: &Path, verified: &fs::File) -> io::Result<()> {
    let opened = verified.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if !current.is_file() || (current.dev(), current.ino()) != (opened.dev(), opened.ino()) {
        return Err(io::Error::other("installer changed since verification"));
    }
    Ok(())
}

// xdg-open can return before the viewer opens the file. A private hard link keeps the
// verified inode available under its own name even if the download is replaced meanwhile.
// Keep successful handoffs until the next download, just like the original installer.
const HANDOFF_PREFIX: &str = ".ofvpn-open-";

fn prepare_installer(path: &Path, verified: &fs::File) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let appimage = match path.extension().and_then(OsStr::to_str) {
        Some("deb") => false,
        Some("AppImage") => true,
        _ => return Err(io::Error::other("expected a .deb or .AppImage installer")),
    };
    check_identity(&path, verified)?;
    let dir = path.with_file_name(format!("{HANDOFF_PREFIX}{:016x}", rand::random::<u64>()));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let link = dir.join(path.file_name().expect("installer with extension"));
    let prepare = || {
        fs::hard_link(&path, &link)?;
        // Also reject a replacement between the first check and hard_link.
        check_identity(&link, verified)?;
        if appimage {
            verified.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    };
    if let Err(e) = prepare() {
        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir(&dir);
        return Err(e);
    }
    Ok(link)
}

pub(super) fn open_installer(
    path: &Path,
    verified: &fs::File,
    open: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let link = prepare_installer(path, verified).map_err(|e| format!("prepare update: {e}"))?;
    let dir = link.parent().expect("private handoff directory");
    let target = if link.extension() == Some(OsStr::new("AppImage")) { dir } else { &link };
    if let Err(e) = open(target) {
        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir(dir);
        return Err(e);
    }
    Ok(())
}

pub(crate) fn cleanup_handoff(entry: &fs::DirEntry) {
    let name = entry.file_name();
    let Some(id) = name.to_str().and_then(|s| s.strip_prefix(HANDOFF_PREFIX)) else { return };
    if id.len() != 16 || !id.bytes().all(|c| c.is_ascii_hexdigit()) || !entry.file_type().is_ok_and(|t| t.is_dir()) {
        return;
    }
    let Ok(files) = fs::read_dir(entry.path()) else { return };
    for file in files.flatten() {
        let path = file.path();
        if matches!(path.extension().and_then(OsStr::to_str), Some("deb" | "AppImage")) {
            let _ = fs::remove_file(path);
        }
    }
    let _ = fs::remove_dir(entry.path());
}

// The pipe can block independently of the subprocess (including an unresponsive clipboard
// owner). Bound both operations and discard partial output on any failure.
pub(super) fn clipboard(program: &str, args: &[&str], input: Option<&str>) -> io::Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(if input.is_some() { Stdio::null() } else { Stdio::piped() })
        .stderr(Stdio::null())
        .spawn()?;
    let pipe = if let Some(text) = input {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let text = text.to_owned();
        std::thread::spawn(move || stdin.write_all(text.as_bytes()).map(|()| String::new()))
    } else {
        let stdout = child.stdout.take().expect("piped stdout");
        std::thread::spawn(move || super::read_clipboard_reply(stdout))
    };
    wait_for_success(child, program, Duration::from_secs(3), || pipe.is_finished())?;
    pipe.join().map_err(|_| io::Error::other("clipboard worker failed"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installer_opens_only_packages_or_the_appimage_directory() {
        let dir = std::env::temp_dir().join(format!("ofvpn-installer-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let image = dir.join("update.AppImage");
        let deb = dir.join("update.deb");
        let link = dir.join("link.AppImage");
        let exe = dir.join("other.exe");
        for path in [&image, &deb, &exe] {
            fs::write(path, b"test").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let verified = fs::File::open(&image).unwrap();
        std::os::unix::fs::symlink(&image, &link).unwrap();
        assert!(prepare_installer(&dir, &verified).is_err());
        assert!(prepare_installer(&link, &verified).is_err());
        assert!(prepare_installer(&exe, &fs::File::open(&exe).unwrap()).is_err());
        assert_eq!(fs::metadata(&image).unwrap().permissions().mode() & 0o777, 0o600);
        check_identity(&prepare_installer(&image, &verified).unwrap(), &verified).unwrap();
        assert_eq!(fs::metadata(&image).unwrap().permissions().mode() & 0o777, 0o755);
        let package = fs::File::open(&deb).unwrap();
        check_identity(&prepare_installer(&deb, &package).unwrap(), &package).unwrap();
        assert_eq!(fs::metadata(&deb).unwrap().permissions().mode() & 0o777, 0o600);
        fs::remove_file(&deb).unwrap();
        assert!(prepare_installer(&deb, &package).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn replaced_installers_are_never_chmodded_or_opened() {
        use crate::updater::{tests::test_installer, verify_and_lock_installer_before_exec};

        let dir = std::env::temp_dir().join(format!("ofvpn-installer-swap-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        for ext in ["AppImage", "deb"] {
            let (manifest, downloaded, key) = test_installer(&dir, 57, b"signed test package");
            let path = dir.join(format!("update.{ext}"));
            fs::rename(downloaded, &path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let verified = verify_and_lock_installer_before_exec(&path, &manifest, &key, false).unwrap();
            let original = path.with_extension("original");
            fs::rename(&path, &original).unwrap();

            fs::write(&path, b"replacement").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let reject = || {
                let err = open_installer(&path, &verified, |_| panic!("opened a swapped package")).unwrap_err();
                assert!(err.contains("changed"), "{err}");
                assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
                assert_eq!(verified.metadata().unwrap().mode() & 0o777, 0o600);
            };
            reject();
            fs::remove_file(&path).unwrap();
            // Even a symlink back to the verified inode must be rejected.
            std::os::unix::fs::symlink(&original, &path).unwrap();
            reject();
            fs::remove_file(path).unwrap();
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn desktop_can_open_verified_file_after_download_is_replaced() {
        let dir = std::env::temp_dir().join(format!("ofvpn-handoff-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        for ext in ["deb", "AppImage"] {
            let path = dir.join(format!("update.{ext}"));
            fs::write(&path, b"original").unwrap();
            let verified = fs::File::open(&path).unwrap();
            let mut shown = PathBuf::new();
            open_installer(&path, &verified, |target| {
                shown = if ext == "deb" { target.to_owned() } else { target.join("update.AppImage") };
                fs::remove_file(&path).unwrap();
                fs::write(&path, b"replacement").unwrap();
                Ok(())
            })
            .unwrap();
            check_identity(&shown, &verified).unwrap();
            assert_eq!(fs::read(&shown).unwrap(), b"original");
            assert_eq!(fs::metadata(shown.parent().unwrap()).unwrap().mode() & 0o777, 0o700);
            for entry in fs::read_dir(&dir).unwrap().flatten() {
                cleanup_handoff(&entry);
            }
            assert!(!shown.exists());
            assert_eq!(fs::read(path).unwrap(), b"replacement");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn desktop_handoff_requires_a_successful_exit_and_has_a_deadline() {
        let timeout = Duration::from_secs(2);
        run_opener(&mut Command::new("true"), timeout).unwrap();
        let err = run_opener(&mut Command::new("false"), timeout).unwrap_err();
        assert!(err.contains("xdg-open exited"), "{err}");
        let err = run_opener(&mut Command::new("/nonexistent/ofvpn-opener"), timeout).unwrap_err();
        assert!(err.contains("could not start"), "{err}");
        let err = run_opener(Command::new("sleep").arg("10"), Duration::from_millis(50)).unwrap_err();
        assert!(err.contains("timed out"), "{err}");
    }

    #[test]
    fn clipboard_requires_success_and_bounded_utf8() {
        assert_eq!(clipboard("printf", &["test 字"], None).unwrap(), "test 字");
        assert!(clipboard("false", &[], None).is_err());
        assert!(clipboard("cat", &["/dev/zero"], None).is_err());
        assert!(clipboard("cat", &[], Some(&"x".repeat(150_000))).is_ok());
        assert!(super::super::open_external_url("file:///tmp/demo").is_err());
    }
}
