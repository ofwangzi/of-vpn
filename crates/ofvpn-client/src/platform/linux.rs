//! Linux desktop helpers. Pass untrusted data as a single argument or over a pipe.
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(super) fn xdg_open(target: impl AsRef<OsStr>) -> Result<(), String> {
    let mut child = Command::new("xdg-open")
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start xdg-open: {e}"))?;
    // Some desktops keep xdg-open alive until the viewer exits. Reap it off the UI thread.
    std::thread::spawn(move || {
        if let Ok(status) = child.wait() {
            if !status.success() {
                log::warn!("xdg-open exited with {status}");
            }
        }
    });
    Ok(())
}

pub(super) fn prepare_installer(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() {
        return Err(io::Error::other("installer must be a regular file, not a symlink"));
    }
    match path.extension().and_then(OsStr::to_str) {
        Some("deb") => Ok(path),
        Some("AppImage") => {
            // Set permissions on the inspected inode and show the folder for manual replacement.
            let file = fs::File::open(&path)?;
            let opened = file.metadata()?;
            if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
                return Err(io::Error::other("installer changed while opening"));
            }
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
            Ok(path.parent().expect("absolute file path").to_owned())
        }
        _ => Err(io::Error::other("expected a .deb or .AppImage installer")),
    }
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
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => {
                return Err(io::Error::other(format!("{program} exited with {status}")))
            }
            Ok(Some(_)) if pipe.is_finished() => {
                return pipe.join().map_err(|_| io::Error::other("clipboard worker failed"))?;
            }
            Ok(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(result
                    .err()
                    .unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, program.to_owned())));
            }
        }
    }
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
        assert!(prepare_installer(&image).is_err());
        assert!(prepare_installer(&dir).is_err());
        for path in [&image, &deb, &exe] {
            fs::write(path, b"test").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::os::unix::fs::symlink(&image, &link).unwrap();
        assert!(prepare_installer(&link).is_err());
        assert!(prepare_installer(&exe).is_err());
        assert_eq!(fs::metadata(&image).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(prepare_installer(&image).unwrap(), dir);
        assert_eq!(fs::metadata(&image).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(prepare_installer(&deb).unwrap(), deb);
        assert_eq!(fs::metadata(&deb).unwrap().permissions().mode() & 0o777, 0o600);
        fs::remove_dir_all(dir).unwrap();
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
