//! App-side log file (`ofvpn.log` next to settings.json).
//!
//! `ofvpn-client` (and the Tauri shell in `src-tauri`) log failures with `log::warn!` —
//! connection failures, rejected configs, system-proxy restore problems — but only
//! `ofvpn-service` ever installed a logger, and `log::set_logger` is process-global: the
//! service's logger does not cover the app process, so every app-side `warn!` was silently
//! dropped and the 日志 page (which tails `service.log`) showed only half of the story.
//! This installs a file logger for the app process, writing into the app config dir.
//!
//! Same approach as `ofvpn-service::logging`: implements [`log::Log`] directly (no extra
//! dependency), formats the timestamp itself, rotates at [`MAX_BYTES`]. Warn-level only: this
//! file is for failures, not a general debug log, and it is written by an unprivileged process
//! into the user's own config dir — the same secrecy rules as settings.json apply, so messages
//! must never carry subscription URLs or secrets (see DESIGN.md, "HTTP errors are mapped so they
//! never contain the subscription URL").

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LOG_FILE: &str = "ofvpn.log";
/// Rotated to `ofvpn.log.1` (overwritten) when the active file grows past this.
const MAX_BYTES: u64 = 2 * 1024 * 1024;
/// App log records failures (`warn!`/`error!`); `info!` stays out to keep the file small.
const LEVEL: log::LevelFilter = log::LevelFilter::Warn;

struct FileLogger {
    file: Mutex<Option<File>>,
    path: PathBuf,
    written: AtomicU64,
    max: u64,
}

impl FileLogger {
    fn open(path: &Path) -> std::io::Result<(File, u64)> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        Ok((f, len))
    }

    /// Rotates when the file is full. Called with the file lock held.
    fn rotate(&self, g: &mut Option<File>) {
        *g = None;
        let _ = std::fs::rename(&self.path, self.path.with_extension("log.1"));
        if let Ok((f, _)) = FileLogger::open(&self.path) {
            *g = Some(f);
            self.written.store(0, Ordering::Relaxed);
        }
    }
}

impl log::Log for FileLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= LEVEL
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format_line(record.level(), record.target(), &record.args().to_string());
        let Ok(mut g) = self.file.lock() else { return };
        if g.is_none() {
            if let Ok((f, len)) = FileLogger::open(&self.path) {
                *g = Some(f);
                self.written.store(len, Ordering::Relaxed);
            }
        }
        // Rotation is best effort: a full disk must not panic the app.
        if self.written.load(Ordering::Relaxed) + line.len() as u64 > self.max {
            self.rotate(&mut g);
        }
        if let Some(f) = g.as_mut() {
            let _ = f.write_all(line.as_bytes());
            let _ = f.flush();
            self.written.fetch_add(line.len() as u64, Ordering::Relaxed);
        }
    }

    fn flush(&self) {
        if let Ok(mut g) = self.file.lock() {
            if let Some(f) = g.as_mut() {
                let _ = f.flush();
            }
        }
    }
}

/// One log line: `2026-11-21 09:30:05Z WARN  ofvpn_client::ctl: …` (same shape as service.log).
fn format_line(level: log::Level, target: &str, msg: &str) -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{} {:<5} {}: {}\n", timestamp(secs), level, target, msg)
}

/// `YYYY-MM-DD HH:MM:SSZ` from unix seconds (UTC), without a date crate.
fn timestamp(secs: u64) -> String {
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60)
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 → (year, month, day).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

static LOGGER: OnceLock<FileLogger> = OnceLock::new();

/// Installs the app file logger (idempotent, best effort — a failed open means "no app log",
/// exactly the old behaviour, and must never break startup). `dir` is the app config dir
/// (`%APPDATA%\app.ofvpn.client` in the packaged app). Returns the log path when a logger was
/// installed, `None` otherwise (tests, CLI runs, empty dir, unwritable dir).
pub fn init(dir: &Path) -> Option<PathBuf> {
    if dir.as_os_str().is_empty() {
        return None;
    }
    let path = dir.join(LOG_FILE);
    let (file, written) = match FileLogger::open(&path) {
        Ok(v) => v,
        Err(_) => return None,
    };
    let logger = FileLogger {
        file: Mutex::new(Some(file)),
        path: path.clone(),
        written: AtomicU64::new(written),
        max: MAX_BYTES,
    };
    if LOGGER.set(logger).is_ok() {
        if let Some(l) = LOGGER.get() {
            if log::set_logger(l).is_ok() {
                log::set_max_level(LEVEL);
                return Some(path);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(level: log::Level) -> log::Record<'static> {
        log::Record::builder().level(level).target("t").args(format_args!("0123456789")).build()
    }

    #[test]
    fn timestamps_are_utc_and_padded() {
        assert_eq!(timestamp(0), "1970-01-01 00:00:00Z");
        assert_eq!(timestamp(1_700_000_000), "2023-11-14 22:13:20Z");
        assert_eq!(timestamp(1_767_225_600), "2026-01-01 00:00:00Z");
    }

    #[test]
    fn lines_carry_level_target_and_message() {
        let l = format_line(log::Level::Warn, "ofvpn_client::ctl", "start_core CORE_REFUSED");
        assert!(l.ends_with(" WARN  ofvpn_client::ctl: start_core CORE_REFUSED\n"), "{l}");
        assert!(l.starts_with("20"), "{l}");
    }

    #[test]
    fn writes_warn_and_rotates_instead_of_growing_without_bound() {
        let d = std::env::temp_dir().join(format!("ofvpn-applog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let path = d.join(LOG_FILE);
        let (file, written) = FileLogger::open(&path).unwrap();
        let logger =
            FileLogger { file: Mutex::new(Some(file)), path: path.clone(), written: AtomicU64::new(written), max: 64 };
        // info stays out of the file; warn/error go in (the ctor's open() already created the
        // empty file, so assert on content, not existence)
        log::Log::log(&logger, &record(log::Level::Info));
        assert_eq!(std::fs::metadata(&path).map(|m| m.len()).unwrap_or(u64::MAX), 0, "info must not write");
        for _ in 0..10 {
            log::Log::log(&logger, &record(log::Level::Warn));
        }
        assert!(path.exists(), "the log file must exist");
        assert!(path.with_extension("log.1").exists(), "a full file must rotate");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn init_refuses_an_empty_dir() {
        assert!(init(Path::new("")).is_none(), "no APPDATA / no dir → no logger, like before");
    }
}
