//! Service log file.
//!
//! `log` macros are used all over the service (pipe owner changes, firewall failures, core
//! restarts, ACL problems) but no logger was ever installed, so every one of them was discarded:
//! a service that runs as LocalSystem and can take the machine offline left no trace at all.
//! This writes `service.log` next to the core work dir and rotates at [`MAX_BYTES`].
//!
//! No extra dependency: it implements [`log::Log`] directly (the `log` crate is already there) and
//! formats the timestamp itself. The file lives in `core-data`, which is already SYSTEM +
//! Administrators only (see `winsvc::secure_dir`), so node credentials that appear in messages
//! stay unreadable to other users.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LOG_FILE: &str = "service.log";
/// Rotated to `service.log.1` (overwritten) when the active file grows past this.
const MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Size of the log window, excluding one byte to check the first line boundary.
const TAIL_BYTES: u64 = 512 * 1024;
/// Hard cap on lines returned to the UI in one answer.
pub const MAX_TAIL_LINES: usize = 2000;
/// Lines returned when the caller does not ask for a count.
pub const DEFAULT_TAIL_LINES: usize = 300;

struct FileLogger {
    file: Mutex<Option<File>>,
    path: PathBuf,
    written: AtomicU64,
    max: u64,
    level: log::LevelFilter,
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
        if let Ok((f, len)) = FileLogger::open(&self.path) {
            *g = Some(f);
            self.written.store(len, Ordering::Relaxed);
        }
    }
}

impl log::Log for FileLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= self.level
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
        // Rotation is best effort: a full disk must not panic the service.
        if self.written.load(Ordering::Relaxed) + line.len() as u64 > self.max {
            self.rotate(&mut g);
        }
        if let Some(f) = g.as_mut() {
            if f.write_all(line.as_bytes()).is_ok() {
                let _ = f.flush();
                self.written.fetch_add(line.len() as u64, Ordering::Relaxed);
            }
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

/// One log line: `2026-11-14 21:30:05Z WARN  ofvpn_service::pipe: …`.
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

/// Level from `OFVPN_LOG` (`off|error|warn|info|debug|trace`), default `info`.
fn level_from_env() -> log::LevelFilter {
    match std::env::var("OFVPN_LOG").unwrap_or_default().trim().to_ascii_lowercase().as_str() {
        "off" => log::LevelFilter::Off,
        "error" => log::LevelFilter::Error,
        "warn" => log::LevelFilter::Warn,
        "debug" => log::LevelFilter::Debug,
        "trace" => log::LevelFilter::Trace,
        _ => log::LevelFilter::Info,
    }
}

static LOGGER: OnceLock<FileLogger> = OnceLock::new();
static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();

/// The log file, once [`init`] has run (`None` in tests and in the CLI).
pub fn log_path() -> Option<&'static Path> {
    LOG_PATH.get().map(PathBuf::as_path)
}

/// The newest `want` lines, oldest first, plus whether older lines were left out.
///
/// Include the byte before the window. If it is a newline the discarded first line is empty,
/// otherwise it contains the cut fragment (which may not even be valid UTF-8).
pub fn tail(path: &Path, want: usize) -> std::io::Result<(Vec<String>, bool)> {
    use std::io::{Read, Seek, SeekFrom};
    let want = if want == 0 { DEFAULT_TAIL_LINES } else { want.min(MAX_TAIL_LINES) };
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let from = len.saturating_sub(TAIL_BYTES + 1);
    if from > 0 {
        f.seek(SeekFrom::Start(from))?;
    }
    let mut buf = Vec::with_capacity((len - from) as usize);
    f.take(len - from).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    // Only a read that started after byte 0 can begin inside a line; a file of exactly
    // TAIL_BYTES + 1 bytes is read from its start, so its first line is complete.
    let partial = from > 0;
    if partial && !lines.is_empty() {
        lines.remove(0);
    }
    let truncated = partial || lines.len() > want;
    if lines.len() > want {
        lines.drain(..lines.len() - want);
    }
    Ok((lines, truncated))
}

/// Installs the file logger (idempotent). Returns the log file path.
pub fn init(dir: &Path) -> std::io::Result<PathBuf> {
    let path = dir.join(LOG_FILE);
    let (file, written) = FileLogger::open(&path)?;
    let level = level_from_env();
    let logger = FileLogger {
        file: Mutex::new(Some(file)),
        path: path.clone(),
        written: AtomicU64::new(written),
        max: MAX_BYTES,
        level,
    };
    let _ = LOG_PATH.set(path.clone());
    if LOGGER.set(logger).is_ok() {
        if let Some(l) = LOGGER.get() {
            if log::set_logger(l).is_ok() {
                log::set_max_level(level);
            }
        }
    }
    Ok(path)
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
        let l = format_line(log::Level::Warn, "ofvpn_service::pipe", "stale pipe instance");
        assert!(l.ends_with(" WARN  ofvpn_service::pipe: stale pipe instance\n"), "{l}");
        assert!(l.starts_with("20"), "{l}");
    }

    #[test]
    fn tail_returns_the_newest_lines_oldest_first() {
        let d = std::env::temp_dir().join(format!("ofvpn-tail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join(LOG_FILE);
        let all: Vec<String> = (1..=10).map(|i| format!("line {i}")).collect();
        std::fs::write(&path, all.join("\n") + "\n").unwrap();

        let (got, cut) = tail(&path, 3).unwrap();
        assert_eq!(got, vec!["line 8", "line 9", "line 10"]);
        assert!(cut, "older lines were left out");

        let (got, cut) = tail(&path, 50).unwrap();
        assert_eq!(got, all);
        assert!(!cut, "the whole file fits");

        // 0 means "the default", not "nothing"
        assert_eq!(tail(&path, 0).unwrap().0.len(), all.len());

        // an empty file is not an error
        std::fs::write(&path, "").unwrap();
        assert_eq!(tail(&path, 5).unwrap(), (Vec::new(), false));

        // a read that starts mid-file must not return the cut first line
        let big: Vec<String> = (1..=20_000).map(|i| format!("row {i} {:0>60}", i)).collect();
        std::fs::write(&path, big.join("\n") + "\n").unwrap();
        let (got, cut) = tail(&path, 3).unwrap();
        assert!(cut);
        assert_eq!(got, vec![big[19_997].clone(), big[19_998].clone(), big[19_999].clone()]);
        assert!(got[0].starts_with("row 19998 "), "a partial first line slipped through: {:?}", got[0]);

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tail_keeps_a_complete_first_line_but_skips_a_cut_utf8_character() {
        let path = std::env::temp_dir().join(format!("ofvpn-service-window-{}.log", std::process::id()));
        let suffix = "last\n";
        let first = "x".repeat(TAIL_BYTES as usize - suffix.len() - 2);
        std::fs::write(&path, format!("older\r\n{first}\r\n{suffix}")).unwrap();
        let (lines, truncated) = tail(&path, 3).unwrap();
        assert!(truncated);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), first.len());
        assert_eq!(lines[1], "last");

        // A file of exactly TAIL_BYTES + 1 bytes is read from byte 0: keep its first line.
        let body = "first\n";
        let mut exact = String::from(body);
        exact.push_str(&"y".repeat(TAIL_BYTES as usize + 1 - body.len() - 1));
        exact.push('\n');
        assert_eq!(exact.len() as u64, TAIL_BYTES + 1);
        let (lines, truncated) = {
            std::fs::write(&path, &exact).unwrap();
            tail(&path, 2000).unwrap()
        };
        assert!(!truncated);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "first");

        // The window now starts on the last byte of 中.
        std::fs::write(&path, format!("中{first}\n{suffix}")).unwrap();
        assert_eq!(tail(&path, 3).unwrap(), (vec!["last".into()], true));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn writes_and_rotates_instead_of_growing_without_bound() {
        let d = std::env::temp_dir().join(format!("ofvpn-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let path = d.join(LOG_FILE);
        let (file, written) = FileLogger::open(&path).unwrap();
        let logger = FileLogger {
            file: Mutex::new(Some(file)),
            path: path.clone(),
            written: AtomicU64::new(written),
            max: 64,
            level: log::LevelFilter::Info,
        };
        for _ in 0..10 {
            log::Log::log(&logger, &record(log::Level::Info));
        }
        assert!(path.exists(), "the log file must exist");
        assert!(path.with_extension("log.1").exists(), "a full file must rotate");
        let _ = std::fs::remove_dir_all(&d);
    }
}
