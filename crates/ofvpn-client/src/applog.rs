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
use std::io::{Read, Seek, SeekFrom, Write};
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
        if let Some(d) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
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
        if self.written.load(Ordering::Relaxed).saturating_add(line.len() as u64) > self.max {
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

/// 读取客户端日志文件末尾至多 `want` 行（限制读取尾部 512 KiB 以控制内存开销），按由旧到新顺序返回。
pub fn tail(path: &Path, want: usize) -> std::io::Result<(Vec<String>, bool)> {
    const MAX_TAIL_BYTES: u64 = 512 * 1024;
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), false)),
        Err(e) => return Err(e),
    };
    let want = want.clamp(1, 2000);
    let len = f.metadata()?.len();
    // 多读前一个字节。若它是换行符，丢弃的只是空行，窗口内完整的首行会保留。
    let offset = len.saturating_sub(MAX_TAIL_BYTES + 1);
    if offset > 0 {
        f.seek(SeekFrom::Start(offset))?;
    }
    let mut buf = Vec::new();
    f.take(len - offset).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    // Only a read that started after byte 0 can begin inside a line; a file of exactly
    // MAX_TAIL_BYTES + 1 bytes is read from its start, so its first line is complete.
    let partial = offset > 0;
    let mut truncated = partial;
    if partial && !lines.is_empty() {
        lines.remove(0);
    }
    if lines.len() > want {
        truncated = true;
        let skip = lines.len() - want;
        lines.drain(..skip);
    }
    Ok((lines, truncated))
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

    #[test]
    fn tail_reads_newest_lines_and_handles_missing_file() {
        let d = std::env::temp_dir().join(format!("ofvpn-applog-tail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let missing = d.join("none.log");
        assert_eq!(tail(&missing, 50).unwrap(), (Vec::new(), false));

        let p = d.join(LOG_FILE);
        let body: String = (1..=10).map(|i| format!("2026-12-03 00:00:{i:02}Z WARN  mod: line {i}\n")).collect();
        std::fs::write(&p, body).unwrap();
        let (lines, trunc) = tail(&p, 3).unwrap();
        assert!(trunc);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with("line 8"));
        assert!(lines[2].ends_with("line 10"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tail_keeps_a_line_starting_exactly_at_the_byte_limit() {
        let path = std::env::temp_dir().join(format!("ofvpn-applog-window-{}.log", std::process::id()));
        let window = format!("{}\n", "x".repeat(511)).repeat(1024);
        // (prefix, lines, truncated). A file of exactly MAX_TAIL_BYTES + 1 bytes ("\n", "x") is
        // read from byte 0, so nothing is dropped and it is not reported as truncated.
        for (prefix, count, truncated_want) in [
            ("", 1024, false),
            ("\n", 1025, false),
            ("x", 1024, false),
            ("older\n", 1024, true),
            ("partial", 1023, true),
        ] {
            std::fs::write(&path, format!("{prefix}{window}")).unwrap();
            let (lines, truncated) = tail(&path, 2000).unwrap();
            assert_eq!(truncated, truncated_want, "prefix {prefix:?}");
            assert_eq!(lines.len(), count, "prefix {prefix:?}");
            assert!(lines.last().unwrap().len() == 511, "prefix {prefix:?}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn tail_propagates_open_errors_other_than_missing_files() {
        assert!(tail(Path::new("invalid\0.log"), 1).is_err());
    }
}
