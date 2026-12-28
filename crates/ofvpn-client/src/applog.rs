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
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LOG_FILE: &str = "ofvpn.log";
/// Rotated to `ofvpn.log.1` (overwritten) when the active file grows past this.
const MAX_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TAIL_BYTES: u64 = 512 * 1024;
// Serialize the size check, rotation and append with reads of the same log.
static LOG_IO: Mutex<()> = Mutex::new(());
/// App log records failures (`warn!`/`error!`); `info!` stays out to keep the file small.
const LEVEL: log::LevelFilter = log::LevelFilter::Warn;

struct FileLogger {
    path: PathBuf,
    max: u64,
}

impl FileLogger {
    fn open(path: &Path) -> std::io::Result<File> {
        if let Some(d) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(d)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)
    }

    fn append(&self, mut line: String) -> std::io::Result<()> {
        // A single warning must fit both an empty log and the tail reader's window.
        let limit = self.max.min(MAX_TAIL_BYTES) as usize;
        if limit == 0 {
            return Ok(());
        }
        if line.len() > limit {
            let suffix = if limit >= 4 { "...\n" } else { "\n" };
            line.truncate(line.floor_char_boundary(limit - suffix.len()));
            line.push_str(suffix);
        }
        let _guard = LOG_IO.lock().unwrap_or_else(|e| e.into_inner());
        // Warnings are infrequent. Reopening avoids writing to an unlinked file
        // after the user clears the log or removes the config directory.
        let mut file = Self::open(&self.path)?;
        let mut len = file.metadata()?.len();
        if len > 0 {
            let mut last = [0];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            let needs_newline = last[0] != b'\n';
            let size = line.len() as u64 + u64::from(needs_newline);
            if len.saturating_add(size) > self.max {
                drop(file);
                std::fs::rename(&self.path, self.path.with_extension("log.1"))?;
                file = Self::open(&self.path)?;
                len = file.metadata()?.len();
            } else if needs_newline {
                // Separate a torn final line left by a previous process.
                line.insert(0, '\n');
            }
        }
        if let Err(e) = file.write_all(line.as_bytes()) {
            let _ = Self::rollback_partial(&mut file, len, line.as_bytes());
            return Err(e);
        }
        file.flush()
    }

    fn rollback_partial(file: &mut File, start: u64, record: &[u8]) -> std::io::Result<()> {
        // Another process can append between our length check and a short write.
        // Only undo a recognizable, incomplete prefix of this record.
        let end = file.metadata()?.len();
        let added = end.saturating_sub(start);
        if added == 0 || added >= record.len() as u64 {
            return Ok(());
        }
        let mut suffix = vec![0; added as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut suffix)?;
        if record.starts_with(&suffix) && file.metadata()?.len() == end {
            file.set_len(start)?;
        }
        Ok(())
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
        // Best effort. A full disk or a locked rotation target must not panic the app.
        let _ = self.append(line);
    }

    fn flush(&self) {} // append flushes and closes the file before returning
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
    if dir.as_os_str().is_empty() || LOGGER.get().is_some() {
        return None;
    }
    let path = dir.join(LOG_FILE);
    FileLogger::open(&path).ok()?;
    let logger = FileLogger { path: path.clone(), max: MAX_BYTES };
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
    let guard = LOG_IO.lock().unwrap_or_else(|e| e.into_inner());
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), false)),
        Err(e) => return Err(e),
    };
    let want = want.min(2000);
    let len = f.metadata()?.len();
    if want == 0 {
        return Ok((Vec::new(), len > 0));
    }
    // 多读前一个字节。若它是换行符，丢弃的只是空行，窗口内完整的首行会保留。
    let offset = len.saturating_sub(MAX_TAIL_BYTES + 1);
    if offset > 0 {
        f.seek(SeekFrom::Start(offset))?;
    }
    let mut buf = Vec::new();
    f.take(len - offset).read_to_end(&mut buf)?;
    drop(guard);
    // Skip a partial line before decoding, including any split UTF-8 character.
    let start = if offset == 0 {
        0
    } else {
        buf.iter().position(|&b| b == b'\n').map_or(buf.len(), |i| i + 1)
    };
    let text = String::from_utf8_lossy(&buf[start..]);
    let mut newest = text.lines().rev();
    let mut lines: Vec<String> = newest.by_ref().take(want).map(String::from).collect();
    let truncated = offset > 0 || newest.next().is_some();
    lines.reverse();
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
        FileLogger::open(&path).unwrap();
        let logger = FileLogger { path: path.clone(), max: 64 };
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
    fn rotation_keeps_the_last_complete_file_and_limits_multibyte_records() {
        let d = std::env::temp_dir().join(format!("ofvpn-rotate-{}", std::process::id()));
        let path = d.join(LOG_FILE);
        let old = path.with_extension("log.1");
        let logger = FileLogger { path: path.clone(), max: 9 };
        logger.append("字字字字\n".into()).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "字...\n");
        assert!(!old.exists(), "a first oversized record must not rotate an empty file");
        logger.append("x\n".into()).unwrap();
        assert!(!old.exists(), "the exact limit fits");
        logger.append("new\n".into()).unwrap();
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "字...\nx\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\n");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn short_write_rollback_does_not_discard_unrelated_bytes() {
        let path = std::env::temp_dir().join(format!("ofvpn-short-{}.log", std::process::id()));
        let record = "next 字\n".as_bytes();
        std::fs::write(&path, b"old\n").unwrap();
        let mut file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        file.seek(SeekFrom::End(0)).unwrap();
        file.write_all(&record[..6]).unwrap();
        FileLogger::rollback_partial(&mut file, 4, record).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"old\n");
        std::fs::write(&path, b"old\nother\n").unwrap();
        FileLogger::rollback_partial(&mut file, 4, record).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"old\nother\n");
        drop(file);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn failed_rotation_retries_and_missing_directories_are_recreated() {
        let d = std::env::temp_dir().join(format!("ofvpn-rotate-retry-{}", std::process::id()));
        let path = d.join(LOG_FILE);
        let old = path.with_extension("log.1");
        let logger = FileLogger { path: path.clone(), max: 6 };
        logger.append("first\n".into()).unwrap();
        std::fs::create_dir(&old).unwrap();
        assert!(logger.append("next\n".into()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first\n");
        std::fs::remove_dir(&old).unwrap();
        logger.append("next\n".into()).unwrap();
        assert_eq!(std::fs::read(&old).unwrap(), b"first\n");
        std::fs::remove_dir_all(&d).unwrap();
        logger.append("back\n".into()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"back\n");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn tail_handles_empty_corrupt_and_torn_lines_and_zero_count() {
        let d = std::env::temp_dir().join(format!("ofvpn-torn-{}", std::process::id()));
        let path = d.join(LOG_FILE);
        FileLogger::open(&path).unwrap();
        assert_eq!(tail(&path, 1).unwrap(), (Vec::new(), false));
        std::fs::write(&path, b"ok\r\nbad\xff").unwrap();
        assert_eq!(tail(&path, 0).unwrap(), (Vec::new(), true));
        let logger = FileLogger { path: path.clone(), max: MAX_BYTES };
        logger.append("next\n".into()).unwrap();
        assert_eq!(tail(&path, 3).unwrap(), (vec!["ok".into(), "bad�".into(), "next".into()], false));
        let line = format!("{}\nlast\n", "字".repeat(MAX_TAIL_BYTES as usize / 3 + 5));
        std::fs::write(&path, line).unwrap();
        assert_eq!(tail(&path, 3).unwrap(), (vec!["last".into()], true));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn concurrent_warnings_do_not_interleave() {
        let d = std::env::temp_dir().join(format!("ofvpn-log-race-{}", std::process::id()));
        let logger = FileLogger { path: d.join(LOG_FILE), max: MAX_BYTES };
        std::thread::scope(|scope| {
            for writer in 0..4 {
                let logger = &logger;
                scope.spawn(move || {
                    for line in 0..25 {
                        logger.append(format!("{writer}-{line} 字\n")).unwrap();
                    }
                });
            }
        });
        let (lines, truncated) = tail(&logger.path, 100).unwrap();
        assert!(!truncated);
        assert_eq!(lines.len(), 100);
        for writer in 0..4 {
            for line in 0..25 {
                assert!(lines.contains(&format!("{writer}-{line} 字")));
            }
        }
        std::fs::remove_dir_all(d).unwrap();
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
