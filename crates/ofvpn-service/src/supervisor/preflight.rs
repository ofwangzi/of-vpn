use std::io::{self, Read};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Run version or check while Start holds the operation lock. Together their budgets leave
/// time for readiness and a second attempt (rollback) within the 30s IPC deadline.
pub(super) fn run(
    mut cmd: Command,
    timeout: Duration,
    cancelled: impl Fn() -> bool,
) -> Result<(ExitStatus, String), String> {
    if cancelled() {
        return Err("cancelled".into());
    }
    let deadline = Instant::now() + timeout;
    let mut child = super::spawn_managed(cmd.stdin(Stdio::null())).map_err(|e| format!("sing-box preflight: {e}"))?;
    // Only the useful stream is piped. Drain it concurrently so a full pipe cannot stall
    // the child. Version needs the first line, check needs the final diagnostic.
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let reader = std::thread::Builder::new().spawn(move || {
        const LIMIT: usize = 64 * 1024;
        let mut bytes = Vec::new();
        if let Some(mut out) = stdout {
            out.by_ref().take(LIMIT as u64).read_to_end(&mut bytes)?;
            io::copy(&mut out, &mut io::sink())?;
        } else {
            let mut err = stderr.ok_or_else(|| io::Error::other("missing preflight output pipe"))?;
            while err.by_ref().take(LIMIT as u64).read_to_end(&mut bytes)? != 0 {
                bytes.drain(..bytes.len().saturating_sub(LIMIT));
            }
        }
        Ok::<_, io::Error>(String::from_utf8_lossy(&bytes).into_owned())
    });
    let error = match reader {
        Err(e) => format!("sing-box output reader: {e}"),
        Ok(reader) => loop {
            if cancelled() {
                break "cancelled".into();
            }
            if Instant::now() >= deadline {
                break "sing-box preflight timed out".into();
            }
            match child.try_wait() {
                Ok(Some(status)) if reader.is_finished() => {
                    let output = reader
                        .join()
                        .map_err(|_| "sing-box output reader failed")?
                        .map_err(|e| format!("sing-box output: {e}"))?;
                    return Ok((status, output));
                }
                Ok(_) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => break format!("sing-box preflight: {e}"),
            }
        },
    };
    let _ = child.kill();
    let _ = child.wait();
    Err(error)
}
