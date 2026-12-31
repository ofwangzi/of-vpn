//! Request handling, independent of transport.

use crate::supervisor::Supervisor;
use ofvpn_core::ipc::{encode, read_message, Request, Response};
use std::io::{BufRead, Write};

pub fn handle(sup: &Supervisor, req: Request) -> Response {
    match req {
        Request::Ping => Response::Pong { service_version: env!("CARGO_PKG_VERSION").into() },
        Request::Status => Response::Status(sup.status()),
        Request::Start { config, allow_lan, bound_cages, client_exe } => {
            match sup.start(config, allow_lan, crate::supervisor::Binding { bound_cages, client_exe }) {
                Ok(st) => Response::Status(st),
                Err(message) => Response::Error { message },
            }
        }
        Request::Stop => Response::Status(sup.stop()),
        Request::Logs { lines } => match crate::logging::log_path() {
            // The client is unprivileged and `core-data` is SYSTEM + Administrators only, so it
            // cannot read the file itself: the service reads it and hands over the tail.
            Some(path) => match crate::logging::tail(path, lines) {
                Ok((lines, truncated)) => Response::Logs { lines, path: path.display().to_string(), truncated },
                Err(e) => Response::Error { message: format!("cannot read the service log ({})", e.kind()) },
            },
            None => Response::Error { message: "the service log is not available".into() },
        },
        Request::SetAiDnsBlock { domains } => match crate::nrpt::reconcile_ai_dns_block(&domains) {
            Ok((count, changed)) => {
                if changed {
                    log::info!("SetAiDnsBlock applied ({count} domains)");
                }
                Response::Status(sup.status())
            }
            Err(message) => {
                log::error!("SetAiDnsBlock failed: {message}");
                Response::Error { message }
            }
        },
        Request::ClearAiDnsBlock => match crate::nrpt::clear_ai_dns_block() {
            Ok(removed) => {
                log::info!("ClearAiDnsBlock removed {removed} rules");
                Response::Status(sup.status())
            }
            Err(message) => {
                log::error!("ClearAiDnsBlock failed: {message}");
                Response::Error { message }
            }
        },
        Request::SetAutoTimezone { start } => match crate::nrpt::set_auto_timezone_start(start) {
            Ok(()) => {
                log::info!("SetAutoTimezone applied (Start={start})");
                Response::Status(sup.status())
            }
            Err(message) => {
                log::error!("SetAutoTimezone failed: {message}");
                Response::Error { message }
            }
        },
    }
}

/// Serves one connection: request/response lines until EOF or a malformed message.
pub fn serve(sup: &Supervisor, reader: &mut impl BufRead, writer: &mut impl Write) {
    serve_frames(sup, || read_message(reader), |frame| write_frame(writer, frame));
}

fn write_frame(writer: &mut impl Write, frame: &[u8]) -> std::io::Result<()> {
    writer.write_all(frame)?;
    writer.flush()
}

fn serve_frames(
    sup: &Supervisor,
    mut read: impl FnMut() -> ofvpn_core::error::Result<Option<Request>>,
    mut write: impl FnMut(&[u8]) -> std::io::Result<()>,
) {
    loop {
        let request = {
            #[cfg(windows)]
            let Ok(_timer) =
                ofvpn_core::ipc::PipeDeadline::arm(std::time::Instant::now() + ofvpn_core::ipc::DEFAULT_TIMEOUT)
            else {
                return;
            };
            read()
        };
        let (resp, close) = match request {
            Ok(Some(req)) => {
                let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(sup, req)))
                    .unwrap_or_else(|_| {
                        log::error!("service request handler panicked; returning error to client");
                        Response::Error { message: "internal service error".into() }
                    });
                (answer, false)
            }
            Ok(None) | Err(ofvpn_core::error::Error::Io(_)) => return,
            Err(_) => (Response::Error { message: "bad request".into() }, true),
        };
        let Ok(frame) = response_frame(&resp) else { return };
        #[cfg(windows)]
        let Ok(_timer) =
            ofvpn_core::ipc::PipeDeadline::arm(std::time::Instant::now() + ofvpn_core::ipc::DEFAULT_TIMEOUT)
        else {
            return;
        };
        if write(&frame).is_err() || close {
            return;
        }
    }
}

fn response_frame(resp: &Response) -> ofvpn_core::error::Result<Vec<u8>> {
    encode(resp).or_else(|_| encode(&Response::Error { message: "cannot encode service response".into() }))
}

#[cfg(unix)]
fn serve_socket(sup: &Supervisor, stream: std::os::unix::net::UnixStream, timeout: std::time::Duration) {
    use ofvpn_core::ipc::TimedUnixStream;
    use std::time::Instant;

    let Ok(w) = stream.try_clone() else { return };
    let mut reader = std::io::BufReader::new(TimedUnixStream::new(stream, Instant::now()));
    let mut writer = TimedUnixStream::new(w, Instant::now());
    serve_frames(
        sup,
        || {
            reader.get_mut().set_deadline(Instant::now() + timeout);
            read_message(&mut reader)
        },
        |frame| {
            writer.set_deadline(Instant::now() + timeout);
            write_frame(&mut writer, frame)
        },
    );
}

#[cfg(unix)]
fn bind_socket(path: &std::path::Path) -> std::io::Result<std::os::unix::net::UnixListener> {
    use ofvpn_core::ipc::{connect_unix, PING_TIMEOUT};
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::net::UnixListener;

    match UnixListener::bind(path) {
        Err(e) if e.kind() == ErrorKind::AddrInUse => {
            // Only replace a stale socket. Never unlink an unrelated file or a live listener.
            let old = std::fs::symlink_metadata(path)?;
            if !old.file_type().is_socket()
                || !matches!(connect_unix(path, std::time::Instant::now() + PING_TIMEOUT),
                    Err(err) if err.kind() == ErrorKind::ConnectionRefused)
            {
                return Err(e);
            }
            let current = std::fs::symlink_metadata(path)?;
            if (old.dev(), old.ino()) != (current.dev(), current.ino()) {
                return Err(e);
            }
            std::fs::remove_file(path)?;
            UnixListener::bind(path)
        }
        result => result,
    }
}

/// Development transport: Unix socket with 0600 permissions.
#[cfg(unix)]
pub fn serve_unix(path: &std::path::Path, sup: Supervisor) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let listener = bind_socket(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let sup = sup.clone();
        if let Err(e) =
            std::thread::Builder::new().spawn(move || serve_socket(&sup, stream, ofvpn_core::ipc::DEFAULT_TIMEOUT))
        {
            log::error!("cannot start IPC worker: {e}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::SupervisorConfig;

    fn supervisor() -> Supervisor {
        Supervisor::new(SupervisorConfig {
            singbox: "/nonexistent".into(),
            expected_sha256: "bad-hash".into(),
            work_dir: std::env::temp_dir(),
            max_restarts: 0,
            rules_dir: std::env::temp_dir(),
            rule_sha256: vec![],
            protected_dir: None,
            owner_sid: Some("S-1-5-21-1-2-3-1001".into()),
        })
    }

    #[test]
    fn malformed_frames_flush_one_error_and_close_after_a_short_write() {
        #[derive(Default)]
        struct ShortWriter(Vec<u8>, usize);
        impl Write for ShortWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                let len = 2.min(data.len());
                self.0.extend_from_slice(&data[..len]);
                Ok(len)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                self.1 += 1;
                Ok(())
            }
        }
        let mut input = b"bad\n".to_vec();
        input.extend(encode(&Request::Ping).unwrap());
        let mut writer = ShortWriter::default();
        serve(&supervisor(), &mut &input[..], &mut writer);
        assert_eq!(writer.0, encode(&Response::Error { message: "bad request".into() }).unwrap());
        assert_eq!(writer.1, 1);
    }

    #[test]
    fn oversized_response_returns_a_complete_error_frame() {
        let large = Response::Error { message: " ".repeat(ofvpn_core::ipc::MAX_MESSAGE) };
        let frame = response_frame(&large).unwrap();
        let mut input = &frame[..];
        assert!(matches!(read_message::<Response>(&mut input).unwrap(), Some(Response::Error { .. })));
        assert!(input.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn stalled_partial_frame_releases_the_connection_without_a_reply() {
        use std::io::Read;
        use std::time::Duration;
        let (stream, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        peer.write_all(b"{").unwrap();
        let worker = std::thread::spawn(move || serve_socket(&supervisor(), stream, Duration::from_millis(100)));
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        worker.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bind_only_reclaims_a_stale_socket() {
        let path = std::env::temp_dir().join(format!("ofvpn-bind-{}", std::process::id()));
        std::fs::write(&path, "keep").unwrap();
        assert!(bind_socket(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep");
        std::fs::remove_file(&path).unwrap();
        let listener = bind_socket(&path).unwrap();
        assert!(bind_socket(&path).is_err());
        drop(listener);
        let _replacement = bind_socket(&path).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn ping_status_and_garbage() {
        // the log tail is answered by the service (the client cannot read the file itself)
        let logdir = std::env::temp_dir().join(format!("ofvpn-srv-{}", std::process::id()));
        crate::logging::init(&logdir).unwrap();
        let sup = supervisor();
        let mut input = Vec::new();
        input.extend(encode(&Request::Ping).unwrap());
        input.extend(encode(&Request::Status).unwrap());
        input.extend(encode(&Request::Logs { lines: 5 }).unwrap());
        input.extend(b"{\"op\":\"exec\",\"cmd\":\"calc\"}\n");
        let mut out = Vec::new();
        serve(&sup, &mut &input[..], &mut out);
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("pong"));
        assert!(lines[1].contains("\"running\":false"));
        assert!(lines[2].contains("\"result\":\"logs\"") && lines[2].contains("service.log"), "{}", lines[2]);
        assert!(lines[3].contains("bad request"));
        let _ = std::fs::remove_dir_all(&logdir);
    }

    #[cfg(not(windows))]
    #[test]
    fn set_and_clear_ai_dns_block_over_ipc() {
        let _lock = crate::nrpt::TEST_STATE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _ = crate::nrpt::clear_ai_dns_block();
        let sup = supervisor();

        let resp = handle(
            &sup,
            Request::SetAiDnsBlock {
                domains: vec!["ChatGPT.com".into(), ".gemini.google.com.".into(), "*.bad.com".into()],
            },
        );
        assert!(matches!(resp, Response::Status(_)));
        assert_eq!(crate::nrpt::active_ai_dns_block(), vec!["chatgpt.com", "gemini.google.com"]);

        let resp = handle(&sup, Request::SetAiDnsBlock { domains: vec![] });
        assert!(matches!(resp, Response::Status(_)));
        assert!(crate::nrpt::active_ai_dns_block().is_empty());

        // Finding #6: oversized domain list must be rejected before mutating NRPT state.
        let _ = handle(&sup, Request::SetAiDnsBlock { domains: vec!["chatgpt.com".into()] });
        let too_many: Vec<String> = (0..=crate::nrpt::MAX_NRPT_DOMAINS).map(|i| format!("d{i}.example.com")).collect();
        let resp = handle(&sup, Request::SetAiDnsBlock { domains: too_many });
        assert!(matches!(resp, Response::Error { .. }), "oversized SetAiDnsBlock must be rejected");
        assert_eq!(crate::nrpt::active_ai_dns_block(), vec!["chatgpt.com"], "existing NRPT state must be preserved");
        let _ = crate::nrpt::clear_ai_dns_block();

        // Finding #5: SetAutoTimezone strictly accepts only 2, 3, or 4.
        for ok_val in [2u32, 3, 4] {
            assert!(matches!(handle(&sup, Request::SetAutoTimezone { start: ok_val }), Response::Status(_)));
        }
        for bad_val in [0u32, 1, 5, 99, u32::MAX] {
            assert!(
                matches!(handle(&sup, Request::SetAutoTimezone { start: bad_val }), Response::Error { .. }),
                "invalid tzautoupdate Start={bad_val} must be rejected"
            );
        }

        let resp = handle(&sup, Request::SetAiDnsBlock { domains: vec!["grok.com".into()] });
        assert!(matches!(resp, Response::Status(_)));
        assert_eq!(crate::nrpt::active_ai_dns_block(), vec!["grok.com"]);

        let resp = handle(&sup, Request::ClearAiDnsBlock);
        assert!(matches!(resp, Response::Status(_)));
        assert!(crate::nrpt::active_ai_dns_block().is_empty());
    }
}
