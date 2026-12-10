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
                Ok((lines, truncated)) => {
                    Response::Logs { lines, path: path.display().to_string(), truncated }
                }
                Err(e) => Response::Error { message: format!("cannot read the service log ({})", e.kind()) },
            },
            None => Response::Error { message: "the service log is not available".into() },
        },
    }
}

/// Serves one connection: request/response lines until EOF or a malformed message.
pub fn serve(sup: &Supervisor, reader: &mut impl BufRead, writer: &mut impl Write) {
    loop {
        let resp = match read_message::<Request>(reader) {
            Ok(Some(req)) => match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(sup, req))) {
                Ok(r) => r,
                Err(_) => {
                    log::error!("service request handler panicked; returning error to client");
                    Response::Error { message: "internal service error".into() }
                }
            },
            Ok(None) => return,
            Err(_) => {
                let _ =
                    writer.write_all(&encode(&Response::Error { message: "bad request".into() }).unwrap_or_default());
                return;
            }
        };
        if writer.write_all(&encode(&resp).unwrap_or_default()).and_then(|_| writer.flush()).is_err() {
            return;
        }
    }
}

/// Development transport: Unix socket with 0600 permissions.
#[cfg(unix)]
pub fn serve_unix(path: &std::path::Path, sup: Supervisor) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let sup = sup.clone();
        std::thread::spawn(move || {
            let Ok(mut w) = stream.try_clone() else { return };
            serve(&sup, &mut std::io::BufReader::new(stream), &mut w);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::SupervisorConfig;

    #[test]
    fn ping_status_and_garbage() {
        // the log tail is answered by the service (the client cannot read the file itself)
        let logdir = std::env::temp_dir().join(format!("ofvpn-srv-{}", std::process::id()));
        crate::logging::init(&logdir).unwrap();
        let sup = Supervisor::new(SupervisorConfig {
            singbox: "/nonexistent".into(),
            expected_sha256: "00".repeat(32),
            work_dir: std::env::temp_dir(),
            max_restarts: 0,
            rules_dir: std::env::temp_dir(),
            rule_sha256: vec![],
            protected_dir: None,
            owner_sid: Some("S-1-5-21-1-2-3-1001".into()),
        });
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
}
