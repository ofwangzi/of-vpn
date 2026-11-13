//! ofvpn-service
//!
//! Windows: `install --user-sid <SID>` | `uninstall` | `run` (invoked by the SCM).
//! Linux (development only): `dev --socket <path> --sing-box <bin> --work <dir> --rules <dir>`
//!   — serves the same IPC over a 0600 Unix socket (TUN needs root, so `start` will fail
//!   unless run as root; useful for protocol/validation testing).

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let r = match args.get(1).map(String::as_str) {
        Some("install") => {
            let sid = arg(&args, "--user-sid").expect("--user-sid required");
            ofvpn_service::winsvc::install(&sid)
        }
        Some("uninstall") => ofvpn_service::winsvc::uninstall(),
        Some("run") => ofvpn_service::winsvc::run(),
        _ => {
            eprintln!("usage: ofvpn-service install --user-sid <SID> | uninstall | run");
            std::process::exit(2);
        }
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    use ofvpn_service::supervisor::{Supervisor, SupervisorConfig};
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some("dev") {
        eprintln!("ofvpn-service is a Windows service; on this OS only `dev` mode exists:\n  ofvpn-service dev --socket <path> --sing-box <bin> --work <dir> --rules <dir> [--sha256 <hex>]");
        std::process::exit(2);
    }
    let req = |n: &str| arg(&args, n).unwrap_or_else(|| panic!("{n} required"));
    let sup = Supervisor::new(SupervisorConfig {
        singbox: req("--sing-box").into(),
        expected_sha256: arg(&args, "--sha256").unwrap_or_else(|| ofvpn_service::PINNED_EXE_SHA256.into()),
        work_dir: req("--work").into(),
        max_restarts: 3,
        rules_dir: req("--rules").into(),
    });
    let sock = req("--socket");
    eprintln!("ofvpn-service dev: listening on {sock} (core pin {})", ofvpn_service::PINNED_CORE_VERSION);
    if let Err(e) = ofvpn_service::server::serve_unix(std::path::Path::new(&sock), sup) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
