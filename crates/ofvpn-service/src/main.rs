//! ofvpn-service
//!
//! Windows: `install --user-sid <SID>` | `migrate` (NSIS installer) | `uninstall` | `run` (SCM).
//! Linux (development only): `dev --socket <path> --sing-box <bin> --work <dir> --rules <dir>`
//!   — serves the same IPC over a 0600 Unix socket (TUN needs root, so `start` will fail
//!   unless run as root; useful for protocol/validation testing).

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .filter(|v| !v.is_empty() && !v.starts_with("--"))
        .cloned()
}

fn required(args: &[String], name: &str) -> String {
    arg(args, name).unwrap_or_else(|| {
        eprintln!("error: {name} required");
        std::process::exit(2);
    })
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let r = match args.get(1).map(String::as_str) {
        Some("install") => {
            let sid = required(&args, "--user-sid");
            ofvpn_service::winsvc::install(&sid)
        }
        Some("migrate") => ofvpn_service::winsvc::migrate(),
        Some("uninstall") => ofvpn_service::winsvc::uninstall(),
        Some("run") => ofvpn_service::winsvc::run().map_err(Into::into),
        _ => {
            eprintln!("usage: ofvpn-service install --user-sid <SID> | migrate | uninstall | run");
            std::process::exit(2);
        }
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(e.exit_code());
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
    let req = |n: &str| required(&args, n);
    let sup = Supervisor::new(SupervisorConfig {
        singbox: req("--sing-box").into(),
        expected_sha256: arg(&args, "--sha256").unwrap_or_else(|| ofvpn_service::PINNED_EXE_SHA256.into()),
        work_dir: req("--work").into(),
        max_restarts: 3,
        rules_dir: req("--rules").into(),
        rule_sha256: ofvpn_service::pinned_rule_sha256(),
        protected_dir: None,
        // dev only (no WFP on this OS): the guard rules are computed but not installed
        owner_sid: Some(arg(&args, "--owner-sid").unwrap_or_else(|| "S-1-5-21-0-0-0-1000".into())),
    });
    let sock = req("--socket");
    eprintln!("ofvpn-service dev: listening on {sock} (core pin {})", ofvpn_service::PINNED_CORE_VERSION);
    if let Err(e) = ofvpn_service::server::serve_unix(std::path::Path::new(&sock), sup) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_argument_values_are_usage_errors() {
        let args = ["service", "dev", "--sing-box", "--work", "sample-a", "--socket"].map(String::from);
        assert!(arg(&args, "--sing-box").is_none());
        assert!(arg(&args, "--socket").is_none());
        assert_eq!(required(&args, "--work"), "sample-a");

        // Exercise the actual exit path in an isolated copy of this test process.
        if std::env::var_os("OFVPN_TEST_MISSING_ARG").is_some() {
            required(&args, "--user-sid");
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::missing_argument_values_are_usage_errors"])
            .env("OFVPN_TEST_MISSING_ARG", "1")
            .output()
            .unwrap()
            .status;
        assert_eq!(status.code(), Some(2));
    }
}
