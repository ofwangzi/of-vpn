// Compiles the pinned sing-box executable and rule-set hashes from scripts/assets.lock into the service, so
// the service refuses to launch any other binary. Changing the core version = edit the lock file.
fn main() {
    let lock = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/assets.lock");
    println!("cargo:rerun-if-changed={lock}");
    let text = std::fs::read_to_string(lock).expect("scripts/assets.lock");
    // Select the pinned exe hash for the *target* (not the build host), so cross-compiling
    // e.g. aarch64-pc-windows-msvc picks the arm64 hash instead of silently reusing x64's.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let arch = match target_arch.as_str() {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let exe_key = format!("sing-box-{target_os}-{arch}-exe");
    let mut exe_sha = None;
    let mut legacy_win = None;
    let mut legacy_linux = None;
    let mut version = None;
    let mut rules = Vec::new();
    for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 3 {
            continue;
        }
        match f[0] {
            n if n == exe_key => exe_sha = Some(f[2].to_string()),
            "sing-box.exe" => legacy_win = Some(f[2].to_string()),
            "sing-box-linux-bin" => legacy_linux = Some(f[2].to_string()),
            n if n.starts_with("sing-box-") && !n.ends_with("-exe") && f[1].contains("/download/v") => {
                version = f[1].split("/download/v").nth(1).and_then(|r| r.split('/').next()).map(String::from)
            }
            n if n.ends_with(".srs") => {
                assert!(f[2].len() == 64 && f[2].chars().all(|c| c.is_ascii_hexdigit()), "bad sha256 for {n}");
                rules.push(format!("{n}={}", f[2]));
            }
            _ => {}
        }
    }
    // Fall back to the legacy per-OS keys for the two targets that predate canonical naming;
    // any other target without a canonical line fails the build (fail-closed, never guess a hash).
    let exe_sha = exe_sha
        .or_else(|| match (target_os.as_str(), arch) {
            ("windows", "amd64") => legacy_win,
            ("linux", "amd64") => legacy_linux,
            _ => None,
        })
        .unwrap_or_else(|| panic!("assets.lock lacks {exe_key} (pinned exe hash for {target_os}-{arch})"));
    assert!(exe_sha.len() == 64 && exe_sha.chars().all(|c| c.is_ascii_hexdigit()), "bad sha256 for {exe_key}");
    println!("cargo:rustc-env=OFVPN_CORE_EXE_SHA256={exe_sha}");
    assert!(!rules.is_empty(), "assets.lock lacks the rule-set hashes");
    // Rule sets are pinned too: the SYSTEM core only loads .srs files whose hash is listed here.
    println!("cargo:rustc-env=OFVPN_RULE_SHA256={}", rules.join(";"));
    println!("cargo:rustc-env=OFVPN_CORE_PINNED_VERSION={}", version.expect("sing-box version in assets.lock"));
}
