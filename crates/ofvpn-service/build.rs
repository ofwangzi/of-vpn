// Compiles the pinned sing-box executable and rule-set hashes from scripts/assets.lock into the service, so
// the service refuses to launch any other binary. Changing the core version = edit the lock file.
fn main() {
    let lock = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/assets.lock");
    println!("cargo:rerun-if-changed={lock}");
    let text = std::fs::read_to_string(lock).expect("scripts/assets.lock");
    let mut win = None;
    let mut linux = None;
    let mut version = None;
    let mut rules = Vec::new();
    for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 3 {
            continue;
        }
        match f[0] {
            "sing-box.exe" => win = Some(f[2].to_string()),
            "sing-box-linux-bin" => linux = Some(f[2].to_string()),
            "sing-box-windows-amd64" => {
                version = f[1].split("/download/v").nth(1).and_then(|r| r.split('/').next()).map(String::from)
            }
            n if n.ends_with(".srs") => {
                assert!(f[2].len() == 64 && f[2].chars().all(|c| c.is_ascii_hexdigit()), "bad sha256 for {n}");
                rules.push(format!("{n}={}", f[2]));
            }
            _ => {}
        }
    }
    for (k, v) in [("WINDOWS", win), ("LINUX", linux)] {
        let v = v.unwrap_or_else(|| panic!("assets.lock lacks the {k} executable hash"));
        assert!(v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()), "bad sha256 for {k}");
        println!("cargo:rustc-env=OFVPN_CORE_EXE_SHA256_{k}={v}");
    }
    assert!(!rules.is_empty(), "assets.lock lacks the rule-set hashes");
    // Rule sets are pinned too: the SYSTEM core only loads .srs files whose hash is listed here.
    println!("cargo:rustc-env=OFVPN_RULE_SHA256={}", rules.join(";"));
    println!("cargo:rustc-env=OFVPN_CORE_PINNED_VERSION={}", version.expect("sing-box version in assets.lock"));
}
