//! Runs and supervises the official sing-box binary.

use ofvpn_core::ipc::CoreStatus;
use ofvpn_core::killswitch;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub singbox: PathBuf,
    pub expected_sha256: String,
    /// Directory for config.json / cache.db / rule sets path is inside the config. Must be
    /// writable only by the service account (see winsvc::secure_dir).
    pub work_dir: PathBuf,
    pub max_restarts: u32,
    /// Local rule-set (.srs) files must live under this directory (install dir\rules).
    pub rules_dir: PathBuf,
}

struct Inner {
    child: Option<Child>,
    status: CoreStatus,
    generation: u64,
}

#[derive(Clone)]
pub struct Supervisor {
    cfg: SupervisorConfig,
    inner: Arc<Mutex<Inner>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn command(bin: &Path) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

const ALLOWED_OUTBOUNDS: &[&str] =
    &["vless", "hysteria2", "vmess", "trojan", "shadowsocks", "tuic", "urltest", "selector", "direct", "socks", "http"];
const ALLOWED_DNS: &[&str] = &["https", "fakeip"];
/// Keys that make sing-box read or write arbitrary files / fetch remote content. The core runs
/// as SYSTEM, so a config from the (unprivileged) UI must never contain them.
const FORBIDDEN_KEYS: &[&str] = &[
    "output",
    "certificate_path",
    "key_path",
    "client_certificate_path",
    "client_key_path",
    "config_path",
    "external_ui",
    "external_ui_download_url",
    "external_ui_download_detour",
    "download_detour",
    "ech",
    "acme",
    "certificate_provider",
    "endpoints",
    "services",
    "certificate_providers",
    "providers",
];

fn walk_forbidden(v: &Value, at: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if FORBIDDEN_KEYS.contains(&k.as_str()) {
                    out.push(format!("{at}.{k}"));
                }
                walk_forbidden(x, &format!("{at}.{k}"), out);
            }
        }
        Value::Array(a) => a.iter().enumerate().for_each(|(i, x)| walk_forbidden(x, &format!("{at}[{i}]"), out)),
        _ => {}
    }
}

fn plain_relative_file(p: &str) -> bool {
    let path = Path::new(p);
    !p.is_empty()
        && !p.contains(['/', '\\', ':'])
        && p != ".."
        && path.components().count() == 1
        && matches!(path.components().next(), Some(std::path::Component::Normal(_)))
}

/// Structural checks beyond the kill-switch audit. The service only runs configs whose sole
/// inbound is TUN, whose clash_api is loopback with a secret, and which cannot make the
/// SYSTEM-privileged core touch files outside its directories.
pub fn validate_config(config: &Value, rules_dir: &Path) -> Result<(), String> {
    let v = killswitch::audit(config);
    if !v.is_empty() {
        return Err(format!("kill-switch audit failed: {}", v.join("; ")));
    }
    let mut bad = Vec::new();
    walk_forbidden(config, "$", &mut bad);
    if !bad.is_empty() {
        return Err(format!("forbidden keys: {}", bad.join(", ")));
    }
    let inbounds = config["inbounds"].as_array().ok_or("no inbounds")?;
    if inbounds.len() != 1 || inbounds[0]["type"] != "tun" {
        return Err("exactly one tun inbound is allowed".into());
    }
    for ob in config["outbounds"].as_array().ok_or("no outbounds")? {
        let ty = ob["type"].as_str().unwrap_or("");
        if !ALLOWED_OUTBOUNDS.contains(&ty) {
            return Err(format!("outbound type {ty:?} not allowed"));
        }
    }
    for s in config["dns"]["servers"].as_array().into_iter().flatten() {
        let ty = s["type"].as_str().unwrap_or("");
        if !ALLOWED_DNS.contains(&ty) {
            return Err(format!("dns server type {ty:?} not allowed"));
        }
    }
    for rs in config["route"]["rule_set"].as_array().into_iter().flatten() {
        if rs["type"] != "local" {
            return Err("only local rule sets are allowed".into());
        }
        let p = Path::new(rs["path"].as_str().unwrap_or(""));
        let escapes = p.components().any(|c| matches!(c, std::path::Component::ParentDir));
        if escapes || !p.starts_with(rules_dir) {
            return Err("rule set path outside the rules directory".into());
        }
    }
    if let Some(cf) = config["experimental"].get("cache_file") {
        if let Some(p) = cf.get("path") {
            if !p.as_str().map(plain_relative_file).unwrap_or(false) {
                return Err("cache_file.path must be a plain file name".into());
            }
        }
    }
    let clash = &config["experimental"]["clash_api"];
    let listen: std::net::SocketAddr =
        clash["external_controller"].as_str().unwrap_or("").parse().map_err(|_| "clash_api address missing")?;
    if !listen.ip().is_loopback() {
        return Err("clash_api must be loopback".into());
    }
    if clash["secret"].as_str().map(str::len).unwrap_or(0) < 32 {
        return Err("clash_api secret missing/short".into());
    }
    Ok(())
}

impl Supervisor {
    pub fn new(cfg: SupervisorConfig) -> Self {
        Supervisor {
            cfg,
            inner: Arc::new(Mutex::new(Inner { child: None, status: CoreStatus::default(), generation: 0 })),
        }
    }

    /// Verifies the binary hash and returns its `sing-box version` line.
    pub fn verify_binary(&self) -> Result<String, String> {
        let got = sha256_file(&self.cfg.singbox).map_err(|e| format!("cannot read core binary ({})", e.kind()))?;
        if !got.eq_ignore_ascii_case(&self.cfg.expected_sha256) {
            return Err("core binary sha256 mismatch — refusing to run".into());
        }
        let out = command(&self.cfg.singbox).arg("version").output().map_err(|e| format!("core version: {e}"))?;
        Ok(String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").trim().to_string())
    }

    fn config_path(&self) -> PathBuf {
        self.cfg.work_dir.join("config.json")
    }

    fn spawn(&self) -> Result<Child, String> {
        let mut child = command(&self.cfg.singbox)
            .args(["run", "--disable-color", "-c"])
            .arg(self.config_path())
            .arg("-D")
            .arg(&self.cfg.work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn core: {e}"))?;
        if let Some(err) = child.stderr.take() {
            let me = self.clone();
            std::thread::spawn(move || me.consume_stderr(err));
        }
        Ok(child)
    }

    /// Keeps a short tail only to notice a Hysteria2 pin mismatch. The raw log is not returned
    /// to the UI; a stable marker is stored on the status for the client to classify.
    fn consume_stderr(&self, mut err: std::process::ChildStderr) {
        let mut acc = String::new();
        let mut buf = [0u8; 1024];
        loop {
            match err.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if acc.len() > 4096 {
                        let drain = acc.len() - 4096;
                        acc.drain(..drain);
                    }
                    if ofvpn_core::user_error::is_hy2_pin_mismatch(&acc) {
                        let mut g = self.inner.lock().unwrap();
                        g.status.last_error = Some("certificate public key sha256 mismatch".into());
                    }
                }
            }
        }
    }

    pub fn start(&self, config: Value) -> Result<CoreStatus, String> {
        // Validate, hash-check and `sing-box check` BEFORE stopping a running core. A rejected
        // config must not tear down a working tunnel (that would drop the pause-protection).
        validate_config(&config, &self.cfg.rules_dir)?;
        let version = self.verify_binary()?;
        std::fs::create_dir_all(&self.cfg.work_dir).map_err(|e| format!("work dir: {e}"))?;
        let path = self.config_path();
        let staged = self.cfg.work_dir.join("config.check.json");
        std::fs::write(&staged, serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())?)
            .map_err(|e| format!("write config: {e}"))?;
        let check = command(&self.cfg.singbox).arg("check").arg("-c").arg(&staged).output().map_err(|e| {
            let _ = std::fs::remove_file(&staged);
            format!("sing-box check: {e}")
        })?;
        if !check.status.success() {
            let _ = std::fs::remove_file(&staged);
            let msg = String::from_utf8_lossy(&check.stderr);
            if ofvpn_core::user_error::is_hy2_pin_mismatch(&msg) {
                return Err("certificate public key sha256 mismatch".into());
            }
            return Err(format!("sing-box check failed: {}", msg.lines().last().unwrap_or("").trim()));
        }
        self.stop();
        if std::fs::rename(&staged, &path).is_err() {
            std::fs::write(&path, serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())?)
                .map_err(|e| format!("write config: {e}"))?;
            let _ = std::fs::remove_file(&staged);
        }
        let child = self.spawn()?;
        let gen = {
            let mut g = self.inner.lock().unwrap();
            g.generation += 1;
            g.status = CoreStatus {
                running: true,
                pid: Some(child.id()),
                since: Some(now()),
                restarts: 0,
                last_error: None,
                core_version: Some(version),
                wanted: true,
            };
            g.child = Some(child);
            g.generation
        };
        let me = self.clone();
        std::thread::spawn(move || me.monitor(gen));
        Ok(self.status())
    }

    fn monitor(&self, gen: u64) {
        let mut backoff = Duration::from_secs(1);
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let mut g = self.inner.lock().unwrap();
            if g.generation != gen || !g.status.wanted {
                return;
            }
            let exited = match g.child.as_mut().map(|c| c.try_wait()) {
                Some(Ok(Some(st))) => Some(format!("core exited ({st})")),
                Some(Err(e)) => Some(format!("core wait error: {e}")),
                _ => None,
            };
            let Some(why) = exited else { continue };
            g.child = None;
            g.status.running = false;
            g.status.pid = None;
            g.status.last_error = Some(why);
            if g.status.restarts >= self.cfg.max_restarts {
                // Stay "wanted" so the firewall kill switch (layer 2) keeps blocking; UI shows down.
                return;
            }
            drop(g);
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(30));
            let mut g = self.inner.lock().unwrap();
            if g.generation != gen || !g.status.wanted {
                return;
            }
            match self.verify_binary().and_then(|_| self.spawn()) {
                Ok(child) => {
                    g.status.running = true;
                    g.status.pid = Some(child.id());
                    g.status.since = Some(now());
                    g.child = Some(child);
                }
                Err(e) => g.status.last_error = Some(e),
            }
            g.status.restarts += 1;
        }
    }

    pub fn stop(&self) -> CoreStatus {
        let mut g = self.inner.lock().unwrap();
        g.generation += 1;
        if let Some(mut c) = g.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let last_error = g.status.last_error.take();
        g.status = CoreStatus { last_error, core_version: g.status.core_version.clone(), ..Default::default() };
        // Config contains node credentials: don't leave it on disk while stopped.
        let _ = std::fs::remove_file(self.config_path());
        g.status.clone()
    }

    pub fn status(&self) -> CoreStatus {
        self.inner.lock().unwrap().status.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn good() -> Value {
        json!({
            "inbounds": [{"type": "tun", "auto_route": true, "strict_route": true}],
            "outbounds": [{"type": "selector", "tag": "proxy", "outbounds": ["auto"], "default": "auto"}],
            "route": {"final": "proxy", "rule_set": [{"type": "local", "tag": "g", "format": "binary", "path": "/opt/ofvpn/rules/geoip-cn.srs"}]},
            "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090", "secret": "a".repeat(64)},
                             "cache_file": {"enabled": true, "path": "cache.db"}}
        })
    }

    fn check(c: &Value) -> Result<(), String> {
        validate_config(c, Path::new("/opt/ofvpn/rules"))
    }

    #[test]
    fn validation() {
        assert!(check(&good()).is_ok());
        let mut c = good();
        c["inbounds"].as_array_mut().unwrap().push(json!({"type": "mixed", "listen": "0.0.0.0"}));
        assert!(check(&c).is_err());
        let mut c = good();
        c["experimental"]["clash_api"]["external_controller"] = json!("0.0.0.0:9090");
        assert!(check(&c).is_err());
        let mut c = good();
        c["inbounds"][0]["strict_route"] = json!(false);
        assert!(check(&c).is_err());
        let mut c = good();
        c["experimental"]["clash_api"]["external_ui"] = json!("ui");
        assert!(check(&c).is_err());
        let mut c = good();
        c["log"] = json!({"output": "C:\\Windows\\System32\\x.dll"});
        assert!(check(&c).unwrap_err().contains("forbidden"));
        let mut c = good();
        c["experimental"]["cache_file"]["path"] = json!("..\\..\\evil.db");
        assert!(check(&c).is_err());
        let mut c = good();
        c["experimental"]["cache_file"]["path"] = json!("/etc/evil.db");
        assert!(check(&c).is_err());
        let mut c = good();
        c["route"]["rule_set"][0]["path"] = json!("/opt/ofvpn/rules/../../etc/x");
        assert!(check(&c).is_err());
        let mut c = good();
        c["route"]["rule_set"][0] = json!({"type": "remote", "url": "https://example.com/x.srs"});
        assert!(check(&c).is_err());
        let mut c = good();
        c["outbounds"].as_array_mut().unwrap().push(json!({"type": "tor", "tag": "t"}));
        assert!(check(&c).is_err());
    }

    #[test]
    fn refuses_wrong_binary() {
        let s = Supervisor::new(SupervisorConfig {
            singbox: std::env::current_exe().unwrap(),
            expected_sha256: "00".repeat(32),
            work_dir: std::env::temp_dir().join("ofvpn-sup-test"),
            max_restarts: 0,
            rules_dir: "/opt/ofvpn/rules".into(),
        });
        assert!(s.verify_binary().unwrap_err().contains("mismatch"));
        assert!(s.start(good()).is_err());
        assert!(!s.status().running);
    }
}
