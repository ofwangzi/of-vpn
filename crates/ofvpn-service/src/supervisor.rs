//! Runs and supervises the official sing-box binary.

use crate::fwplan::{self, Firewall};
use ofvpn_core::ipc::CoreStatus;
use ofvpn_core::killswitch;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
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
    /// (file name, sha256) of the rule sets the core may load (see [`crate::pinned_rule_sha256`]).
    /// A referenced rule set that is not listed, or whose content differs, is refused.
    pub rule_sha256: Vec<(String, String)>,
    /// Windows: install dir whose ACL ([`crate::acl::verify`]) is re-checked before every
    /// Start. None = no check (development / tests).
    pub protected_dir: Option<PathBuf>,
    /// The installing user's SID: the only account allowed to use the local proxy port
    /// ([`fwplan::proxy_guard`]). A config with a mixed inbound is refused without it.
    pub owner_sid: Option<String>,
}

/// Files the core runs or loads, opened so that nobody can write, rename or delete them while
/// held (Windows: share mode FILE_SHARE_READ only) and hashed THROUGH THAT HANDLE. Held from
/// verification through `sing-box version` / `check` / `run` until the core is stopped, so the
/// verified bytes are the executed bytes (no check-then-use race on the path).
/// (On Unix — development only — files are just opened; there is no share-mode lock.)
pub struct Pins {
    core: std::fs::File,
    _rules: Vec<std::fs::File>,
    rule_paths: BTreeSet<PathBuf>,
    version: String,
}

fn open_pinned(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(0x1); // FILE_SHARE_READ: no writer, no rename/delete while we hold it
    }
    o.open(path)
}

/// Windows: the core is created SUSPENDED (no instruction of it runs yet), put into a job
/// object that kills it when the service process goes away — also on a crash, so an orphaned
/// sing-box cannot become an orphan after the service exits —
/// and only then resumed. The pinned handles ([`Pins`]) are held across all of this, so the
/// image that is mapped is the one whose hash was checked through the held handle.
#[cfg(windows)]
fn attach_and_resume(child: &Child) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};
    // The handle is intentionally never closed: it closes when the service process exits.
    static JOB: OnceLock<usize> = OnceLock::new();
    let job = *JOB.get_or_init(|| unsafe {
        let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if h.is_null() {
            return 0;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            h,
            JobObjectExtendedLimitInformation,
            &info as *const _ as _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            return 0;
        }
        h as usize
    });
    if job == 0 {
        return Err("cannot create the core job object".into());
    }
    // SAFETY: both handles are valid; the process handle is owned by `child`.
    if unsafe { AssignProcessToJobObject(job as _, child.as_raw_handle() as _) } == 0 {
        return Err(format!("cannot attach the core to its job object ({})", std::io::Error::last_os_error()));
    }
    // A process created suspended has exactly one (suspended) thread: resume it.
    let pid = child.id();
    let mut resumed = 0;
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err(format!("cannot list the core's threads ({})", std::io::Error::last_os_error()));
        }
        let mut te: THREADENTRY32 = std::mem::zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut more = Thread32First(snap, &mut te) != 0;
        while more {
            if te.th32OwnerProcessID == pid {
                let t = OpenThread(THREAD_SUSPEND_RESUME, 0, te.th32ThreadID);
                if !t.is_null() {
                    if ResumeThread(t) != u32::MAX {
                        resumed += 1;
                    }
                    CloseHandle(t);
                }
            }
            more = Thread32Next(snap, &mut te) != 0;
        }
        CloseHandle(snap);
    }
    if resumed == 0 {
        return Err("cannot resume the core".into());
    }
    Ok(())
}

fn sha256_reader(f: &mut std::fs::File) -> std::io::Result<String> {
    use std::io::{Seek, SeekFrom};
    f.seek(SeekFrom::Start(0))?;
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

struct Inner {
    child: Option<Child>,
    /// Pins of the running (or last started) core; released by stop_core.
    pins: Option<Pins>,
    status: CoreStatus,
    generation: u64,
}

#[derive(Clone)]
pub struct Supervisor {
    cfg: SupervisorConfig,
    inner: Arc<Mutex<Inner>>,
    /// Kill switch layer 2. Armed from a successful Start until Stop (user disconnect or
    /// service stop); stays armed through core crashes, restarts and an exhausted restart budget.
    fw: Arc<Mutex<Firewall>>,
    /// Current owner SID (starts as `cfg.owner_sid`; changed by [`Supervisor::set_owner`]).
    owner: Arc<Mutex<Option<String>>>,
    /// Serializes [`Supervisor::start`] / [`Supervisor::stop`] end to end.
    ///
    /// They are not safe to overlap: `start` arms the firewall, stops the core and launches a new
    /// one, and `launch` overwrites `inner.child` — a second Start running at the same time
    /// orphans the first sing-box (nothing holds its `Child` any more, so only the job object can
    /// reap it) and a Stop landing between `arm` and `launch` leaves a core running with the
    /// filters just removed. Both are reachable: the client re-applies settings from several
    /// background threads (`after_sources_changed`, `test_inner`, `repin`) while the user can
    /// connect/disconnect from the UI.
    ops: Arc<Mutex<()>>,
}

/// Persisted while the kill switch is armed; removed by an orderly Stop. See [`Supervisor::restore_protection`].
pub const PROTECT_MARKER: &str = "protect.json";

/// A core that has been running this long counts as healthy: the restart budget and the backoff
/// are reset (see `Supervisor::monitor`).
const HEALTHY_AFTER_SECS: u64 = 300;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    sha256_reader(&mut std::fs::File::open(path)?)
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

/// Structural checks beyond the kill-switch audit. The service only runs configs whose inbounds
/// are TUN and/or one mixed listener (loopback, or the wildcard address when the user asked for
/// 允许局域网连接), whose clash_api is loopback with a secret, and which cannot make the
/// SYSTEM-privileged core touch files outside its directories.
pub fn validate_config(config: &Value, rules_dir: &Path, allow_lan: bool) -> Result<(), String> {
    let v = killswitch::audit_with(config, allow_lan);
    if !v.is_empty() {
        return Err(format!("kill-switch audit failed: {}", v.join("; ")));
    }
    let mut bad = Vec::new();
    walk_forbidden(config, "$", &mut bad);
    if !bad.is_empty() {
        return Err(format!("forbidden keys: {}", bad.join(", ")));
    }
    crate::policy::validate(config)?;
    // Inbounds: "TUN", "TUN + loopback mixed" or "loopback mixed" only (types, loopback
    // listen and strict_route are enforced by killswitch::audit above; re-checked here).
    let inbounds = config["inbounds"].as_array().ok_or("no inbounds")?;
    if inbounds.is_empty() || inbounds.len() > 2 || inbounds.iter().any(|i| i["type"] != "tun" && i["type"] != "mixed")
    {
        return Err("only a tun inbound and/or one loopback mixed inbound are allowed".into());
    }
    if inbounds.iter().filter(|i| i["type"] == "mixed").count() > 1 {
        return Err("at most one mixed inbound is allowed".into());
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
            owner: Arc::new(Mutex::new(cfg.owner_sid.clone())),
            cfg,
            inner: Arc::new(Mutex::new(Inner {
                child: None,
                pins: None,
                status: CoreStatus::default(),
                generation: 0,
            })),
            fw: Arc::new(Mutex::new(Firewall::default())),
            ops: Arc::new(Mutex::new(())),
        }
    }

    fn rule_paths(config: &Value) -> BTreeSet<PathBuf> {
        config["route"]["rule_set"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|rs| rs["path"].as_str().map(PathBuf::from))
            .collect()
    }

    /// Opens and pins the core binary and every rule set `config` references, checking each
    /// hash through the pinned handle. See [`Pins`].
    pub fn pin(&self, config: &Value) -> Result<Pins, String> {
        let mut core = open_pinned(&self.cfg.singbox).map_err(|e| format!("cannot read core binary ({})", e.kind()))?;
        Self::check_core(&mut core, &self.cfg.expected_sha256)?;
        let mut rules = Vec::new();
        let mut rule_paths = BTreeSet::new();
        for rs in config["route"]["rule_set"].as_array().into_iter().flatten() {
            let p = Path::new(rs["path"].as_str().unwrap_or(""));
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let Some((_, want)) = self.cfg.rule_sha256.iter().find(|(n, _)| n == name) else {
                return Err(format!("rule set {name:?} is not a pinned rule set — refusing to run"));
            };
            let mut f = open_pinned(p).map_err(|e| format!("cannot read rule set {name} ({})", e.kind()))?;
            let got = sha256_reader(&mut f).map_err(|e| format!("cannot read rule set {name} ({})", e.kind()))?;
            if !got.eq_ignore_ascii_case(want) {
                return Err(format!("rule set {name} sha256 mismatch — refusing to run"));
            }
            rule_paths.insert(p.to_path_buf());
            rules.push(f);
        }
        Ok(Pins { core, _rules: rules, rule_paths, version: String::new() })
    }

    fn check_core(core: &mut std::fs::File, want: &str) -> Result<(), String> {
        let got = sha256_reader(core).map_err(|e| format!("cannot read core binary ({})", e.kind()))?;
        if !got.eq_ignore_ascii_case(want) {
            return Err("core binary sha256 mismatch — refusing to run".into());
        }
        Ok(())
    }

    /// Pins the binary alone (no rule sets) and returns its `sing-box version` line.
    pub fn verify_binary(&self) -> Result<String, String> {
        let pins = self.pin(&Value::Null)?;
        self.version(&pins)
    }

    /// `sing-box version`, run while `pins` holds the verified binary.
    fn version(&self, _pins: &Pins) -> Result<String, String> {
        let out = command(&self.cfg.singbox).arg("version").output().map_err(|e| format!("core version: {e}"))?;
        Ok(String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").trim().to_string())
    }

    /// Re-checks the install-dir ACL (Windows; no-op without `protected_dir`).
    fn check_install_dir(&self) -> Result<(), String> {
        #[cfg(windows)]
        if let Some(d) = &self.cfg.protected_dir {
            crate::acl::verify(d).map_err(|e| format!("install dir not protected: {e}"))?;
        }
        Ok(())
    }

    fn config_path(&self) -> PathBuf {
        self.cfg.work_dir.join("config.json")
    }

    fn spawn(&self, gen: u64) -> Result<Child, String> {
        let mut cmd = command(&self.cfg.singbox);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000 | 0x0000_0004); // CREATE_NO_WINDOW | CREATE_SUSPENDED
        }
        let mut child = cmd
            .args(["run", "--disable-color", "-c"])
            .arg(self.config_path())
            .arg("-D")
            .arg(&self.cfg.work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn core: {e}"))?;
        #[cfg(windows)]
        if let Err(e) = attach_and_resume(&child) {
            // still suspended (or at least never allowed to outlive us): make sure it never runs
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("spawn core: {e}"));
        }
        if let Some(err) = child.stderr.take() {
            let me = self.clone();
            std::thread::spawn(move || me.consume_stderr(err, gen));
        }
        Ok(child)
    }

    /// 持续读取子进程 stderr 并写入服务日志，同时识别 Hysteria2 SPKI 指纹不匹配；
    /// 仅当进程代次 `gen` 仍为当前代次时才回写 `last_error`，防止旧进程尾行污染新连接状态。
    fn consume_stderr(&self, mut err: impl Read, gen: u64) {
        let mut acc = String::new();
        let mut pending = String::new();
        let mut buf = [0u8; 1024];
        loop {
            match err.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let chunk = String::from_utf8_lossy(&buf[..n]);
                    acc.push_str(&chunk);
                    if acc.len() > 4096 {
                        // byte count, but a char boundary: draining mid-character would panic
                        let mut cut = acc.len() - 4096;
                        while cut < acc.len() && !acc.is_char_boundary(cut) {
                            cut += 1;
                        }
                        acc.drain(..cut);
                    }
                    if ofvpn_core::user_error::is_hy2_pin_mismatch(&acc) {
                        let mut g = self.inner.lock().unwrap();
                        if g.generation == gen {
                            g.status.last_error = Some("certificate public key sha256 mismatch".into());
                        }
                    }
                    pending.push_str(&chunk);
                    while let Some(i) = pending.find('\n') {
                        let line: String = pending.drain(..=i).collect();
                        let line = line.trim_end();
                        if !line.is_empty() {
                            log::info!(target: "ofvpn_service::core", "{line}");
                        }
                    }
                    // a core that never emits a newline must not grow this without bound
                    if pending.len() > 8192 {
                        pending.clear();
                    }
                }
            }
        }
        if !pending.trim().is_empty() {
            log::info!(target: "ofvpn_service::core", "{}", pending.trim_end());
        }
    }

    /// Connect, or switch to a new config while connected.
    ///
    /// Order (fail closed, never a window without the kill switch while the user is connected):
    /// 1. validate, hash-check and `sing-box check` the new config BEFORE touching the running
    ///    core — a rejected config leaves the current tunnel and filters untouched;
    /// 2. arm (or atomically replace) the firewall plan for the new config;
    /// 3. [`Self::stop_core`] (core only — the filters stay), then start the new core.
    ///
    /// If step 3 fails while the user was already connected, the filters stay armed and the
    /// status stays `wanted` (UI: down, traffic blocked). Only a failed fresh connect disarms.
    pub fn start(&self, config: Value, allow_lan: bool) -> Result<CoreStatus, String> {
        // One Start/Stop at a time (see `Supervisor::ops`).
        let _ops = self.ops.lock().unwrap();
        validate_config(&config, &self.cfg.rules_dir, allow_lan)?;
        self.check_install_dir()?;
        let was_wanted = self.inner.lock().unwrap().status.wanted || self.kill_switch_armed();
        // 热重启若二进制与规则集路径集合未变且仍持有未关闭的锁句柄，直接复用已验证的 Pins 与版本号
        let want_paths = Self::rule_paths(&config);
        let reused_version = {
            let g = self.inner.lock().unwrap();
            g.pins.as_ref().filter(|p| p.rule_paths == want_paths).map(|p| p.version.clone())
        };
        let (fresh_pins, version) = if let Some(v) = reused_version {
            (None, v)
        } else {
            let mut p = self.pin(&config)?;
            let v = self.version(&p)?;
            p.version = v.clone();
            (Some(p), v)
        };
        std::fs::create_dir_all(&self.cfg.work_dir).map_err(|e| format!("work dir: {e}"))?;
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
        // Arm before the core (re)starts: from here on, only sing-box itself, the tunnel,
        // loopback, DHCP/NDP (and LAN minus DNS ports if the config routes it direct) may pass.
        // Fail closed: no kill switch, no connection.
        // System proxy only (no TUN inbound): no kernel-level kill switch by design — apps that
        // ignore the proxy go direct even while the core runs, so blocking them only while it
        // restarts would protect nothing; proxy-aware apps fail closed on the dead loopback port.
        // An armed plan from a previous TUN config is removed only AFTER the new core runs.
        // Either way the local proxy port (mixed inbound) is guarded BEFORE the core listens:
        // only the owner's processes may connect to it (review round 3, item 2). Fail closed.
        let tun = fwplan::has_tun(&config);
        let owner = self.owner.lock().unwrap().clone();
        let guard = match fwplan::proxy_port(&config) {
            Some(port) => match owner.as_deref() {
                Some(sid) => fwplan::proxy_guard(port, sid),
                None => {
                    let _ = std::fs::remove_file(&staged);
                    return Err("local proxy guard (firewall) could not be enabled: owner unknown".into());
                }
            },
            None => Vec::new(),
        };
        let armed = if tun {
            let mut plan = fwplan::plan_for(&config, &self.cfg.singbox);
            plan.rules.extend(guard.iter().cloned());
            self.arm(plan).map_err(|e| format!("kill switch (firewall) could not be enabled: {e}"))
        } else {
            // keep a previous TUN kill switch (if any) until the new core runs, add the guard now
            let mut fw = self.fw.lock().unwrap();
            let mut plan = fw.armed().map(|p| p.without_guard()).unwrap_or(fwplan::Plan { rules: Vec::new() });
            plan.rules.extend(guard.iter().cloned());
            fw.arm(plan).map_err(|e| format!("local proxy guard (firewall) could not be enabled: {e}"))
        };
        if let Err(e) = armed {
            let _ = std::fs::remove_file(&staged);
            return Err(e);
        }
        // 复用时先将句柄从 g.pins 移交到局部变量，确保 stop_core() 期间 FILE_SHARE_READ 锁不断开
        let pins = match fresh_pins {
            Some(p) => p,
            None => {
                let mut g = self.inner.lock().unwrap();
                match g.pins.take().filter(|p| p.rule_paths == want_paths) {
                    Some(p) => p,
                    None => {
                        drop(g);
                        match self.pin(&config) {
                            Ok(mut p) => {
                                p.version = version.clone();
                                p
                            }
                            Err(e) => {
                                let _ = std::fs::remove_file(&staged);
                                if !was_wanted {
                                    let _ = self.disarm();
                                }
                                return Err(e);
                            }
                        }
                    }
                }
            }
        };
        // Switch cores WITHOUT disarming: the armed firewall keeps blocking meanwhile, and
        // `wanted` stays `was_wanted` so concurrent `Request::Status` probes never misreport
        // a momentary kill-switch loss during a config reapply.
        self.stop_core(was_wanted);
        let res = self.launch(&staged, version, pins);
        if res.is_ok() && !tun {
            // proxy only: drop the kill switch (and its crash marker), keep just the guard
            let replaced = self.fw.lock().unwrap().arm(fwplan::Plan { rules: guard });
            if let Err(e) = replaced {
                let message = format!("firewall: dropping the kill switch failed: {e}");
                self.inner.lock().unwrap().status.last_error = Some(message.clone());
                return Err(message);
            }
            let _ = std::fs::remove_file(self.marker_path());
        }
        if let Err(e) = &res {
            if was_wanted {
                let mut g = self.inner.lock().unwrap();
                g.status.wanted = true;
                g.status.last_error = Some(e.clone());
            } else {
                // Nothing is running and the user was not connected: don't leave the machine offline.
                if let Err(cleanup) = self.disarm() {
                    let mut g = self.inner.lock().unwrap();
                    g.status.wanted = true;
                    g.status.last_error = Some(cleanup);
                }
            }
        }
        res.map(|_| self.status())
    }

    fn launch(&self, staged: &Path, version: String, pins: Pins) -> Result<CoreStatus, String> {
        let path = self.config_path();
        if let Err(e) = std::fs::rename(staged, &path) {
            let _ = std::fs::remove_file(staged);
            return Err(format!("write config: {e}"));
        }
        let next_gen = {
            let mut g = self.inner.lock().unwrap();
            g.generation += 1;
            g.generation
        };
        let child = match self.spawn(next_gen) {
            Ok(c) => c,
            Err(e) => {
                // 启动失败时立即清除含明文节点凭据的 config.json，杜绝凭据在停机态残留磁盘。
                let _ = std::fs::remove_file(&path);
                return Err(e);
            }
        };
        let gen = {
            let mut g = self.inner.lock().unwrap();
            g.status = CoreStatus {
                running: true,
                pid: Some(child.id()),
                since: Some(now()),
                restarts: 0,
                last_error: None,
                core_version: Some(version),
                wanted: true,
                protected: false,
            };
            // Defensive: `Child` has no Drop that kills, so overwriting it orphans the previous
            // core (it keeps the TUN adapter and the listening ports, and `stop_core` can no
            // longer reach it). `ops` serializes Start/Stop, so this should not fire.
            if let Some(mut old) = g.child.take() {
                let _ = old.kill();
                let _ = old.wait();
            }
            g.child = Some(child);
            g.pins = Some(pins);
            next_gen
        };
        let me = self.clone();
        std::thread::spawn(move || me.monitor(gen));
        Ok(self.status())
    }

    fn marker_path(&self) -> PathBuf {
        self.cfg.work_dir.join(PROTECT_MARKER)
    }

    /// Arms the firewall and persists "should protect" (the plan) so a restarted service can
    /// recover after a crash. Persistent WFP filters remain active while the service restarts.
    fn arm(&self, plan: fwplan::Plan) -> Result<(), String> {
        let marker = fwplan::Marker::of(&plan).to_json();
        let previous = std::fs::read(self.marker_path()).ok();
        // Persist the recovery intent before committing durable filters. A failed write is a
        // failed Start, not a connected session whose recovery record silently went missing.
        let staged = self.cfg.work_dir.join("protect.next.json");
        std::fs::write(&staged, marker.to_string()).map_err(|e| format!("write protection marker: {e}"))?;
        std::fs::OpenOptions::new().write(true).open(&staged).and_then(|f| f.sync_all()).map_err(|e| format!("flush protection marker: {e}"))?;
        std::fs::rename(&staged, self.marker_path()).map_err(|e| format!("replace protection marker: {e}"))?;
        if let Err(e) = self.fw.lock().unwrap().arm(plan) {
            if let Some(old) = previous {
                let _ = std::fs::write(self.marker_path(), old);
            } else {
                let _ = std::fs::remove_file(self.marker_path());
            }
            return Err(e);
        }
        Ok(())
    }

    fn disarm(&self) -> Result<(), String> {
        let mut fw = self.fw.lock().unwrap();
        fw.disarm()?;
        if let Err(e) = std::fs::remove_file(self.marker_path()) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(format!("remove protection marker: {e}"));
            }
        }
        Ok(())
    }

    /// Service start: if the previous service process died while protecting (marker present,
    /// no orderly Stop), re-arm the same filters at once, then try to bring the tunnel back from
    /// the last config (re-validated as usual). If that fails, stay armed + wanted: the user sees
    /// "down", traffic stays blocked until they reconnect or disconnect.
    pub fn restore_protection(&self) -> bool {
        let raw = std::fs::read(self.marker_path()).ok();
        #[cfg(windows)]
        let persisted = match crate::wfp::Wfp::has_persisted_filters() {
            Ok(v) => v,
            Err(e) => {
                log::error!("cannot inspect persistent firewall protection: {e}");
                let mut g = self.inner.lock().unwrap();
                g.status.wanted = true;
                g.status.last_error = Some("persistent firewall recovery could not be verified".into());
                return true;
            }
        };
        #[cfg(not(windows))]
        let persisted = false;
        if raw.is_none() && !persisted {
            return false;
        }
        let raw = raw.unwrap_or_default();
        let value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        let marker = fwplan::Marker::from_json(&value);
        let mut plan = marker.plan(&self.cfg.singbox);
        if let Some(sid) = self.owner.lock().unwrap().as_deref() {
            plan = plan.with_guard_owner(sid);
        }
        if value["v"] != 1 {
            // A corrupt/missing recovery record must not expose an unknown old local proxy
            // port through the generic loopback exception. A valid Start replaces this plan.
            plan.rules.retain(|r| r.conds != vec![fwplan::Cond::Loopback]);
        }
        if let Err(e) = self.fw.lock().unwrap().arm(plan) {
            log::error!("kill switch: re-arm after restart failed: {e}");
        }
        {
            let mut g = self.inner.lock().unwrap();
            g.status.wanted = true;
            g.status.last_error = Some("service restarted; kill switch restored".into());
        }
        let last = std::fs::read(self.config_path()).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        if let Some(cfg) = last {
            // The accepted config carries the user's choice: a wildcard mixed listener only ever
            // gets there when 允许局域网连接 was on, so no extra state has to be persisted.
            let lan = fwplan::lan_proxy_port(&cfg).is_some();
            if let Err(e) = self.start(cfg, lan) {
                log::warn!("restore: core not restarted ({e}); staying blocked");
            }
        }
        true
    }

    fn monitor(&self, gen: u64) {
        let mut backoff = Duration::from_secs(1);
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let mut g = self.inner.lock().unwrap();
            if g.generation != gen || !g.status.wanted {
                return;
            }
            // A core that stays up is healthy again: forget earlier crashes. Without this, five
            // unrelated crashes spread over a long session exhaust `max_restarts` for good — the
            // core is never started again while `wanted` stays true and the kill switch stays
            // armed, which the user sees as "suddenly offline and reconnect does nothing".
            if g.status.running
                && g.status.restarts > 0
                && g.status.since.is_some_and(|since| now().saturating_sub(since) >= HEALTHY_AFTER_SECS)
            {
                g.status.restarts = 0;
                backoff = Duration::from_secs(1);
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
                // Stay "wanted": the firewall kill switch (layer 2, armed in start) keeps blocking
                // until the user disconnects; the UI shows down.
                return;
            }
            drop(g);
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(30));
            let mut g = self.inner.lock().unwrap();
            if g.generation != gen || !g.status.wanted {
                return;
            }
            // re-hash through the still-held pin (nobody could write it meanwhile)
            let want = self.cfg.expected_sha256.clone();
            let verified = match g.pins.as_mut() {
                Some(p) => Self::check_core(&mut p.core, &want),
                None => Err("core pins missing".into()),
            };
            match verified.and_then(|_| self.spawn(gen)) {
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

    /// User disconnect / orderly service stop: stops the core AND removes the kill-switch
    /// filters (and the persisted "should protect" marker). Never call this to switch configs —
    /// that is [`Self::start`], which only uses [`Self::stop_core`].
    pub fn stop(&self) -> CoreStatus {
        // One Start/Stop at a time (see `Supervisor::ops`).
        let _ops = self.ops.lock().unwrap();
        let st = self.stop_core(false);
        if let Err(e) = self.disarm() {
            let mut g = self.inner.lock().unwrap();
            g.status.wanted = true;
            g.status.last_error = Some(format!("persistent firewall could not be cleared; retry disconnect: {e}"));
            let st = g.status.clone();
            drop(g);
            return self.status_of(st);
        }
        self.status_of(st)
    }

    /// Whether the layer-2 kill switch is currently armed (the proxy guard alone does not count).
    pub fn kill_switch_armed(&self) -> bool {
        self.fw.lock().unwrap().armed().is_some_and(fwplan::Plan::is_kill_switch)
    }

    /// The owner changed (repair by another Windows user, service notified): later Starts guard
    /// the proxy port for the new owner, and an armed guard is moved over at once — one atomic
    /// filter replacement (kill switch and the running core untouched), so there is no moment
    /// without filters and the old owner loses access to the port immediately.
    pub fn set_owner(&self, sid: &str) -> Result<(), String> {
        *self.owner.lock().unwrap() = Some(sid.to_string());
        let mut fw = self.fw.lock().unwrap();
        let Some(plan) = fw.armed().cloned() else { return Ok(()) };
        let moved = plan.with_guard_owner(sid);
        if moved == plan {
            return Ok(());
        }
        fw.arm(moved)
    }

    /// Whether the local proxy guard is armed.
    pub fn proxy_guard_armed(&self) -> bool {
        self.fw.lock().unwrap().armed().is_some_and(|p| p.rules.iter().any(|r| r.name.contains("local proxy")))
    }

    /// Stops only the core process; the firewall stays exactly as it is. Used when switching
    /// configs (the kill switch must keep blocking while the core is replaced).
    /// Pass `keep_wanted = true` during a hot reload so concurrent status probes never observe
    /// a transient `wanted == false` window and fire a false "protection lost" alert.
    fn stop_core(&self, keep_wanted: bool) -> CoreStatus {
        let mut g = self.inner.lock().unwrap();
        g.generation += 1;
        if let Some(mut c) = g.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        g.pins = None;
        let last_error = g.status.last_error.take();
        g.status = CoreStatus {
            wanted: keep_wanted,
            last_error,
            core_version: g.status.core_version.clone(),
            ..Default::default()
        };
        // Config contains node credentials: don't leave it on disk while stopped.
        let _ = std::fs::remove_file(self.config_path());
        g.status.clone()
    }

    pub fn status(&self) -> CoreStatus {
        let st = self.inner.lock().unwrap().status.clone();
        self.status_of(st)
    }

    fn status_of(&self, mut st: CoreStatus) -> CoreStatus {
        st.protected = self.kill_switch_armed();
        st
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn good() -> Value {
        json!({
            "inbounds": [{"type": "tun", "auto_route": true, "strict_route": true}],
            "outbounds": [
                {"type": "trojan", "tag": "node", "server": "198.51.100.9", "server_port": 443, "password": "dummy", "tls": {"enabled": true}},
                {"type": "urltest", "tag": "auto", "outbounds": ["node"]},
                {"type": "selector", "tag": "proxy", "outbounds": ["auto"], "default": "auto"}
            ],
            "dns": {
                "servers": [{"type": "https", "tag": "r", "server": "1.1.1.1", "detour": "proxy"}],
                "rules": [
                    {"domain_suffix": ofvpn_core::singbox::PRIVATE_DNS_SUFFIXES, "action": "predefined", "rcode": "NXDOMAIN"},
                    {"query_type": ["PTR"], "action": "predefined", "rcode": "NXDOMAIN"}
                ],
                "final": "r"
            },
            "route": {"final": "proxy",
                      "rules": [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}],
                      "rule_set": [{"type": "local", "tag": "g", "format": "binary", "path": "/opt/ofvpn/rules/geoip-cn.srs"}]},
            "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090", "secret": "a".repeat(64)},
                             "cache_file": {"enabled": true, "path": "cache.db"}}
        })
    }

    fn check(c: &Value) -> Result<(), String> {
        validate_config(c, Path::new("/opt/ofvpn/rules"), false)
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
            rule_sha256: vec![],
            protected_dir: None,
            owner_sid: Some("S-1-5-21-1-2-3-1001".into()),
        });
        assert!(s.verify_binary().unwrap_err().contains("mismatch"));
        assert!(s.start(good(), false).is_err());
        assert!(!s.status().running);
    }

    #[test]
    fn stale_stderr_from_previous_generation_never_pollutes_new_status() {
        let s = Supervisor::new(SupervisorConfig {
            singbox: std::env::current_exe().unwrap(),
            expected_sha256: "00".repeat(32),
            work_dir: std::env::temp_dir().join("ofvpn-sup-gen-test"),
            max_restarts: 0,
            rules_dir: "/opt/ofvpn/rules".into(),
            rule_sha256: vec![],
            protected_dir: None,
            owner_sid: Some("S-1-5-21-1-2-3-1001".into()),
        });
        {
            let mut g = s.inner.lock().unwrap();
            g.generation = 2;
            g.status.last_error = None;
        }
        let err_msg = b"tls: certificate public key sha256 mismatch\n";
        s.consume_stderr(&err_msg[..], 1);
        assert_eq!(s.status().last_error, None, "旧代次进程的 stderr 绝不能污染新连接状态");
        s.consume_stderr(&err_msg[..], 2);
        assert_eq!(s.status().last_error.as_deref(), Some("certificate public key sha256 mismatch"));
    }

    #[test]
    fn failed_spawn_removes_plaintext_config_from_disk() {
        let dir = std::env::temp_dir().join(format!("ofvpn-sup-clean-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake_core = dir.join("missing-core-bin.exe");
        let staged = dir.join("config.check.json");
        std::fs::write(&staged, br#"{"outbounds":[{"password":"secret-value"}]}"#).unwrap();
        let dummy_pin_file = dir.join("pin.bin");
        std::fs::write(&dummy_pin_file, b"ok").unwrap();
        let pins = Pins {
            core: std::fs::File::open(&dummy_pin_file).unwrap(),
            _rules: Vec::new(),
            rule_paths: BTreeSet::new(),
            version: "1.14.7".into(),
        };
        let s = Supervisor::new(SupervisorConfig {
            singbox: fake_core,
            expected_sha256: "00".repeat(32),
            work_dir: dir.clone(),
            max_restarts: 0,
            rules_dir: dir.clone(),
            rule_sha256: vec![],
            protected_dir: None,
            owner_sid: Some("S-1-5-21-1-2-3-1001".into()),
        });
        assert!(s.launch(&staged, "1.14.7".into(), pins).is_err());
        assert!(!dir.join("config.json").exists(), "启动失败后不得把含明文凭据的 config.json 残留在磁盘上");
        assert!(!staged.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Kill switch lifecycle with a fake core (shell script; Unix only): armed on Start, still
    /// armed after the core is killed and the restart budget is used up, removed only by Stop.
    #[cfg(unix)]
    #[test]
    fn kill_switch_lifecycle() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ofvpn-ks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = |name: &str, check_ok: bool| {
            let p = dir.join(name);
            let check = if check_ok { "exit 0" } else { "echo bad >&2; exit 1" };
            std::fs::write(
                &p,
                format!("#!/bin/sh\ncase \"$1\" in\n version) echo 'sing-box version 1.14.4';;\n check) {check};;\n run) exec sleep 30;;\nesac\n"),
            )
            .unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            p
        };
        std::fs::create_dir_all(dir.join("rules")).unwrap();
        let rule = dir.join("rules").join("geoip-cn.srs");
        std::fs::write(&rule, b"fake rule set").unwrap();
        let sup = |bin: PathBuf| {
            Supervisor::new(SupervisorConfig {
                expected_sha256: sha256_file(&bin).unwrap(),
                singbox: bin,
                work_dir: dir.join("work"),
                max_restarts: 0,
                rules_dir: dir.join("rules"),
                rule_sha256: vec![(
                    "geoip-cn.srs".into(),
                    sha256_file(&dir.join("rules").join("geoip-cn.srs")).unwrap(),
                )],
                protected_dir: None,
                owner_sid: Some("S-1-5-21-1-2-3-1001".into()),
            })
        };
        let mut cfg = good();
        cfg["inbounds"][0]["address"] = json!(["172.19.0.1/30"]);
        cfg["route"]["rule_set"][0]["path"] = json!(rule.to_string_lossy());

        // rule sets are pinned: an unlisted or modified .srs is refused before anything runs
        let ok_bin = fake("core-ok", true);
        let mut unlisted = cfg.clone();
        std::fs::write(dir.join("rules").join("other.srs"), b"x").unwrap();
        unlisted["route"]["rule_set"][0]["path"] = json!(dir.join("rules").join("other.srs").to_string_lossy());
        assert!(sup(ok_bin.clone()).start(unlisted, false).unwrap_err().contains("not a pinned rule set"));
        let s_tampered = sup(ok_bin.clone());
        std::fs::write(&rule, b"tampered").unwrap();
        assert!(s_tampered.start(cfg.clone(), false).unwrap_err().contains("rule set geoip-cn.srs sha256 mismatch"));
        assert!(!s_tampered.kill_switch_armed());
        std::fs::write(&rule, b"fake rule set").unwrap();

        fake("core-bad", false);
        let s = sup(fake("core-ok", true));
        assert!(!s.kill_switch_armed());
        s.start(cfg.clone(), false).unwrap();
        assert!(s.kill_switch_armed());
        let plan = s.fw.lock().unwrap().armed().cloned().unwrap();
        assert!(plan.rules.iter().any(|r| r.conds == vec![fwplan::Cond::App(dir.join("core-ok")), fwplan::Cond::User(crate::acl::SID_SYSTEM.into())]));
        // a rejected config leaves the running tunnel and the kill switch alone
        let mut bad = cfg.clone();
        bad["inbounds"][0]["strict_route"] = json!(false);
        assert!(s.start(bad, false).is_err());
        assert!(s.kill_switch_armed() && s.status().running);
        assert!(s.status().protected && s.status().wanted);
        // switching configs while connected: the core is replaced, the filters NEVER go away
        // (stop_core only), and the marker for a restarted service stays in place
        let pid0 = s.status().pid.unwrap();
        let mut cfg2 = cfg.clone();
        cfg2["inbounds"][0]["address"] = json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"]);
        s.fw.lock().unwrap().log.clear();
        s.start(cfg2.clone(), false).unwrap();
        assert!(s.fw.lock().unwrap().log.iter().all(|e| *e == "arm"), "{:?}", s.fw.lock().unwrap().log);
        assert!(s.kill_switch_armed() && s.status().running && s.status().pid != Some(pid0));
        assert!(dir.join("work").join(PROTECT_MARKER).exists());
        // same config again (reapply): still never disarmed
        s.start(cfg2.clone(), false).unwrap();
        assert!(!s.fw.lock().unwrap().log.contains(&"disarm"));
        // a config the core rejects while connected: old core keeps running, filters stay
        let pid1 = s.status().pid.unwrap();
        let s_bad = Supervisor {
            cfg: SupervisorConfig {
                singbox: dir.join("core-bad"),
                expected_sha256: sha256_file(&dir.join("core-bad")).unwrap(),
                ..s.cfg.clone()
            },
            ..s.clone()
        };
        assert!(s_bad.start(cfg2.clone(), false).is_err());
        assert!(s.kill_switch_armed() && s.status().running && s.status().pid == Some(pid1));
        assert!(!s.fw.lock().unwrap().log.contains(&"disarm"));
        // the core dies (budget 0 -> no restart): still wanted, still blocking
        let pid = s.status().pid.unwrap();
        Command::new("kill").args(["-9", &pid.to_string()]).status().unwrap();
        for _ in 0..40 {
            if !s.status().running {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!s.status().running && s.status().wanted);
        assert!(s.kill_switch_armed());
        // user disconnect
        s.stop();
        assert!(!s.kill_switch_armed());

        assert!(!dir.join("work").join(PROTECT_MARKER).exists(), "orderly stop clears the marker");

        // service process died while protecting: the restarted service re-arms from the marker
        // and brings the tunnel back from the last config
        let s = sup(dir.join("core-ok"));
        s.start(cfg.clone(), false).unwrap();
        let s2 = sup(dir.join("core-ok")); // fresh process: nothing armed in memory
        assert!(!s2.kill_switch_armed());
        assert!(s2.restore_protection());
        assert!(s2.kill_switch_armed() && s2.status().wanted && s2.status().running);
        assert_eq!(s2.fw.lock().unwrap().armed(), s.fw.lock().unwrap().armed());
        s.stop_core(false); // the "crashed" process's core
                       // ...without a usable config: still re-armed and wanted (UI: down, blocked)
        s2.stop_core(false);
        let s3 = sup(dir.join("core-ok"));
        assert!(s3.restore_protection());
        assert!(s3.kill_switch_armed() && s3.status().wanted && !s3.status().running && s3.status().protected);
        s3.stop();
        assert!(!sup(dir.join("core-ok")).restore_protection(), "nothing to restore after Stop");

        // P0-2 system proxy only (no TUN): no kill switch; switching TUN → proxy-only keeps the
        // filters until the new core runs, then drops them and the marker. The local proxy guard
        // (owner-only access to the port, review round 3 item 2) is armed in both modes.
        let mut proxy_only = cfg.clone();
        proxy_only["inbounds"] =
            json!([{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 17890}]);
        let s = sup(dir.join("core-ok"));
        s.start(proxy_only.clone(), false).unwrap();
        assert!(!s.kill_switch_armed() && s.status().running && !s.status().protected);
        assert!(s.proxy_guard_armed());
        let armed = s.fw.lock().unwrap().armed().cloned().unwrap();
        assert!(armed.rules.iter().all(|r| r.name.contains("local proxy")));
        assert!(armed
            .rules
            .iter()
            .any(|r| r.permit && r.conds.contains(&fwplan::Cond::User("S-1-5-21-1-2-3-1001".into()))));
        assert!(!dir.join("work").join(PROTECT_MARKER).exists());
        // TUN + system proxy ("both"): kill switch and guard together
        let mut both = cfg.clone();
        both["inbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 17890}));
        s.start(both, false).unwrap();
        assert!(s.kill_switch_armed() && s.proxy_guard_armed());
        s.start(cfg.clone(), false).unwrap();
        assert!(s.kill_switch_armed() && !s.proxy_guard_armed(), "TUN only: no proxy port, no guard");
        s.fw.lock().unwrap().log.clear();
        s.start(proxy_only.clone(), false).unwrap();
        assert!(!s.fw.lock().unwrap().log.contains(&"disarm"), "never a moment without filters");
        assert!(!s.kill_switch_armed() && s.proxy_guard_armed() && !dir.join("work").join(PROTECT_MARKER).exists());
        // without a known owner the proxy listener is refused (fail closed)
        // owner change while the guard is armed: moved in place, never disarmed
        s.fw.lock().unwrap().log.clear();
        s.set_owner("S-1-5-21-9-9-9-1002").unwrap();
        assert!(!s.fw.lock().unwrap().log.contains(&"disarm"));
        let armed = s.fw.lock().unwrap().armed().cloned().unwrap();
        assert!(armed.rules.iter().any(|r| r.conds.contains(&fwplan::Cond::User("S-1-5-21-9-9-9-1002".into()))));
        assert!(!armed.rules.iter().any(|r| r.conds.contains(&fwplan::Cond::User("S-1-5-21-1-2-3-1001".into()))));
        assert!(s.status().running, "the core keeps running");
        let anon = Supervisor { owner: Arc::new(Mutex::new(None)), ..s.clone() };
        assert!(anon.start(proxy_only.clone(), false).unwrap_err().contains("local proxy guard"));
        // a non-loopback proxy listener is refused outright
        let mut open = proxy_only.clone();
        open["inbounds"][0]["listen"] = json!("0.0.0.0");
        assert!(s.start(open, false).is_err());
        s.stop();

        // a config the core rejects: not connected, so nothing stays blocked
        let s = sup(dir.join("core-bad"));
        assert!(s.start(cfg.clone(), false).is_err());
        assert!(!s.kill_switch_armed());

        // 热启复用 Pins：保持锁句柄不断，更换含篡改规则集的配置仍触发重新校验与拦截
        let s = sup(dir.join("core-ok"));
        s.start(cfg.clone(), false).unwrap();
        let reused_ver = s.inner.lock().unwrap().pins.as_ref().unwrap().version.clone();
        s.start(cfg.clone(), false).unwrap();
        assert_eq!(s.inner.lock().unwrap().pins.as_ref().unwrap().version, reused_ver);
        let extra_rule = dir.join("rules").join("geosite-cn.srs");
        std::fs::write(&extra_rule, b"tampered-extra").unwrap();
        let mut cfg2 = cfg;
        cfg2["route"]["rule_set"].as_array_mut().unwrap().push(json!({"tag": "geosite-cn", "type": "local", "format": "binary", "path": extra_rule}));
        let err = s.start(cfg2, false).unwrap_err();
        assert!(err.contains("geosite-cn.srs"), "unexpected err: {err}");
        assert!(s.status().running, "校验失败不应停掉旧核");
        s.stop();
        assert!(s.inner.lock().unwrap().pins.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_core_preserves_wanted_during_hot_switch() {
        let dir = std::env::temp_dir().join(format!("ofvpn-sup-hot-wanted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sup = Supervisor::new(SupervisorConfig {
            singbox: dir.join("sing-box.exe"),
            expected_sha256: "00".repeat(32),
            work_dir: dir.clone(),
            max_restarts: 0,
            rules_dir: dir.clone(),
            rule_sha256: vec![],
            protected_dir: None,
            owner_sid: None,
        });
        {
            let mut g = sup.inner.lock().unwrap();
            g.status.wanted = true;
            g.status.running = true;
        }
        // 热替换内核期间保留 wanted = true，避免并发 probe_service 误报「断网保护已失效」
        let during_reload = sup.stop_core(true);
        assert!(during_reload.wanted, "热替换停旧核时 wanted 必须保持 true");
        assert!(!during_reload.running);
        assert!(sup.status().wanted);

        // 显式断开时置 wanted = false
        let after_stop = sup.stop_core(false);
        assert!(!after_stop.wanted, "显式停核时 wanted 应清为 false");
        assert!(!sup.status().wanted);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
