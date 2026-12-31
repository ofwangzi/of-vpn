//! Runs and supervises the official sing-box binary.

mod preflight;
mod readiness;
#[cfg(windows)]
mod split_interface;

use crate::fwplan::{self, Firewall};
use ofvpn_core::ipc::CoreStatus;
use ofvpn_core::killswitch;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What the client asks for beyond the sing-box config: which cages are process-bound (their
/// port then only accepts processes running inside the cage's AppContainer) and which image the
/// client itself is (the only one allowed to use the cage probe port).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Binding {
    pub bound_cages: Vec<String>,
    pub client_exe: Option<String>,
}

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
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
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
    static JOB: OnceLock<OwnedHandle> = OnceLock::new();
    let job = if let Some(job) = JOB.get() {
        job
    } else {
        // Cache only a configured job. A failed setup closes the handle and a later
        // Start can retry. The successful handle lives until the service exits.
        let h = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if h.is_null() {
            return Err(format!("cannot create the core job object ({})", std::io::Error::last_os_error()));
        }
        // SAFETY: CreateJobObjectW returned an owned, non-null handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(h) };
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(format!("cannot configure the core job object ({})", std::io::Error::last_os_error()));
        }
        JOB.get_or_init(|| handle)
    };
    // SAFETY: both handles are valid; the process handle is owned by `child`.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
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
    /// Hash of the last config which reached readiness. The only persistent credential-bearing
    /// copy stays in the service's existing protected config.json.
    accepted_hash: Option<[u8; 32]>,
    status: CoreStatus,
    generation: u64,
}

#[derive(Clone)]
pub struct Supervisor {
    cfg: SupervisorConfig,
    inner: Arc<Mutex<Inner>>,
    /// Wake an old monitor immediately when Stop or a reapply replaces its generation.
    monitor_changed: Arc<Condvar>,
    /// Kill switch layer 2. Armed from a successful Start until Stop (user disconnect or
    /// service stop); stays armed through core crashes, restarts and an exhausted restart budget.
    fw: Arc<Mutex<Firewall>>,
    /// Current owner SID (starts as `cfg.owner_sid`; changed by [`Supervisor::set_owner`]).
    owner: Arc<Mutex<Option<String>>>,
    /// Serializes Start, Stop and automatic restart end to end.
    ///
    /// They are not safe to overlap: `start` arms the firewall, stops the core and launches a new
    /// one, and `launch` overwrites `inner.child` — a second Start running at the same time
    /// orphans the first sing-box (nothing holds its `Child` any more, so only the job object can
    /// reap it) and a Stop landing between `arm` and `launch` leaves a core running with the
    /// filters just removed. Both are reachable: the client re-applies settings from several
    /// background threads (`after_sources_changed`, `test_inner`, `repin`) while the user can
    /// connect/disconnect from the UI.
    ops: Arc<Mutex<()>>,
    /// Stop signals in-flight startup/recovery before waiting for the operation lock.
    disconnect_epoch: Arc<AtomicU64>,
    shutting_down: Arc<AtomicBool>,
}

/// Persisted while the kill switch is armed; removed by an orderly Stop. See [`Supervisor::restore_protection`].
pub const PROTECT_MARKER: &str = "protect.json";

/// A core that has been running this long counts as healthy: the restart budget and the backoff
/// are reset (see `Supervisor::monitor`).
const HEALTHY_AFTER_SECS: u64 = 300;
const CORE_STATUS_POLL: Duration = Duration::from_millis(500);
const FIRST_RESTART_DELAY: Duration = Duration::from_secs(1);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    sha256_reader(&mut std::fs::File::open(path)?)
}

/// Preflight commands must share the run process's lifetime guarantee on service exit.
fn spawn_managed(cmd: &mut Command) -> Result<Child, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000 | 0x0000_0004); // CREATE_NO_WINDOW | CREATE_SUSPENDED
    }
    let child = cmd.spawn().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    if let Err(e) = attach_and_resume(&child) {
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    Ok(child)
}

/// Dropping a Child on a worker creation error would leave the process running.
fn require_worker(child: &mut Child, worker: std::io::Result<std::thread::JoinHandle<()>>) -> Result<(), String> {
    worker.map(|_| ()).map_err(|e| {
        let _ = child.kill();
        let _ = child.wait();
        format!("spawn core worker: {e}")
    })
}

const ALLOWED_OUTBOUNDS: &[&str] = &[
    "vless",
    "hysteria2",
    "vmess",
    "trojan",
    "shadowsocks",
    "tuic",
    "anytls",
    "urltest",
    "selector",
    "direct",
    "socks",
    "http",
];
const ALLOWED_DNS: &[&str] = &["https", "fakeip", "udp"];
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

#[derive(Clone, Copy)]
enum PathSeg<'a> {
    Key(&'a str),
    Index(usize),
}

fn format_path(path: &[PathSeg<'_>]) -> String {
    let mut s = String::from("$");
    for seg in path {
        match seg {
            PathSeg::Key(k) => {
                s.push('.');
                s.push_str(k);
            }
            PathSeg::Index(i) => {
                use std::fmt::Write;
                let _ = write!(&mut s, "[{i}]");
            }
        }
    }
    s
}

/// 递归扫描配置中的禁用键；使用栈帧切片避免正常路径上逐节点分配字符串。
fn walk_forbidden<'a>(v: &'a Value, path: &mut Vec<PathSeg<'a>>, out: &mut Vec<String>) {
    const MAX_REPORTED: usize = 16;
    if out.len() >= MAX_REPORTED {
        return;
    }
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                path.push(PathSeg::Key(k.as_str()));
                // Only the root array is permitted, under policy::validate's WireGuard
                // allowlist. Still descend into every field, including endpoint peers.
                let root_endpoints = path.len() == 1 && k == "endpoints";
                if !root_endpoints && FORBIDDEN_KEYS.contains(&k.as_str()) {
                    out.push(format_path(path));
                    if out.len() >= MAX_REPORTED {
                        path.pop();
                        return;
                    }
                }
                walk_forbidden(x, path, out);
                path.pop();
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                path.push(PathSeg::Index(i));
                walk_forbidden(x, path, out);
                path.pop();
                if out.len() >= MAX_REPORTED {
                    return;
                }
            }
        }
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

fn rule_file_name<'a>(path: &'a Path, rules_dir: &Path) -> Result<&'a str, String> {
    let name = path.file_name().and_then(|n| n.to_str()).filter(|s| plain_relative_file(s));
    if path.parent() != Some(rules_dir) || path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err("rule set path outside the rules directory".into());
    }
    name.ok_or_else(|| "invalid rule set file name".into())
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
    let mut path = Vec::new();
    walk_forbidden(config, &mut path, &mut bad);
    if !bad.is_empty() {
        return Err(format!("forbidden keys: {}", bad.join(", ")));
    }
    crate::policy::validate(config)?;
    // Inbounds: "TUN", "TUN + loopback mixed" or "loopback mixed" only (types, loopback
    // listen and strict_route are enforced by killswitch::audit above; re-checked here).
    // Cage listeners (`cage-in-*` / `cage-probe-in`) are extra loopback mixed inbounds: their
    // shape, ports, pairing outbound and route rules are checked by `killswitch::audit_cages`,
    // so they are excluded from the counts below instead of being allowed by a looser rule.
    let inbounds = config["inbounds"].as_array().ok_or("no inbounds")?;
    let is_cage = |i: &Value| {
        i["tag"].as_str().is_some_and(|t| t == ofvpn_core::cage::TAG_PROBE_IN || ofvpn_core::cage::is_inbound_tag(t))
    };
    if inbounds.iter().any(|i| is_cage(i) && i["type"] != "mixed") {
        return Err("a cage inbound must be a mixed listener".into());
    }
    let plain: Vec<&Value> = inbounds.iter().filter(|i| !is_cage(i)).collect();
    if plain.is_empty() || plain.len() > 2 || plain.iter().any(|i| i["type"] != "tun" && i["type"] != "mixed") {
        return Err("only a tun inbound and/or one loopback mixed inbound are allowed".into());
    }
    if plain.iter().filter(|i| i["type"] == "tun").count() > 1 {
        return Err("at most one tun inbound is allowed".into());
    }
    if plain.iter().filter(|i| i["type"] == "mixed").count() > 1 {
        return Err("at most one mixed inbound is allowed".into());
    }
    if inbounds
        .iter()
        .filter(|i| i["type"] == "mixed")
        .any(|i| !i["listen_port"].as_u64().and_then(|p| u16::try_from(p).ok()).is_some_and(|p| p > 0))
    {
        return Err("mixed inbound listen_port must be 1..=65535".into());
    }
    for ob in config["outbounds"].as_array().ok_or("no outbounds")? {
        let ty = ob["type"].as_str().unwrap_or("");
        // `block` is only ever the cage's own "封死" outbound: `killswitch::audit_cages` refuses
        // any other tag carrying that type, and a block outbound can only drop traffic.
        let cage_block = ty == "block" && ob["tag"] == ofvpn_core::cage::TAG_BLOCK;
        if !ALLOWED_OUTBOUNDS.contains(&ty) && !cage_block {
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
        rule_file_name(Path::new(rs["path"].as_str().ok_or("missing rule set path")?), rules_dir)?;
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
    if listen.port() == 0 {
        return Err("clash_api port must be non-zero".into());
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
                accepted_hash: None,
                status: CoreStatus::default(),
                generation: 0,
            })),
            monitor_changed: Arc::new(Condvar::new()),
            fw: Arc::new(Mutex::new(Firewall::default())),
            ops: Arc::new(Mutex::new(())),
            disconnect_epoch: Arc::new(AtomicU64::new(0)),
            shutting_down: Arc::new(AtomicBool::new(false)),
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
            rules.push(self.pin_rule(p)?);
            rule_paths.insert(p.to_path_buf());
        }
        Ok(Pins { core, _rules: rules, rule_paths, version: String::new() })
    }

    fn pin_rule(&self, p: &Path) -> Result<std::fs::File, String> {
        let name = rule_file_name(p, &self.cfg.rules_dir)?;
        let Some((_, want)) = self.cfg.rule_sha256.iter().find(|(n, _)| n == name) else {
            return Err(format!("rule set {name:?} is not a pinned rule set — refusing to run"));
        };
        let mut f = open_pinned(p).map_err(|e| format!("cannot read rule set {name} ({})", e.kind()))?;
        let got = sha256_reader(&mut f).map_err(|e| format!("cannot read rule set {name} ({})", e.kind()))?;
        if !got.eq_ignore_ascii_case(want) {
            return Err(format!("rule set {name} sha256 mismatch — refusing to run"));
        }
        Ok(f)
    }

    // On Unix an open handle can refer to the previous file after a rename. Check the
    // paths the next command will actually use, including rules changed in place.
    fn recheck_unlocked_paths(&self, paths: &BTreeSet<PathBuf>) -> Result<(), String> {
        if !cfg!(windows) {
            let mut file =
                open_pinned(&self.cfg.singbox).map_err(|e| format!("cannot read core binary ({})", e.kind()))?;
            Self::check_core(&mut file, &self.cfg.expected_sha256)?;
            for path in paths {
                self.pin_rule(path)?;
            }
        }
        Ok(())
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
        self.version(&pins, self.disconnect_epoch.load(Ordering::Acquire))
    }

    /// `sing-box version`, run while `pins` holds the verified binary.
    fn version(&self, _pins: &Pins, epoch: u64) -> Result<String, String> {
        let mut cmd = Command::new(&self.cfg.singbox);
        cmd.arg("version").stdout(Stdio::piped()).stderr(Stdio::null());
        let (status, stdout) =
            preflight::run(cmd, Duration::from_secs(2), || self.disconnect_epoch.load(Ordering::Acquire) != epoch)?;
        let version = stdout.lines().next().unwrap_or("").trim();
        if !status.success() || version.is_empty() {
            return Err(format!("core version failed ({status})"));
        }
        Ok(version.to_string())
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
        let mut cmd = Command::new(&self.cfg.singbox);
        cmd.args(["run", "--disable-color", "-c"])
            .arg(self.config_path())
            .arg("-D")
            .arg(&self.cfg.work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = spawn_managed(&mut cmd).map_err(|e| format!("spawn core: {e}"))?;
        if let Some(err) = child.stderr.take() {
            let me = self.clone();
            let reader = std::thread::Builder::new().spawn(move || me.consume_stderr(err, gen));
            require_worker(&mut child, reader)?;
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
                        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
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
    /// Return the replacement error even when the previous core was restored. If recovery
    /// cannot safely run, retain the armed protection until an explicit Stop.
    pub fn start(&self, config: Value, allow_lan: bool, binding: Binding) -> Result<CoreStatus, String> {
        let epoch = self.disconnect_epoch.load(Ordering::Acquire);
        let _ops = self.ops.lock().unwrap_or_else(|p| p.into_inner());
        if self.shutting_down.load(Ordering::Acquire) {
            return Err("cancelled".into());
        }
        let mut previous = None;
        let result = self.apply_locked(&config, allow_lan, &binding, epoch, &mut previous);
        let (Err(reason), Some(bytes)) = (&result, previous) else { return result };
        if self.disconnect_epoch.load(Ordering::Acquire) != epoch {
            return Err("cancelled".into());
        }
        let old: Value = serde_json::from_slice(&bytes).map_err(|_| "previous config unreadable")?;
        drop(bytes);
        let message = if Self::same_recovery_policy(&old, &config) {
            // Recheck ACLs, pinned core / rule hashes and sing-box check before restoring the
            // exact previous credentials, selectors and controller address.
            match self.apply_locked(&old, allow_lan, &binding, epoch, &mut None) {
                Ok(_) => format!("reload failed ({reason}); previous configuration restored"),
                Err(e) => format!("reload failed ({reason}); previous configuration could not be restored ({e})"),
            }
        } else {
            format!("reload failed ({reason}); previous network policy differs, recovery skipped")
        };
        // Stop can also interrupt the second preflight. Don't persist a recovery failure
        // when the user explicitly cancelled it.
        if self.disconnect_epoch.load(Ordering::Acquire) != epoch {
            return Err("cancelled".into());
        }
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).status.last_error = Some(message.clone());
        Err(message)
    }

    fn same_recovery_policy(old: &Value, new: &Value) -> bool {
        // Never restore a revoked credential, a removed route/egress or weaker TLS, listener
        // or controller access. The controller's ephemeral port may differ. Groups may grow
        // and new nodes may be added, but all previously usable nodes must still be permitted.
        if !["inbounds", "route", "dns", "log"].iter().all(|key| old[*key] == new[*key]) {
            return false;
        }
        let experimental = |config: &Value| {
            let mut exp = config["experimental"].clone();
            if let Some(api) = exp["clash_api"].as_object_mut() {
                api.remove("external_controller");
            }
            exp
        };
        if experimental(old) != experimental(new) {
            return false;
        }
        // Endpoint tags share the selector namespace with outbounds. Their entire
        // configuration (including every key and peer pin) must remain authorized.
        fn nodes(config: &Value) -> impl Iterator<Item = &Value> {
            ["outbounds", "endpoints"].into_iter().filter_map(|k| config[k].as_array()).flatten()
        }
        let new_nodes: HashMap<_, _> = nodes(new).filter_map(|node| Some((node["tag"].as_str()?, node))).collect();
        nodes(old).all(|node| {
            let Some(other) = node["tag"].as_str().and_then(|tag| new_nodes.get(tag).copied()) else { return false };
            if node == other {
                return true;
            }
            if !matches!(node["type"].as_str(), Some("selector" | "urltest")) {
                return false;
            }
            let (Some(mut old_group), Some(mut new_group)) = (node.as_object().cloned(), other.as_object().cloned())
            else {
                return false;
            };
            let (Some(Value::Array(old_members)), Some(Value::Array(new_members))) =
                (old_group.remove("outbounds"), new_group.remove("outbounds"))
            else {
                return false;
            };
            let permitted: HashSet<_> = new_members.iter().filter_map(Value::as_str).collect();
            old_group == new_group && old_members.iter().all(|m| m.as_str().is_some_and(|tag| permitted.contains(tag)))
        })
    }

    fn apply_locked(
        &self,
        config: &Value,
        allow_lan: bool,
        binding: &Binding,
        epoch: u64,
        previous: &mut Option<Vec<u8>>,
    ) -> Result<CoreStatus, String> {
        let cancelled = || self.disconnect_epoch.load(Ordering::Acquire) != epoch;
        if cancelled() {
            return Err("cancelled".into());
        }
        validate_config(config, &self.cfg.rules_dir, allow_lan)?;
        #[cfg(windows)]
        split_interface::verify(config)?;
        let controller: SocketAddr = config["experimental"]["clash_api"]["external_controller"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or("clash_api address missing")?;
        self.check_install_dir()?;
        let was_wanted = self.inner.lock().unwrap_or_else(|p| p.into_inner()).status.wanted || self.kill_switch_armed();
        // 热重启若二进制与规则集路径集合未变且仍持有未关闭的锁句柄，直接复用已验证的 Pins 与版本号
        let want_paths = Self::rule_paths(config);
        let reused_version = {
            let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.pins.as_ref().filter(|p| p.rule_paths == want_paths).map(|p| p.version.clone())
        };
        let (fresh_pins, version) = if let Some(v) = reused_version.filter(|_| cfg!(windows)) {
            (None, v)
        } else {
            let mut p = self.pin(config)?;
            let v = self.version(&p, epoch)?;
            p.version = v.clone();
            (Some(p), v)
        };
        self.recheck_unlocked_paths(&want_paths)?;
        std::fs::create_dir_all(&self.cfg.work_dir).map_err(|e| format!("work dir: {e}"))?;
        let staged = self.cfg.work_dir.join("config.check.json");
        let bytes = serde_json::to_vec(config).map_err(|e| e.to_string())?;
        let config_hash = Sha256::digest(&bytes).into();
        if let Err(e) = std::fs::write(&staged, &bytes) {
            let _ = std::fs::remove_file(&staged);
            return Err(format!("write config: {e}"));
        }
        drop(bytes);
        let mut cmd = Command::new(&self.cfg.singbox);
        cmd.args(["check", "-c"]).arg(&staged).stdout(Stdio::null()).stderr(Stdio::piped());
        let (status, msg) = preflight::run(cmd, Duration::from_secs(4), cancelled).inspect_err(|_| {
            let _ = std::fs::remove_file(&staged);
        })?;
        if !status.success() {
            let _ = std::fs::remove_file(&staged);
            if ofvpn_core::user_error::is_hy2_pin_mismatch(&msg) {
                return Err("certificate public key sha256 mismatch".into());
            }
            let diagnostic = msg.trim_end().lines().next_back().unwrap_or("").trim();
            return Err(format!("sing-box check failed: {diagnostic}"));
        }
        if cancelled() {
            let _ = std::fs::remove_file(&staged);
            return Err("cancelled".into());
        }
        self.recheck_unlocked_paths(&want_paths).inspect_err(|_| {
            let _ = std::fs::remove_file(&staged);
        })?;
        // Arm before the core (re)starts: from here on, only sing-box itself, the tunnel,
        // loopback, DHCP/NDP (and LAN minus DNS ports if the config routes it direct) may pass.
        // Fail closed: no kill switch, no connection.
        // System proxy only (no TUN inbound): no kernel-level kill switch by design — apps that
        // ignore the proxy go direct even while the core runs, so blocking them only while it
        // restarts would protect nothing; proxy-aware apps fail closed on the dead loopback port.
        // An armed plan from a previous TUN config is removed only AFTER the new core runs.
        // Either way every listener port (mixed inbound) is guarded BEFORE the core listens:
        // the system proxy by the owner's SID, a process-bound cage by its AppContainer and the
        // cage probe by the client executable (review round 3, item 2). Fail closed.
        let tun = fwplan::has_tun(config);
        let owner = self.owner.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let client_exe = match self.client_exe(binding.client_exe.as_deref()) {
            Ok(exe) => exe,
            Err(e) => {
                let _ = std::fs::remove_file(&staged);
                return Err(e);
            }
        };
        let guard = {
            let ports = fwplan::proxy_ports(config);
            if ports.is_empty() {
                Vec::new()
            } else {
                match owner.as_deref() {
                    Some(sid) => {
                        let bound: BTreeSet<String> =
                            binding.bound_cages.iter().filter(|id| ofvpn_core::cage::valid_id(id)).cloned().collect();
                        fwplan::guards(config, sid, &bound, client_exe.as_deref())
                    }
                    None => {
                        let _ = std::fs::remove_file(&staged);
                        return Err("local proxy guard (firewall) could not be enabled: owner unknown".into());
                    }
                }
            }
        };
        let old_hash = self.inner.lock().unwrap_or_else(|p| p.into_inner()).accepted_hash;
        let saved = old_hash.and_then(|hash| {
            std::fs::read(self.config_path()).ok().filter(|bytes| <[u8; 32]>::from(Sha256::digest(bytes)) == hash)
        });
        let old_plan = self.fw.lock().unwrap_or_else(|p| p.into_inner()).armed().cloned();
        let mut target = if tun {
            fwplan::plan_for(config, &self.cfg.singbox)
        } else {
            old_plan.as_ref().map(|p| p.without_guard()).unwrap_or(fwplan::Plan { rules: Vec::new() })
        };
        target.rules.extend(guard.iter().cloned());
        // Guard both listeners until the old process has exited. In particular, changing the
        // mixed port must not let another local account use the old still-listening proxy, and
        // an old cage port must not become reachable by ordinary processes while the core swaps.
        let mut transition = target.clone();
        if let Some(old) = old_plan {
            transition
                .rules
                .extend(old.rules.into_iter().filter(|r| fwplan::guard_kind(r).is_some() && !guard.contains(r)));
        }
        let trim_guard = target != transition;
        let armed = if tun {
            self.arm(transition).map_err(|e| format!("kill switch (firewall) could not be enabled: {e}"))
        } else {
            self.fw
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .arm(transition)
                .map_err(|e| format!("local proxy guard (firewall) could not be enabled: {e}"))
        };
        if let Err(e) = armed {
            let _ = std::fs::remove_file(&staged);
            return Err(e);
        }
        // 复用时先将句柄从 g.pins 移交到局部变量，确保 stop_core() 期间 FILE_SHARE_READ 锁不断开
        let pins = match fresh_pins {
            Some(p) => p,
            None => {
                let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                match g.pins.take().filter(|p| p.rule_paths == want_paths) {
                    Some(p) => p,
                    None => {
                        drop(g);
                        match self.pin(config) {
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
        *previous = saved;
        self.stop_core(was_wanted);
        let mut res = self.launch(&staged, pins, controller, epoch);
        if res.is_ok() && cancelled() {
            self.stop_core(was_wanted);
            if !was_wanted {
                let _ = self.disarm();
            }
            return Err("cancelled".into());
        }
        if res.is_ok() && (!tun || trim_guard) {
            // The candidate now owns its controller. Remove obsolete proxy guards, and in
            // proxy-only mode release the previous TUN kill switch.
            let replaced = self.arm(if tun { target } else { fwplan::Plan { rules: guard } });
            if let Err(e) = replaced {
                self.stop_core(was_wanted);
                res = Err(format!("firewall: finalizing protection failed: {e}"));
            }
        }
        if let Err(e) = &res {
            if was_wanted {
                let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                g.status.wanted = true;
                g.status.last_error = Some(e.clone());
                if previous.is_none() {
                    return Err(format!("reload failed ({e}); previous configuration unavailable"));
                }
            } else {
                // Nothing is running and the user was not connected: don't leave the machine offline.
                if let Err(cleanup) = self.disarm() {
                    let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                    g.status.wanted = true;
                    let message = format!("startup failed ({e}); firewall cleanup failed ({cleanup})");
                    g.status.last_error = Some(message.clone());
                    return Err(message);
                }
            }
        } else {
            self.inner.lock().unwrap_or_else(|p| p.into_inner()).accepted_hash = Some(config_hash);
        }
        res.map(|_| self.status())
    }

    fn launch(&self, staged: &Path, pins: Pins, controller: SocketAddr, epoch: u64) -> Result<CoreStatus, String> {
        let path = self.config_path();
        if let Err(e) = std::fs::rename(staged, &path) {
            let _ = std::fs::remove_file(staged);
            return Err(format!("write config: {e}"));
        }
        let next_gen = {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.generation += 1;
            g.generation
        };
        let mut child = match self.spawn_ready(next_gen, controller, epoch) {
            Ok(c) => c,
            Err(e) => {
                // 启动失败时立即清除含明文节点凭据的 config.json，杜绝凭据在停机态残留磁盘。
                let _ = std::fs::remove_file(&path);
                return Err(e);
            }
        };
        {
            // Publish the child only once a monitor exists. It waits on this same lock.
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let me = self.clone();
            let worker = std::thread::Builder::new().spawn(move || me.monitor(next_gen, controller, epoch));
            require_worker(&mut child, worker).inspect_err(|_| {
                let _ = std::fs::remove_file(&path);
            })?;
            g.status = CoreStatus {
                running: true,
                pid: Some(child.id()),
                since: Some(now()),
                restarts: 0,
                last_error: None,
                core_version: Some(pins.version.clone()),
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
        }
        Ok(self.status())
    }

    fn spawn_ready(&self, gen: u64, controller: SocketAddr, epoch: u64) -> Result<Child, String> {
        let cancelled = || self.disconnect_epoch.load(Ordering::Acquire) != epoch;
        if cancelled() {
            return Err("cancelled".into());
        }
        let mut child = self.spawn(gen)?;
        match readiness::wait(&mut child, controller, cancelled) {
            Ok(()) => Ok(child),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(e)
            }
        }
    }

    fn marker_path(&self) -> PathBuf {
        self.cfg.work_dir.join(PROTECT_MARKER)
    }

    /// The client image allowed to use the cage probe port. A claim from the client is trusted
    /// only inside the install dir (hardened ACLs, administrators only); without a claim the
    /// installed `ofvpn.exe` is used, and without that the probe port keeps its owner guard.
    fn client_exe(&self, claimed: Option<&str>) -> Result<Option<PathBuf>, String> {
        let Some(claimed) = claimed else {
            return Ok(self.cfg.protected_dir.as_ref().map(|dir| dir.join("ofvpn.exe")).filter(|p| p.is_file()));
        };
        let path = Path::new(claimed);
        if !path.is_absolute() || path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            return Err("cage probe guard: the client executable path is not a plain absolute path".into());
        }
        let canonical = std::fs::canonicalize(path)
            .map_err(|e| format!("cage probe guard: client executable unreadable ({})", e.kind()))?;
        if let Some(dir) = &self.cfg.protected_dir {
            let dir = std::fs::canonicalize(dir)
                .map_err(|e| format!("cage probe guard: install dir unreadable ({})", e.kind()))?;
            if !canonical.starts_with(&dir) {
                return Err("cage probe guard: the client executable is outside the install dir".into());
            }
            let expected = dir.join("ofvpn.exe");
            let matches_client = if cfg!(windows) {
                canonical.to_string_lossy().eq_ignore_ascii_case(&expected.to_string_lossy())
            } else {
                canonical == expected
            };
            if !matches_client {
                return Err("cage probe guard: the client executable must be ofvpn.exe in the install dir".into());
            }
        }
        Ok(Some(canonical))
    }

    /// Arms the firewall and persists "should protect" (the plan) so a restarted service can
    /// recover after a crash. Persistent WFP filters remain active while the service restarts.
    fn arm(&self, plan: fwplan::Plan) -> Result<(), String> {
        let previous = match std::fs::read(self.marker_path()) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("read protection marker: {e}")),
        };
        // Only TUN plans have a recovery marker. Include a switch to proxy-only
        // in the same rollback path as a replacement TUN plan.
        if plan.is_kill_switch() {
            self.write_marker(fwplan::Marker::of(&plan).to_json().to_string().as_bytes())?;
        } else if previous.is_some() {
            self.remove_marker()?;
        }
        if let Err(e) = self.fw.lock().unwrap_or_else(|p| p.into_inner()).arm(plan) {
            let rollback = match previous {
                Some(old) => self.write_marker(&old),
                None => self.remove_marker(),
            };
            rollback.map_err(|why| format!("{e}; marker rollback failed: {why}"))?;
            return Err(e);
        }
        Ok(())
    }

    fn write_marker(&self, bytes: &[u8]) -> Result<(), String> {
        use std::io::Write;
        let staged = self.cfg.work_dir.join("protect.next.json");
        let write = || -> std::io::Result<()> {
            let mut file = std::fs::File::create(&staged)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&staged, self.marker_path())
        };
        write().map_err(|e| {
            let _ = std::fs::remove_file(&staged);
            format!("write protection marker: {e}")
        })
    }

    fn remove_marker(&self) -> Result<(), String> {
        match std::fs::remove_file(self.marker_path()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove protection marker: {e}")),
        }
    }

    fn disarm(&self) -> Result<(), String> {
        self.fw.lock().unwrap_or_else(|p| p.into_inner()).disarm()?;
        self.remove_marker()
    }

    /// Service start: if the previous service process died while protecting (marker present,
    /// no orderly Stop), re-arm the same filters at once, then try to bring the tunnel back from
    /// the last config (re-validated as usual). If that fails, stay armed + wanted: the user sees
    /// "down", traffic stays blocked until they reconnect or disconnect.
    pub fn restore_protection(&self) -> bool {
        let raw = match std::fs::read(self.marker_path()) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                // Apply the same conservative plan as for an unreadable JSON record.
                log::error!("cannot read protection marker: {e}");
                Some(Vec::new())
            }
        };
        #[cfg(windows)]
        let persisted = match crate::wfp::Wfp::has_persisted_filters() {
            Ok(v) => v,
            Err(e) => {
                log::error!("cannot inspect persistent firewall protection: {e}");
                let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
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
        if let Some(sid) = self.owner.lock().unwrap_or_else(|p| p.into_inner()).as_deref() {
            plan = plan.with_guard_owner(sid);
        }
        if !matches!(value["v"].as_u64(), Some(1) | Some(2) | Some(fwplan::MARKER_VERSION)) {
            // A corrupt/missing recovery record must not expose an unknown old local proxy
            // port through the generic loopback exception. A valid Start replaces this plan.
            plan.rules.retain(|r| r.conds != vec![fwplan::Cond::Loopback]);
        }
        let restored = self.fw.lock().unwrap_or_else(|p| p.into_inner()).arm(plan);
        {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.status.wanted = true;
            g.status.last_error = Some(match restored {
                Ok(()) => "service restarted; kill switch restored".into(),
                Err(e) => {
                    log::error!("kill switch: re-arm after restart failed: {e}");
                    format!("kill switch recovery failed: {e}")
                }
            });
        }
        let last = std::fs::read(self.config_path()).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        if let Some(cfg) = last {
            // The accepted config carries the user's choice: a wildcard mixed listener only ever
            // gets there when 允许局域网连接 was on, so no extra state has to be persisted.
            // The process binding is not in the config (sing-box would reject an unknown key),
            // so it comes back from the same recovery record that re-armed the filters.
            let lan = fwplan::lan_proxy_port(&cfg).is_some();
            let binding = Binding {
                bound_cages: marker
                    .cages
                    .iter()
                    .filter_map(|(_, name)| {
                        name.strip_prefix(ofvpn_core::cage::APP_CONTAINER_PREFIX).map(str::to_string)
                    })
                    .collect(),
                client_exe: marker.probe.as_ref().map(|(_, exe)| exe.clone()),
            };
            if let Err(e) = self.start(cfg, lan, binding) {
                log::warn!("restore: core not restarted ({e}); staying blocked");
            }
        }
        true
    }

    fn monitor(&self, mut gen: u64, controller: SocketAddr, epoch: u64) {
        let current = |g: &Inner, gen: u64| {
            g.generation == gen && g.status.wanted && self.disconnect_epoch.load(Ordering::Acquire) == epoch
        };
        let mut delay = CORE_STATUS_POLL;
        let mut backoff = FIRST_RESTART_DELAY;
        loop {
            let (mut g, _) = self
                .monitor_changed
                .wait_timeout_while(self.inner.lock().unwrap_or_else(|p| p.into_inner()), delay, |g| current(g, gen))
                .unwrap_or_else(|p| p.into_inner());
            if !current(&g, gen) {
                return;
            }
            if let Some(child) = g.child.as_mut() {
                let why = match child.try_wait() {
                    Ok(None) => {
                        // A sustained healthy run restores the budget for future crashes.
                        if g.status.restarts > 0
                            && g.status.since.is_some_and(|since| now().saturating_sub(since) >= HEALTHY_AFTER_SECS)
                        {
                            g.status.restarts = 0;
                            backoff = FIRST_RESTART_DELAY;
                        }
                        continue;
                    }
                    Ok(Some(st)) => format!("core exited ({st})"),
                    Err(e) => {
                        // A failed wait does not establish that the process has exited.
                        let _ = child.kill();
                        let _ = child.wait();
                        format!("core wait error: {e}")
                    }
                };
                g.child = None;
                g.status.running = false;
                g.status.pid = None;
                g.status.since = None;
                g.status.last_error = Some(why);
                if g.status.restarts >= self.cfg.max_restarts {
                    return;
                }
                delay = backoff;
                continue;
            }
            // No child means either a crash or a failed restart. Keep retrying with backoff.
            drop(g);
            let _ops = self.ops.lock().unwrap_or_else(|p| p.into_inner());
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if !current(&g, gen) || g.status.restarts >= self.cfg.max_restarts {
                return;
            }
            let pins = match g.pins.as_ref() {
                Some(p) if cfg!(windows) => p
                    .core
                    .try_clone()
                    .map(|core| (Some(core), BTreeSet::new()))
                    .map_err(|e| format!("cannot duplicate core pin ({})", e.kind())),
                Some(p) => Ok((None, p.rule_paths.clone())),
                None => Err("core pins missing".into()),
            };
            // A late stderr reader belongs to the process that exited, not its successor.
            g.generation += 1;
            gen = g.generation;
            g.status.restarts += 1;
            drop(g);
            // Hold the operation lock and the original pin throughout. Status remains readable
            // while hashing and waiting for the new process to own its controller.
            backoff = (backoff * 2).min(Duration::from_secs(30));
            let restarted = self
                .check_install_dir()
                .and(pins)
                .and_then(|(core, paths)| match core {
                    Some(mut core) => Self::check_core(&mut core, &self.cfg.expected_sha256),
                    None => self.recheck_unlocked_paths(&paths).map_err(|e| format!("spawn core: {e}")),
                })
                .and_then(|_| self.spawn_ready(gen, controller, epoch));
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            match restarted {
                Ok(mut child) => {
                    if !current(&g, gen) {
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                    g.status.running = true;
                    g.status.pid = Some(child.id());
                    g.status.since = Some(now());
                    g.status.last_error = None;
                    g.child = Some(child);
                    delay = CORE_STATUS_POLL;
                }
                Err(e) => {
                    if !current(&g, gen) {
                        return;
                    }
                    g.status.last_error = Some(e);
                    if g.status.restarts >= self.cfg.max_restarts {
                        return;
                    }
                    delay = backoff;
                }
            }
        }
    }

    /// Prevent a queued request from starting a new core while the pipe workers drain.
    #[cfg(any(windows, test))]
    pub(crate) fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.disconnect_epoch.fetch_add(1, Ordering::AcqRel);
        let _g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.monitor_changed.notify_all();
    }

    #[cfg(any(windows, test))]
    pub(crate) fn finish_service(&self, pipe_result: std::io::Result<()>) -> std::io::Result<()> {
        // On an unexpected exit Windows closes the job. Keep the persistent filters,
        // marker and config intact for the service recovery action.
        pipe_result?;
        let status = self.stop();
        if status.wanted || status.protected {
            return Err(std::io::Error::other(status.last_error.unwrap_or_else(|| "firewall cleanup failed".into())));
        }
        Ok(())
    }

    /// User disconnect / orderly service stop: stops the core AND removes the kill-switch
    /// filters (and the persisted "should protect" marker). Never call this to switch configs —
    /// that is [`Self::start`], which only uses [`Self::stop_core`].
    pub fn stop(&self) -> CoreStatus {
        self.disconnect_epoch.fetch_add(1, Ordering::AcqRel);
        // One Start/Stop at a time (see `Supervisor::ops`).
        let _ops = self.ops.lock().unwrap_or_else(|p| p.into_inner());
        let st = self.stop_core(false);
        if let Err(e) = self.disarm() {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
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
        self.fw.lock().unwrap_or_else(|p| p.into_inner()).armed().is_some_and(fwplan::Plan::is_kill_switch)
    }

    /// The owner changed (repair by another Windows user, service notified): later Starts guard
    /// the proxy port for the new owner, and an armed guard is moved over at once — one atomic
    /// filter replacement (kill switch and the running core untouched), so there is no moment
    /// without filters and the old owner loses access to the port immediately.
    pub fn set_owner(&self, sid: &str) -> Result<(), String> {
        let _ops = self.ops.lock().unwrap_or_else(|p| p.into_inner());
        let mut fw = self.fw.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(plan) = fw.armed() {
            let moved = plan.with_guard_owner(sid);
            fw.arm(moved)?;
        }
        drop(fw);
        *self.owner.lock().unwrap_or_else(|p| p.into_inner()) = Some(sid.to_string());
        Ok(())
    }

    /// Whether the local proxy guard is armed.
    pub fn proxy_guard_armed(&self) -> bool {
        self.fw
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .armed()
            .is_some_and(|p| p.rules.iter().any(|r| r.name.contains("local proxy")))
    }

    /// Stops only the core process; the firewall stays exactly as it is. Used when switching
    /// configs (the kill switch must keep blocking while the core is replaced).
    /// Pass `keep_wanted = true` during a hot reload so concurrent status probes never observe
    /// a transient `wanted == false` window and fire a false "protection lost" alert.
    fn stop_core(&self, keep_wanted: bool) -> CoreStatus {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.generation += 1;
        self.monitor_changed.notify_all();
        if let Some(mut c) = g.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        g.pins = None;
        g.accepted_hash = None;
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
        let st = self.inner.lock().unwrap_or_else(|p| p.into_inner()).status.clone();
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
                      "rule_set": [{"type": "local", "tag": "geoip-cn", "format": "binary", "path": "/opt/ofvpn/rules/geoip-cn.srs"}]},
            "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090", "secret": "a".repeat(64)},
                             "cache_file": {"enabled": true, "path": "cache.db"}}
        })
    }

    fn check(c: &Value) -> Result<(), String> {
        validate_config(c, Path::new("/opt/ofvpn/rules"), false)
    }

    fn generated_categories(rules_dir: &Path, dns_exceptions: bool) -> Value {
        use ofvpn_core::{
            node::{Node, NodeKind, Tls, Transport},
            rules,
            secrets::Secret,
            singbox,
            version::CoreVersion,
        };
        let mut opts = singbox::GenOptions::new(
            CoreVersion::parse(ofvpn_core::PINNED_SING_BOX_VERSION).unwrap(),
            Secret::new("test ".repeat(8)),
            rules_dir.to_str().unwrap(),
        );
        if dns_exceptions {
            opts.real_ip_domains = vec!["app.example".into(), "*.example.org".into()];
            opts.split_tunnel = Some(ofvpn_core::split_tunnel::SplitTunnelSettings {
                interface: "Corp VPN".into(),
                cidrs: vec!["10.72.1.0/24".into()],
                dns_server: Some("10.72.1.53".into()),
                dns_suffixes: vec!["corp.example".into()],
            });
        }
        opts.routing.rule_sets = rules::CURATED
            .iter()
            .rev()
            .map(|def| rules::CuratedRuleSet {
                id: def.id.into(),
                enabled: true,
                action: match def.id {
                    "ads" => rules::RuleAction::Reject,
                    "apple" => rules::RuleAction::Direct,
                    _ => rules::RuleAction::Proxy,
                },
                group: None,
            })
            .collect();
        let node = Node {
            name: "test".into(),
            server: "192.0.2.1".into(),
            port: 443,
            kind: NodeKind::Trojan { password: "x".repeat(8), tls: Tls::default(), transport: Transport::Tcp },
            source: String::new(),
        };
        singbox::generate(&[node], &opts).unwrap().config
    }

    #[test]
    fn curated_files_match_service_pins_and_installer() {
        let dir = Path::new("/opt/ofvpn/rules");
        let config = generated_categories(dir, false);
        validate_config(&config, dir, false).unwrap();
        let pins = crate::pinned_rule_sha256();
        let resources: Value = serde_json::from_str(include_str!("../../../src-tauri/tauri.conf.json")).unwrap();
        let hooks = include_str!("../../../src-tauri/windows/hooks.nsh");
        let paths = Supervisor::rule_paths(&config);
        assert_eq!(paths.len(), 13);
        for path in &paths {
            let name = path.file_name().unwrap().to_str().unwrap();
            assert!(pins.iter().any(|(file, _)| file == name), "missing service pin for {name}");
            assert_eq!(
                resources["bundle"]["resources"][format!("bundle-resources/rules/{name}")],
                format!("rules/{name}")
            );
            assert!(hooks.contains(&format!(r#"Push "$INSTDIR\rules\{name}""#)));
        }
    }

    #[test]
    fn curated_real_ip_and_split_intersections_pass_service_validation() {
        let config = generated_categories(Path::new("/opt/ofvpn/rules"), true);
        check(&config).unwrap();
        let dns = config["dns"]["rules"].as_array().unwrap();
        let index =
            dns.iter().position(|r| r["type"] == "logical" && r["server"] == ofvpn_core::singbox::DNS_REMOTE).unwrap();
        let split = dns
            .iter()
            .position(|r| r["type"] == "logical" && r["server"] == ofvpn_core::split_tunnel::DNS_TAG)
            .unwrap();
        assert!(split < index);
        let mut wrong_scope = config.clone();
        wrong_scope["dns"]["rules"][split]["rules"][0]["domain_suffix"] = json!(["other.example"]);
        assert!(check(&wrong_scope).is_err());
        for matcher in [
            json!({"rule_set": []}),
            json!({"rule_set": ["geosite-cn"]}),
            json!({"rule_set": ["geosite-openai"]}),
            json!({"rule_set": ["geosite-netflix", "geosite-apple"]}),
            json!({"rule_set": ["geosite-netflix"], "server": "dns-cn"}),
        ] {
            for (position, child) in [(index, 0), (split, 1)] {
                let mut bad = config.clone();
                bad["dns"]["rules"][position]["rules"][child] = matcher.clone();
                assert!(crate::policy::validate(&bad).is_err());
            }
        }
    }

    #[test]
    fn curated_only_accepts_declared_local_binary_files_with_matching_tags() {
        let dir = Path::new("/opt/ofvpn/rules");
        let config = generated_categories(dir, false);
        check(&config).unwrap();
        let mut outside = config.clone();
        let direct = outside["dns"]["rules"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["rule_set"] == json!(["geosite-apple"]) && r["server"] == ofvpn_core::singbox::DNS_REMOTE)
            .unwrap();
        direct["server"] = json!(ofvpn_core::singbox::DNS_CN);
        assert!(!killswitch::audit_dns(&outside).is_empty());
        assert!(check(&outside).is_err());
        let mut bad = config.clone();
        bad["route"]["rule_set"][0]["path"] = json!(dir.join("geosite-netflix.srs"));
        assert!(!killswitch::audit(&bad).is_empty());
        assert!(check(&bad).is_err());
        for field in ["type", "format", "tag"] {
            let mut bad = config.clone();
            bad["route"]["rule_set"][2][field] = json!("other");
            assert!(check(&bad).is_err());
        }
        for relative in ["extra/geosite-cn.srs", "../geosite-cn.srs"] {
            let mut bad = config.clone();
            bad["route"]["rule_set"][0]["path"] = json!(dir.join(relative));
            assert!(check(&bad).is_err());
        }
        let mut duplicate = config.clone();
        duplicate["route"]["rule_set"].as_array_mut().unwrap().push(config["route"]["rule_set"][2].clone());
        assert!(check(&duplicate).is_err());
        for section in ["route", "dns"] {
            for tags in [json!([]), json!("geosite-cn"), json!(["geosite-cn", null]), json!(["missing"])] {
                let mut bad = config.clone();
                let rule = bad[section]["rules"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|r| r.get("rule_set").is_some())
                    .unwrap();
                rule["rule_set"] = tags;
                assert!(!killswitch::audit(&bad).is_empty());
            }
        }
    }

    fn generated_wireguard(exit: bool) -> Value {
        use ofvpn_core::{secrets::Secret, singbox, test_fixtures::fx, version::CoreVersion};
        let mut opts = singbox::GenOptions::new(
            CoreVersion::parse(ofvpn_core::PINNED_SING_BOX_VERSION).unwrap(),
            Secret::new("test ".repeat(8)),
            "/opt/ofvpn/rules",
        );
        opts.routing.cn_direct = false;
        if exit {
            opts.isp_exit = Some(singbox::IspExit {
                enabled: true,
                exit_kind: "node".into(),
                exit_node: Some("exit".into()),
                ..Default::default()
            });
        }
        let private = fx("[[fake:key-7]]");
        let public = fx("[[fake:key-1]]");
        let psk = fx("[[fake:key-2]]");
        let link = format!("wg://{private}@[2001:db8::1]:51820?ip=10.0.0.2&ipv6=fd00::2&publickey={public}");
        let report = ofvpn_core::subscription::parse_subscription(&format!(
            "{link}&psk={psk}&mtu=1408&reserved=1,2,3&keepalive=25#entry\n{link}#exit"
        ))
        .unwrap();
        let mut nodes = report.nodes;
        let ofvpn_core::node::NodeKind::Wireguard { peers, .. } = &mut nodes[0].kind else { unreachable!() };
        let mut other = peers[0].clone();
        other.server = "192.0.2.10".into();
        other.public_key = psk.into();
        other.pre_shared_key = None;
        other.allowed_ips = vec!["10.10.0.0/16".into()];
        peers.push(other);
        singbox::generate(&nodes, &opts).unwrap().config
    }

    #[test]
    fn wireguard_generated_configs_pass_both_service_gates() {
        assert!(check(&good()).is_ok());
        for exit in [false, true] {
            let config = generated_wireguard(exit);
            assert_eq!(config["endpoints"].as_array().unwrap().len(), 2);
            assert_eq!(config["endpoints"][0]["peers"].as_array().unwrap().len(), 2);
            assert!(crate::policy::validate(&config).is_ok());
            assert!(check(&config).is_ok());
            // Only the real TUN contributes local-address permits, even when
            // the userspace endpoint has full-tunnel routes.
            let mut without_endpoints = config.clone();
            without_endpoints.as_object_mut().unwrap().remove("endpoints");
            let core = Path::new("sing-box.exe");
            assert!(fwplan::plan_for(&config, core) == fwplan::plan_for(&without_endpoints, core));
        }
        let mut grouped = generated_wireguard(true);
        grouped["outbounds"].as_array_mut().unwrap().push(json!({
            "type":"selector", "tag":"group-entry", "outbounds":["entry"], "default":"entry"
        }));
        grouped["endpoints"][1]["detour"] = json!("group-entry");
        assert!(check(&grouped).is_ok());
        let group = grouped["outbounds"].as_array_mut().unwrap().last_mut().unwrap();
        group["outbounds"] = json!(["isp-exit"]);
        group["default"] = json!("isp-exit");
        assert!(check(&grouped).is_err());
    }

    #[test]
    fn wireguard_only_allows_generated_userspace_fields() {
        let config = generated_wireguard(false);
        for (pointer, fields) in [
            (
                "/endpoints/0",
                &[
                    "system",
                    "name",
                    "interface_name",
                    "listen_port",
                    "worker_count",
                    "private_key_path",
                    "bind_interface",
                    "routing_mark",
                    "netns",
                    "domain_resolver",
                    "endpoints",
                    "output",
                    "future_option",
                ][..],
            ),
            (
                "/endpoints/0/peers/1",
                &[
                    "system",
                    "bind_interface",
                    "detour",
                    "key_path",
                    "pre_shared_key_path",
                    "endpoints",
                    "output",
                    "future_option",
                ][..],
            ),
        ] {
            for field in fields {
                let mut bad = config.clone();
                bad.pointer_mut(pointer).unwrap()[*field] = json!(true);
                assert!(crate::policy::validate(&bad).is_err(), "{pointer}/{field}");
                assert!(check(&bad).is_err(), "{pointer}/{field}");
            }
        }
        let mut bad = config.clone();
        bad["endpoints"][0]["system"] = json!(false);
        assert!(check(&bad).is_err());
        for key in ["endpoints", "key_path", "output", "services"] {
            let mut bad = config.clone();
            bad["endpoints"][0]["peers"][0]["reserved"] = json!([{(key): true}, 1, 2]);
            let mut forbidden = Vec::new();
            walk_forbidden(&bad, &mut Vec::new(), &mut forbidden);
            assert_eq!(forbidden, [format!("$.endpoints[0].peers[0].reserved[0].{key}")]);
            assert!(check(&bad).is_err());
        }
        // A nested key is still forbidden even outside the endpoint validator.
        let mut bad = config;
        bad["log"]["level"] = json!({"endpoints":[]});
        assert!(check(&bad).unwrap_err().contains("forbidden"));
    }

    #[test]
    fn wireguard_rejects_bad_shapes_and_detours() {
        let config = generated_wireguard(false);
        for (pointer, value) in [
            ("/endpoints", json!({})),
            ("/endpoints", json!([])),
            ("/endpoints", Value::Null),
            ("/endpoints/0", json!("invalid")),
            ("/endpoints/0/type", json!("tailscale")),
            ("/endpoints/0/tag", json!("")),
            ("/endpoints/0/tag", json!("cage-block")),
            ("/endpoints/0/tag", json!("direct")),
            ("/endpoints/0/tag", json!("proxy")),
            ("/endpoints/0/mtu", json!(0)),
            ("/endpoints/0/mtu", json!(65536)),
            ("/endpoints/0/private_key", json!("invalid")),
            ("/endpoints/0/address", json!([])),
            ("/endpoints/0/address", json!(["10.0.0.2"])),
            ("/endpoints/0/address", json!(["10.0.0.2/32", "10.0.0.2/24"])),
            ("/endpoints/0/peers", json!([])),
            ("/endpoints/0/peers", json!({})),
            ("/endpoints/0/peers/0", Value::Null),
            ("/endpoints/0/peers/1/address", json!("unresolved.test")),
            ("/endpoints/0/peers/0/port", json!(0)),
            ("/endpoints/0/peers/0/port", json!(65536)),
            ("/endpoints/0/peers/0/port", json!("51820")),
            ("/endpoints/0/peers/0/public_key", json!("invalid")),
            ("/endpoints/0/peers/0/pre_shared_key", Value::Null),
            ("/endpoints/0/peers/0/allowed_ips", json!([])),
            ("/endpoints/0/peers/0/allowed_ips", json!(["::/129"])),
            ("/endpoints/0/peers/0/reserved", json!([1, 2])),
            ("/endpoints/0/peers/0/reserved", json!([0, 1, 256])),
            ("/endpoints/0/peers/0/reserved", json!([1, 2, "3"])),
            ("/endpoints/0/peers/0/persistent_keepalive_interval", json!(0)),
            ("/endpoints/0/peers/0/persistent_keepalive_interval", json!(65536)),
        ] {
            let mut bad = config.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(crate::policy::validate(&bad).is_err(), "{pointer}");
            assert!(check(&bad).is_err(), "{pointer}");
        }
        for (pointer, fields) in [
            ("/endpoints/0", &["type", "tag", "address", "private_key", "peers"][..]),
            ("/endpoints/0/peers/1", &["address", "port", "public_key", "allowed_ips"][..]),
        ] {
            for field in fields {
                let mut bad = config.clone();
                bad.pointer_mut(pointer).unwrap().as_object_mut().unwrap().remove(*field);
                assert!(check(&bad).is_err(), "{pointer}/{field}");
            }
        }
        let mut bad = config;
        let peer = bad["endpoints"][0]["peers"][0].clone();
        bad["endpoints"][0]["peers"] = Value::Array(vec![peer; ofvpn_core::wireguard::MAX_PEERS + 1]);
        assert!(check(&bad).is_err());
        let mut bad = generated_wireguard(false);
        bad["endpoints"][0]["detour"] = json!("proxy");
        assert!(check(&bad).is_err());
        let mut exit = generated_wireguard(true);
        for detour in [json!("direct"), json!("entry"), json!("group-missing"), json!("isp-exit"), Value::Null] {
            exit["endpoints"][1]["detour"] = detour;
            assert!(check(&exit).is_err());
        }
        exit["endpoints"][1].as_object_mut().unwrap().remove("detour");
        assert!(check(&exit).is_err());
    }

    #[test]
    fn wireguard_recovery_must_not_restore_changed_or_removed_peers() {
        let old = generated_wireguard(true);
        assert!(Supervisor::same_recovery_policy(&old, &old));
        for pointer in [
            "/endpoints/0/private_key",
            "/endpoints/0/peers/0/pre_shared_key",
            "/endpoints/0/peers/1/address",
            "/endpoints/1/detour",
        ] {
            let mut new = old.clone();
            *new.pointer_mut(pointer).unwrap() = json!("changed");
            assert!(!Supervisor::same_recovery_policy(&old, &new), "{pointer}");
        }
        let mut removed = old.clone();
        removed["endpoints"].as_array_mut().unwrap().pop();
        assert!(!Supervisor::same_recovery_policy(&old, &removed));
    }

    /// 笼只放宽它自己的那两处（loopback mixed 监听 + `cage-block` 出站）；别的形状一律照旧拒绝。
    #[test]
    fn cage_exceptions_do_not_widen_the_rest() {
        let mut two_mixed = good();
        two_mixed["inbounds"] = json!([
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 17890},
            {"type": "mixed", "tag": "mixed-in-2", "listen": "127.0.0.1", "listen_port": 17891}
        ]);
        assert!(check(&two_mixed).is_err(), "two plain mixed listeners stay refused");

        let mut foreign_block = good();
        foreign_block["outbounds"].as_array_mut().unwrap().push(json!({"type": "block", "tag": "not-a-cage"}));
        assert!(check(&foreign_block).is_err(), "block is reserved for cage-block");

        let mut cage_socks = good();
        cage_socks["inbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "socks", "tag": "cage-in-claude", "listen": "127.0.0.1", "listen_port": 24001}));
        assert!(check(&cage_socks).is_err(), "a cage listener must be mixed");
    }

    #[test]
    fn recovery_keeps_only_still_authorized_nodes_and_policy() {
        let old = good();
        let mut expanded = old.clone();
        let mut added = old["outbounds"][0].clone();
        added["tag"] = json!("new");
        expanded["outbounds"].as_array_mut().unwrap().push(added);
        expanded["outbounds"][1]["outbounds"].as_array_mut().unwrap().push(json!("new"));
        expanded["experimental"]["clash_api"]["external_controller"] = json!("127.0.0.1:22222");
        assert!(Supervisor::same_recovery_policy(&old, &expanded));
        assert!(!Supervisor::same_recovery_policy(&expanded, &old));
        for (pointer, replacement) in [
            ("/outbounds/0/password", json!("rotated")),
            ("/outbounds/0/detour", json!("new-hop")),
            ("/outbounds/0/tls", json!({"enabled": true, "certificate_public_key_sha256": ["new-pin"]})),
            ("/experimental/clash_api/secret", json!("rotated")),
            ("/inbounds", json!([])),
            ("/route/rules", json!([])),
            ("/dns/final", json!("another-resolver")),
        ] {
            let mut next = old.clone();
            // detour is optional in the original fixture.
            if pointer.ends_with("/detour") {
                next["outbounds"][0]["detour"] = replacement;
            } else {
                *next.pointer_mut(pointer).unwrap() = replacement;
            }
            assert!(!Supervisor::same_recovery_policy(&old, &next), "{pointer}");
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires the pinned Windows sing-box binary in bin/; uses loopback only and a simulated firewall"]
    fn pinned_core_recovers_after_controller_bind_failure() {
        use std::net::TcpListener;
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = std::env::temp_dir().join(format!("ofvpn-core-recovery-{}-{}", std::process::id(), now()));
        let sup = Supervisor::new(SupervisorConfig {
            singbox: root.join("bin/sing-box.exe"),
            expected_sha256: crate::PINNED_EXE_SHA256.into(),
            work_dir: dir.clone(),
            max_restarts: 2,
            rules_dir: dir.clone(),
            rule_sha256: vec![],
            protected_dir: None,
            owner_sid: Some("S-1-5-21-1-2-3-1001".into()),
        });
        *sup.fw.lock().unwrap_or_else(|p| p.into_inner()) = Firewall::simulated();
        struct Cleanup<'a>(&'a Supervisor);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                self.0.stop();
                let _ = std::fs::remove_dir_all(&self.0.cfg.work_dir);
            }
        }
        let _cleanup = Cleanup(&sup);
        let port = || TcpListener::bind("127.0.0.1:0").unwrap();
        let (controller, mixed, node, occupied) = (port(), port(), port(), port());
        let mut cfg = good();
        cfg["inbounds"] =
            json!([{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":mixed.local_addr().unwrap().port()}]);
        cfg["outbounds"][0]["server"] = json!("127.0.0.1");
        cfg["outbounds"][0]["server_port"] = json!(node.local_addr().unwrap().port());
        cfg["outbounds"][1]["url"] = json!("http://127.0.0.1/");
        cfg["route"]["rule_set"] = json!([]);
        cfg["experimental"]["clash_api"]["external_controller"] = json!(controller.local_addr().unwrap().to_string());
        drop((controller, mixed));
        let before = sup.start(cfg.clone(), false, Binding::default()).unwrap();
        let mut candidate = cfg.clone();
        candidate["experimental"]["clash_api"]["external_controller"] =
            json!(occupied.local_addr().unwrap().to_string());
        let err = sup.start(candidate.clone(), false, Binding::default()).unwrap_err();
        assert!(err.contains("previous configuration restored"), "{err}");
        let st = sup.status();
        assert!(st.running && st.wanted && sup.proxy_guard_armed());
        assert_ne!(st.pid, before.pid);
        assert_eq!(serde_json::from_slice::<Value>(&std::fs::read(sup.config_path()).unwrap()).unwrap(), cfg);
        assert!(!sup.fw.lock().unwrap_or_else(|p| p.into_inner()).log.contains(&"disarm"));

        // Crash the accepted process and make the first restart fail to bind. The next try
        // must still run and only report running after the controller is reachable.
        let address = cfg["experimental"]["clash_api"]["external_controller"].as_str().unwrap();
        let blocked = {
            let mut state = sup.inner.lock().unwrap_or_else(|p| p.into_inner());
            let child = state.child.as_mut().unwrap();
            child.kill().unwrap();
            child.wait().unwrap();
            TcpListener::bind(address).unwrap()
        };
        let until = |predicate: &dyn Fn(CoreStatus) -> bool| {
            let deadline = std::time::Instant::now() + Duration::from_secs(12);
            loop {
                let status = sup.status();
                if predicate(status.clone()) {
                    return status;
                }
                assert!(std::time::Instant::now() < deadline, "last status: {status:?}");
                std::thread::sleep(Duration::from_millis(25));
            }
        };
        until(&|s| {
            s.restarts == 1
                && !s.running
                && s.last_error.is_some_and(|e| e.starts_with(ofvpn_core::ipc::STARTUP_NOT_READY))
        });
        drop(blocked);
        let recovered = until(&|s| s.restarts == 2 && s.running);
        assert_ne!(recovered.pid, st.pid);
        assert!(sup.proxy_guard_armed());

        candidate["experimental"]["clash_api"]["secret"] = json!("b".repeat(64));
        let err = sup.start(candidate, false, Binding::default()).unwrap_err();
        assert!(err.contains("recovery skipped"), "{err}");
        assert!(!sup.status().running && sup.status().wanted && sup.proxy_guard_armed());
        assert!(!sup.config_path().exists() && !dir.join("config.check.json").exists());
        let st = sup.stop();
        assert!(!st.wanted && !sup.proxy_guard_armed());

        // A listener configured with port 0 binds an ephemeral port. The service cannot
        // reach the requested address and must let an explicit Stop cancel the pending trial.
        sup.start(cfg.clone(), false, Binding::default()).unwrap();
        // A TUN-to-proxy transition must keep an existing kill switch throughout startup.
        // Seed its state on the simulated firewall, without ever creating a TUN on the host.
        let mut plan = fwplan::plan_for(&good(), &sup.cfg.singbox);
        plan.rules.extend(fwplan::proxy_guard(fwplan::proxy_ports(&cfg)[0], "S-1-5-21-1-2-3-1001"));
        sup.arm(plan).unwrap();
        let mut pending = cfg;
        pending["experimental"]["clash_api"]["external_controller"] = json!("127.0.0.1:0");
        let worker = {
            let s = sup.clone();
            std::thread::spawn(move || s.start(pending, false, Binding::default()))
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let current = std::fs::read(sup.config_path()).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
            if current.is_some_and(|c| c["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:0") {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "candidate never reached startup");
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(sup.kill_switch_armed() && sup.marker_path().exists());
        let st = sup.stop();
        assert_eq!(worker.join().unwrap().unwrap_err(), "cancelled");
        assert!(!st.running && !st.wanted && !st.protected && !sup.proxy_guard_armed() && !sup.marker_path().exists());
        assert!(!sup.config_path().exists());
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
        assert!(s.start(good(), false, Binding::default()).is_err());
        assert!(!s.status().running);
    }

    #[cfg(unix)]
    fn write_test_executable(path: &Path, contents: &str) {
        use std::os::unix::fs::PermissionsExt;
        // A concurrent fork can inherit a writable descriptor until exec, making our
        // own exec fail with ETXTBSY. Only open the script for writing in a child.
        let status = Command::new("/bin/sh")
            .args(["-c", r#"umask 077; printf '%s' "$1" > "$2""#, "sh", contents])
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    fn preflight_core(name: &str, script: &str) -> Supervisor {
        let dir = std::env::temp_dir().join(format!("ofvpn-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("core");
        write_test_executable(&bin, &format!("#!/bin/sh\n{script}\n"));
        Supervisor::new(SupervisorConfig {
            expected_sha256: sha256_file(&bin).unwrap(),
            singbox: bin,
            work_dir: dir.clone(),
            rules_dir: dir,
            max_restarts: 0,
            rule_sha256: vec![],
            protected_dir: None,
            owner_sid: None,
        })
    }

    #[test]
    fn missing_worker_reaps_the_child() {
        if std::env::var_os("OFVPN_TEST_WAIT_FOR_WORKER").is_some() {
            let _ = std::io::stdin().read(&mut [0]);
            return;
        }
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "supervisor::tests::missing_worker_reaps_the_child"])
            .env("OFVPN_TEST_WAIT_FOR_WORKER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null());
        let mut child = spawn_managed(&mut cmd).unwrap();
        let worker = Err(std::io::Error::other("thread unavailable"));
        assert!(require_worker(&mut child, worker).is_err());
        assert!(!child.try_wait().unwrap().unwrap().success());
    }

    #[cfg(windows)]
    #[test]
    fn preflight_child_is_in_a_job() {
        use windows_sys::Win32::System::JobObjects::IsProcessInJob;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        if std::env::var_os("OFVPN_TEST_PREFLIGHT_JOB").is_some() {
            let mut assigned = 0;
            // SAFETY: query the current process for membership in any job.
            assert_ne!(unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut assigned) }, 0);
            assert_ne!(assigned, 0);
            return;
        }
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "supervisor::tests::preflight_child_is_in_a_job"])
            .env("OFVPN_TEST_PREFLIGHT_JOB", "1")
            .stdout(Stdio::piped());
        let (status, output) = preflight::run(cmd, Duration::from_secs(5), || false).unwrap();
        assert!(status.success(), "{output}");
    }

    #[cfg(unix)]
    #[test]
    fn preflight_missing_output_returns_an_error() {
        let err = preflight::run(Command::new("true"), Duration::from_secs(2), || false).unwrap_err();
        assert!(err.contains("missing preflight output pipe"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn reapply_rechecks_changed_rule_files_even_when_paths_match() {
        let mut sup = preflight_core("recheck-rule", "echo version");
        let rule = sup.cfg.rules_dir.join("geoip-cn.srs");
        std::fs::write(&rule, "sample-a").unwrap();
        sup.cfg.rule_sha256.push(("geoip-cn.srs".into(), sha256_file(&rule).unwrap()));
        let mut config = good();
        config["route"]["rule_set"][0]["path"] = json!(rule);
        sup.inner.lock().unwrap().pins = Some(sup.pin(&config).unwrap());
        std::fs::write(&rule, "sample-b").unwrap();
        let err = sup.start(config, false, Binding::default()).unwrap_err();
        assert!(err.contains("rule set geoip-cn.srs sha256 mismatch"), "{err}");
        assert!(!sup.cfg.work_dir.join("config.check.json").exists());
        std::fs::remove_dir_all(&sup.cfg.work_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn automatic_restart_checks_the_current_executable_path() {
        let mut sup = preflight_core("restart-path", "echo version");
        sup.cfg.max_restarts = 1;
        {
            let mut g = sup.inner.lock().unwrap();
            g.pins = Some(sup.pin(&Value::Null).unwrap());
            g.status.wanted = true;
        }
        let replacement = sup.cfg.work_dir.join("replacement");
        std::fs::write(&replacement, "sample-b").unwrap();
        std::fs::rename(replacement, &sup.cfg.singbox).unwrap();
        sup.monitor(0, "127.0.0.1:0".parse().unwrap(), 0);
        let status = sup.status();
        assert!(status.wanted && !status.running);
        assert!(status.last_error.unwrap().contains("sha256 mismatch"));
        std::fs::remove_dir_all(&sup.cfg.work_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn automatic_restart_replaces_the_process_status_and_stderr_generation() {
        let mut sup = preflight_core(
            "restart-ready",
            r#"
            export OFVPN_TEST_CORE_CONFIG="$4"
            exec "$(dirname "$0")/test-runner" --exact supervisor::tests::fake_controller
        "#,
        );
        sup.cfg.max_restarts = 1;
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), sup.cfg.work_dir.join("test-runner")).unwrap();
        let controller = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let mut cfg = good();
        cfg["experimental"]["clash_api"]["external_controller"] = json!(controller);
        std::fs::write(sup.config_path(), cfg.to_string()).unwrap();
        {
            let mut g = sup.inner.lock().unwrap();
            g.pins = Some(sup.pin(&Value::Null).unwrap());
            g.status.wanted = true;
            g.status.last_error = Some("core exited".into());
        }
        let worker = sup.clone();
        let monitor = std::thread::spawn(move || worker.monitor(0, controller, 0));
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while !sup.status().running && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        sup.consume_stderr(&b"certificate public key sha256 mismatch"[..], 0);
        let status = sup.status();
        sup.stop();
        monitor.join().unwrap();
        std::fs::remove_dir_all(&sup.cfg.work_dir).unwrap();
        assert!(status.running && status.pid.is_some() && status.since.is_some(), "{status:?}");
        assert_eq!(status.last_error, None);
    }

    #[cfg(unix)]
    #[test]
    fn failed_version_is_not_a_verified_binary() {
        for script in ["echo partial; exit 1", "echo ' '; exit 0"] {
            let s = preflight_core("bad-version", script);
            let result = s.verify_binary();
            let _ = std::fs::remove_dir_all(&s.cfg.work_dir);
            let error = result.unwrap_err();
            assert!(error.starts_with("core version failed"), "{error}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn stalled_version_times_out_without_a_stop_request() {
        let s = preflight_core("slow-version", "exec sleep 5");
        let result = s.verify_binary();
        let _ = std::fs::remove_dir_all(&s.cfg.work_dir);
        let error = result.unwrap_err();
        assert!(error.contains("timed out"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn stalled_check_times_out_and_removes_staged_config() {
        let s = preflight_core(
            "check-timeout",
            r#"
            case "$1" in
              version) echo version ;;
              check) exec sleep 10 ;;
            esac"#,
        );
        let mut config = good();
        config["route"]["rule_set"] = json!([]);
        let before = std::time::Instant::now();
        let result = s.start(config, false, Binding::default());
        assert!(before.elapsed() < Duration::from_secs(8));
        let error = result.unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert!(!s.cfg.work_dir.join("config.check.json").exists());
        assert!(!s.config_path().exists() && !s.kill_switch_armed());
        let _ = std::fs::remove_dir_all(&s.cfg.work_dir);
    }

    #[cfg(unix)]
    #[test]
    fn failed_check_keeps_the_final_diagnostic_after_large_output() {
        let s = preflight_core(
            "verbose-check",
            r#"
            case "$1" in
              version) echo version ;;
              check) printf '%70000s\n' warning >&2; echo 'certificate public key sha256 mismatch' >&2; exit 1 ;;
            esac"#,
        );
        let mut config = good();
        config["route"]["rule_set"] = json!([]);
        let error = s.start(config, false, Binding::default()).unwrap_err();
        assert!(!s.cfg.work_dir.join("config.check.json").exists());
        let _ = std::fs::remove_dir_all(&s.cfg.work_dir);
        assert_eq!(error, "certificate public key sha256 mismatch");
    }

    #[cfg(unix)]
    #[test]
    fn trailing_blank_lines_do_not_hide_a_check_error() {
        let s = preflight_core(
            "blank-check",
            r#"
            case "$1" in
              version) echo version ;;
              check) printf '%70000s\r\ninvalid route\r\n \r\n' warning >&2; exit 1 ;;
            esac"#,
        );
        let mut config = good();
        config["route"]["rule_set"] = json!([]);
        let error = s.start(config, false, Binding::default()).unwrap_err();
        assert!(!s.cfg.work_dir.join("config.check.json").exists());
        let _ = std::fs::remove_dir_all(&s.cfg.work_dir);
        assert_eq!(error, "sing-box check failed: invalid route");
    }

    #[cfg(unix)]
    #[test]
    fn stop_interrupts_a_stalled_check_and_cleans_staged_config() {
        let s = preflight_core(
            "slow-check",
            r#"
            case "$1" in
              version) echo version ;;
              check) touch "$3.started"; exec sleep 5 ;;
            esac"#,
        );
        let mut config = good();
        config["route"]["rule_set"] = json!([]);
        assert_stop_cancels_check(s, config);
    }

    #[cfg(unix)]
    #[test]
    fn stop_interrupts_the_rollback_check_without_reporting_a_recovery_failure() {
        let s = preflight_core(
            "rollback-check",
            r#"
            case "$1" in
              version) echo version ;;
              check) if test -f "$3.first"; then touch "$3.started"; exec sleep 5; fi
                     touch "$3.first" ;;
              run) exit 1 ;;
            esac"#,
        );
        let mut config = good();
        config["route"]["rule_set"] = json!([]);
        let bytes = serde_json::to_vec(&config).unwrap();
        std::fs::write(s.config_path(), &bytes).unwrap();
        {
            let mut g = s.inner.lock().unwrap();
            g.accepted_hash = Some(Sha256::digest(&bytes).into());
            g.status.wanted = true;
        }
        assert_stop_cancels_check(s, config);
    }

    #[cfg(unix)]
    fn assert_stop_cancels_check(s: Supervisor, config: Value) {
        use std::time::Instant;
        let starter = s.clone();
        let start = std::thread::spawn(move || starter.start(config, false, Binding::default()));
        let deadline = Instant::now() + Duration::from_secs(3);
        while !s.cfg.work_dir.join("config.check.json.started").exists() {
            assert!(Instant::now() < deadline && !start.is_finished(), "check never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        let before = Instant::now();
        let stopped = s.stop();
        let elapsed = before.elapsed();
        assert_eq!(start.join().unwrap().unwrap_err(), "cancelled");
        assert!(!stopped.running && !stopped.wanted && !stopped.protected);
        assert!(!s.cfg.work_dir.join("config.check.json").exists());
        let _ = std::fs::remove_dir_all(&s.cfg.work_dir);
        assert!(elapsed < Duration::from_secs(2), "stop waited {elapsed:?} for check");
    }

    #[test]
    fn failed_respawn_uses_the_remaining_retry_budget() {
        let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let dir = std::env::temp_dir().join(format!("ofvpn-no-core-{}", std::process::id()));
        let s = Supervisor::new(SupervisorConfig {
            singbox: dir.join("missing-core"),
            expected_sha256: sha256_file(&sample).unwrap(),
            work_dir: dir.clone(),
            max_restarts: 2,
            rules_dir: dir,
            rule_sha256: vec![],
            protected_dir: None,
            owner_sid: None,
        });
        {
            let mut g = s.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.pins = Some(Pins {
                core: open_pinned(&sample).unwrap(),
                _rules: vec![],
                rule_paths: BTreeSet::new(),
                version: String::new(),
            });
            g.status.wanted = true;
        }
        s.monitor(0, "127.0.0.1:0".parse().unwrap(), 0);
        let status = s.status();
        assert_eq!(status.restarts, 2);
        assert!(status.wanted && !status.running);
        assert!(status.last_error.unwrap().starts_with("spawn core:"));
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
            let mut g = s.inner.lock().unwrap_or_else(|p| p.into_inner());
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
        assert!(s.launch(&staged, pins, "127.0.0.1:9090".parse().unwrap(), 0).is_err());
        assert!(!dir.join("config.json").exists(), "启动失败后不得把含明文凭据的 config.json 残留在磁盘上");
        assert!(!staged.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The fake core runs this single test in a child process and owns the controller socket.
    #[cfg(unix)]
    #[test]
    fn fake_controller() {
        use std::io::Write;
        let Some(path) = std::env::var_os("OFVPN_TEST_CORE_CONFIG") else { return };
        let cfg: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let address = cfg["experimental"]["clash_api"]["external_controller"].as_str().unwrap();
        let listener = std::net::TcpListener::bind(address).unwrap();
        for conn in listener.incoming() {
            let mut stream = conn.unwrap();
            let mut request = [0u8; 25];
            if stream.read_exact(&mut request).is_ok() {
                let _ = stream.write_all(b"HTTP/1.0 401 Unauthorized\r\n\r\n");
            }
        }
    }

    /// Kill switch lifecycle with a fake core (shell script; Unix only): armed on Start, still
    /// armed after the core is killed and the restart budget is used up, removed only by Stop.
    #[cfg(unix)]
    #[test]
    fn kill_switch_lifecycle() {
        let dir = std::env::temp_dir().join(format!("ofvpn-ks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), dir.join("test-runner")).unwrap();
        let fake = |name: &str, check_ok: bool| {
            let p = dir.join(name);
            let check = if check_ok { "exit 0" } else { "echo bad >&2; exit 1" };
            write_test_executable(
                &p,
                &format!("#!/bin/sh\ncase \"$1\" in\n version) echo 'sing-box version 1.14.4';;\n check) {check};;\n run) export OFVPN_TEST_CORE_CONFIG=\"$4\"; exec \"$(dirname \"$0\")/test-runner\" --exact supervisor::tests::fake_controller;;\nesac\n"),
            );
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
        cfg["experimental"]["clash_api"]["external_controller"] =
            json!(std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string());
        cfg["inbounds"][0]["address"] = json!(["172.19.0.1/30"]);
        cfg["route"]["rule_set"][0]["path"] = json!(rule.to_string_lossy());

        // rule sets are pinned: an unlisted or modified .srs is refused before anything runs
        let ok_bin = fake("core-ok", true);
        let mut unlisted = cfg.clone();
        std::fs::write(dir.join("rules").join("other.srs"), b"x").unwrap();
        unlisted["route"]["rule_set"][0]["path"] = json!(dir.join("rules").join("other.srs").to_string_lossy());
        assert!(sup(ok_bin.clone())
            .start(unlisted, false, Binding::default())
            .unwrap_err()
            .contains("not a pinned rule set"));
        let s_tampered = sup(ok_bin.clone());
        std::fs::write(&rule, b"tampered").unwrap();
        assert!(s_tampered
            .start(cfg.clone(), false, Binding::default())
            .unwrap_err()
            .contains("rule set geoip-cn.srs sha256 mismatch"));
        assert!(!s_tampered.kill_switch_armed());
        std::fs::write(&rule, b"fake rule set").unwrap();

        fake("core-bad", false);
        let s = sup(fake("core-ok", true));
        assert!(!s.kill_switch_armed());
        s.start(cfg.clone(), false, Binding::default()).unwrap();
        assert!(s.kill_switch_armed());
        let plan = s.fw.lock().unwrap_or_else(|p| p.into_inner()).armed().cloned().unwrap();
        assert!(plan.rules.iter().any(|r| r.conds
            == vec![fwplan::Cond::App(dir.join("core-ok")), fwplan::Cond::User(crate::acl::SID_SYSTEM.into())]));
        // a rejected config leaves the running tunnel and the kill switch alone
        let mut bad = cfg.clone();
        bad["inbounds"][0]["strict_route"] = json!(false);
        assert!(s.start(bad, false, Binding::default()).is_err());
        assert!(s.kill_switch_armed() && s.status().running);
        assert!(s.status().protected && s.status().wanted);
        // switching configs while connected: the core is replaced, the filters NEVER go away
        // (stop_core only), and the marker for a restarted service stays in place
        let pid0 = s.status().pid.unwrap();
        let mut cfg2 = cfg.clone();
        cfg2["inbounds"][0]["address"] = json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"]);
        s.fw.lock().unwrap_or_else(|p| p.into_inner()).log.clear();
        s.start(cfg2.clone(), false, Binding::default()).unwrap();
        assert!(
            s.fw.lock().unwrap_or_else(|p| p.into_inner()).log.iter().all(|e| *e == "arm"),
            "{:?}",
            s.fw.lock().unwrap_or_else(|p| p.into_inner()).log
        );
        assert!(s.kill_switch_armed() && s.status().running && s.status().pid != Some(pid0));
        assert!(dir.join("work").join(PROTECT_MARKER).exists());
        // same config again (reapply): still never disarmed
        s.start(cfg2.clone(), false, Binding::default()).unwrap();
        assert!(!s.fw.lock().unwrap_or_else(|p| p.into_inner()).log.contains(&"disarm"));
        let mut exits = cfg2.clone();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        exits["experimental"]["clash_api"]["external_controller"] = json!(occupied.local_addr().unwrap().to_string());
        let e = s.start(exits.clone(), false, Binding::default()).unwrap_err();
        assert!(e.contains("previous configuration restored"), "{e}");
        assert!(s.status().running && s.status().protected);
        assert!(!s.fw.lock().unwrap_or_else(|p| p.into_inner()).log.contains(&"disarm"));
        let running: Value = serde_json::from_slice(&std::fs::read(s.config_path()).unwrap()).unwrap();
        assert_eq!(running, cfg2);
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
        assert!(s_bad.start(cfg2.clone(), false, Binding::default()).is_err());
        assert!(s.kill_switch_armed() && s.status().running && s.status().pid == Some(pid1));
        assert!(!s.fw.lock().unwrap_or_else(|p| p.into_inner()).log.contains(&"disarm"));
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
        assert_eq!(s.status().since, None);
        assert!(s.kill_switch_armed());
        // user disconnect
        s.stop();
        assert!(!s.kill_switch_armed());

        assert!(!dir.join("work").join(PROTECT_MARKER).exists(), "orderly stop clears the marker");

        // service process died while protecting: the restarted service re-arms from the marker
        // and brings the tunnel back from the last config
        let s = sup(dir.join("core-ok"));
        s.start(cfg.clone(), false, Binding::default()).unwrap();
        // A real service crash kills the job's core, releasing its port but retaining config.json.
        {
            let mut g = s.inner.lock().unwrap_or_else(|p| p.into_inner());
            let mut child = g.child.take().unwrap();
            child.kill().unwrap();
            child.wait().unwrap();
        }
        let s2 = sup(dir.join("core-ok")); // fresh process: nothing armed in memory
        assert!(!s2.kill_switch_armed());
        assert!(s2.restore_protection());
        assert!(s2.kill_switch_armed() && s2.status().wanted && s2.status().running);
        assert_eq!(
            s2.fw.lock().unwrap_or_else(|p| p.into_inner()).armed(),
            s.fw.lock().unwrap_or_else(|p| p.into_inner()).armed()
        );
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
        s.start(proxy_only.clone(), false, Binding::default()).unwrap();
        assert!(!s.kill_switch_armed() && s.status().running && !s.status().protected);
        assert!(s.proxy_guard_armed());
        let armed = s.fw.lock().unwrap_or_else(|p| p.into_inner()).armed().cloned().unwrap();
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
        s.start(both, false, Binding::default()).unwrap();
        assert!(s.kill_switch_armed() && s.proxy_guard_armed());
        s.start(cfg.clone(), false, Binding::default()).unwrap();
        assert!(s.kill_switch_armed() && !s.proxy_guard_armed(), "TUN only: no proxy port, no guard");
        s.fw.lock().unwrap_or_else(|p| p.into_inner()).log.clear();
        s.start(proxy_only.clone(), false, Binding::default()).unwrap();
        assert!(
            !s.fw.lock().unwrap_or_else(|p| p.into_inner()).log.contains(&"disarm"),
            "never a moment without filters"
        );
        assert!(!s.kill_switch_armed() && s.proxy_guard_armed() && !dir.join("work").join(PROTECT_MARKER).exists());
        // without a known owner the proxy listener is refused (fail closed)
        // owner change while the guard is armed: moved in place, never disarmed
        s.fw.lock().unwrap_or_else(|p| p.into_inner()).log.clear();
        s.set_owner("S-1-5-21-9-9-9-1002").unwrap();
        assert!(!s.fw.lock().unwrap_or_else(|p| p.into_inner()).log.contains(&"disarm"));
        let armed = s.fw.lock().unwrap_or_else(|p| p.into_inner()).armed().cloned().unwrap();
        assert!(armed.rules.iter().any(|r| r.conds.contains(&fwplan::Cond::User("S-1-5-21-9-9-9-1002".into()))));
        assert!(!armed.rules.iter().any(|r| r.conds.contains(&fwplan::Cond::User("S-1-5-21-1-2-3-1001".into()))));
        assert!(s.status().running, "the core keeps running");
        let anon = Supervisor { owner: Arc::new(Mutex::new(None)), ..s.clone() };
        assert!(anon.start(proxy_only.clone(), false, Binding::default()).unwrap_err().contains("local proxy guard"));
        // a non-loopback proxy listener is refused outright
        let mut open = proxy_only.clone();
        open["inbounds"][0]["listen"] = json!("0.0.0.0");
        assert!(s.start(open, false, Binding::default()).is_err());
        s.stop();

        // a config the core rejects: not connected, so nothing stays blocked
        let s = sup(dir.join("core-bad"));
        assert!(s.start(cfg.clone(), false, Binding::default()).is_err());
        assert!(!s.kill_switch_armed());

        // 热启复用 Pins：保持锁句柄不断，更换含篡改规则集的配置仍触发重新校验与拦截
        let s = sup(dir.join("core-ok"));
        s.start(cfg.clone(), false, Binding::default()).unwrap();
        let reused_ver = s.inner.lock().unwrap_or_else(|p| p.into_inner()).pins.as_ref().unwrap().version.clone();
        s.start(cfg.clone(), false, Binding::default()).unwrap();
        assert_eq!(s.inner.lock().unwrap_or_else(|p| p.into_inner()).pins.as_ref().unwrap().version, reused_ver);
        let extra_rule = dir.join("rules").join("geosite-cn.srs");
        std::fs::write(&extra_rule, b"tampered-extra").unwrap();
        let mut cfg2 = cfg;
        cfg2["route"]["rule_set"]
            .as_array_mut()
            .unwrap()
            .push(json!({"tag": "geosite-cn", "type": "local", "format": "binary", "path": extra_rule}));
        let err = s.start(cfg2, false, Binding::default()).unwrap_err();
        assert!(err.contains("geosite-cn.srs"), "unexpected err: {err}");
        assert!(s.status().running, "校验失败不应停掉旧核");
        s.stop();
        assert!(s.inner.lock().unwrap_or_else(|p| p.into_inner()).pins.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn simulated(name: &str) -> Supervisor {
        let dir = std::env::temp_dir().join(format!("ofvpn-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sup = Supervisor::new(SupervisorConfig {
            singbox: dir.join("core"),
            expected_sha256: "bad-hash".into(),
            work_dir: dir.clone(),
            max_restarts: 0,
            rules_dir: dir,
            rule_sha256: vec![],
            protected_dir: None,
            owner_sid: Some("owner-a".into()),
        });
        #[cfg(windows)]
        {
            *sup.fw.lock().unwrap() = Firewall::simulated();
        }
        sup
    }

    #[test]
    fn unexpected_pipe_exit_retains_recovery_state_and_rejects_queued_starts() {
        let sup = simulated("pipe-exit");
        sup.arm(fwplan::plan_for(&good(), &sup.cfg.singbox)).unwrap();
        std::fs::write(sup.config_path(), "sample-a").unwrap();
        sup.begin_shutdown();
        assert!(sup.finish_service(Err(std::io::Error::other("pipe closed"))).is_err());
        assert!(sup.kill_switch_armed() && sup.marker_path().exists() && sup.config_path().exists());
        assert_eq!(sup.start(good(), false, Binding::default()).unwrap_err(), "cancelled");
        sup.finish_service(Ok(())).unwrap();
        assert!(!sup.kill_switch_armed() && !sup.marker_path().exists() && !sup.config_path().exists());
        std::fs::remove_dir_all(&sup.cfg.work_dir).unwrap();
    }

    #[test]
    fn failed_plan_replacement_restores_the_exact_recovery_marker() {
        let sup = simulated("marker-rollback");
        let plan = fwplan::plan_for(&good(), &sup.cfg.singbox);
        sup.arm(plan.clone()).unwrap();
        let before = std::fs::read(sup.marker_path()).unwrap();
        let proxy = fwplan::Plan { rules: fwplan::proxy_guard(17890, "owner-a") };
        for replacement in [fwplan::build(&sup.cfg.singbox, &[], true, None), proxy.clone()] {
            sup.fw.lock().unwrap().fail_next_arm = true;
            assert!(sup.arm(replacement).is_err());
            assert_eq!(sup.fw.lock().unwrap().armed(), Some(&plan));
            assert_eq!(std::fs::read(sup.marker_path()).unwrap(), before);
            assert!(!sup.cfg.work_dir.join("protect.next.json").exists());
        }
        std::fs::remove_file(sup.marker_path()).unwrap();
        std::fs::create_dir(sup.marker_path()).unwrap();
        assert!(sup.arm(proxy).unwrap_err().contains("read protection marker"));
        assert!(sup.kill_switch_armed());
        sup.begin_shutdown();
        assert!(sup.finish_service(Ok(())).unwrap_err().to_string().contains("remove protection marker"));
        std::fs::remove_dir_all(&sup.cfg.work_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_marker_is_distinct_from_an_orderly_disconnect() {
        let sup = simulated("unreadable-recovery");
        assert!(!sup.restore_protection());
        std::fs::create_dir(sup.marker_path()).unwrap();
        assert!(sup.restore_protection());
        let st = sup.status();
        assert!(st.wanted && st.protected && !st.running);
        std::fs::remove_dir(sup.marker_path()).unwrap();
        assert!(!sup.stop().protected);
        std::fs::remove_dir_all(&sup.cfg.work_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn failed_recovery_does_not_report_a_successful_restore() {
        let sup = simulated("restore-failure");
        std::fs::write(sup.marker_path(), "{}").unwrap();
        sup.fw.lock().unwrap().fail_next_arm = true;
        assert!(sup.restore_protection());
        let st = sup.status();
        assert!(st.wanted && !st.protected);
        assert!(st.last_error.unwrap().contains("recovery failed"));
        sup.stop();
        std::fs::remove_dir_all(&sup.cfg.work_dir).unwrap();
    }

    #[test]
    fn failed_guard_replacement_keeps_the_previous_owner_until_retry() {
        let sup = simulated("guard-change");
        let old = fwplan::Plan { rules: fwplan::proxy_guard(17890, "owner-a") };
        sup.arm(old.clone()).unwrap();
        sup.fw.lock().unwrap().fail_next_arm = true;
        assert!(sup.set_owner("owner-b").is_err());
        assert_eq!(sup.owner.lock().unwrap().as_deref(), Some("owner-a"));
        assert_eq!(sup.fw.lock().unwrap().armed(), Some(&old));
        sup.set_owner("owner-b").unwrap();
        assert_eq!(sup.owner.lock().unwrap().as_deref(), Some("owner-b"));
        assert_eq!(sup.fw.lock().unwrap().armed(), Some(&old.with_guard_owner("owner-b")));
        sup.stop();
        std::fs::remove_dir_all(&sup.cfg.work_dir).unwrap();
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
            let mut g = sup.inner.lock().unwrap_or_else(|p| p.into_inner());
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

    #[test]
    fn poisoned_mutex_still_allows_status_and_stop() {
        let dir = std::env::temp_dir().join(format!("ofvpn-sup-poison-{}", std::process::id()));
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
        #[cfg(windows)]
        {
            *sup.fw.lock().unwrap_or_else(|p| p.into_inner()) = Firewall::simulated();
        }
        let poisoned = sup.clone();
        let _ = std::thread::spawn(move || {
            let _g = poisoned.inner.lock().unwrap();
            panic!("simulated panic while holding inner lock");
        })
        .join();
        assert!(sup.inner.is_poisoned(), "precondition: mutex should be poisoned");
        // 毒化后 status() 与 stop() 均必须可恢复，不得二次 panic 锁死服务
        let _ = sup.status();
        let st = sup.stop();
        assert!(!st.running && !st.wanted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn walk_forbidden_uses_path_stack_and_caps_reported_entries() {
        let mut items = Vec::new();
        for _ in 0..25 {
            items.push(serde_json::json!({ "output": "x" }));
        }
        let cfg = serde_json::json!({ "outbounds": items });
        let mut bad = Vec::new();
        let mut path = Vec::new();
        walk_forbidden(&cfg, &mut path, &mut bad);
        assert_eq!(bad.len(), 16);
        assert_eq!(bad[0], "$.outbounds[0].output");
        assert_eq!(bad[15], "$.outbounds[15].output");
    }

    /// 探活口只放行客户端自己的镜像：声称的路径必须是绝对路径、无 `..`、可读，并且落在加固安装目录里。
    /// 任何一条不满足都拒绝（绝不退回到"同用户任意进程"）。
    #[test]
    fn the_probe_guard_only_trusts_a_client_inside_the_install_dir() {
        let dir = std::env::temp_dir().join(format!("ofvpn-sup-client-exe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let install = dir.join("install");
        std::fs::create_dir_all(&install).unwrap();
        let exe = install.join("ofvpn.exe");
        std::fs::write(&exe, b"fake").unwrap();
        let sibling = install.join("sing-box.exe");
        std::fs::write(&sibling, b"fake").unwrap();
        let outside = dir.join("outside.exe");
        std::fs::write(&outside, b"fake").unwrap();
        let sup = Supervisor::new(SupervisorConfig {
            singbox: dir.join("sing-box.exe"),
            expected_sha256: "00".repeat(32),
            work_dir: dir.clone(),
            max_restarts: 0,
            rules_dir: dir.clone(),
            rule_sha256: vec![],
            protected_dir: Some(install.clone()),
            owner_sid: None,
        });
        let text = |p: &Path| p.to_string_lossy().into_owned();
        assert_eq!(sup.client_exe(Some(&text(&exe))).unwrap(), Some(std::fs::canonicalize(&exe).unwrap()));
        // 旧客户端什么都不声称：只能回落到加固安装目录里的 ofvpn.exe。
        assert_eq!(sup.client_exe(None).unwrap(), Some(install.join("ofvpn.exe")));
        for bad in ["ofvpn.exe", "install/ofvpn.exe"] {
            assert!(sup.client_exe(Some(bad)).unwrap_err().contains("plain absolute path"), "{bad}");
        }
        let escaped = format!("{}/../outside.exe", text(&install));
        assert!(sup.client_exe(Some(&escaped)).unwrap_err().contains("plain absolute path"));
        assert!(sup.client_exe(Some(&text(&outside))).unwrap_err().contains("outside the install dir"));
        // 加固安装目录内的其他可执行文件（如 sing-box.exe）也不得冒充探活客户端。
        assert!(sup.client_exe(Some(&text(&sibling))).unwrap_err().contains("must be ofvpn.exe"));
        assert!(sup.client_exe(Some(&text(&dir.join("missing.exe")))).unwrap_err().contains("unreadable"));
        // 没有加固目录时，旧客户端拿不到任何镜像：探活口退回第一期的 owner 守卫。
        let loose = Supervisor::new(SupervisorConfig { protected_dir: None, ..sup.cfg.clone() });
        assert_eq!(loose.client_exe(None).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_duplicate_tun_and_zero_ports_in_config_validation() {
        let mut two_tun = good();
        two_tun["inbounds"] = json!([
            {"type":"tun","auto_route":true,"strict_route":true},
            {"type":"tun","auto_route":true,"strict_route":true}
        ]);
        assert!(check(&two_tun).is_err());

        let mut zero_mixed = good();
        zero_mixed["inbounds"].as_array_mut().unwrap().push(json!({
            "type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0
        }));
        assert!(check(&zero_mixed).unwrap_err().contains("listen_port"));

        let mut zero_api = good();
        zero_api["experimental"]["clash_api"]["external_controller"] = json!("127.0.0.1:0");
        assert!(check(&zero_api).unwrap_err().contains("clash_api port"));
    }
}
