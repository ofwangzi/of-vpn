//! Windows named-pipe transport. NEEDS REAL-WINDOWS TESTING (compile-checked only).
//!
//! The pipe is created with a protected DACL: full access for SYSTEM, read/write for the SID of
//! the user who installed the client (stored in the service's registry key at install time).
//! Remote clients are rejected (`PIPE_REJECT_REMOTE_CLIENTS`).

use crate::conns::{Conns, CutIo};
use crate::server::serve;
use crate::supervisor::Supervisor;
use ofvpn_core::ipc::PIPE_NAME;
use std::fs::File;
use std::io::{self, BufReader};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel, TokenIsAppContainer,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

/// A SID we may put in the pipe DACL: syntactically a SID (digits and dashes, no SDDL injection)
/// **and** an actual user account.
///
/// The syntax check alone accepted `S-1-1-0` (Everyone) and `S-1-5-32-545` (Users), which the
/// installer passes as `--user-sid`: one mistyped (or malicious) argument would have opened the
/// pipe — and with it every node password in the config — to the whole machine. `LookupAccountSidW`
/// resolves the SID and its type, so only `SidTypeUser` is accepted; groups, well-known groups
/// (Everyone / Users / SYSTEM) and unknown SIDs are refused.
pub fn valid_sid(sid: &str) -> bool {
    if !sid.starts_with("S-1-") || sid.len() >= 200 || !sid[4..].chars().all(|c| c.is_ascii_digit() || c == '-') {
        return false;
    }
    #[cfg(windows)]
    {
        if !sid_is_user(sid) {
            log::warn!("refused a --user-sid that is not a user account");
            return false;
        }
    }
    true
}

/// Does this SID resolve to a user account (`SidTypeUser`)? Non-Windows builds skip the check
/// (the pipe is a Unix socket there, dev only).
#[cfg(windows)]
fn sid_is_user(sid: &str) -> bool {
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{LookupAccountSidW, SidTypeUser, PSID};
    use windows_sys::Win32::Foundation::LocalFree;
    let w: Vec<u16> = sid.encode_utf16().chain(std::iter::once(0)).collect();
    let mut psid: PSID = std::ptr::null_mut();
    // SAFETY: `w` is NUL-terminated; the SID is freed below.
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut psid) } == 0 || psid.is_null() {
        return false;
    }
    let mut name = [0u16; 256];
    let mut name_len = name.len() as u32;
    let mut domain = [0u16; 256];
    let mut domain_len = domain.len() as u32;
    let mut use_type = 0i32;
    // SAFETY: buffers and their lengths are valid pairs; `psid` is a real SID.
    let ok = unsafe {
        LookupAccountSidW(std::ptr::null(), psid, name.as_mut_ptr(), &mut name_len, domain.as_mut_ptr(), &mut domain_len, &mut use_type)
    };
    // SAFETY: allocated by ConvertStringSidToSidW.
    unsafe { LocalFree(psid) };
    ok != 0 && use_type == SidTypeUser
}

pub fn pipe_sddl(owner_sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;0x{:x};;;{owner_sid})", ofvpn_core::ipc::PIPE_CLIENT_ACCESS)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Self-relative security descriptor for the pipe, freed on drop.
struct PipeSd(PSECURITY_DESCRIPTOR);

impl PipeSd {
    fn new(owner_sid: &str) -> io::Result<PipeSd> {
        if !valid_sid(owner_sid) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid owner SID"));
        }
        let sddl = wide(&pipe_sddl(owner_sid));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: sddl is NUL-terminated; sd is freed with LocalFree in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(PipeSd(sd))
    }
}

impl Drop for PipeSd {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0 as _) };
    }
}

/// Windows 标准完整性级别下限（SECURITY_MANDATORY_MEDIUM_RID），拒绝 Low/Untrusted 沙箱进程。
const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x0000_2000;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: 该句柄由 OpenProcess / OpenProcessToken 创建并归本结构独占。
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn normalize_win_path(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let stripped = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\??\"))
        .unwrap_or(&raw);
    stripped.replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase()
}

/// 校验客户端进程镜像路径必须严格位于受保护安装目录下的 `ofvpn.exe`。
fn matches_allowed_client(actual_image: &Path, install_dir: &Path) -> bool {
    let expected = install_dir.join("ofvpn.exe");
    normalize_win_path(actual_image) == normalize_win_path(&expected)
}

fn integrity_rid_allowed(rid: u32) -> bool {
    rid >= SECURITY_MANDATORY_MEDIUM_RID
}

fn query_process_image(proc_handle: HANDLE) -> Result<PathBuf, String> {
    let mut buf = vec![0u16; 1024];
    loop {
        let mut len = buf.len() as u32;
        // SAFETY: `buf` 与 `len` 配对有效，`proc_handle` 具备 PROCESS_QUERY_LIMITED_INFORMATION 权限。
        let ok = unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) };
        if ok != 0 {
            return Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(122) && buf.len() < 32768 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        return Err(format!("QueryFullProcessImageNameW failed: {err}"));
    }
}

/// 校验进程令牌：拒绝 AppContainer 沙箱与低于 Medium Integrity 的受限进程。
fn verify_process_token(proc_handle: HANDLE) -> Result<(), String> {
    let mut raw_tok: HANDLE = std::ptr::null_mut();
    // SAFETY: `proc_handle` 为有效进程句柄，`raw_tok` 由 OwnedHandle 托管释放。
    if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut raw_tok) } == 0 {
        return Err(format!("OpenProcessToken failed: {}", io::Error::last_os_error()));
    }
    let tok = OwnedHandle(raw_tok);

    let mut is_app_container: u32 = 0;
    let mut need: u32 = 0;
    // SAFETY: 固定 4 字节缓冲区与长度匹配。
    let ok = unsafe {
        GetTokenInformation(
            tok.0,
            TokenIsAppContainer,
            (&mut is_app_container as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut need,
        )
    };
    if ok == 0 {
        return Err(format!("TokenIsAppContainer query failed: {}", io::Error::last_os_error()));
    }
    if is_app_container != 0 {
        return Err("AppContainer process is not permitted".into());
    }

    let mut il_need: u32 = 0;
    // SAFETY: 先查询所需缓冲区大小。
    unsafe { GetTokenInformation(tok.0, TokenIntegrityLevel, std::ptr::null_mut(), 0, &mut il_need) };
    if il_need == 0 || il_need > 4096 {
        return Err("TokenIntegrityLevel size invalid".into());
    }
    let mut il_buf = vec![0usize; (il_need as usize).div_ceil(std::mem::size_of::<usize>())];
    let il_bytes = (il_buf.len() * std::mem::size_of::<usize>()) as u32;
    // SAFETY: `il_buf` 按指针大小对齐且字节容量不少于 `il_need`。
    let ok = unsafe {
        GetTokenInformation(tok.0, TokenIntegrityLevel, il_buf.as_mut_ptr().cast(), il_bytes, &mut il_need)
    };
    if ok == 0 {
        return Err(format!("TokenIntegrityLevel query failed: {}", io::Error::last_os_error()));
    }
    if (il_need as usize) < std::mem::size_of::<TOKEN_MANDATORY_LABEL>() {
        return Err("TokenIntegrityLevel buffer truncated".into());
    }
    // SAFETY: `il_buf` 按 `usize` 对齐，满足 TOKEN_MANDATORY_LABEL 对齐要求且由内核填充。
    let label = unsafe { &*(il_buf.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    if label.Label.Sid.is_null() {
        return Err("missing integrity SID".into());
    }
    // SAFETY: `label.Label.Sid` 来自内核返回的有效 SID。
    let count_ptr = unsafe { GetSidSubAuthorityCount(label.Label.Sid) };
    if count_ptr.is_null() {
        return Err("invalid integrity SID".into());
    }
    let count = unsafe { *count_ptr } as u32;
    if count == 0 {
        return Err("empty integrity SID".into());
    }
    // SAFETY: 索引 `count - 1` 在有效子权限范围内。
    let rid_ptr = unsafe { GetSidSubAuthority(label.Label.Sid, count - 1) };
    if rid_ptr.is_null() {
        return Err("missing integrity RID".into());
    }
    let rid = unsafe { *rid_ptr };
    if !integrity_rid_allowed(rid) {
        return Err(format!("integrity level 0x{rid:x} below Medium"));
    }
    Ok(())
}

/// 在 `ConnectNamedPipe` 后验证对端客户端进程：
/// 1. 取得对端 PID 并打开只读查询句柄；
/// 2. 拒绝 AppContainer 与低于 Medium Integrity 的进程；
/// 3. 要求客户端可执行镜像必须精确等于受保护安装目录下的 `ofvpn.exe`。
fn verify_pipe_client(pipe: HANDLE, install_dir: &Path) -> Result<(), String> {
    let mut pid: u32 = 0;
    // SAFETY: `pipe` 是已连接的命名管道句柄。
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 || pid == 0 {
        return Err(format!("GetNamedPipeClientProcessId failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: 仅申请最小查询权限，句柄由 OwnedHandle 释放。
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw_proc.is_null() {
        return Err(format!("OpenProcess({pid}) failed: {}", io::Error::last_os_error()));
    }
    let proc_handle = OwnedHandle(raw_proc);
    verify_process_token(proc_handle.0)?;
    let image = query_process_image(proc_handle.0)?;
    if !matches_allowed_client(&image, install_dir) {
        return Err(format!("unexpected client image: {}", image.display()));
    }
    Ok(())
}

/// A pipe name stays alive while any instance of it is open, and its DACL belongs to the name and
/// is fixed by the first instance. After an owner change the last instance of the old pipe must
/// therefore be gone before the first instance with the new DACL can be created — and that last
/// instance can be held by an old client that never closes its handle (the serving side cannot
/// close a handle it does not own). Waiting forever would leave the service with no pipe at all,
/// silently, so the wait is bounded: after this long the loop gives up instead of retrying.
const STALE_PIPE_DEADLINE: Duration = Duration::from_secs(120);
/// Backoff between attempts: doubles from [`RETRY_FIRST`] up to [`RETRY_MAX`].
const RETRY_FIRST: Duration = Duration::from_millis(100);
const RETRY_MAX: Duration = Duration::from_secs(5);
/// With the kill switch armed the service must not exit — its WFP session would drop the filters —
/// so it keeps protecting and retries this slowly instead of giving up.
const RETRY_PROTECTED: Duration = Duration::from_secs(30);

/// Bounded, backing-off retry window for the two stalls in [`serve_pipe`] (a connection of the old
/// owner that has not closed yet, and a stale pipe instance that still holds the name). Pure apart
/// from `Instant`, so the policy is unit tested; [`serve_pipe`] only adds the sleeping and the
/// give-up decision.
struct Retry {
    deadline: Instant,
    window: Duration,
    first: Duration,
    max: Duration,
    delay: Duration,
    notified: bool,
}

impl Retry {
    fn new() -> Self {
        Retry::with(STALE_PIPE_DEADLINE, RETRY_FIRST, RETRY_MAX)
    }

    fn with(window: Duration, first: Duration, max: Duration) -> Self {
        Retry { deadline: Instant::now() + window, window, first, max, delay: first, notified: false }
    }

    /// Next delay and whether the window is over (the caller decides what that means).
    fn step(&mut self) -> (Duration, bool) {
        let delay = self.delay;
        if self.delay < self.max {
            self.delay = (self.delay * 2).min(self.max);
        }
        (delay, Instant::now() >= self.deadline)
    }

    /// Progress was made (an instance was created): start a fresh window.
    fn reset(&mut self) {
        self.deadline = Instant::now() + self.window;
        self.delay = self.first;
        self.notified = false;
    }

    /// The window is over but the service must keep protecting: try again slowly, for ever.
    fn keep_protecting(&mut self) {
        self.deadline = Instant::now() + self.window;
        self.delay = RETRY_PROTECTED;
    }
}

/// Sleeps in small slices so a Stop (or Shutdown) is honoured while waiting. `false` when `stop`
/// was set, in which case the caller returns instead of retrying.
fn sleep_interruptible(total: Duration, stop: &AtomicBool) -> bool {
    const SLICE: Duration = Duration::from_millis(100);
    let mut left = total;
    while left > Duration::ZERO {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let slice = left.min(SLICE);
        std::thread::sleep(slice);
        left -= slice;
    }
    !stop.load(Ordering::SeqCst)
}

/// Waits before the next attempt. `Ok(true)` = retry, `Ok(false)` = `stop` was set (return `Ok`),
/// `Err` = the window is over and nothing protects the machine any more, so the service may exit
/// (SCM recovery restarts it; a client that has gone in the meantime lets the retry succeed).
fn wait_before_retry(
    retry: &mut Retry,
    sup: &Supervisor,
    stop: &AtomicBool,
    what: &str,
) -> io::Result<bool> {
    let (delay, expired) = retry.step();
    if expired {
        if sup.kill_switch_armed() || sup.proxy_guard_armed() {
            if !retry.notified {
                log::error!(
                    "pipe: {what}; the kill switch is armed, so the service keeps running and \
                     retries every {}s",
                    RETRY_PROTECTED.as_secs()
                );
                retry.notified = true;
            }
            retry.keep_protecting();
        } else {
            log::error!("pipe: {what}; giving up after {}s", STALE_PIPE_DEADLINE.as_secs());
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("pipe: {what}")));
        }
    } else if delay >= Duration::from_secs(1) {
        log::warn!("pipe: {what}; retrying in {}ms", delay.as_millis());
    }
    Ok(sleep_interruptible(delay, stop))
}

/// Accept loop. Returns when `stop` is set (call [`wake`] after setting it).
///
/// `owner` is asked for the current owner SID before every new pipe instance. When it changes
/// (repair by another user, see `winsvc`): the security descriptor of a named pipe belongs to
/// the pipe NAME and is fixed by its first instance, and connections already accepted were
/// authorized for the old owner — so every connection is cut (cut flag + `CancelSynchronousIo`
/// on its serving thread, which then closes its handles; see [`crate::conns`]), the loop waits
/// until no instance of the old pipe is open any more, and only then creates a new FIRST
/// instance with the new DACL. If the old pipe is not gone yet, creation is retried (never
/// joined with the old descriptor) — but only for [`STALE_PIPE_DEADLINE`]: an old client that
/// holds its handle open can never be forced to close it from here, and retrying for ever would
/// leave the service with no pipe and no diagnostic at all. After the deadline the service exits
/// (and SCM restarts it) unless the kill switch is armed, in which case it keeps protecting and
/// retries every [`RETRY_PROTECTED`]. The kill switch / core are not touched by any of this.
pub fn serve_pipe(
    owner: impl Fn() -> String,
    install_dir: PathBuf,
    sup: Supervisor,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let conns = Arc::default();
    let result = accept_loop(owner, &install_dir, &sup, &stop, &conns);
    sup.begin_shutdown();
    if !conns.cut_all(kick, Duration::from_millis(50), Duration::from_secs(2)) {
        log::warn!("pipe: {} workers still shutting down", conns.len());
    }
    result
}

fn kick(thread: &JoinHandle<()>) {
    // SAFETY: the thread handle is alive while attached to the connection.
    unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
}

fn accept_loop(
    owner: impl Fn() -> String,
    install_dir: &Path,
    sup: &Supervisor,
    stop: &AtomicBool,
    conns: &Arc<Conns<JoinHandle<()>>>,
) -> io::Result<()> {
    let mut sid = owner();
    let mut sd = PipeSd::new(&sid)?;
    let name = wide(PIPE_NAME);
    let mut first = true;
    let mut recreating = false;
    let mut retry = Retry::new();
    loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let now = owner();
        if now != sid {
            match PipeSd::new(&now) {
                Ok(n) => {
                    if !conns.cut_all_or_stop(kick, Duration::from_millis(50), Duration::from_secs(30), || {
                        stop.load(Ordering::SeqCst)
                    }) {
                        if stop.load(Ordering::SeqCst) {
                            return Ok(());
                        }
                        log::error!("pipe: {} connection(s) of the old owner still open, waiting", conns.len());
                    }
                    sd = n;
                    sid = now;
                    first = true;
                    recreating = true;
                }
                Err(e) => log::error!("pipe: keeping the previous owner, new one unusable: {e}"),
            }
        }
        if recreating && !conns.is_empty() {
            // One short cut round, then back off: a connection whose thread will not leave must
            // not turn this loop into a busy one.
            if conns.cut_all(kick, Duration::from_millis(50), Duration::from_millis(500)) {
                retry.reset();
            } else {
                let what = format!("{} connection(s) of the old owner still open", conns.len());
                if !wait_before_retry(&mut retry, sup, stop, &what)? {
                    return Ok(());
                }
            }
            continue;
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let flags = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        // SAFETY: valid name / security attributes for the duration of the call.
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                flags,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            let e = io::Error::last_os_error();
            // ACCESS_DENIED while creating the FIRST instance: an instance of the old pipe (old
            // DACL) is still open somewhere — an old client that still holds its handle, or one
            // accepted before the cut. Never join it; wait (bounded) until it is gone. The same
            // failure right after a service restart is the stale instance of a previous run.
            let stale = recreating || e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32);
            if !stale {
                return Err(e);
            }
            let what = format!("a stale pipe instance still holds the name ({e})");
            if !wait_before_retry(&mut retry, sup, stop, &what)? {
                return Ok(());
            }
            continue;
        }
        retry.reset();
        first = false;
        recreating = false;

        // Stop/reload may have called wake() before this instance existed. Recheck
        // only after publishing the handle, when any subsequent wake can reach it.
        let connected = connect_if_current(stop, &sid, &owner, || unsafe {
            ConnectNamedPipe(h, std::ptr::null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED
        });
        if !connected || stop.load(Ordering::SeqCst) {
            unsafe { CloseHandle(h) };
            continue;
        }
        if let Err(why) = verify_pipe_client(h, install_dir) {
            log::warn!("pipe: rejected unauthorized client connection: {why}");
            // SAFETY: `h` 为已连接命名管道句柄，断开并释放后不再服务该连接。
            unsafe {
                DisconnectNamedPipe(h);
                CloseHandle(h);
            }
            continue;
        }
        // SAFETY: h is a valid, owned pipe handle; File takes ownership and closes it.
        let file = unsafe { File::from_raw_handle(h as _) };
        let sup = sup.clone();
        if let Err(e) = conns.spawn(move |cut| {
            if let Ok(w) = file.try_clone() {
                let mut r = CutIo::new(BufReader::new(file), cut.clone());
                let mut w = CutIo::new(w, cut);
                serve(&sup, &mut r, &mut w);
            }
        }) {
            log::error!("pipe: cannot start worker: {e}");
        }
    }
}

fn connect_if_current(
    stop: &AtomicBool,
    sid: &str,
    owner: impl Fn() -> String,
    connect: impl FnOnce() -> bool,
) -> bool {
    !stop.load(Ordering::SeqCst) && owner() == sid && connect()
}

/// Unblocks a pending ConnectNamedPipe so the accept loop can observe the stop flag.
pub fn wake() {
    let _ = std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    #[test]
    fn sid_validation() {
        assert!(!valid_sid("S-1-5-21)(A;;GA;;;WD"), "SDDL injection");
        assert!(!valid_sid("WD"), "not a SID");
        assert!(!valid_sid("S-1-1-0"), "Everyone must never own the pipe");
        assert!(!valid_sid("S-1-5-32-545"), "BUILTIN\\Users must never own the pipe");
        assert!(!valid_sid("S-1-5-18"), "SYSTEM is not a user account to hand the DACL to");
        assert!(!valid_sid("S-1-5-32-544"), "Administrators (group) must be refused");
        assert!(!valid_sid("S-1-5-21-9999999999-9999999999-9999999999-9999"), "unknown account");
        // the real installing user must still pass: this is what the installer passes
        #[cfg(windows)]
        assert!(valid_sid(&current_user_sid()), "the current user's own SID must be accepted");
    }

    /// `S-1-5-21-…-1001` of the account running the tests.
    #[cfg(windows)]
    fn current_user_sid() -> String {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: valid process pseudo-handle; the token is closed below.
        assert_ne!(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }, 0);
        let mut need = 0u32;
        // SAFETY: size query with a null buffer is allowed.
        unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut need) };
        assert!(need > 0 && need <= 4096);
        let mut buf = vec![0u8; need as usize];
        // SAFETY: `buf` is exactly `need` bytes.
        assert_ne!(unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), need, &mut need) }, 0);
        // SAFETY: we opened the token above.
        unsafe { CloseHandle(token) };
        let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut out: *mut u16 = std::ptr::null_mut();
        // SAFETY: `tu.User.Sid` points into `buf`, which is still alive.
        assert_ne!(unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut out) }, 0);
        let mut n = 0;
        // SAFETY: `out` is a NUL-terminated string from the call above.
        while unsafe { *out.add(n) } != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, n) });
        // SAFETY: allocated by ConvertSidToStringSidW.
        unsafe { windows_sys::Win32::Foundation::LocalFree(out as *mut core::ffi::c_void) };
        s
    }

    /// The wait for a stale pipe instance / a stuck old connection must end: before the fix the
    /// loop retried for ever, so the service never had a pipe again and logged nothing useful.
    #[test]
    fn retry_backs_off_and_ends_instead_of_looping_for_ever() {
        let mut r = Retry::with(
            Duration::from_millis(300),
            Duration::from_millis(10),
            Duration::from_millis(40),
        );
        let (d1, e1) = r.step();
        let (d2, _) = r.step();
        let (d3, _) = r.step();
        assert_eq!(d1, Duration::from_millis(10), "first attempt is quick");
        assert_eq!(d2, Duration::from_millis(20), "then it doubles");
        assert_eq!(d3, Duration::from_millis(40), "and stops at the cap");
        assert!(!e1);
        let mut expired = false;
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(20));
            let (d, e) = r.step();
            assert!(d <= Duration::from_millis(40), "the delay never exceeds the cap: {d:?}");
            if e {
                expired = true;
                break;
            }
        }
        assert!(expired, "the retry window must end");
    }

    #[test]
    fn retry_resets_after_progress_and_slows_down_while_protecting() {
        let mut r = Retry::with(Duration::from_secs(1), Duration::from_millis(5), Duration::from_millis(10));
        std::thread::sleep(Duration::from_millis(1100));
        assert!(r.step().1, "the window is over");
        r.reset();
        let (d, expired) = r.step();
        assert_eq!(d, Duration::from_millis(5), "a new instance starts the window over");
        assert!(!expired);
        r.keep_protecting();
        let (d, expired) = r.step();
        assert_eq!(d, RETRY_PROTECTED, "with the kill switch armed it keeps trying slowly");
        assert!(!expired);
    }

    #[test]
    fn a_new_retry_window_uses_the_original_cap_after_protection() {
        let mut retry = Retry::new();
        retry.keep_protecting();
        assert_eq!(retry.step().0, RETRY_PROTECTED);
        assert_eq!(retry.step().0, RETRY_PROTECTED);
        retry.reset();
        for _ in 0..12 {
            assert!(retry.step().0 <= RETRY_MAX);
        }
    }

    #[test]
    fn stop_or_reload_before_pipe_creation_skips_blocking_connect() {
        let stop = AtomicBool::new(true);
        assert!(!connect_if_current(&stop, "a", || "a".into(), || panic!("stop missed")));
        stop.store(false, Ordering::SeqCst);
        assert!(!connect_if_current(&stop, "a", || "b".into(), || panic!("reload missed")));
        assert!(connect_if_current(&stop, "a", || "a".into(), || true));
    }

    #[test]
    fn sleeping_is_interrupted_by_stop() {
        let stop = AtomicBool::new(false);
        assert!(sleep_interruptible(Duration::from_millis(20), &stop));
        stop.store(true, Ordering::SeqCst);
        let t = Instant::now();
        assert!(!sleep_interruptible(Duration::from_secs(5), &stop));
        assert!(t.elapsed() < Duration::from_secs(1), "a Stop must not wait for the whole delay");
    }

    #[test]
    fn client_image_and_integrity_checks() {
        let dir = Path::new(r"C:\Program Files\ofVPN");
        assert!(matches_allowed_client(Path::new(r"C:\Program Files\ofVPN\ofvpn.exe"), dir));
        assert!(matches_allowed_client(Path::new(r"\\?\C:\program files\ofvpn\OFVPN.EXE"), dir));
        assert!(!matches_allowed_client(Path::new(r"C:\Users\alice\Downloads\ofvpn.exe"), dir));
        assert!(!matches_allowed_client(Path::new(r"C:\Program Files\ofVPN\evil.exe"), dir));
        assert!(!matches_allowed_client(Path::new(r"C:\Program Files\ofVPN\sub\ofvpn.exe"), dir));

        assert!(!integrity_rid_allowed(0x0000));
        assert!(!integrity_rid_allowed(0x1000));
        assert!(integrity_rid_allowed(0x2000));
        assert!(integrity_rid_allowed(0x3000));
        assert!(integrity_rid_allowed(0x4000));
    }

    #[cfg(windows)]
    #[test]
    fn current_process_token_and_image_queries_succeed() {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let cur = unsafe { GetCurrentProcess() };
        verify_process_token(cur).expect("test runner should run at Medium+ integrity outside AppContainer");
        let img = query_process_image(cur).expect("current process image path should resolve");
        let exe = std::env::current_exe().unwrap();
        assert_eq!(normalize_win_path(&img), normalize_win_path(&exe));
        assert!(!matches_allowed_client(&img, Path::new(r"C:\Program Files\ofVPN")));
    }
}
