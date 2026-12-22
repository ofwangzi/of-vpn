//! OS integration for the unprivileged client. Windows parts NEED REAL-WINDOWS TESTING.

/// String SID of the current (unelevated) user, e.g. `S-1-5-21-…-1001`.
#[cfg(windows)]
pub fn current_user_sid() -> Result<String, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return Err("OpenProcessToken failed".into());
        }
        let mut len = 0u32;
        GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        let ok = GetTokenInformation(tok, TokenUser, buf.as_mut_ptr() as _, len, &mut len);
        CloseHandle(tok);
        if ok == 0 {
            return Err("GetTokenInformation failed".into());
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
            return Err("ConvertSidToStringSidW failed".into());
        }
        let mut n = 0;
        while *s.add(n) != 0 {
            n += 1;
        }
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
        LocalFree(s as _);
        Ok(out)
    }
}

/// 安装/修复核心服务: runs `ofvpn-service.exe install --user-sid <me>` elevated (UAC prompt)
/// and waits for it. The service side is idempotent: it creates the service, or repairs an
/// existing one (binary path, start type, recovery, owner SID) and starts it if stopped.
///
/// Errors are distinct Chinese sentences, classified by `user_error`: UAC declined (nothing was
/// changed), installer not found / could not start, installer failed (exit code), timeout.
#[cfg(windows)]
pub fn install_service(install_dir: &std::path::Path) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
    let sid = current_user_sid()?;
    let exe_path = install_dir.join("ofvpn-service.exe");
    if !exe_path.is_file() {
        return Err("核心服务安装失败（找不到 ofvpn-service.exe）".into());
    }
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let exe = w(&exe_path.to_string_lossy());
    let params = w(&format!("install --user-sid {sid}"));
    let verb = w("runas");
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = exe.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                return Err("需要管理员授权才能安装或修复 ofVPN 核心服务（UAC 被拒绝）".into());
            }
            return Err(format!("核心服务安装失败（无法启动安装程序，错误 {err}）"));
        }
        if info.hProcess.is_null() {
            return Err("核心服务安装失败（没有拿到安装进程）".into());
        }
        let waited = WaitForSingleObject(info.hProcess, 120_000);
        let mut code = 1u32;
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        if waited != WAIT_OBJECT_0 {
            return Err("核心服务安装失败（超时）".into());
        }
        if code != 0 {
            return Err(ofvpn_core::user_error::install_exit_message(code));
        }
    }
    Ok(())
}

/// HKCU Run key (per-user, no elevation).
#[cfg(windows)]
pub fn set_autostart(enable: bool) -> Result<(), String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{RegDeleteKeyValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let key = w(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let name = w("ofVPN");
    unsafe {
        if enable {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let cmd = w(&format!("\"{}\" --tray", exe.display()));
            let rc = RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                cmd.as_ptr() as _,
                (cmd.len() * 2) as u32,
            );
            if rc != ERROR_SUCCESS {
                return Err(format!("autostart: {rc}"));
            }
        } else {
            RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr());
        }
    }
    Ok(())
}

// Repair only a missing per-user entry, and only when launched from the
// installer-owned Program Files location. Never overwrite the Windows/user
// startup policy, an existing Run value, or register a dev/portable build.
#[cfg(windows)]
pub fn repair_missing_installed_autostart() -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let Some(root) = std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles")) else {
        return Ok(());
    };
    let installed = std::path::PathBuf::from(root).join("ofVPN").join("ofvpn.exe");
    let installed = match installed.canonicalize() {
        Ok(path) => path,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let exe = exe.canonicalize().map_err(|e| e.to_string())?;
    if !exe.to_string_lossy().eq_ignore_ascii_case(&installed.to_string_lossy()) {
        return Ok(());
    }
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let key = w(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let name = w("ofVPN");
    let mut bytes = 0;
    let rc = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ,
            std::ptr::null_mut(), std::ptr::null_mut(), &mut bytes)
    };
    match rc {
        ERROR_SUCCESS => Ok(()),
        ERROR_FILE_NOT_FOUND => set_autostart(true),
        _ => Err(format!("cannot check autostart registration: {rc}")),
    }
}

/// How long to wait for a core service that does not answer before offering the elevated
/// install / repair. Only asks the service manager for the state; needs no elevation.
#[cfg(windows)]
pub fn service_start_wait() -> std::time::Duration {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_SERVICE_DOES_NOT_EXIST};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    };
    // Restoring protection after a crash can delay the pipe while the service is already up.
    const STARTING: std::time::Duration = std::time::Duration::from_secs(15);
    // Stopped or unknown: the service manager may be about to start it (sign-in, crash restart).
    const UNCERTAIN: std::time::Duration = std::time::Duration::from_secs(5);
    let name: Vec<u16> = "ofVPNCore".encode_utf16().chain(Some(0)).collect();
    // SAFETY: the name is NUL-terminated and outlives the calls; every handle opened is closed once.
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return UNCERTAIN;
        }
        let service = OpenServiceW(manager, name.as_ptr(), SERVICE_QUERY_STATUS);
        let wait = if service.is_null() {
            if GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST { std::time::Duration::ZERO } else { UNCERTAIN }
        } else {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let known = QueryServiceStatus(service, &mut status) != 0;
            CloseServiceHandle(service);
            if known && matches!(status.dwCurrentState, SERVICE_START_PENDING | SERVICE_RUNNING) {
                STARTING
            } else {
                UNCERTAIN
            }
        };
        CloseServiceHandle(manager);
        wait
    }
}

#[cfg(not(windows))]
pub fn install_service(_install_dir: &std::path::Path) -> Result<(), String> {
    Err("core service install is Windows-only (use `ofvpn-service dev` on Linux)".into())
}

#[cfg(not(windows))]
pub fn set_autostart(_enable: bool) -> Result<(), String> {
    Ok(()) // no-op outside Windows
}

#[cfg(windows)]
pub const CLIPBOARD_READER_ARG: &str = "--read-clipboard";
#[cfg(windows)]
const MAX_CLIPBOARD_UTF16: usize = 2 * 1024 * 1024;

#[cfg(windows)]
pub fn read_clipboard_text(app_exe: &std::path::Path) -> Option<String> {
    #[cfg(any(test, debug_assertions))]
    if let Some(path) = std::env::var_os("OFVPN_DEV_CLIPBOARD_FILE") {
        return std::fs::read_to_string(path).ok();
    }
    let mut command = std::process::Command::new(app_exe);
    command.arg(CLIPBOARD_READER_ARG);
    match collect_clipboard_reader(&mut command, 3_000) {
        Ok(text) if !text.is_empty() => Some(text),
        Ok(_) => None,
        Err(error) => {
            log::warn!("clipboard reader: {error}");
            None
        }
    }
}

#[cfg(windows)]
fn collect_clipboard_reader(command: &mut std::process::Command, timeout_ms: u32) -> std::io::Result<String> {
    use std::io::{self, Read};
    use std::os::windows::{io::AsRawHandle, process::CommandExt};
    use std::process::Stdio;
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{WaitForSingleObject, CREATE_NO_WINDOW};

    let mut child = command
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    // Drain concurrently so long clipboard text cannot block the child on a full pipe.
    let reader = std::thread::spawn(move || {
        const MAX_BYTES: u64 = (3 * MAX_CLIPBOARD_UTF16) as u64;
        let mut text = String::new();
        let size = stdout.take(MAX_BYTES + 1).read_to_string(&mut text)?;
        if size as u64 > MAX_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "clipboard text is too large"));
        }
        Ok(text)
    });
    let waited = unsafe { WaitForSingleObject(child.as_raw_handle() as _, timeout_ms) };
    if waited != WAIT_OBJECT_0 {
        let error = if waited == WAIT_TIMEOUT {
            io::Error::new(io::ErrorKind::TimedOut, "clipboard reader timed out")
        } else {
            io::Error::last_os_error()
        };
        if child.kill().is_ok() {
            let _ = child.wait();
        }
        let _ = reader.join();
        return Err(error);
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(io::Error::other(format!("clipboard reader exited with {status}")));
    }
    reader.join().map_err(|_| io::Error::other("clipboard output reader failed"))?
}

#[cfg(windows)]
pub fn write_clipboard_reader_reply() -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(any(test, debug_assertions))]
    let text = match std::env::var_os("OFVPN_DEV_CLIPBOARD_FILE") {
        Some(path) => Some(std::fs::read_to_string(path)?),
        None => read_windows_clipboard_text(),
    };
    #[cfg(not(any(test, debug_assertions)))]
    let text = read_windows_clipboard_text();
    if let Some(text) = text {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(text.as_bytes())?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(windows)]
fn read_windows_clipboard_text() -> Option<String> {
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let h = GetClipboardData(CF_UNICODETEXT);
        let out = if h.is_null() {
            None
        } else {
            let p = GlobalLock(h as _) as *const u16;
            if p.is_null() {
                None
            } else {
                let max = (GlobalSize(h as _) / 2).min(MAX_CLIPBOARD_UTF16);
                let mut n = 0;
                while n < max && *p.add(n) != 0 {
                    n += 1;
                }
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
                GlobalUnlock(h as _);
                Some(s)
            }
        };
        CloseClipboard();
        out
    }
}

/// Non-Windows: development hook only (`OFVPN_DEV_CLIPBOARD_FILE`).
#[cfg(not(windows))]
pub fn read_clipboard_text(_app_exe: &std::path::Path) -> Option<String> {
    std::env::var_os("OFVPN_DEV_CLIPBOARD_FILE").and_then(|p| std::fs::read_to_string(p).ok())
}

/// Puts text on the clipboard, excluded from Windows clipboard history / cloud sync
/// (`ExcludeClipboardContentFromMonitorProcessing`). NEEDS REAL-WINDOWS TESTING.
#[cfg(windows)]
pub fn write_clipboard_text(text: &str) -> Result<(), String> {
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    const CF_UNICODETEXT: u32 = 13;
    let w: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("clipboard busy".into());
        }
        EmptyClipboard();
        let h = GlobalAlloc(GMEM_MOVEABLE, w.len() * 2);
        if h.is_null() {
            CloseClipboard();
            return Err("GlobalAlloc failed".into());
        }
        let p = GlobalLock(h) as *mut u16;
        std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
        GlobalUnlock(h);
        SetClipboardData(CF_UNICODETEXT, h as _);
        let name: Vec<u16> = "ExcludeClipboardContentFromMonitorProcessing".encode_utf16().chain(Some(0)).collect();
        let fmt = RegisterClipboardFormatW(name.as_ptr());
        if fmt != 0 {
            let z = GlobalAlloc(GMEM_MOVEABLE, 1);
            if !z.is_null() {
                SetClipboardData(fmt, z as _);
            }
        }
        CloseClipboard();
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn write_clipboard_text(text: &str) -> Result<(), String> {
    match std::env::var_os("OFVPN_DEV_CLIPBOARD_FILE") {
        Some(p) => std::fs::write(p, text).map_err(|e| e.to_string()),
        None => Err("clipboard not available on this platform build".into()),
    }
}

/// Can this machine send IPv6 traffic to the internet at all?
///
/// A UDP `connect` only performs a route lookup — **no packet leaves the machine** — so this
/// answers "is there a global IPv6 route" without touching the network. A host with only a
/// link-local / ULA address (or IPv6 switched off on the adapter) fails immediately with
/// ENETUNREACH, which is exactly the case the tunnel must not pretend to handle: with 使用 IPv6
/// on, mainland IPv6 destinations are sent `direct` out the physical NIC and every dial dies with
/// "unreachable network" (seen in the field, 2026-11-16).
pub fn has_global_ipv6() -> bool {
    use std::net::UdpSocket;
    // Any global unicast address works as the probe target: what matters is that a default route
    // exists, not that this particular host answers (nothing is sent). A documentation-range
    // address would be filtered by some stacks, so a real public resolver is used.
    UdpSocket::bind("[::]:0").and_then(|s| s.connect("[2001:4860:4860::8888]:53")).is_ok()
}

/// An HWND_MESSAGE window does not receive broadcasts. Subscribe explicitly instead;
/// both native callbacks feed the controller's existing leading/trailing debounce.
#[cfg(windows)]
mod network_watcher {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::{mpsc, Arc, Mutex};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    use windows_sys::Win32::System::Power::{
        RegisterSuspendResumeNotification, UnregisterSuspendResumeNotification, DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
        HPOWERNOTIFY,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND,
    };

    struct Watcher {
        tx: mpsc::Sender<&'static str>,
        worker: std::thread::JoinHandle<()>,
    }
    static WATCHER: Mutex<Option<Watcher>> = Mutex::new(None);

    // No pointer to Rust-owned context crosses either callback boundary. Keep
    // potentially blocking work (including cancellation) off OS callback threads.
    fn notify(reason: &'static str) {
        if let Some(watcher) = WATCHER.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = watcher.tx.send(reason);
        }
    }

    unsafe extern "system" fn interface_changed(
        _: *const c_void,
        _: *const MIB_IPINTERFACE_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        notify("network");
    }

    unsafe extern "system" fn power_changed(_: *const c_void, event: u32, _: *const c_void) -> u32 {
        if matches!(event, PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND) {
            notify("power");
        }
        0
    }

    struct Notifications {
        power: HPOWERNOTIFY,
        interface: HANDLE,
    }

    impl Notifications {
        fn register(params: &mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS) -> Self {
            // SAFETY: the descriptor stays alive on the worker until both registrations are dropped.
            let power = unsafe { RegisterSuspendResumeNotification(std::ptr::from_mut(params).cast(), DEVICE_NOTIFY_CALLBACK) };
            if power == 0 {
                log::warn!("RegisterSuspendResumeNotification failed: {}", std::io::Error::last_os_error());
            }
            let mut interface = null_mut();
            let rc = unsafe { NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_changed), null(), 0, &mut interface) };
            if rc != 0 {
                log::warn!("NotifyIpInterfaceChange failed: {rc}");
                interface = null_mut();
            }
            Self { power, interface }
        }
    }

    impl Drop for Notifications {
        fn drop(&mut self) {
            if self.power != 0 && unsafe { UnregisterSuspendResumeNotification(self.power) } == 0 {
                log::warn!("UnregisterSuspendResumeNotification failed: {}", std::io::Error::last_os_error());
            }
            if !self.interface.is_null() {
                let rc = unsafe { CancelMibChangeNotify2(self.interface) };
                if rc != 0 {
                    log::warn!("CancelMibChangeNotify2 failed: {rc}");
                }
            }
        }
    }

    pub fn spawn_network_watcher(on_change: Arc<dyn Fn(&'static str) + Send + Sync>) {
        let mut slot = WATCHER.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut params = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(power_changed), Context: null_mut() };
            let _notifications = Notifications::register(&mut params);
            for reason in rx {
                on_change(reason);
            }
        });
        *slot = Some(Watcher { tx, worker });
    }

    pub fn stop_network_watcher() {
        // Drop the lock before waiting; Windows may be finishing a callback.
        let watcher = WATCHER.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(Watcher { tx, worker }) = watcher {
            drop(tx);
            let _ = worker.join();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use windows_sys::Win32::UI::WindowsAndMessaging::PBT_APMSUSPEND;

        #[test]
        fn windows_accepts_power_notification_registration_and_teardown() {
            let mut params = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(power_changed), Context: null_mut() };
            let mut registration = Notifications::register(&mut params);
            assert_ne!(registration.power, 0);
            let power = std::mem::take(&mut registration.power);
            assert_ne!(unsafe { UnregisterSuspendResumeNotification(power) }, 0);
        }

        #[test]
        fn one_watcher_dispatches_only_resume_and_interface_events_then_stops() {
            let (tx, rx) = mpsc::channel();
            spawn_network_watcher(Arc::new(move |reason| { let _ = tx.send(reason); }));
            spawn_network_watcher(Arc::new(|_| panic!("duplicate watcher")));
            unsafe {
                power_changed(null(), PBT_APMSUSPEND, null());
                power_changed(null(), PBT_APMRESUMEAUTOMATIC, null());
                power_changed(null(), PBT_APMRESUMESUSPEND, null());
                interface_changed(null(), null(), 0);
            }
            stop_network_watcher();
            stop_network_watcher();
            let events: Vec<_> = rx.try_iter().collect();
            assert_eq!(events.iter().filter(|&&reason| reason == "power").count(), 2);
            assert!(events.contains(&"network"));
            assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected)));
        }
    }
}

#[cfg(windows)]
pub use network_watcher::{spawn_network_watcher, stop_network_watcher};

#[cfg(not(windows))]
pub fn spawn_network_watcher(_on_change: std::sync::Arc<dyn Fn(&'static str) + Send + Sync>) {}

#[cfg(not(windows))]
pub fn stop_network_watcher() {}

/// 判断网卡别名或描述是否属于其他代理软件创建的活跃 TUN 虚拟网卡（显式排除 `ofVPN` 自身网卡）。
pub fn is_conflicting_tun_adapter(alias: &str, desc: &str) -> bool {
    let a = alias.to_ascii_lowercase();
    let d = desc.to_ascii_lowercase();
    if a.contains("ofvpn") || d.contains("ofvpn") {
        return false;
    }
    const TUN_PATTERNS: &[&str] = &[
        "clash",
        "mihomo",
        "flclash",
        "wintun",
        "sing-box",
        "singbox",
        "v2rayn",
        "nekoray",
        "nekobox",
        "hiddify",
    ];
    TUN_PATTERNS.iter().any(|p| a.contains(p) || d.contains(p))
}

/// 检测系统当前是否存在处于 `Up` 状态的其他代理软件虚拟网卡；若命中则返还可读标识。
/// 大小写不敏感判断该网卡是否为已显式配置的共存网卡。
#[cfg(any(windows, test))]
fn is_allowed_split_interface(alias: &str, allowed_interface: Option<&str>) -> bool {
    allowed_interface.is_some_and(|allowed| {
        alias.eq_ignore_ascii_case(allowed) || alias.to_lowercase() == allowed.to_lowercase()
    })
}

#[cfg(windows)]
pub fn detect_conflicting_tun(allowed_interface: Option<&str>) -> Option<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    fn utf16_z(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len]).trim().to_string()
    }

    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return None;
        }
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        let found = rows.iter().find_map(|row| {
            if row.OperStatus != IfOperStatusUp {
                return None;
            }
            let alias = utf16_z(&row.Alias);
            let desc = utf16_z(&row.Description);
            if !is_allowed_split_interface(&alias, allowed_interface) && is_conflicting_tun_adapter(&alias, &desc) {
                Some(if !alias.is_empty() { alias } else { desc })
            } else {
                None
            }
        });
        FreeMibTable(table as *const _);
        found
    }
}

#[cfg(not(windows))]
pub fn detect_conflicting_tun(_allowed_interface: Option<&str>) -> Option<String> {
    None
}

/// 外链白名单校验：仅允许打开官方 GitHub 仓库及其 Issues / Releases 页面，防止任意 URI scheme 注入。
pub fn is_allowed_external_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4096
        || trimmed.chars().any(|c| c.is_control() || matches!(c, '"' | '\'' | '<' | '>'))
    {
        return false;
    }
    const PREFIX: &str = "https://github.com/ofwangzi/of-vpn";
    if trimmed == PREFIX {
        return true;
    }
    trimmed
        .strip_prefix(PREFIX)
        .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('?'))
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// 使用系统默认浏览器打开白名单内的外链（非 Windows 开发构建返回明确错误，避免误触本地桌面）。
#[cfg(windows)]
pub fn open_external_url(url: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    if !is_allowed_external_url(url) {
        return Err("external URL is outside allowlist".into());
    }
    let verb = wide("open");
    let target = wide(url.trim());
    let h = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (h as isize) <= 32 {
        return Err(format!("ShellExecuteW open failed (code {})", h as isize));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn open_external_url(url: &str) -> Result<(), String> {
    if !is_allowed_external_url(url) {
        return Err("external URL is outside allowlist".into());
    }
    Err("opening external URLs is only supported on Windows".into())
}

/// 提权启动本地已验签的 NSIS 更新安装程序（传入 `/UPDATE`）。
/// 调用方应先通过 `updater::verify_and_lock_installer_before_exec` 持有 `FILE_SHARE_READ` 句柄，
/// 在 `ShellExecuteExW` 完成提权与进程创建前阻止同权限进程替换安装包文件。
#[cfg(windows)]
pub fn launch_installer_update(path: &std::path::Path) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    if !path.is_file()
        || path.extension().and_then(|s| s.to_str()).is_none_or(|e| !e.eq_ignore_ascii_case("exe"))
    {
        return Err("installer file missing or not an .exe".into());
    }
    let verb = wide("runas");
    let file = wide(&path.to_string_lossy());
    let params = wide("/UPDATE");
    let dir = path.parent().map(|d| wide(&d.to_string_lossy())).unwrap_or_default();
    let dir_ptr = if dir.is_empty() { std::ptr::null() } else { dir.as_ptr() };
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.lpDirectory = dir_ptr;
        info.nShow = SW_SHOWNORMAL;
        if ShellExecuteExW(&mut info) == 0 {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                return Err("update elevation cancelled by user (UAC)".into());
            }
            return Err(format!("ShellExecuteExW runas failed (code {err})"));
        }
        if !info.hProcess.is_null() {
            CloseHandle(info.hProcess);
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn launch_installer_update(path: &std::path::Path) -> Result<(), String> {
    if !path.is_file() {
        return Err("installer file missing".into());
    }
    Err("installer launch is only supported on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::{is_allowed_external_url, is_conflicting_tun_adapter};

    #[cfg(windows)]
    #[test]
    fn clipboard_reader_rejects_output_when_child_fails() {
        let mut command = std::process::Command::new("cmd.exe");
        command.args(["/D", "/C", "echo partial data & exit /b 23"]);
        let error = super::collect_clipboard_reader(&mut command, 3_000).unwrap_err();
        assert!(error.to_string().contains("23"), "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn clipboard_reader_collects_text_from_a_successful_child() {
        let mut command = std::process::Command::new("cmd.exe");
        command.args(["/D", "/C", "echo clipboard sample"]);
        let text = super::collect_clipboard_reader(&mut command, 3_000).unwrap();
        assert_eq!(text, "clipboard sample\r\n");
    }

    #[cfg(windows)]
    #[test]
    fn clipboard_reader_times_out_when_child_does_not_respond() {
        let mut command = std::process::Command::new("powershell.exe");
        command.args(["-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 30"]);
        let error = super::collect_clipboard_reader(&mut command, 100).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn tun_conflict_classifier_spares_ofvpn_and_physical_nics() {
        assert!(!is_conflicting_tun_adapter("ofVPN", "Wintun Userspace Tunnel"));
        assert!(!is_conflicting_tun_adapter("WLAN", "ofVPN Virtual Adapter"));
        assert!(!is_conflicting_tun_adapter("以太网", "Intel(R) Ethernet Connection"));
        assert!(!is_conflicting_tun_adapter("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter"));
        assert!(is_conflicting_tun_adapter("Mihomo", "Wintun Userspace Tunnel"));
        assert!(is_conflicting_tun_adapter("Clash", "Meta Tunnel"));
        assert!(is_conflicting_tun_adapter("utun5", "FlClash Core Adapter"));
        assert!(is_conflicting_tun_adapter("tun0", "Wintun Userspace Tunnel"));
    }

    #[test]
    fn external_url_allowlist_blocks_arbitrary_schemes_and_hosts() {
        assert!(is_allowed_external_url("https://github.com/ofwangzi/of-vpn"));
        assert!(is_allowed_external_url("https://github.com/ofwangzi/of-vpn/releases/latest"));
        assert!(is_allowed_external_url("https://github.com/ofwangzi/of-vpn/issues/new?title=bug"));
        assert!(!is_allowed_external_url("https://github.com/ofwangzi/of-vpn-evil"));
        assert!(!is_allowed_external_url("https://evil.example/https://github.com/ofwangzi/of-vpn"));
        assert!(!is_allowed_external_url("file:///C:/Windows/System32/cmd.exe"));
        assert!(!is_allowed_external_url("javascript:alert(1)"));
    }

    #[test]
    fn allowed_split_interface_matching_is_case_insensitive() {
        assert!(super::is_allowed_split_interface("Ethernet", Some("ethernet")));
        assert!(super::is_allowed_split_interface("Wi-Fi", Some("WI-FI")));
        assert!(super::is_allowed_split_interface("公司 VPN", Some("公司 vpn")));
        assert!(!super::is_allowed_split_interface("Ethernet 2", Some("Ethernet")));
        assert!(!super::is_allowed_split_interface("Ethernet", None));
    }
}
