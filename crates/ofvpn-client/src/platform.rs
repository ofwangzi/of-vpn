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
        if (len as usize) < std::mem::size_of::<TOKEN_USER>() {
            let error = std::io::Error::last_os_error();
            CloseHandle(tok);
            return Err(format!("GetTokenInformation size failed: {error}"));
        }
        // TOKEN_USER contains a pointer, so a byte buffer need not be aligned enough.
        let mut buf = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
        let ok = GetTokenInformation(tok, TokenUser, buf.as_mut_ptr() as _, len, &mut len);
        let error = std::io::Error::last_os_error();
        CloseHandle(tok);
        if ok == 0 {
            return Err(format!("GetTokenInformation failed: {error}"));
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
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
    let sid = current_user_sid()?;
    let exe_path = std::path::absolute(install_dir.join("ofvpn-service.exe")).map_err(|e| e.to_string())?;
    if !exe_path.is_file() {
        return Err("核心服务安装失败（找不到 ofvpn-service.exe）".into());
    }
    let exe = wide_path(&exe_path);
    let params = wide(&format!("install --user-sid {sid}"));
    let verb = wide("runas");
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
        let error = if waited == WAIT_TIMEOUT {
            Some("核心服务安装失败（超时）".to_owned())
        } else if waited != WAIT_OBJECT_0 || GetExitCodeProcess(info.hProcess, &mut code) == 0 {
            Some(format!("核心服务安装失败（无法取得安装结果，错误 {}）", GetLastError()))
        } else {
            None
        };
        CloseHandle(info.hProcess);
        if let Some(error) = error {
            return Err(error);
        }
        if code != 0 {
            return Err(ofvpn_core::user_error::install_exit_message(code));
        }
    }
    Ok(())
}

/// Quotes the executable for the Windows Run key. Invalid paths produce no command.
pub fn format_autostart_cmd(exe: &std::path::Path) -> String {
    let Some(raw) = exe.to_str() else { return String::new() };
    if raw.is_empty() || raw.contains('"') || raw.contains(char::is_control) || raw.ends_with(['/', '\\']) {
        return String::new();
    }
    // Extended UNC paths need their two leading backslashes restored.
    let clean = match raw.strip_prefix(r"\\?\") {
        Some(s) if s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(r"UNC\")) => format!(r"\\{}", &s[4..]),
        Some(s) if s.as_bytes().get(1..3) == Some(br":\") => s.to_owned(),
        _ => raw.to_owned(),
    };
    format!("\"{clean}\" --tray")
}

#[cfg(any(windows, test))]
fn checked_autostart_cmd(exe: &std::path::Path) -> Result<String, String> {
    let cmd = format_autostart_cmd(exe);
    if cmd.is_empty() {
        return Err("invalid autostart executable path".into());
    }
    if cmd.encode_utf16().count() > 260 {
        return Err("autostart command exceeds the Windows Run key limit".into());
    }
    Ok(cmd)
}

/// HKCU Run key (per-user, no elevation).
#[cfg(windows)]
pub fn set_autostart(enable: bool) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{RegDeleteKeyValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let key = w(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let name = w("ofVPN");
    unsafe {
        if enable {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let cmd = w(&checked_autostart_cmd(&exe)?);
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
            let rc = RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr());
            if !matches!(rc, ERROR_SUCCESS | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
                return Err(format!("autostart: {rc}"));
            }
        }
    }
    Ok(())
}

// Repair only a missing per-user entry, and only when launched from the
// installer-owned Program Files location. Never overwrite the Windows/user
// startup policy, an existing Run value, or register a dev/portable build.
#[cfg(windows)]
pub fn repair_missing_installed_autostart() -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_NOEXPAND, RRF_RT_ANY};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let Some(root) = ["ProgramW6432", "ProgramFiles"]
        .into_iter()
        .filter_map(std::env::var_os)
        .find(|p| std::path::Path::new(p).is_absolute())
    else {
        return Ok(());
    };
    let installed = std::path::PathBuf::from(root).join("ofVPN").join("ofvpn.exe");
    let installed = match installed.canonicalize() {
        Ok(path) => path,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let exe = exe.canonicalize().map_err(|e| e.to_string())?;
    if !exe.as_os_str().eq_ignore_ascii_case(installed.as_os_str()) {
        return Ok(());
    }
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let key = w(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let name = w("ofVPN");
    let mut bytes = 0;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_ANY | RRF_NOEXPAND,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut bytes,
        )
    };
    match rc {
        ERROR_SUCCESS => Ok(()),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => set_autostart(true),
        _ => Err(format!("cannot check autostart registration: {rc}")),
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
#[cfg(any(windows, test))]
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
    use std::io;
    use std::os::windows::{io::AsRawHandle, process::CommandExt};
    use std::process::Stdio;
    use std::time::{Duration, Instant};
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
    let started = Instant::now();
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = sender.send(read_clipboard_reply(stdout));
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
        return Err(error);
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(io::Error::other(format!("clipboard reader exited with {status}")));
    }
    // A descendant can inherit the pipe and keep it open even after the
    // reader process exits. Waiting for EOF must respect the same deadline.
    let remaining = Duration::from_millis(u64::from(timeout_ms)).saturating_sub(started.elapsed());
    receiver.recv_timeout(remaining).map_err(|error| match error {
        std::sync::mpsc::RecvTimeoutError::Timeout => {
            io::Error::new(io::ErrorKind::TimedOut, "clipboard output timed out")
        }
        std::sync::mpsc::RecvTimeoutError::Disconnected => io::Error::other("clipboard output reader failed"),
    })?
}

#[cfg(any(windows, test))]
fn read_clipboard_reply(stdout: impl std::io::Read) -> std::io::Result<String> {
    use std::io::{self, Read};
    const MAX_BYTES: u64 = (3 * MAX_CLIPBOARD_UTF16) as u64;
    let mut text = String::new();
    let size = stdout.take(MAX_BYTES + 1).read_to_string(&mut text)?;
    if size as u64 > MAX_BYTES || text.encode_utf16().count() > MAX_CLIPBOARD_UTF16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "clipboard text is too large"));
    }
    Ok(text)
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
                let max = (GlobalSize(h as _) / 2).min(MAX_CLIPBOARD_UTF16 + 1);
                // Only expose the initialized text prefix as a slice. GlobalSize
                // may include unused allocation bytes after the terminator.
                let end = (0..max).find(|&n| *p.add(n) == 0);
                let text = end.and_then(|n| clipboard_string(std::slice::from_raw_parts(p, n + 1)));
                GlobalUnlock(h as _);
                text
            }
        };
        CloseClipboard();
        out
    }
}

#[cfg(any(windows, test))]
fn clipboard_string(units: &[u16]) -> Option<String> {
    // CF_UNICODETEXT is NUL-terminated. Missing terminators and split surrogate
    // pairs must not be turned into valid-looking partial clipboard text.
    let n = units.iter().take(MAX_CLIPBOARD_UTF16 + 1).position(|&u| u == 0)?;
    String::from_utf16(&units[..n]).ok()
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
    use windows_sys::Win32::Foundation::{GlobalFree, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT};
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, HWND_MESSAGE};

    // Windows takes ownership of a movable allocation only on successful publication.
    struct Block(HGLOBAL);
    impl Block {
        fn allocate(bytes: usize) -> Result<Self, String> {
            let h = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes) };
            if h.is_null() {
                return Err("clipboard allocation failed".into());
            }
            Ok(Self(h))
        }

        fn publish(self, format: u32) -> Result<(), String> {
            if unsafe { SetClipboardData(format, self.0 as _) }.is_null() {
                return Err(format!("SetClipboardData failed: {}", std::io::Error::last_os_error()));
            }
            std::mem::forget(self);
            Ok(())
        }
    }
    impl Drop for Block {
        fn drop(&mut self) {
            unsafe {
                GlobalFree(self.0);
            }
        }
    }

    const CF_UNICODETEXT: u32 = 13;
    if text.contains('\0') || text.encode_utf16().count() > MAX_CLIPBOARD_UTF16 {
        return Err("invalid or oversized clipboard text".into());
    }
    let w = wide(text);
    let data = Block::allocate(w.len() * 2)?;
    let marker = Block::allocate(4)?;
    unsafe {
        let p = GlobalLock(data.0) as *mut u16;
        if p.is_null() {
            return Err("clipboard memory lock failed".into());
        }
        std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
        GlobalUnlock(data.0);
        let fmt = RegisterClipboardFormatW(wide("ExcludeClipboardContentFromMonitorProcessing").as_ptr());
        if fmt == 0 {
            return Err("clipboard history exclusion unavailable".into());
        }

        // EmptyClipboard assigns ownership to the window passed to OpenClipboard.
        // A null owner cannot reliably publish data.
        let owner = CreateWindowExW(
            0,
            wide("STATIC").as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        if owner.is_null() {
            return Err("clipboard owner creation failed".into());
        }
        let result = if OpenClipboard(owner) == 0 {
            Err("clipboard busy".into())
        } else {
            let result = if EmptyClipboard() == 0 {
                Err("EmptyClipboard failed".into())
            } else {
                // Never publish text if the exclusion marker was rejected.
                marker.publish(fmt).and_then(|()| data.publish(CF_UNICODETEXT))
            };
            let closed = CloseClipboard();
            if closed == 0 && result.is_ok() {
                Err("CloseClipboard failed".into())
            } else {
                result
            }
        };
        DestroyWindow(owner);
        result
    }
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

/// 监听 Windows 网卡变更（`NotifyIpInterfaceChange`）和系统睡眠唤醒事件（`WM_POWERBROADCAST`）。
#[cfg(windows)]
pub fn spawn_network_watcher(on_change: std::sync::Arc<dyn Fn(&'static str) + Send + Sync>) {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, GetWindowLongPtrW,
        RegisterClassW, SetWindowLongPtrW, TranslateMessage, GWLP_USERDATA, MSG, PBT_APMRESUMEAUTOMATIC,
        PBT_APMRESUMESUSPEND, WM_POWERBROADCAST, WNDCLASSW,
    };

    type Cb = std::sync::Arc<dyn Fn(&'static str) + Send + Sync>;

    unsafe extern "system" fn ip_iface_cb(
        ctx: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _ty: MIB_NOTIFICATION_TYPE,
    ) {
        if ctx.is_null() {
            return;
        }
        let cb = &*(ctx as *const Cb);
        cb("network");
    }

    unsafe extern "system" fn power_wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if msg == WM_POWERBROADCAST {
            let ev = wparam as u32;
            if ev == PBT_APMRESUMEAUTOMATIC || ev == PBT_APMRESUMESUSPEND {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Cb;
                if !ptr.is_null() {
                    (*ptr)("power");
                }
            }
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    let cb_net = on_change.clone();
    std::thread::spawn(move || unsafe {
        let mut handle: HANDLE = std::ptr::null_mut();
        let ctx = Box::into_raw(Box::new(cb_net)) as *const c_void;
        let rc = NotifyIpInterfaceChange(AF_UNSPEC, Some(ip_iface_cb), ctx, false, &mut handle);
        if rc != 0 {
            let _ = Box::from_raw(ctx as *mut Cb);
            log::warn!("NotifyIpInterfaceChange failed: {rc}");
        }
    });

    std::thread::spawn(move || unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls: Vec<u16> = "OfvpnPowerWatcher\0".encode_utf16().collect();
        let wc = WNDCLASSW {
            lpfnWndProc: Some(power_wndproc),
            hInstance: hinst,
            lpszClassName: cls.as_ptr(),
            ..std::mem::zeroed()
        };
        if RegisterClassW(&wc) == 0
            && windows_sys::Win32::Foundation::GetLastError()
                != windows_sys::Win32::Foundation::ERROR_CLASS_ALREADY_EXISTS
        {
            log::warn!("RegisterClassW for power watcher failed");
            return;
        }
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            cls.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            // WM_POWERBROADCAST reaches hidden top-level windows, not message-only windows.
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            log::warn!("CreateWindowExW for power watcher failed");
            return;
        }
        let ctx = &on_change as *const Cb as isize;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        DestroyWindow(hwnd);
    });
}

#[cfg(not(windows))]
pub fn spawn_network_watcher(_on_change: std::sync::Arc<dyn Fn(&'static str) + Send + Sync>) {}

/// 判断网卡别名或描述是否属于其他代理软件创建的活跃 TUN 虚拟网卡（显式排除 `ofVPN` 自身网卡）。
pub fn is_conflicting_tun_adapter(alias: &str, desc: &str) -> bool {
    conflicting_tun_name(alias, desc, None).is_some()
}

/// The adapter-only preflight must not waive a named proxy as a manual split tunnel.
fn conflicting_tun_name<'a>(alias: &'a str, desc: &'a str, allowed_interface: Option<&str>) -> Option<&'a str> {
    use ofvpn_core::netguard::{adapter_kind, is_allowed_split_interface, AdapterKind};
    if alias.trim().eq_ignore_ascii_case("ofvpn") || desc.to_ascii_lowercase().contains("ofvpn") {
        return None;
    }
    match adapter_kind(alias, desc) {
        AdapterKind::Proxy(name) => Some(name),
        AdapterKind::Wintun if !is_allowed_split_interface(alias, allowed_interface) => {
            Some(if alias.is_empty() { desc } else { alias })
        }
        _ => None,
    }
}

#[cfg(any(windows, test))]
fn clash_process_name(exe: &str) -> Option<&'static str> {
    match exe.to_ascii_lowercase().as_str() {
        "clash party.exe" | "clash-party.exe" | "clashparty.exe" => Some("Clash Party"),
        "mihomo-smart.exe" => Some("Mihomo Smart"),
        "clash-verge.exe" | "verge-mihomo.exe" => Some("Clash Verge"),
        "flclash.exe" => Some("FlClash"),
        "clash.exe" | "clash-meta.exe" | "mihomo.exe" => Some("Clash / Mihomo"),
        _ => None,
    }
}

/// Best-effort display hint for an otherwise anonymous Wintun. A process alone
/// never triggers a conflict. Do not open processes or collect command lines.
#[cfg(windows)]
pub fn running_clash() -> Option<&'static str> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    // SAFETY: Toolhelp owns the snapshot until transferred to OwnedHandle.
    // dwSize describes the initialized entry buffer given to First/Next.
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return None;
        }
        let snapshot = OwnedHandle::from_raw_handle(raw);
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
        let mut found = None;
        while more != 0 {
            let end = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            if let Some(app) = clash_process_name(&String::from_utf16_lossy(&entry.szExeFile[..end])) {
                // Prefer the named desktop client over its shared core.
                if app != "Clash / Mihomo" && app != "Mihomo Smart" {
                    return Some(app);
                }
                found = Some(app);
            }
            more = Process32NextW(snapshot.as_raw_handle(), &mut entry);
        }
        found
    }
}

#[cfg(not(windows))]
pub fn running_clash() -> Option<&'static str> {
    None
}

/// 检测系统当前是否存在处于 `Up` 状态的其他代理软件虚拟网卡；若命中则返还可读标识。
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
            conflicting_tun_name(&alias, &desc, allowed_interface).map(str::to_owned)
        });
        FreeMibTable(table as *const _);
        found
    }
}

#[cfg(not(windows))]
pub fn detect_conflicting_tun(_allowed_interface: Option<&str>) -> Option<String> {
    None
}

/// 采集当前系统的网络适配器、路由表与系统代理快照，供 `ofvpn_core::netguard` 做确定性冲突与企业 VPN 分析。
#[cfg(windows)]
pub fn capture_network_snapshot() -> ofvpn_core::netguard::NetworkSnapshot {
    ofvpn_core::netguard::NetworkSnapshot {
        adapters: collect_windows_adapters(),
        routes: collect_windows_routes(),
        system_proxy: read_windows_system_proxy(),
    }
}

#[cfg(windows)]
fn collect_windows_adapters() -> Vec<ofvpn_core::netguard::AdapterInfo> {
    use ofvpn_core::netguard::AdapterInfo;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    for _ in 0..3 {
        let len_u64 = (size as usize).div_ceil(std::mem::size_of::<u64>()).max(1);
        buf.resize(len_u64, 0);
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_INCLUDE_PREFIX,
                std::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if rc == ERROR_SUCCESS {
            ok = true;
            break;
        }
        if rc != ERROR_BUFFER_OVERFLOW || size == 0 {
            log::warn!("GetAdaptersAddresses failed: {rc}");
            return Vec::new();
        }
    }
    if !ok || size == 0 {
        return Vec::new();
    }

    let mut adapters = Vec::new();
    unsafe {
        let mut cur: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !cur.is_null() {
            let a = &*cur;
            let if_index = a.Anonymous1.Anonymous.IfIndex;
            let index = if if_index != 0 { if_index } else { a.Ipv6IfIndex };
            let luid = a.Luid.Value;
            let alias = pwstr_to_string(a.FriendlyName.cast_const());
            let description = pwstr_to_string(a.Description.cast_const());
            let oper_up = a.OperStatus == IfOperStatusUp;

            let mut dns_servers = Vec::new();
            let mut dns_cur = a.FirstDnsServerAddress;
            while !dns_cur.is_null() {
                let node = &*dns_cur;
                if let Some(ip) = sockaddr_to_ip(node.Address.lpSockaddr.cast_const(), node.Address.iSockaddrLength) {
                    dns_servers.push(ip);
                }
                dns_cur = node.Next;
            }

            let mut dns_suffixes = Vec::new();
            let primary_suffix = pwstr_to_string(a.DnsSuffix.cast_const());
            if !primary_suffix.is_empty() {
                dns_suffixes.push(primary_suffix);
            }
            let mut suf_cur = a.FirstDnsSuffix;
            while !suf_cur.is_null() {
                let node = &*suf_cur;
                let s = utf16_z(&node.String);
                if !s.is_empty() && !dns_suffixes.iter().any(|e| e.eq_ignore_ascii_case(&s)) {
                    dns_suffixes.push(s);
                }
                suf_cur = node.Next;
            }

            let mut unicast_addrs = Vec::new();
            let mut uni_cur = a.FirstUnicastAddress;
            while !uni_cur.is_null() {
                let node = &*uni_cur;
                if let Some(ip) = sockaddr_to_ip(node.Address.lpSockaddr.cast_const(), node.Address.iSockaddrLength) {
                    unicast_addrs.push(ip);
                }
                uni_cur = node.Next;
            }

            adapters.push(AdapterInfo {
                index,
                luid,
                alias,
                description,
                oper_up,
                dns_servers,
                dns_suffixes,
                unicast_addrs,
            });
            cur = a.Next.cast_const();
        }
    }
    adapters
}

#[cfg(windows)]
fn collect_windows_routes() -> Vec<ofvpn_core::netguard::RouteEntry> {
    use ofvpn_core::netguard::RouteEntry;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2};
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let rc = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if rc != NO_ERROR || table.is_null() {
        log::warn!("GetIpForwardTable2 failed: {rc}");
        return Vec::new();
    }

    let mut routes = Vec::new();
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        routes.reserve(count);
        for row in rows {
            let Some(destination) = sockaddr_inet_to_ip(&row.DestinationPrefix.Prefix) else {
                continue;
            };
            let next_hop = sockaddr_inet_to_ip(&row.NextHop).unwrap_or(match destination {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            });
            routes.push(RouteEntry {
                interface_index: row.InterfaceIndex,
                interface_luid: row.InterfaceLuid.Value,
                destination,
                prefix_len: row.DestinationPrefix.PrefixLength,
                next_hop,
                metric: row.Metric,
            });
        }
        FreeMibTable(table.cast_const().cast());
    }
    routes
}

#[cfg(windows)]
fn read_windows_system_proxy() -> Option<ofvpn_core::netguard::SystemProxyInfo> {
    use ofvpn_core::netguard::SystemProxyInfo;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RRF_RT_REG_SZ};

    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable_name = wide("ProxyEnable");
    let server_name = wide("ProxyServer");

    let mut enable_val = 0u32;
    let mut enable_bytes = std::mem::size_of::<u32>() as u32;
    let enable_rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            enable_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut enable_val as *mut u32).cast(),
            &mut enable_bytes,
        )
    };
    let has_enable = enable_rc == ERROR_SUCCESS;

    let mut server_bytes = 0u32;
    let server_size_rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            server_name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut server_bytes,
        )
    };
    let server = if server_size_rc == ERROR_SUCCESS && server_bytes > 0 && server_bytes <= 64 * 1024 {
        let mut buf = vec![0u16; (server_bytes as usize).div_ceil(2)];
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                server_name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut server_bytes,
            )
        };
        if rc == ERROR_SUCCESS {
            let units = (server_bytes as usize / 2).min(buf.len());
            Some(utf16_z(&buf[..units]))
        } else {
            None
        }
    } else {
        None
    };

    if !has_enable && server.is_none() {
        return None;
    }
    Some(SystemProxyInfo { enabled: has_enable && enable_val != 0, server: server.unwrap_or_default() })
}

#[cfg(windows)]
fn utf16_z(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len]).trim().to_string()
}

/// 将以 NUL 结尾的宽字符串指针安全转换为 `String`；空指针返回空字符串。
#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    const MAX_LEN: usize = 4096;
    let mut len = 0usize;
    while len < MAX_LEN && *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len)).trim().to_string()
}

/// 从 `SOCKADDR` 指针提取 IPv4/IPv6 地址，使用 `read_unaligned` 避免未对齐指针解引用。
#[cfg(windows)]
unsafe fn sockaddr_to_ip(
    sa: *const windows_sys::Win32::Networking::WinSock::SOCKADDR,
    sa_len: i32,
) -> Option<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6};

    if sa.is_null() || sa_len < std::mem::size_of::<SOCKADDR>() as i32 {
        return None;
    }
    let len = sa_len as usize;
    let family = std::ptr::read_unaligned(sa).sa_family;
    match family {
        AF_INET if len >= std::mem::size_of::<SOCKADDR_IN>() => {
            let sin = std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN>());
            let b = sin.sin_addr.S_un.S_un_b;
            Some(IpAddr::V4(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4)))
        }
        AF_INET6 if len >= std::mem::size_of::<SOCKADDR_IN6>() => {
            let sin6 = std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN6>());
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)))
        }
        _ => None,
    }
}

/// 从 `SOCKADDR_INET` 联合体提取 IPv4/IPv6 地址。
#[cfg(windows)]
unsafe fn sockaddr_inet_to_ip(
    addr: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
) -> Option<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    match addr.si_family {
        AF_INET => {
            let b = addr.Ipv4.sin_addr.S_un.S_un_b;
            Some(IpAddr::V4(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4)))
        }
        AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(addr.Ipv6.sin6_addr.u.Byte))),
        _ => None,
    }
}

#[cfg(not(windows))]
pub fn capture_network_snapshot() -> ofvpn_core::netguard::NetworkSnapshot {
    ofvpn_core::netguard::NetworkSnapshot::default()
}

/// 外链白名单校验：仅允许打开官方 GitHub 仓库及其 Issues / Releases 页面，防止任意 URI scheme 注入。
pub fn is_allowed_external_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4096
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\'))
    {
        return false;
    }
    const PREFIX: &str = "https://github.com/ofwangzi/of-vpn";
    let in_repo = |url: &str| {
        url.strip_prefix(PREFIX).is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || rest.starts_with('?'))
    };
    // Check the normalized path too. Browsers resolve plain and encoded dot segments.
    in_repo(trimmed) && url::Url::parse(trimmed).is_ok_and(|url| in_repo(url.as_str()))
}

#[cfg(windows)]
fn wide_path(path: &std::path::Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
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

    if !path.is_file() || path.extension().and_then(|s| s.to_str()).is_none_or(|e| !e.eq_ignore_ascii_case("exe")) {
        return Err("installer file missing or not an .exe".into());
    }
    let verb = wide("runas");
    let path = std::path::absolute(path).map_err(|e| e.to_string())?;
    let file = wide_path(&path);
    let params = wide("/UPDATE");
    let dir = path.parent().map(wide_path).unwrap_or_default();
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
    fn clipboard_reply_rejects_invalid_utf8_and_oversized_ascii() {
        assert_eq!(super::read_clipboard_reply("demo 字".as_bytes()).unwrap(), "demo 字");
        for data in [vec![0xff], vec![b'x'; super::MAX_CLIPBOARD_UTF16 + 1]] {
            let error = super::read_clipboard_reply(data.as_slice()).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn clipboard_text_requires_complete_utf16_and_a_terminator_within_the_limit() {
        assert_eq!(super::clipboard_string(&[65, 0, 66]).as_deref(), Some("A"));
        assert_eq!(super::clipboard_string(&[65]), None);
        assert_eq!(super::clipboard_string(&[0xd800, 0]), None);
        let mut units = vec![65; super::MAX_CLIPBOARD_UTF16 + 1];
        units.push(0);
        assert_eq!(super::clipboard_string(&units), None);
        units[super::MAX_CLIPBOARD_UTF16] = 0;
        assert_eq!(super::clipboard_string(&units).unwrap().len(), super::MAX_CLIPBOARD_UTF16);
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
        assert!(is_conflicting_tun_adapter("Meta", ""));
        assert!(is_conflicting_tun_adapter("Clash Party", "Wintun Userspace Tunnel"));
        assert!(!is_conflicting_tun_adapter("Office OpenVPN", "Wintun Userspace Tunnel"));
        assert!(!is_conflicting_tun_adapter("GlobalProtect", "Wintun Userspace Tunnel"));
        assert!(!is_conflicting_tun_adapter("Metadata", "Ethernet"));
    }

    #[test]
    fn clash_hints_match_executables_only() {
        use super::clash_process_name;
        assert_eq!(clash_process_name("Clash Party.exe"), Some("Clash Party"));
        assert_eq!(clash_process_name("MIHOMO-SMART.EXE"), Some("Mihomo Smart"));
        assert_eq!(clash_process_name("mihomo.exe"), Some("Clash / Mihomo"));
        assert_eq!(clash_process_name("clash-notes.exe"), None);
        assert_eq!(clash_process_name("openvpn.exe"), None);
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
        for path in ["../other", "%2E%2E/other", r"..\other", "issues/bad name", "issues/\nnew"] {
            assert!(!is_allowed_external_url(&format!("https://github.com/ofwangzi/of-vpn/{path}")));
        }
    }

    #[test]
    fn allowed_split_interface_matching_is_case_insensitive() {
        use ofvpn_core::netguard::is_allowed_split_interface;
        assert!(is_allowed_split_interface("Ethernet", Some("ethernet")));
        assert!(is_allowed_split_interface("Wi-Fi", Some("WI-FI")));
        assert!(is_allowed_split_interface("公司 VPN", Some("公司 vpn")));
        assert!(!is_allowed_split_interface("Ethernet 2", Some("Ethernet")));
        assert!(!is_allowed_split_interface("Ethernet", None));
        assert!(!is_allowed_split_interface("", Some("")));
    }

    #[test]
    fn manual_split_never_whitelists_a_known_proxy() {
        use super::conflicting_tun_name;
        let allowed = Some("office");
        assert_eq!(conflicting_tun_name("Office", "Wintun Userspace Tunnel", allowed), None);
        assert_eq!(conflicting_tun_name("Office", "OpenVPN Wintun", None), None);
        assert_eq!(conflicting_tun_name("Office", "Mihomo Smart", allowed), Some("Mihomo Smart"));
        assert_eq!(conflicting_tun_name("Office", "Meta Tunnel", allowed), Some("Clash / Mihomo"));
        assert_eq!(conflicting_tun_name("Clash Party", "Wintun", Some("clash party")), Some("Clash Party"));
    }

    #[test]
    fn run_key_handles_unc_and_rejects_ambiguous_or_overlong_commands() {
        use std::path::Path;
        for raw in [
            r"\\?\UNC\test-host\demo name\app.exe",
            r"\\?\unc\test-host\demo name\app.exe",
            r"\\test-host\demo name\app.exe",
        ] {
            assert_eq!(
                super::checked_autostart_cmd(Path::new(raw)).unwrap(),
                r#""\\test-host\demo name\app.exe" --tray"#
            );
        }
        for raw in ["", "app\0.exe", "app\n.exe", "app\".exe", r"C:\directory\"] {
            assert!(super::checked_autostart_cmd(Path::new(raw)).is_err());
        }
        let path = format!(r"C:\{}.exe", "字".repeat(244));
        assert_eq!(super::checked_autostart_cmd(Path::new(&path)).unwrap().encode_utf16().count(), 260);
        assert!(super::checked_autostart_cmd(Path::new(&format!("x{path}"))).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_paths_cannot_register_a_different_executable() {
        use std::os::unix::ffi::OsStrExt;
        let path = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/app/\xff.exe"));
        assert!(super::checked_autostart_cmd(path).is_err());
    }

    #[test]
    fn autostart_cmd_quotes_path_and_strips_extended_prefix() {
        assert_eq!(
            super::format_autostart_cmd(std::path::Path::new(r"C:\Program Files\ofVPN\ofvpn.exe")),
            r#""C:\Program Files\ofVPN\ofvpn.exe" --tray"#
        );
        assert_eq!(
            super::format_autostart_cmd(std::path::Path::new(r"\\?\C:\Program Files\ofVPN\ofvpn.exe")),
            r#""C:\Program Files\ofVPN\ofvpn.exe" --tray"#
        );
    }
}
