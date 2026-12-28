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

/// Formats the HKCU Run command line, stripping any `\\?\` extended-length prefix.
pub fn format_autostart_cmd(exe: &std::path::Path) -> String {
    let raw = exe.to_string_lossy();
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    format!("\"{clean}\" --tray")
}

/// HKCU Run key (per-user, no elevation).
#[cfg(windows)]
pub fn set_autostart(enable: bool) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{RegDeleteKeyValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let key = w(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let name = w("ofVPN");
    unsafe {
        if enable {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let cmd = w(&format_autostart_cmd(&exe));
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
            if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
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
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, GetWindowLongPtrW,
        RegisterClassW, SetWindowLongPtrW, TranslateMessage, GWLP_USERDATA, HWND_MESSAGE, MSG,
        PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, WM_POWERBROADCAST, WNDCLASSW,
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

    unsafe extern "system" fn power_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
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
        let rc = NotifyIpInterfaceChange(AF_UNSPEC, Some(ip_iface_cb), ctx, 0, &mut handle);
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
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            cls.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            log::warn!("CreateWindowExW for power watcher failed");
            return;
        }
        let ctx = Box::into_raw(Box::new(on_change)) as isize;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
}

#[cfg(not(windows))]
pub fn spawn_network_watcher(_on_change: std::sync::Arc<dyn Fn(&'static str) + Send + Sync>) {}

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
