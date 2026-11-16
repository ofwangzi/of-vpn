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

#[cfg(not(windows))]
pub fn install_service(_install_dir: &std::path::Path) -> Result<(), String> {
    Err("core service install is Windows-only (use `ofvpn-service dev` on Linux)".into())
}

#[cfg(not(windows))]
pub fn set_autostart(_enable: bool) -> Result<(), String> {
    Ok(()) // no-op outside Windows
}

/// Reads the clipboard as text (CF_UNICODETEXT). Called once per window focus, only to decide
/// whether to *offer* an import; the content is never logged or sent to the UI.
#[cfg(windows)]
pub fn read_clipboard_text() -> Option<String> {
    // Tests and dev builds can inject clipboard text without touching the real clipboard.
    // Unset in production, so the Windows clipboard path below is unchanged.
    if let Some(p) = std::env::var_os("OFVPN_DEV_CLIPBOARD_FILE") {
        return std::fs::read_to_string(p).ok();
    }
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;
    const MAX_CHARS: usize = 2 * 1024 * 1024;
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
                let max = (GlobalSize(h as _) / 2).min(MAX_CHARS);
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
pub fn read_clipboard_text() -> Option<String> {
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
