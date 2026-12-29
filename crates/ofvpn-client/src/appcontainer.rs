//! AppContainer 启动器：进程级绑定的笼用它给应用一个可被 WFP 识别的身份。
//!
//! 客户端在这里创建（或复用）名为 `ofvpn.cage.<id>` 的 AppContainer 配置，并把浏览器放进
//! 这个容器里启动；服务侧只按名字推导出同一个容器 SID 放行笼口（见 `ofvpn-service` 的
//! `fwplan` / `wfp`），两端不需要交换任何额外信息。
//!
//! 失败一律报错、绝不退回普通启动：普通启动的进程没有容器身份，连不上被绑定的笼口，
//! 但那意味着"看起来启动成功、其实连不上"，不如直接告诉用户。

use std::path::Path;

/// `internetClient`（S-1-15-3-1）：容器里的进程可以主动发起外连。
#[cfg(windows)]
const CAPABILITY_INTERNET_CLIENT: &str = "S-1-15-3-1";

/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`（0x800700B7）。
#[cfg(any(windows, test))]
const HRESULT_ERROR_ALREADY_EXISTS: i32 = 0x8007_00B7u32 as i32;

#[cfg(any(windows, test))]
fn should_derive_existing_sid(hr: i32) -> bool {
    hr == HRESULT_ERROR_ALREADY_EXISTS
}

#[cfg(any(windows, test))]
fn validate_no_nul(s: &str, label: &str) -> Result<(), String> {
    if s.contains('\0') {
        return Err(format!("{label}包含非法空字符"));
    }
    Ok(())
}

/// 一个已经存在（或刚创建）的 AppContainer 身份。
#[cfg(windows)]
pub struct Container {
    sid: windows_sys::Win32::Security::PSID,
}

#[cfg(windows)]
impl Drop for Container {
    fn drop(&mut self) {
        // SAFETY: allocated by CreateAppContainerProfile / DeriveAppContainerSidFromAppContainerName.
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.sid) };
    }
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 创建（或复用）名为 `name` 的 AppContainer 配置，返回它的 SID。
#[cfg(windows)]
pub fn ensure(name: &str) -> Result<Container, String> {
    use windows_sys::Win32::Security::Isolation::{
        CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
    };
    use windows_sys::Win32::Security::PSID;
    validate_no_nul(name, "AppContainer 名称")?;
    let profile = wide(name);
    let display = wide(name);
    let description = wide("ofVPN strict exit cage");
    let mut sid: PSID = std::ptr::null_mut();
    // SAFETY: 三个字符串都以 NUL 结尾；不声明 capability（进程创建时再按需给）。
    let hr = unsafe {
        CreateAppContainerProfile(
            profile.as_ptr(),
            display.as_ptr(),
            description.as_ptr(),
            std::ptr::null(),
            0,
            &mut sid,
        )
    };
    if hr == 0 && !sid.is_null() {
        return Ok(Container { sid });
    }
    if !should_derive_existing_sid(hr) {
        return Err(format!("无法创建笼的 AppContainer 配置（0x{hr:08x}）"));
    }
    // 仅在配置已存在（ERROR_ALREADY_EXISTS = 0x800700B7）时按名字推导同一个 SID，
    // 避免其它失败（如权限不足）误返回未创建配置的孤立 SID。
    let derived = unsafe { DeriveAppContainerSidFromAppContainerName(profile.as_ptr(), &mut sid) };
    if derived != 0 || sid.is_null() {
        return Err(format!("无法准备笼的 AppContainer 身份（0x{hr:08x} / 0x{derived:08x}）"));
    }
    Ok(Container { sid })
}

#[cfg(not(windows))]
pub struct Container {
    _private: (),
}

#[cfg(not(windows))]
pub fn ensure(_name: &str) -> Result<Container, String> {
    Err("进程级绑定只在 Windows 上可用".into())
}

/// 让容器里的进程能读写 `dir`（笼自己的浏览器配置目录）。`mask` 是授予的权限。
#[cfg(windows)]
pub fn grant_dir(dir: &Path, container: &Container, mask: u32) -> Result<(), String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS,
        SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{ACL, DACL_SECURITY_INFORMATION};
    let dir_str = dir.to_string_lossy();
    validate_no_nul(&dir_str, "目录路径")?;
    let path = wide(&dir_str);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: path 以 NUL 结尾；sd / dacl 由 GetNamedSecurityInfoW 分配，下面释放。
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(format!("读取目录权限失败（0x{rc:08x}）"));
    }
    // SAFETY: TRUSTEE_W 只借用 container.sid（调用期间有效）；继承标志让子文件同样可写。
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: 0x1 | 0x2, // OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: container.sid as *mut u16,
        },
    };
    let mut merged: *mut ACL = std::ptr::null_mut();
    // SAFETY: entry 与原 DACL 都有效；merged 由 SetEntriesInAclW 分配，下面释放。
    let rc = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut merged) };
    if rc != 0 || merged.is_null() {
        unsafe { LocalFree(sd) };
        return Err(format!("合并目录权限失败（0x{rc:08x}）"));
    }
    // SAFETY: 不带 PROTECTED_DACL：保留父目录的继承项，只多出容器这一条。
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            merged,
            std::ptr::null_mut(),
        )
    };
    unsafe {
        LocalFree(merged as *mut core::ffi::c_void);
        LocalFree(sd);
    }
    if rc != 0 {
        return Err(format!("授予容器目录权限失败（0x{rc:08x}）"));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn grant_dir(_dir: &Path, _container: &Container, _mask: u32) -> Result<(), String> {
    Err("进程级绑定只在 Windows 上可用".into())
}

/// 在容器里启动 `program`。成功返回新进程的 PID。
#[cfg(windows)]
pub fn spawn(container: &Container, program: &Path, args: &[String]) -> Result<u32, String> {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES};
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
        EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTUPINFOEXW,
    };
    let cap_string = wide(CAPABILITY_INTERNET_CLIENT);
    let mut cap_sid = std::ptr::null_mut();
    // SAFETY: 字符串以 NUL 结尾；cap_sid 由 ConvertStringSidToSidW 分配，下面释放。
    if unsafe { ConvertStringSidToSidW(cap_string.as_ptr(), &mut cap_sid) } == 0 || cap_sid.is_null() {
        return Err("无法解析 internetClient 能力 SID".into());
    }
    let mut capabilities = [SID_AND_ATTRIBUTES { Sid: cap_sid, Attributes: 0x4 }]; // SE_GROUP_ENABLED
    let security = SECURITY_CAPABILITIES {
        AppContainerSid: container.sid,
        Capabilities: capabilities.as_mut_ptr(),
        CapabilityCount: capabilities.len() as u32,
        Reserved: 0,
    };
    let mut size = 0usize;
    // SAFETY: 第一次调用只取所需长度（返回 FALSE 是预期行为）。
    unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size) };
    if size == 0 {
        unsafe { LocalFree(cap_sid) };
        return Err("无法初始化进程属性列表".into());
    }
    // 8 字节对齐：属性列表内部按指针大小对齐。
    let mut storage = vec![0u64; size.div_ceil(8)];
    let list = storage.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    // SAFETY: storage 至少 size 字节且在调用期间有效。
    if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
        let e = std::io::Error::last_os_error();
        unsafe { LocalFree(cap_sid) };
        return Err(format!("无法初始化进程属性列表（{e}）"));
    }
    // SAFETY: security 在调用期间有效；大小按 SECURITY_CAPABILITIES 传。
    let updated = unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            &security as *const SECURITY_CAPABILITIES as *const c_void,
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if updated == 0 {
        let e = std::io::Error::last_os_error();
        unsafe {
            DeleteProcThreadAttributeList(list);
            LocalFree(cap_sid);
        }
        return Err(format!("无法把进程放进 AppContainer（{e}）"));
    }
    let program_str = program.to_string_lossy();
    validate_no_nul(&program_str, "程序路径")?;
    for arg in args {
        validate_no_nul(arg, "启动参数")?;
    }
    let application = wide(&program_str);
    let mut command_line = wide(&command_line(program, args));
    // SAFETY: 纯数据结构，零值即"未设置"。
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = list;
    let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: application / command_line 以 NUL 结尾且在调用期间有效；STARTUPINFOEXW 的首字段
    // 就是 STARTUPINFOW，这正是 EXTENDED_STARTUPINFO_PRESENT 要求的传法。
    let created = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT,
            std::ptr::null(),
            std::ptr::null(),
            &startup.StartupInfo,
            &mut process,
        )
    };
    let create_err = (created == 0).then(std::io::Error::last_os_error);
    unsafe {
        DeleteProcThreadAttributeList(list);
        LocalFree(cap_sid);
    }
    if let Some(e) = create_err {
        return Err(format!("在笼里启动失败：{e}"));
    }
    // SAFETY: 两个句柄由 CreateProcessW 返回，只关闭一次。
    unsafe {
        CloseHandle(process.hProcess);
        CloseHandle(process.hThread);
    }
    Ok(process.dwProcessId)
}

#[cfg(not(windows))]
pub fn spawn(_container: &Container, _program: &Path, _args: &[String]) -> Result<u32, String> {
    Err("进程级绑定只在 Windows 上可用".into())
}

/// `CreateProcessW` 的命令行：程序名在前，每个参数按 MS 规则加引号。
#[cfg(any(windows, test))]
fn command_line(program: &Path, args: &[String]) -> String {
    let mut line = quote_arg(&program.to_string_lossy());
    for arg in args {
        line.push(' ');
        line.push_str(&quote_arg(arg));
    }
    line
}

#[cfg(any(windows, test))]
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => {
                backslashes += 1;
                out.push('\\');
            }
            '"' => {
                for _ in 0..=backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push('"');
            }
            _ => {
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..backslashes {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::{command_line, quote_arg, should_derive_existing_sid, validate_no_nul, HRESULT_ERROR_ALREADY_EXISTS};
    use std::path::Path;

    #[test]
    fn arguments_with_spaces_and_quotes_survive_the_command_line() {
        assert_eq!(quote_arg("--no-first-run"), "--no-first-run");
        assert_eq!(quote_arg(""), r#""""#);
        assert_eq!(quote_arg(r"C:\a b\c"), r#""C:\a b\c""#);
        // 结尾的反斜杠必须翻倍，否则会把收尾引号吃掉
        assert_eq!(quote_arg(r"C:\a b\"), r#""C:\a b\\""#);
        assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(
            command_line(Path::new(r"C:\Program Files\chrome.exe"), &["--lang=en-US".into(), "a b".into()]),
            r#""C:\Program Files\chrome.exe" --lang=en-US "a b""#
        );
    }

    #[test]
    fn derive_fallback_only_triggers_for_error_already_exists() {
        assert!(should_derive_existing_sid(HRESULT_ERROR_ALREADY_EXISTS));
        assert!(!should_derive_existing_sid(0));
        assert!(!should_derive_existing_sid(0x8007_0005u32 as i32)); // E_ACCESSDENIED
        assert!(!should_derive_existing_sid(0x8007_0057u32 as i32)); // E_INVALIDARG
    }

    #[test]
    fn interior_nul_is_rejected() {
        assert!(validate_no_nul("ofvpn.cage.claude", "name").is_ok());
        assert!(validate_no_nul("bad\0arg", "arg").is_err());
    }
}
