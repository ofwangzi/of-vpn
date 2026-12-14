//! Windows service entry point and install/migrate/uninstall. NEEDS REAL-WINDOWS TESTING.
//!
//! The service runs as LocalSystem, so its files must not be writable by normal users
//! (security review round 3, item 1; see [`crate::acl`]): `install` and `migrate` only accept
//! an `ofvpn-service.exe` under `%ProgramFiles%` (per-machine NSIS install), harden that
//! directory's ACL, verify it, and point the service at that exe — never at whatever copy
//! happens to run. Exit codes for the UI: [`EXIT_LOCATION`], [`EXIT_ACL`].
//!
//! Install (elevated): `ofvpn-service.exe install --user-sid <SID>` — the unelevated UI passes
//! its own user SID, so the pipe ACL names the real desktop user even when UAC elevation uses
//! a different admin account. The SID is stored under
//! `HKLM\SYSTEM\CurrentControlSet\Services\ofVPNCore\Parameters\OwnerSid` (admin-only).

use crate::acl;
use crate::pipe::{serve_pipe, valid_sid, wake};
use crate::supervisor::{Supervisor, SupervisorConfig};
use crate::{pinned_rule_sha256, PINNED_EXE_SHA256, SERVICE_NAME};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_FILE_NOT_FOUND, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SUCCESS,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ProgressInvokeNever, TreeSetNamedSecurityInfoW,
    SDDL_REVISION_1, SE_FILE_OBJECT, TREE_SEC_INFO_RESET,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW, HKEY, HKEY_LOCAL_MACHINE,
    HKEY_USERS, KEY_SET_VALUE, REG_BINARY, REG_DWORD, REG_SZ, RRF_RT_REG_BINARY, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};

pub use ofvpn_core::ipc::{
    INSTALL_EXIT_ACL as EXIT_ACL, INSTALL_EXIT_LOCATION as EXIT_LOCATION, INSTALL_EXIT_OWNER_BUSY as EXIT_OWNER_BUSY,
};

/// User-defined service control: "the owner SID in the registry changed, re-read it" (sent by
/// `install` after a repair by another user). The service then serves the pipe to the new owner
/// and moves the local proxy guard over without restarting (no window without protection).
pub const CONTROL_RELOAD_OWNER: u32 = 129;

const PARAMS_KEY: &str = r"SYSTEM\CurrentControlSet\Services\ofVPNCore\Parameters";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn install_dir() -> std::io::Result<PathBuf> {
    Ok(std::env::current_exe()?.parent().map(Path::to_path_buf).unwrap_or_default())
}

pub fn write_owner_sid(sid: &str) -> std::io::Result<()> {
    let data = wide(sid);
    let rc = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            wide(PARAMS_KEY).as_ptr(),
            wide("OwnerSid").as_ptr(),
            REG_SZ,
            data.as_ptr() as _,
            (data.len() * 2) as u32,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

pub fn read_owner_sid() -> std::io::Result<String> {
    let mut buf = vec![0u16; 256];
    let mut len = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(PARAMS_KEY).as_ptr(),
            wide("OwnerSid").as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as _,
            &mut len,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    let n = (len as usize / 2).saturating_sub(1);
    Ok(String::from_utf16_lossy(&buf[..n]))
}

/// Creates `dir` and replaces its DACL with SYSTEM + Administrators only (protected, no
/// inheritance from Program Files), so other users can't read configs with node credentials.
pub fn secure_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let sddl = wide("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
    let path = wide(&dir.to_string_lossy());
    let rc = if ok != 0 {
        // TREE_SEC_INFO_RESET: also replaces explicit ACEs on existing children (cache, staged
        // config), so the whole work dir ends up SYSTEM + Administrators only.
        unsafe {
            TreeSetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
                TREE_SEC_INFO_RESET,
                None,
                ProgressInvokeNever,
                std::ptr::null(),
            )
        }
    } else {
        1
    };
    unsafe { LocalFree(sd as _) };
    if rc != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

/// SCM recovery: restart the service after a crash (1 s, 1 s, then 5 s; counter reset after a
/// day), also when it stops with a non-zero exit code (`SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`).
/// Persistent WFP filters protect traffic during recovery; the restarted service adopts and
/// replaces them using the persisted marker ([`Supervisor::restore_protection`]).
pub fn configure_recovery(svc: &Service) -> windows_service::Result<()> {
    let restart = |ms| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_millis(ms) };
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(1000), restart(1000), restart(5000)]),
    })?;
    svc.set_failure_actions_on_non_crash_failures(true)
}

/// Best effort at every service start, so installs made before recovery existed get it too.
fn ensure_recovery() {
    let r = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START))
        .and_then(|svc| configure_recovery(&svc));
    if let Err(e) = r {
        log::warn!("service recovery options not set: {e}");
    }
}

#[derive(Debug)]
pub enum InstallError {
    /// Not running from a directory under Program Files.
    Location(String),
    /// The install dir could not be hardened / still fails the ACL check.
    Acl(String),
    /// The owner changed, the running service could not be told, and it is busy (core running
    /// or kill switch armed) so it cannot be restarted without dropping protection.
    OwnerBusy,
    Service(windows_service::Error),
}

impl InstallError {
    pub fn exit_code(&self) -> i32 {
        match self {
            InstallError::Location(_) => EXIT_LOCATION as i32,
            InstallError::Acl(_) => EXIT_ACL as i32,
            InstallError::OwnerBusy => EXIT_OWNER_BUSY as i32,
            InstallError::Service(_) => 1,
        }
    }
}

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InstallError::Location(e) => write!(f, "refusing: ofVPN must be installed under Program Files ({e})"),
            InstallError::Acl(e) => write!(f, "refusing: install directory is not protected ({e})"),
            InstallError::OwnerBusy => write!(f, "owner changed but the running service is busy; disconnect first"),
            InstallError::Service(e) => write!(f, "{e}"),
        }
    }
}

impl From<windows_service::Error> for InstallError {
    fn from(e: windows_service::Error) -> Self {
        InstallError::Service(e)
    }
}

/// Program Files check → harden the install dir → verify it. Returns the install dir.
fn prepare_install_dir() -> Result<PathBuf, InstallError> {
    let exe = std::env::current_exe().map_err(|e| InstallError::Location(e.to_string()))?;
    let dir = acl::require_program_files(&exe).map_err(InstallError::Location)?;
    acl::harden(&dir).map_err(InstallError::Acl)?;
    secure_dir(&dir.join(acl::CORE_DATA)).map_err(|e| InstallError::Acl(format!("core-data: {e}")))?;
    acl::verify(&dir).map_err(InstallError::Acl)?;
    Ok(dir)
}

fn service_info(exe: PathBuf) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("ofVPN Core"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("run")],
        dependencies: vec![],
        account_name: None, // LocalSystem (TUN needs it)
        account_password: None,
    }
}

const SVC_ACCESS: ServiceAccess = ServiceAccess::CHANGE_CONFIG
    .union(ServiceAccess::START)
    .union(ServiceAccess::STOP)
    .union(ServiceAccess::QUERY_STATUS)
    .union(ServiceAccess::USER_DEFINED_CONTROL)
    .union(ServiceAccess::QUERY_CONFIG);

/// (Re)points an existing service at `exe` (and resets start type, account, …). A service that
/// is running from ANOTHER path is stopped (the caller starts it again from `exe`); one already
/// running from `exe` is left running, so a repair never interrupts an active connection.
fn repoint(svc: &Service, exe: PathBuf) -> windows_service::Result<()> {
    // lpBinaryPathName as stored: `"C:\...\ofvpn-service.exe" run`
    let want = exe.to_string_lossy().to_lowercase();
    let same = svc
        .query_config()
        .map(|c| {
            let raw = c.executable_path.to_string_lossy().to_lowercase();
            raw == want || raw.starts_with(&format!("\"{want}\"")) || raw.starts_with(&format!("{want} "))
        })
        .unwrap_or(false);
    svc.change_config(&service_info(exe))?;
    if !same && svc.query_status()?.current_state != ServiceState::Stopped {
        let _ = svc.stop();
        for _ in 0..100 {
            if svc.query_status()?.current_state == ServiceState::Stopped {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}

/// Install or repair (idempotent, run elevated by the client's 安装/修复核心服务): requires this
/// exe to be under Program Files, resets + verifies the install-dir ACL, then creates the
/// service or brings an existing one back to the expected configuration — the Program Files
/// exe, auto start, LocalSystem, recovery actions, owner SID — and starts it if it is not
/// running. A service already running from this exe is left running (no disconnect).
pub fn install(user_sid: &str) -> Result<(), InstallError> {
    if !valid_sid(user_sid) {
        return Err(InstallError::Service(windows_service::Error::Winapi(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid --user-sid",
        ))));
    }
    let dir = prepare_install_dir()?;
    let exe = dir.join("ofvpn-service.exe");
    let mgr = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let svc = match mgr.open_service(SERVICE_NAME, SVC_ACCESS) {
        Ok(svc) => {
            repoint(&svc, exe)?;
            svc
        }
        Err(_) => mgr.create_service(&service_info(exe), SVC_ACCESS)?,
    };
    svc.set_description("Runs the official sing-box core for ofVPN (TUN). Controlled only by the installing user.")?;
    configure_recovery(&svc)?;
    let old_owner = read_owner_sid().ok();
    write_owner_sid(user_sid).map_err(windows_service::Error::Winapi)?;
    let running = svc.query_status().map(|s| s.current_state == ServiceState::Running).unwrap_or(false);
    if running && old_owner.as_deref() != Some(user_sid) {
        apply_new_owner(&svc, &dir)?;
    }
    let state = svc.query_status().map(|s| s.current_state).unwrap_or(ServiceState::Stopped);
    if state != ServiceState::Running && state != ServiceState::StartPending {
        svc.start::<&str>(&[])?;
    }
    Ok(())
}

/// The kill switch is armed (crash marker in core-data) or a sing-box core is running
/// (conservative: any process with that image name).
fn core_busy(dir: &Path) -> bool {
    dir.join(acl::CORE_DATA).join(crate::supervisor::PROTECT_MARKER).exists() || process_running("sing-box.exe")
}

fn process_running(image: &str) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    // SAFETY: plain Toolhelp enumeration; the snapshot handle is closed below.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return true; // unknown → treat as busy
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = false;
        let mut more = Process32FirstW(snap, &mut pe) != 0;
        while more && !found {
            let n = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
            found = String::from_utf16_lossy(&pe.szExeFile[..n]).eq_ignore_ascii_case(image);
            more = Process32NextW(snap, &mut pe) != 0;
        }
        CloseHandle(snap);
        found
    }
}

/// A repair by another user changed the owner of a RUNNING service: tell it to re-read the
/// owner (pipe ACL, proxy guard — swapped atomically, see `run`). A service that does not
/// understand the control (an older build) is restarted only if it is idle — never while a core
/// runs or the kill switch is armed; then the repair fails with a clear message instead.
fn apply_new_owner(svc: &Service, dir: &Path) -> Result<(), InstallError> {
    let code = windows_service::service::UserEventCode::from_raw(CONTROL_RELOAD_OWNER).expect("128..=255");
    match svc.notify(code) {
        Ok(_) => Ok(()),
        Err(e) if !core_busy(dir) => {
            log::warn!("owner reload not understood ({e}); restarting the idle service");
            let _ = svc.stop();
            for _ in 0..100 {
                if svc.query_status().map(|s| s.current_state == ServiceState::Stopped).unwrap_or(true) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(())
        }
        Err(_) => Err(InstallError::OwnerBusy),
    }
}

// A fresh install has no service until the desktop user opts in. Other SCM
// failures (including access denied) must not be reported as a fresh install.
fn migration_service<T>(opened: windows_service::Result<T>) -> windows_service::Result<Option<T>> {
    match opened {
        Ok(svc) => Ok(Some(svc)),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

// StartService acknowledges a request, not the transition to SERVICE_RUNNING.
// Even ERROR_SERVICE_ALREADY_RUNNING must be confirmed against this handle.
fn confirm_migration_start(
    start: windows_service::Result<()>,
    mut state: impl FnMut() -> windows_service::Result<ServiceState>,
    timeout: Duration,
) -> windows_service::Result<()> {
    match start {
        Ok(()) => {}
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING as i32) => {}
        Err(e) => return Err(e),
    }
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match state()? {
            ServiceState::Running => return Ok(()),
            ServiceState::StartPending if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            ServiceState::StartPending => {
                return Err(windows_service::Error::Winapi(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "service migration timed out waiting for Running",
                )));
            }
            other => {
                return Err(windows_service::Error::Winapi(std::io::Error::other(format!(
                    "service migration expected Running, got {other:?}"
                ))));
            }
        }
    }
}

/// `migrate` (elevated, run by the NSIS installer after copying files): harden the new
/// Program Files install dir and, if an older install registered the service elsewhere (e.g. a
/// per-user install under %LOCALAPPDATA%), re-point it here, keeping its owner SID, and
/// restart it. Without an existing service this only hardens the directory.
pub fn migrate() -> Result<(), InstallError> {
    let dir = prepare_install_dir()?;
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    if let Some(svc) = migration_service(mgr.open_service(SERVICE_NAME, SVC_ACCESS))? {
        let previous = binary_of(&svc.query_config()?.executable_path.to_string_lossy());
        let owner = read_owner_sid().map_err(windows_service::Error::Winapi)?;
        if !valid_sid(&owner) {
            return Err(windows_service::Error::Winapi(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid service owner during migration",
            ))
            .into());
        }
        let exe = dir.join("ofvpn-service.exe");
        let same = previous.as_ref().is_some_and(|old| old.as_os_str().eq_ignore_ascii_case(exe.as_os_str()));
        repoint(&svc, exe)?;
        // repoint's stop is best effort. Never count a still-running old image as the new service.
        if !same && svc.query_status()?.current_state != ServiceState::Stopped {
            return Err(windows_service::Error::Winapi(std::io::Error::other("old service did not stop")).into());
        }
        configure_recovery(&svc)?;
        confirm_migration_start(
            svc.start::<&str>(&[]),
            || svc.query_status().map(|s| s.current_state),
            Duration::from_secs(15),
        )?;
        if let Some(old) = previous {
            disarm_old_copy(&old);
        }
    }
    disarm_per_user_copies();
    Ok(())
}

/// The executable of a stored lpBinaryPathName (`"C:\x\ofvpn-service.exe" run` or unquoted).
fn binary_of(raw: &str) -> Option<PathBuf> {
    let raw = raw.trim();
    let path =
        if let Some(rest) = raw.strip_prefix('"') { rest.split('"').next()? } else { raw.split(" run").next()? };
    (!path.is_empty()).then(|| PathBuf::from(path))
}

/// An old per-user install keeps an `ofvpn-service.exe` in a user-writable folder whose own
/// `install` (no Program Files check in old builds) could point the service back there. After
/// the service has been moved to Program Files, delete such a copy so that repair entry is gone.
///
/// Everything is decided on ONE handle and the delete goes through that same handle (no
/// check-then-delete race): opened with `FILE_FLAG_OPEN_REPARSE_POINT` (a link is opened
/// itself, never followed) and without sharing write / delete; then it must be a plain file
/// (no directory, no reparse point), its final path must equal the path as written (no
/// junction / link / short name on the way), lie inside a user profile and outside Program
/// Files; only then `FileDispositionInfo` deletes it. Anything else is left alone.
fn disarm_old_copy(exe: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, FileDispositionInfo, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, SetFileInformationByHandle, DELETE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, OPEN_EXISTING, VOLUME_NAME_DOS,
    };
    if !exe.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("ofvpn-service.exe")) {
        return;
    }
    let Some(profiles) = profiles_dir() else { return };
    let profiles = profiles.canonicalize().map(|p| acl::strip_verbatim(&p)).unwrap_or(profiles);
    let pf = acl::program_files().ok();
    let wpath: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: plain Win32 calls on a handle we own and close at the end.
    unsafe {
        let h = CreateFileW(
            wpath.as_ptr(),
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ, // nobody may write, rename or delete it while we decide
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT, // no FILE_FLAG_BACKUP_SEMANTICS: directories fail to open
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return;
        }
        let verdict = (|| -> Result<PathBuf, String> {
            let mut tag: FILE_ATTRIBUTE_TAG_INFO = std::mem::zeroed();
            if GetFileInformationByHandleEx(
                h,
                FileAttributeTagInfo,
                &mut tag as *mut _ as _,
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            ) == 0
            {
                return Err("cannot read attributes".into());
            }
            if tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err("not a plain file".into());
            }
            let mut buf = vec![0u16; 1024];
            let n = GetFinalPathNameByHandleW(
                h,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            );
            if n == 0 || n as usize >= buf.len() {
                return Err("cannot resolve its path".into());
            }
            let fin = acl::strip_verbatim(Path::new(&String::from_utf16_lossy(&buf[..n as usize])));
            let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();
            if norm(&fin) != norm(exe) {
                return Err(format!("reached through a link / junction ({})", fin.display()));
            }
            if !acl::is_under(&fin, &profiles) || pf.as_ref().is_some_and(|pf| acl::is_under(&fin, pf)) {
                return Err("not inside a user profile".into());
            }
            Ok(fin)
        })();
        match verdict {
            Ok(fin) => {
                let info = FILE_DISPOSITION_INFO { DeleteFile: 1 as _ };
                if SetFileInformationByHandle(
                    h,
                    FileDispositionInfo,
                    &info as *const _ as _,
                    std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
                ) != 0
                {
                    log::warn!("removed the old per-user service binary {}", fin.display());
                } else {
                    log::warn!(
                        "could not remove the old service binary {}: {}",
                        fin.display(),
                        std::io::Error::last_os_error()
                    );
                }
            }
            Err(why) => log::warn!("left {} alone: {why}", exe.display()),
        }
        CloseHandle(h); // the delete happens when this (only) handle closes
    }
}

/// Old per-user installs of any user on this machine (`<profile>\AppData\Local\ofVPN`).
fn disarm_per_user_copies() {
    let Some(profiles) = profiles_dir() else { return };
    let Ok(entries) = std::fs::read_dir(&profiles) else { return };
    for e in entries.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let exe = e.path().join("AppData").join("Local").join("ofVPN").join("ofvpn-service.exe");
        if exe.exists() {
            disarm_old_copy(&exe);
        }
    }
}

/// `ProfilesDirectory` from the ProfileList key (expanded), e.g. `C:\Users`.
fn profiles_dir() -> Option<PathBuf> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    let key = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
    let val = wide("ProfilesDirectory");
    let mut buf = vec![0u16; 1024];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: buffers are valid for `len` bytes; REG_EXPAND_SZ is expanded by RegGetValueW.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as _,
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = String::from_utf16_lossy(&buf[..n]);
    (!s.is_empty()).then(|| PathBuf::from(s))
}

pub fn uninstall() -> Result<(), InstallError> {
    // 服务删除后 Parameters\OwnerSid 也会随之被删除，因此必须提前读取原桌面用户的 SID。
    let owner_sid = read_owner_sid().ok().filter(|s| valid_sid(s));
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = match mgr.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS) {
        Ok(svc) => Some(svc),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => None,
        Err(e) => return Err(e.into()),
    };
    if let Some(svc) = &svc {
        let state = svc.query_status()?.current_state;
        if state != ServiceState::Stopped {
            if state != ServiceState::StopPending {
                svc.stop()?;
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            while svc.query_status()?.current_state != ServiceState::Stopped {
                if std::time::Instant::now() >= deadline {
                    return Err(InstallError::Acl("service did not stop; firewall protection and recovery files were retained".into()));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    // No live service may reinstall filters after cleanup. Also recover stale filters if the
    // registration has already been removed by an earlier interrupted uninstall.
    crate::wfp::Wfp::uninstall().map_err(InstallError::Acl)?;
    if let Some(svc) = svc {
        svc.delete()?;
    }
    if let Some(sid) = owner_sid.as_deref() {
        cleanup_owner_user_state(sid);
    }
    Ok(())
}

fn hku_read_dword(subkey: &str, name: &str) -> Option<u32> {
    let mut val: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_USERS,
            wide(subkey).as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut val as *mut u32 as _,
            &mut len,
        )
    };
    (rc == ERROR_SUCCESS).then_some(val)
}

fn hku_read_sz(subkey: &str, name: &str) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut len = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_USERS,
            wide(subkey).as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as _,
            &mut len,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let n = (len as usize / 2).saturating_sub(1);
    Some(String::from_utf16_lossy(&buf[..n]))
}

fn hku_read_binary(subkey: &str, name: &str) -> Option<Vec<u8>> {
    let mut len: u32 = 0;
    let sk = wide(subkey);
    let nm = wide(name);
    let rc = unsafe {
        RegGetValueW(
            HKEY_USERS,
            sk.as_ptr(),
            nm.as_ptr(),
            RRF_RT_REG_BINARY,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut len,
        )
    };
    if rc != ERROR_SUCCESS || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    let rc = unsafe {
        RegGetValueW(
            HKEY_USERS,
            sk.as_ptr(),
            nm.as_ptr(),
            RRF_RT_REG_BINARY,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as _,
            &mut len,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    buf.truncate(len as usize);
    Some(buf)
}

fn hku_delete_value(subkey: &str, name: &str) {
    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_USERS, wide(subkey).as_ptr(), 0, KEY_SET_VALUE, &mut key) };
    if rc != ERROR_SUCCESS {
        return;
    }
    let del_rc = unsafe { RegDeleteValueW(key, wide(name).as_ptr()) };
    if del_rc != ERROR_SUCCESS && del_rc != ERROR_FILE_NOT_FOUND {
        log::warn!("failed to delete HKU\\{subkey}\\{name}: win32={del_rc}");
    }
    unsafe { RegCloseKey(key) };
}

/// 在管理员“过肩 UAC”跨用户卸载场景下，清理 `HKU\<OwnerSid>` 下原桌面用户的开机自启项与
/// 明确属于 ofVPN 的残留系统代理配置（best-effort，不阻塞卸载主流程）。
fn cleanup_owner_user_state(owner_sid: &str) {
    let run_key = format!(r"{owner_sid}\Software\Microsoft\Windows\CurrentVersion\Run");
    hku_delete_value(&run_key, "ofVPN");

    let inet_key = format!(r"{owner_sid}\Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable = hku_read_dword(&inet_key, "ProxyEnable").unwrap_or(0);
    let server = hku_read_sz(&inet_key, "ProxyServer");
    let bypass = hku_read_sz(&inet_key, "ProxyOverride");
    let pac_url = hku_read_sz(&inet_key, "AutoConfigURL");
    if !crate::proxy_cleanup::is_ofvpn_proxy_settings(
        enable,
        server.as_deref(),
        bypass.as_deref(),
        pac_url.as_deref(),
    ) {
        return;
    }
    let zero: u32 = 0;
    let rc = unsafe {
        RegSetKeyValueW(
            HKEY_USERS,
            wide(&inet_key).as_ptr(),
            wide("ProxyEnable").as_ptr(),
            REG_DWORD,
            &zero as *const u32 as _,
            std::mem::size_of::<u32>() as u32,
        )
    };
    if rc != ERROR_SUCCESS {
        log::warn!("failed to reset HKU\\{inet_key}\\ProxyEnable: win32={rc}");
    }
    hku_delete_value(&inet_key, "ProxyServer");
    hku_delete_value(&inet_key, "ProxyOverride");

    let conn_key = format!(r"{inet_key}\Connections");
    if let Some(blob) = hku_read_binary(&conn_key, "DefaultConnectionSettings") {
        if let Some(patched) = crate::proxy_cleanup::clear_default_connection_settings_proxy_flag(&blob) {
            let rc = unsafe {
                RegSetKeyValueW(
                    HKEY_USERS,
                    wide(&conn_key).as_ptr(),
                    wide("DefaultConnectionSettings").as_ptr(),
                    REG_BINARY,
                    patched.as_ptr() as _,
                    patched.len() as u32,
                )
            };
            if rc != ERROR_SUCCESS {
                log::warn!("failed to update HKU\\{conn_key}\\DefaultConnectionSettings: win32={rc}");
            }
        }
    }
}

define_windows_service!(ffi_service_main, service_main);

pub fn run() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_args: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let reload = Arc::new(AtomicBool::new(false));
    let reload2 = reload.clone();
    let handler = move |ctl| match ctl {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stop2.store(true, Ordering::SeqCst);
            wake();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::UserEvent(c) if c.to_raw() == CONTROL_RELOAD_OWNER => {
            // the accept loop re-reads the owner before its next pipe instance
            reload2.store(true, Ordering::SeqCst);
            wake();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(SERVICE_NAME, handler) else { return };
    let set = |state, accept| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    };
    set(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN);

    let run = || -> std::io::Result<()> {
        let dir = install_dir()?;
        let work = dir.join("core-data");
        secure_dir(&work)?;
        // Diagnostics for everything below and for the whole session. Before this the service
        // logged into the void: `log::warn!` in the pipe / firewall / supervisor paths had no
        // logger behind it. Failure here must not stop the service.
        if let Err(e) = crate::logging::init(&work) {
            log::error!("log file could not be opened: {e}");
        }
        // Running from an unprotected place (an old per-user install the installer has not
        // migrated yet, or a tampered ACL) → every Start is refused with a clear reason (see
        // Supervisor::check_install_dir); the pipe still serves status so the UI can explain.
        if let Err(e) = acl::verify(&dir) {
            log::error!("install dir not protected, core start will be refused: {e}");
        }
        let sid = read_owner_sid()?;
        let sup = Supervisor::new(SupervisorConfig {
            singbox: dir.join("sing-box.exe"),
            expected_sha256: PINNED_EXE_SHA256.into(),
            work_dir: work,
            max_restarts: 5,
            rules_dir: dir.join("rules"),
            rule_sha256: pinned_rule_sha256(),
            protected_dir: Some(dir.clone()),
            owner_sid: Some(sid.clone()),
        });
        ensure_recovery();
        // Previous service process died while protecting → filters back before anything else.
        if sup.restore_protection() {
            log::warn!("kill switch restored after an unexpected service exit");
        }
        let owner = std::sync::Mutex::new(sid);
        let current_owner = || {
            if reload.swap(false, Ordering::SeqCst) {
                match read_owner_sid() {
                    Ok(s) if valid_sid(&s) => {
                        log::warn!("owner changed by a repair; serving the new owner");
                        // pipe DACL (next instance) + the armed proxy guard, moved atomically
                        if let Err(e) = sup.set_owner(&s) {
                            log::error!("owner reload: proxy guard could not be moved: {e}");
                        }
                        *owner.lock().unwrap_or_else(|p| p.into_inner()) = s;
                    }
                    Ok(_) | Err(_) => {
                        log::error!("owner reload: unusable owner SID in the registry, keeping the old one")
                    }
                }
            }
            owner.lock().unwrap_or_else(|p| p.into_inner()).clone()
        };
        let r = serve_pipe(current_owner, dir.clone(), sup.clone(), stop.clone());
        let stopped = sup.stop();
        if stopped.running || stopped.wanted || stopped.protected {
            log::error!(
                "service_stop cleanup=unconfirmed running={} wanted={} protected={} has_error={}",
                stopped.running,
                stopped.wanted,
                stopped.protected,
                stopped.last_error.is_some()
            );
        }
        // SCM STOPPED reports the service lifecycle, not firewall cleanup. Preserve pipe errors,
        // but do not make an explicit stop trigger the configured non-crash restart actions.
        r
    };
    let code = match run() {
        Ok(()) => 0,
        Err(e) => {
            log::error!("service main exited with error: {e}");
            1
        }
    };
    let _ = status.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}

#[cfg(test)]
mod migration_tests {
    use super::*;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SERVICE_DISABLED};

    fn winapi(code: u32) -> windows_service::Error {
        windows_service::Error::Winapi(std::io::Error::from_raw_os_error(code as i32))
    }

    #[test]
    fn only_a_missing_registration_is_a_fresh_install() {
        assert_eq!(migration_service(Ok(42)).unwrap(), Some(42));
        assert_eq!(migration_service::<()>(Err(winapi(ERROR_SERVICE_DOES_NOT_EXIST))).unwrap(), None);
        let denied = migration_service::<()>(Err(winapi(ERROR_ACCESS_DENIED))).unwrap_err();
        assert_eq!(InstallError::from(denied).exit_code(), 1);
    }

    #[test]
    fn start_and_query_failures_reach_the_installer() {
        let err = confirm_migration_start(Err(winapi(ERROR_SERVICE_DISABLED)), || unreachable!(), Duration::ZERO);
        assert_eq!(InstallError::from(err.unwrap_err()).exit_code(), 1);
        let err = confirm_migration_start(Ok(()), || Err(winapi(ERROR_ACCESS_DENIED)), Duration::ZERO);
        assert_eq!(InstallError::from(err.unwrap_err()).exit_code(), 1);
    }

    #[test]
    fn only_running_confirms_a_start_or_already_running_race() {
        let already = || Err(winapi(ERROR_SERVICE_ALREADY_RUNNING));
        confirm_migration_start(already(), || Ok(ServiceState::Running), Duration::ZERO).unwrap();
        assert!(confirm_migration_start(already(), || Ok(ServiceState::Stopped), Duration::ZERO).is_err());
        assert!(confirm_migration_start(Ok(()), || Ok(ServiceState::StopPending), Duration::ZERO).is_err());
        let timeout = confirm_migration_start(Ok(()), || Ok(ServiceState::StartPending), Duration::ZERO);
        assert!(matches!(timeout, Err(windows_service::Error::Winapi(e)) if e.kind() == std::io::ErrorKind::TimedOut));
        let mut states = [ServiceState::StartPending, ServiceState::Running].into_iter();
        confirm_migration_start(Ok(()), || Ok(states.next().unwrap()), Duration::from_secs(2)).unwrap();
    }
}
