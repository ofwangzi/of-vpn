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
use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, RegSetKeyValueW, HKEY_LOCAL_MACHINE, REG_SZ, RRF_RT_REG_SZ};

pub use ofvpn_core::ipc::{INSTALL_EXIT_ACL as EXIT_ACL, INSTALL_EXIT_LOCATION as EXIT_LOCATION};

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
        unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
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
/// The WFP session is dynamic, so a dead service process loses its filters; the restarted
/// service re-arms them from the persisted marker ([`Supervisor::restore_protection`]).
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
    Service(windows_service::Error),
}

impl InstallError {
    pub fn exit_code(&self) -> i32 {
        match self {
            InstallError::Location(_) => EXIT_LOCATION as i32,
            InstallError::Acl(_) => EXIT_ACL as i32,
            InstallError::Service(_) => 1,
        }
    }
}

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InstallError::Location(e) => write!(f, "refusing: ofVPN must be installed under Program Files ({e})"),
            InstallError::Acl(e) => write!(f, "refusing: install directory is not protected ({e})"),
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
    acl::verify(&dir).map_err(InstallError::Acl)?;
    secure_dir(&dir.join("core-data")).map_err(|e| InstallError::Acl(format!("core-data: {e}")))?;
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
    write_owner_sid(user_sid).map_err(windows_service::Error::Winapi)?;
    let state = svc.query_status().map(|s| s.current_state).unwrap_or(ServiceState::Stopped);
    if state != ServiceState::Running && state != ServiceState::StartPending {
        svc.start::<&str>(&[])?;
    }
    Ok(())
}

/// `migrate` (elevated, run by the NSIS installer after copying files): harden the new
/// Program Files install dir and, if an older install registered the service elsewhere (e.g. a
/// per-user install under %LOCALAPPDATA%), re-point it here, keeping its owner SID, and
/// restart it. Without an existing service this only hardens the directory.
pub fn migrate() -> Result<(), InstallError> {
    let dir = prepare_install_dir()?;
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    if let Ok(svc) = mgr.open_service(SERVICE_NAME, SVC_ACCESS) {
        repoint(&svc, dir.join("ofvpn-service.exe"))?;
        configure_recovery(&svc)?;
        if read_owner_sid().is_ok() {
            let _ = svc.start::<&str>(&[]);
        }
    }
    Ok(())
}

pub fn uninstall() -> Result<(), InstallError> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc =
        mgr.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS)?;
    let _ = svc.stop();
    Ok(svc.delete()?)
}

define_windows_service!(ffi_service_main, service_main);

pub fn run() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_args: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let handler = move |ctl| match ctl {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stop2.store(true, Ordering::SeqCst);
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
        let r = serve_pipe(&sid, sup.clone(), stop.clone());
        // Orderly Stop / Shutdown only: filters and the "should protect" marker go away.
        // A crash never gets here, so the marker survives and the SCM restart re-arms.
        sup.stop();
        r
    };
    let code = if run().is_ok() { 0 } else { 1 };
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
