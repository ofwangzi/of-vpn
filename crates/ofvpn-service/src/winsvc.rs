//! Windows service entry point and install/uninstall. NEEDS REAL-WINDOWS TESTING.
//!
//! Install (elevated): `ofvpn-service.exe install --user-sid <SID>` — the unelevated UI passes
//! its own user SID, so the pipe ACL names the real desktop user even when UAC elevation uses
//! a different admin account. The SID is stored under
//! `HKLM\SYSTEM\CurrentControlSet\Services\ofVPNCore\Parameters\OwnerSid` (admin-only).

use crate::pipe::{serve_pipe, valid_sid, wake};
use crate::supervisor::{Supervisor, SupervisorConfig};
use crate::{PINNED_EXE_SHA256, SERVICE_NAME};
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

/// Install or repair (idempotent, run elevated by the client's 安装/修复核心服务): creates the
/// service, or brings an existing one back to the expected configuration — this executable,
/// auto start, LocalSystem, recovery actions, owner SID — and starts it if it is not running.
/// A running service is left running (an active connection is not interrupted).
pub fn install(user_sid: &str) -> windows_service::Result<()> {
    if !valid_sid(user_sid) {
        return Err(windows_service::Error::Winapi(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid --user-sid")));
    }
    let mgr = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("ofVPN Core"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe().map_err(windows_service::Error::Winapi)?,
        launch_arguments: vec![OsString::from("run")],
        dependencies: vec![],
        account_name: None, // LocalSystem (TUN needs it)
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    let svc = match mgr.open_service(SERVICE_NAME, access) {
        Ok(svc) => {
            svc.change_config(&info)?; // repair
            svc
        }
        Err(_) => mgr.create_service(&info, access)?,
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

pub fn uninstall() -> windows_service::Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc =
        mgr.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS)?;
    let _ = svc.stop();
    svc.delete()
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
        let sup = Supervisor::new(SupervisorConfig {
            singbox: dir.join("sing-box.exe"),
            expected_sha256: PINNED_EXE_SHA256.into(),
            work_dir: work,
            max_restarts: 5,
            rules_dir: dir.join("rules"),
        });
        ensure_recovery();
        // Previous service process died while protecting → filters back before anything else.
        if sup.restore_protection() {
            log::warn!("kill switch restored after an unexpected service exit");
        }
        let sid = read_owner_sid()?;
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
