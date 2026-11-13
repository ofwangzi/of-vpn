//! Windows named-pipe transport. NEEDS REAL-WINDOWS TESTING (compile-checked only).
//!
//! The pipe is created with a protected DACL: full access for SYSTEM, read/write for the SID of
//! the user who installed the client (stored in the service's registry key at install time).
//! Remote clients are rejected (`PIPE_REJECT_REMOTE_CLIENTS`).

use crate::server::serve;
use crate::supervisor::Supervisor;
use ofvpn_core::ipc::PIPE_NAME;
use std::fs::File;
use std::io::{self, BufReader};
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

/// `S-1-5-21-…` only (digits and dashes) — prevents SDDL injection.
pub fn valid_sid(sid: &str) -> bool {
    sid.starts_with("S-1-") && sid.len() < 200 && sid[4..].chars().all(|c| c.is_ascii_digit() || c == '-')
}

pub fn pipe_sddl(owner_sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{owner_sid})")
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Accept loop. Returns when `stop` is set (call [`wake`] after setting it).
pub fn serve_pipe(owner_sid: &str, sup: Supervisor, stop: Arc<AtomicBool>) -> io::Result<()> {
    if !valid_sid(owner_sid) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid owner SID"));
    }
    let sddl = wide(&pipe_sddl(owner_sid));
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: sddl is NUL-terminated; sd is freed with LocalFree below.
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
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let name = wide(PIPE_NAME);
    let mut first = true;
    let result = loop {
        if stop.load(Ordering::SeqCst) {
            break Ok(());
        }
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
            break Err(io::Error::last_os_error());
        }
        first = false;
        let connected = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        if !connected || stop.load(Ordering::SeqCst) {
            unsafe { CloseHandle(h) };
            continue;
        }
        // SAFETY: h is a valid, owned pipe handle; File takes ownership and closes it.
        let file = unsafe { File::from_raw_handle(h as _) };
        let sup = sup.clone();
        std::thread::spawn(move || {
            let Ok(mut w) = file.try_clone() else { return };
            serve(&sup, &mut BufReader::new(file), &mut w);
        });
    };
    unsafe { LocalFree(sd as _) };
    result
}

/// Unblocks a pending ConnectNamedPipe so the accept loop can observe the stop flag.
pub fn wake() {
    let _ = std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sid_validation() {
        assert!(valid_sid("S-1-5-21-1004336348-1177238915-682003330-1001"));
        assert!(!valid_sid("S-1-5-21)(A;;GA;;;WD"));
        assert!(!valid_sid("WD"));
    }
}
