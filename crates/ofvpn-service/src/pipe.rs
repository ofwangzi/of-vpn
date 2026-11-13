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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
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
use windows_sys::Win32::System::IO::CancelSynchronousIo;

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

/// Accept loop. Returns when `stop` is set (call [`wake`] after setting it).
///
/// `owner` is asked for the current owner SID before every new pipe instance. When it changes
/// (repair by another user, see `winsvc`): the security descriptor of a named pipe belongs to
/// the pipe NAME and is fixed by its first instance, and connections already accepted were
/// authorized for the old owner — so every connection is cut (cut flag + `CancelSynchronousIo`
/// on its serving thread, which then closes its handles; see [`crate::conns`]), the loop waits
/// until no instance of the old pipe is open any more, and only then creates a new FIRST
/// instance with the new DACL. If the old pipe is not gone yet, creation is retried (never
/// joined with the old descriptor). The kill switch / core are not touched by any of this.
pub fn serve_pipe(owner: impl Fn() -> String, sup: Supervisor, stop: Arc<AtomicBool>) -> io::Result<()> {
    let mut sid = owner();
    let mut sd = PipeSd::new(&sid)?;
    let name = wide(PIPE_NAME);
    let conns: Arc<Conns<JoinHandle<()>>> = Arc::default();
    let mut first = true;
    let mut recreating = false;
    loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let now = owner();
        if now != sid {
            match PipeSd::new(&now) {
                Ok(n) => {
                    let kick = |t: &JoinHandle<()>| unsafe {
                        // SAFETY: the JoinHandle (and its thread handle) is alive while attached.
                        CancelSynchronousIo(t.as_raw_handle() as _);
                    };
                    if !conns.cut_all(kick, Duration::from_millis(50), Duration::from_secs(30)) {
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
            let kick = |t: &JoinHandle<()>| unsafe {
                CancelSynchronousIo(t.as_raw_handle() as _);
            };
            conns.cut_all(kick, Duration::from_millis(50), Duration::from_secs(5));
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
            if recreating {
                // an instance of the old pipe (old DACL) is still open somewhere: never join
                // it, retry until it is gone (stopping the service would drop the kill switch)
                log::warn!("pipe: re-creating with the new owner failed ({e}), retrying");
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
            return Err(e);
        }
        first = false;
        recreating = false;
        let connected = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        if !connected || stop.load(Ordering::SeqCst) {
            unsafe { CloseHandle(h) };
            continue;
        }
        // SAFETY: h is a valid, owned pipe handle; File takes ownership and closes it.
        let file = unsafe { File::from_raw_handle(h as _) };
        let sup = sup.clone();
        let (id, cut) = conns.add();
        let mine = conns.clone();
        let t = std::thread::spawn(move || {
            if let Ok(w) = file.try_clone() {
                let mut r = BufReader::new(CutIo::new(file, cut.clone()));
                let mut w = CutIo::new(w, cut);
                serve(&sup, &mut r, &mut w);
            } // both pipe handles are closed here, before the connection is unregistered
            mine.remove(id);
        });
        conns.attach(id, t);
    }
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
