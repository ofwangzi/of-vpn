use ofvpn_core::ipc::STARTUP_NOT_READY;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::Child;
use std::time::{Duration, Instant};

/// The pinned core opens its Clash listener in StartStateStarted. Its authenticated /version
/// route answers an anonymous request with 401. No token leaves the service, even if a different
/// process races the address. The UI independently authenticates when adopting the controller.
fn answers(addr: SocketAddr, pid: u32, deadline: Instant) -> bool {
    if !addr.ip().is_loopback() {
        return false;
    }
    let deadline = deadline.min(Instant::now() + Duration::from_millis(200));
    let remaining = || deadline.saturating_duration_since(Instant::now());
    let Ok(mut conn) = TcpStream::connect_timeout(&addr, remaining()) else { return false };
    #[cfg(windows)]
    if !owns_listener(addr, pid) {
        return false;
    }
    #[cfg(not(windows))]
    let _ = pid;
    if conn.set_write_timeout(Some(remaining())).is_err() || conn.write_all(b"GET /version HTTP/1.0\r\n\r\n").is_err() {
        return false;
    }
    // A socket timeout is per read. Keep a single budget for a fragmented status line.
    let mut status = [0u8; 13];
    let mut read = 0;
    while read < status.len() {
        if conn.set_read_timeout(Some(remaining())).is_err() {
            return false;
        }
        match conn.read(&mut status[read..]) {
            Ok(0) | Err(_) => return false,
            Ok(n) => read += n,
        }
    }
    Instant::now() < deadline && (&status == b"HTTP/1.0 401 " || &status == b"HTTP/1.1 401 ")
}

pub(super) fn wait(child: &mut Child, addr: SocketAddr, cancelled: impl Fn() -> bool) -> Result<(), String> {
    // Leave room for validation and a second bounded startup (rollback) in the 30s IPC deadline.
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if cancelled() {
            return Err("cancelled".into());
        }
        if let Some(status) = child.try_wait().map_err(|e| format!("{STARTUP_NOT_READY} {e}"))? {
            return Err(format!("{STARTUP_NOT_READY} process exited ({status})"));
        }
        if Instant::now() >= deadline {
            return Err(format!("{STARTUP_NOT_READY} local controller timed out"));
        }
        if answers(addr, child.id(), deadline) {
            if cancelled() {
                return Err("cancelled".into());
            }
            if let Some(status) = child.try_wait().map_err(|e| format!("{STARTUP_NOT_READY} {e}"))? {
                return Err(format!("{STARTUP_NOT_READY} process exited ({status})"));
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())));
    }
}

#[cfg(windows)]
fn owns_listener(addr: SocketAddr, pid: u32) -> bool {
    use std::mem::{offset_of, size_of};
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let af = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
    let table = |buf, size: &mut u32| unsafe {
        GetExtendedTcpTable(buf, size, 0, u32::from(af), TCP_TABLE_OWNER_PID_LISTENER, 0)
    };
    let mut size = 0;
    if table(std::ptr::null_mut(), &mut size) != ERROR_INSUFFICIENT_BUFFER {
        return false;
    }
    // Both native tables and rows contain at most 4-byte aligned fields. The buffer is an
    // array of words to satisfy that alignment. A table that grows between calls is retried
    // on the next readiness poll.
    let mut words = vec![0u32; (size as usize).div_ceil(4)];
    if words.is_empty() || table(words.as_mut_ptr().cast(), &mut size) != NO_ERROR {
        return false;
    }
    let count = words[0] as usize;
    let port = addr.port().to_be();
    let bytes = words.as_ptr().cast::<u8>();
    match addr {
        SocketAddr::V4(v4) => {
            let offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
            let Some(payload) = (words.len() * 4).checked_sub(offset) else { return false };
            if count > payload / size_of::<MIB_TCPROW_OWNER_PID>() {
                return false;
            }
            let rows = unsafe { std::slice::from_raw_parts(bytes.add(offset).cast::<MIB_TCPROW_OWNER_PID>(), count) };
            rows.iter().any(|r| {
                r.dwOwningPid == pid && r.dwLocalPort as u16 == port && r.dwLocalAddr.to_ne_bytes() == v4.ip().octets()
            })
        }
        SocketAddr::V6(v6) => {
            let offset = offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
            let Some(payload) = (words.len() * 4).checked_sub(offset) else { return false };
            if count > payload / size_of::<MIB_TCP6ROW_OWNER_PID>() {
                return false;
            }
            let rows = unsafe { std::slice::from_raw_parts(bytes.add(offset).cast::<MIB_TCP6ROW_OWNER_PID>(), count) };
            rows.iter().any(|r| {
                r.dwOwningPid == pid
                    && r.dwLocalPort as u16 == port
                    && r.ucLocalAddr == v6.ip().octets()
                    && r.dwLocalScopeId == v6.scope_id()
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn partial_status_cannot_extend_a_readiness_probe() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut request = [0; 25];
            if conn.read_exact(&mut request).is_ok() {
                std::thread::sleep(Duration::from_millis(130));
                let _ = conn.write_all(b"HTTP/1.1 ");
                std::thread::sleep(Duration::from_millis(130));
                let _ = conn.write_all(b"401 ");
            }
        });
        assert!(!answers(addr, std::process::id(), Instant::now() + Duration::from_secs(1)));
        server.join().unwrap();
    }

    #[test]
    fn protected_controller_answers_without_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        #[cfg(windows)]
        assert!(!owns_listener(addr, std::process::id().wrapping_add(1)));
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut request = [0; 25];
            conn.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"GET /version HTTP/1.0\r\n\r\n");
            conn.write_all(b"HTTP/1.0 401 Unauthorized\r\n\r\n").unwrap();
        });
        assert!(answers(addr, std::process::id(), Instant::now() + Duration::from_secs(1)));
        server.join().unwrap();
    }
}
