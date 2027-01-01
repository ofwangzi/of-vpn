//! Read-only evidence for shared Wintun/TAP drivers. A process name alone
//! never identifies an adapter. Do not open processes or inspect command lines.

use std::collections::HashMap;
use std::net::IpAddr;

fn proxy_name(exe: &str) -> Option<&'static str> {
    let lower = exe.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe")?;
    let release = |prefix: &str| {
        stem.strip_prefix(prefix).is_some_and(|suffix| {
            suffix.starts_with(|c: char| c.is_ascii_alphanumeric())
                && suffix.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._+".contains(&b))
        })
    };
    Some(match stem {
        "clash party" | "clash-party" | "clashparty" => "Clash Party",
        "mihomo party" | "mihomo-party" | "mihomoparty" => "Mihomo Party",
        "clash-verge" | "clash-verge-rev" | "clash-verge-service" | "verge-mihomo" | "verge-mihomo-alpha" => {
            "Clash Verge"
        }
        "clash for windows" | "clash-win64" | "clash-win32" | "clash-arm64" | "clash-core-service" => {
            "Clash for Windows"
        }
        "flclash" | "flclashcore" => "FlClash",
        "v2rayn" => "v2rayN",
        "mihomo-smart" => "Mihomo Smart",
        _ if release("mihomo-smart-windows-") => "Mihomo Smart",
        "clash" | "clash-core" | "clash-meta" | "mihomo" | "mihomo-core" | "mihomo-service" => "Clash / Mihomo",
        _ if release("mihomo-windows-") || release("clash-windows-") || release("clash-meta-windows-") => {
            "Clash / Mihomo"
        }
        _ => return None,
    })
}

#[derive(Default)]
pub(super) struct ProxyOwners {
    processes: HashMap<u32, &'static str>,
    listeners: HashMap<IpAddr, u32>,
}

impl ProxyOwners {
    fn owner(&self, creator: Option<u32>, addresses: &[IpAddr]) -> Option<&'static str> {
        if let Some(name) = creator.and_then(|pid| self.processes.get(&pid)) {
            return Some(name);
        }
        // Persistent TAP adapters can predate their user process. Require a
        // listener explicitly bound to this adapter, never wildcard or localhost.
        addresses
            .iter()
            .map(IpAddr::to_canonical)
            .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
            // A link-local address alone is ambiguous without the interface scope.
            .filter(|ip| match ip {
                IpAddr::V4(v4) => !v4.is_link_local(),
                IpAddr::V6(v6) => !v6.is_unicast_link_local(),
            })
            .find_map(|ip| self.listeners.get(&ip).and_then(|pid| self.processes.get(pid)).copied())
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::mem::{size_of, size_of_val};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_DevNode_PropertyW, CM_Locate_DevNodeW, CM_LOCATE_DEVNODE_NORMAL, CR_SUCCESS,
    };
    use windows_sys::Win32::Devices::Properties::{DEVPKEY_Device_CreatorProcessId, DEVPROP_TYPE_UINT32};
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    impl ProxyOwners {
        pub(crate) fn capture() -> Self {
            let mut owners = Self::default();
            // SAFETY: the snapshot is owned until enumeration ends. Toolhelp
            // reads/writes the initialized fixed-size entry and no process handle.
            unsafe {
                let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if raw == INVALID_HANDLE_VALUE {
                    return owners;
                }
                let snapshot = OwnedHandle::from_raw_handle(raw);
                let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
                let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
                while more != 0 {
                    let end = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                    if let Some(name) = proxy_name(&String::from_utf16_lossy(&entry.szExeFile[..end])) {
                        owners.processes.insert(entry.th32ProcessID, name);
                    }
                    more = Process32NextW(snapshot.as_raw_handle(), &mut entry);
                }
            }
            if !owners.processes.is_empty() {
                owners.collect_listeners();
            }
            owners
        }

        pub(crate) fn identify(&self, guid: &str, addresses: &[IpAddr]) -> Option<String> {
            if self.processes.is_empty() {
                return None;
            }
            self.owner(device_creator(guid), addresses).map(str::to_owned)
        }

        fn collect_listeners(&mut self) {
            // IP Helper returns a DWORD count followed by DWORD-aligned rows.
            // Match the row type to the API, family and OWNER_PID table class.
            macro_rules! collect {
                ($get:ident, $family:ident, $class:ident, $row:ty, $address:expr) => {{
                    let mut bytes = 0;
                    // SAFETY: first ask for the byte count. The aligned buffer remains
                    // alive while reading only the rows that fit in the returned size.
                    unsafe {
                        if $get(std::ptr::null_mut(), &mut bytes, 0, $family.into(), $class, 0)
                            == ERROR_INSUFFICIENT_BUFFER
                            && bytes >= 4
                        {
                            let mut buf = vec![0u32; (bytes as usize).div_ceil(4)];
                            if $get(buf.as_mut_ptr().cast(), &mut bytes, 0, $family.into(), $class, 0) == ERROR_SUCCESS
                            {
                                let count = buf[0] as usize;
                                if count <= (bytes as usize).saturating_sub(4) / size_of::<$row>() {
                                    let rows = std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<$row>(), count);
                                    for row in rows {
                                        if self.processes.contains_key(&row.dwOwningPid) {
                                            self.listeners.insert(($address)(row).to_canonical(), row.dwOwningPid);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }};
            }
            collect!(
                GetExtendedTcpTable,
                AF_INET,
                TCP_TABLE_OWNER_PID_LISTENER,
                MIB_TCPROW_OWNER_PID,
                |r: &MIB_TCPROW_OWNER_PID| IpAddr::from(r.dwLocalAddr.to_ne_bytes())
            );
            collect!(
                GetExtendedTcpTable,
                AF_INET6,
                TCP_TABLE_OWNER_PID_LISTENER,
                MIB_TCP6ROW_OWNER_PID,
                |r: &MIB_TCP6ROW_OWNER_PID| IpAddr::from(r.ucLocalAddr)
            );
            collect!(
                GetExtendedUdpTable,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                MIB_UDPROW_OWNER_PID,
                |r: &MIB_UDPROW_OWNER_PID| IpAddr::from(r.dwLocalAddr.to_ne_bytes())
            );
            collect!(
                GetExtendedUdpTable,
                AF_INET6,
                UDP_TABLE_OWNER_PID,
                MIB_UDP6ROW_OWNER_PID,
                |r: &MIB_UDP6ROW_OWNER_PID| IpAddr::from(r.ucLocalAddr)
            );
        }
    }

    fn device_creator(guid: &str) -> Option<u32> {
        use crate::platform::wide;
        // AdapterName is the network connection GUID, independent of FriendlyName.
        let key = wide(&format!(
            r"SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{guid}\Connection"
        ));
        let mut instance = [0u16; 256];
        let mut size = size_of_val(&instance) as u32;
        let mut device = 0;
        let mut pid = 0u32;
        let mut kind = 0;
        // SAFETY: REG_SZ is returned NUL-terminated on success. Both buffers
        // are valid for the supplied byte counts and outputs are checked.
        unsafe {
            if RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                wide("PnpInstanceID").as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                instance.as_mut_ptr().cast(),
                &mut size,
            ) != ERROR_SUCCESS
                || CM_Locate_DevNodeW(&mut device, instance.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS
            {
                return None;
            }
            size = size_of_val(&pid) as u32;
            let result = CM_Get_DevNode_PropertyW(
                device,
                &DEVPKEY_Device_CreatorProcessId,
                &mut kind,
                (&raw mut pid).cast(),
                &mut size,
                0,
            );
            (result == CR_SUCCESS && kind == DEVPROP_TYPE_UINT32 && size == 4 && pid != 0).then_some(pid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_proxy_binaries_use_bounded_release_prefixes() {
        for (name, product) in [
            ("CLASH FOR WINDOWS.EXE", "Clash for Windows"),
            ("clash-win64.exe", "Clash for Windows"),
            ("clash-arm64.exe", "Clash for Windows"),
            ("clash-core-service.exe", "Clash for Windows"),
            ("clash-party.exe", "Clash Party"),
            ("clash party.exe", "Clash Party"),
            ("clashparty.exe", "Clash Party"),
            ("mihomo-party.exe", "Mihomo Party"),
            ("mihomo party.exe", "Mihomo Party"),
            ("verge-mihomo-alpha.exe", "Clash Verge"),
            ("verge-mihomo.exe", "Clash Verge"),
            ("clash-verge.exe", "Clash Verge"),
            ("mihomo-windows-amd64-compatible-v1.18.4.exe", "Clash / Mihomo"),
            ("mihomo-smart-windows-arm64-v1.19.0.exe", "Mihomo Smart"),
            ("mihomo-smart.exe", "Mihomo Smart"),
            ("mihomo.exe", "Clash / Mihomo"),
            ("clash-meta.exe", "Clash / Mihomo"),
            ("clash.exe", "Clash / Mihomo"),
            ("FlClash.exe", "FlClash"),
            ("v2rayN.exe", "v2rayN"),
        ] {
            assert_eq!(proxy_name(name), Some(product), "{name}");
        }
        for name in [
            "clashroom.exe",
            "my-mihomo.exe",
            "clash-update.exe",
            "mihomo-windows-.exe",
            "mihomo-windows-x64.dll",
            "mihomo-windows-x64/editor.exe",
            "sing-box.exe",
            "openvpn.exe",
        ] {
            assert_eq!(proxy_name(name), None, "{name}");
        }
    }

    #[test]
    fn process_must_be_associated_with_this_interface() {
        let office = IpAddr::from([10, 20, 1, 2]);
        let other = IpAddr::from([10, 30, 1, 2]);
        let mut owners = ProxyOwners::default();
        owners.processes.insert(42, proxy_name("mihomo.exe").unwrap());
        assert_eq!(owners.owner(None, &[office]), None);
        assert_eq!(owners.owner(Some(42), &[office]), Some("Clash / Mihomo"));
        for address in [other, IpAddr::from([127, 0, 0, 1]), IpAddr::from([0; 4])] {
            owners.listeners.insert(address, 42);
        }
        assert_eq!(owners.owner(Some(43), &[office, IpAddr::from([127, 0, 0, 1]), IpAddr::from([0; 4])]), None);
        assert_eq!(owners.owner(None, &[other]), Some("Clash / Mihomo"));
        owners.processes.clear();
        assert_eq!(owners.owner(Some(42), &[other]), None);
    }
}
