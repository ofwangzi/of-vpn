//! Read-only identification of active PPP interfaces. RAS phonebook names are editable.
use ofvpn_core::netguard::PppKind;

/// Entry GUID and device type, never the connection name or phonebook path.
#[derive(Default)]
pub(super) struct Connections(Vec<(String, String)>);

fn entry_guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> String {
    let [d0, d1, d2, d3, d4, d5, d6, d7] = d;
    format!("{a:08x}-{b:04x}-{c:04x}-{d0:02x}{d1:02x}-{d2:02x}{d3:02x}{d4:02x}{d5:02x}{d6:02x}{d7:02x}")
}

impl Connections {
    pub(super) fn classify(&self, adapter_name: &str) -> PppKind {
        let guid = adapter_name.strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(adapter_name);
        if guid == "00000000-0000-0000-0000-000000000000" {
            return PppKind::Other;
        }
        let mut found = false;
        for (entry, device) in &self.0 {
            if entry.eq_ignore_ascii_case(guid) {
                // A VPN or an ambiguous match must never grant an uplink exemption.
                if !device.eq_ignore_ascii_case("pppoe") {
                    return PppKind::Other;
                }
                found = true;
            }
        }
        if found {
            PppKind::Pppoe
        } else {
            PppKind::Other
        }
    }

    #[cfg(windows)]
    pub(super) fn capture() -> Self {
        use std::mem::{size_of, size_of_val};
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::NetworkManagement::Rras::{RasEnumConnectionsW, ERROR_BUFFER_TOO_SMALL, RASCONNW};

        let mut entries = vec![RASCONNW::default()];
        // The active set can grow between the size query and the retry.
        for _ in 0..3 {
            entries[0].dwSize = size_of::<RASCONNW>() as u32;
            let mut bytes = size_of_val(entries.as_slice()) as u32;
            let mut count = 0;
            // SAFETY: the buffer has space for bytes, with the first dwSize set as required by RAS.
            let rc = unsafe { RasEnumConnectionsW(entries.as_mut_ptr(), &mut bytes, &mut count) };
            if rc == ERROR_BUFFER_TOO_SMALL && bytes > 0 {
                entries.resize((bytes as usize).div_ceil(size_of::<RASCONNW>()), RASCONNW::default());
                continue;
            }
            if rc != ERROR_SUCCESS || count as usize > entries.len() {
                log::warn!("RasEnumConnectionsW failed: {rc}");
                return Self::default();
            }
            let mut connections = Self::default();
            for entry in &entries[..count as usize] {
                let id = entry.guidEntry;
                let guid = entry_guid(id.data1, id.data2, id.data3, id.data4);
                connections.0.push((guid, super::utf16_z(&entry.szDeviceType)));
            }
            return connections;
        }
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pppoe_requires_the_correct_active_entry_and_device_type() {
        let guid = entry_guid(0x1234ab, 0xcdef, 0x1234, [0x80, 0x01, 0xab, 0xcd, 0xef, 0, 0, 1]);
        let pppoe = "{001234AB-CDEF-1234-8001-ABCDEF000001}";
        let vpn = "001234ab-cdef-1234-8001-abcdef000002";
        let mut active = Connections(vec![(guid.clone(), "PPPoE".into()), (vpn.into(), "vpn".into())]);
        assert_eq!(active.classify(pppoe), PppKind::Pppoe);
        assert_eq!(active.classify(&guid), PppKind::Pppoe);
        assert_eq!(active.classify(vpn), PppKind::Other);
        for name in ["", "宽带连接", "WAN Miniport (PPPoE)", "001234ab-cdef-1234-8001-abcdef000003"] {
            assert_eq!(active.classify(name), PppKind::Other);
        }
        assert_eq!(Connections::default().classify(pppoe), PppKind::Other);
        active.0.push((guid, "VPN".into()));
        assert_eq!(active.classify(pppoe), PppKind::Other);
        let zero = entry_guid(0, 0, 0, [0; 8]);
        assert_eq!(Connections(vec![(zero.clone(), "pppoe".into())]).classify(&zero), PppKind::Other);
    }
}
