//! Windows Filtering Platform backend of the layer-2 kill switch (see [`crate::fwplan`]).
//!
//! * Persistent objects in a non-dynamic session: service crashes do NOT remove protection.
//!   Reopening enumerates our provider/sublayer, so a new service can atomically replace the
//!   previous process's filters. Explicit Stop/uninstall deletes them, never handle Drop.
//! * Own provider + sublayer (weight 0xFFFF, evaluated first). Block filters clear the action
//!   right (hard block: no other sublayer can permit what we block); permit filters are soft, so
//!   Windows Firewall can still block those flows as usual.
//! * Re-arming (new config) swaps old for new filters inside one transaction, so there is no
//!   window without filters.

use crate::fwplan::{Cond, Family, Net, Persisted, Plan, Rule};
use std::ffi::c_void;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// {6f8c1d2a-4b3e-4c71-9a0e-0f5e1d7c2b10}
const PROVIDER_KEY: GUID = GUID::from_u128(0x6f8c1d2a_4b3e_4c71_9a0e_0f5e1d7c2b10);
/// {6f8c1d2a-4b3e-4c71-9a0e-0f5e1d7c2b11}
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6f8c1d2a_4b3e_4c71_9a0e_0f5e1d7c2b11);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(code: u32, what: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("{what} failed: 0x{code:08x}"))
    }
}

pub struct Wfp {
    engine: HANDLE,
    filters: Vec<u64>,
}

// The engine handle is an opaque RPC binding usable from any thread; all access goes through
// the supervisor's mutex.
unsafe impl Send for Wfp {}

impl Wfp {
    pub fn open() -> Result<Wfp, String> {
        let mut name = wide("ofVPN kill switch");
        let mut desc = wide("Blocks traffic outside the ofVPN tunnel while connected");
        // SAFETY: plain-old-data structs; zero is a valid "unset" for every field.
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        // No FWPM_SESSION_FLAG_DYNAMIC: filters must survive the service process.
        session.flags = 0;
        session.displayData.name = name.as_mut_ptr();
        session.displayData.description = desc.as_mut_ptr();
        let mut engine: HANDLE = null_mut();
        // SAFETY: valid pointers for the duration of the call.
        check(unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) }, "FwpmEngineOpen0")?;
        let mut w = Wfp { engine, filters: Vec::new() };
        w.txn(|| {
            let mut service_name = wide(crate::SERVICE_NAME);
            let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
            provider.providerKey = PROVIDER_KEY;
            provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            // BFE restores persistent policy for our auto-start service after a reboot.
            provider.serviceName = service_name.as_mut_ptr();
            provider.displayData.name = name.as_mut_ptr();
            provider.displayData.description = desc.as_mut_ptr();
            // SAFETY: provider and its strings outlive the call.
            let rc = unsafe { FwpmProviderAdd0(w.engine, &provider, null_mut()) };
            if rc != FWP_E_ALREADY_EXISTS as u32 {
                check(rc, "FwpmProviderAdd0")?;
            }
            let mut provider_key = PROVIDER_KEY;
            let mut sub: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
            sub.subLayerKey = SUBLAYER_KEY;
            sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            sub.displayData.name = name.as_mut_ptr();
            sub.displayData.description = desc.as_mut_ptr();
            sub.providerKey = &mut provider_key;
            sub.weight = 0xFFFF;
            // SAFETY: as above.
            let rc = unsafe { FwpmSubLayerAdd0(w.engine, &sub, null_mut()) };
            if rc != FWP_E_ALREADY_EXISTS as u32 {
                check(rc, "FwpmSubLayerAdd0")?;
            }
            Ok(())
        })?;
        w.filters = w.txn(|| w.owned_filters())?.0;
        Ok(w)
    }

    /// Our filter ids, and whether the catch-all block of the kill switch is among them.
    fn owned_filters(&self) -> Result<(Vec<u64>, bool), String> {
        struct EnumHandle(HANDLE, HANDLE);
        impl Drop for EnumHandle {
            fn drop(&mut self) {
                // SAFETY: the enumeration and its parent engine are live until this guard drops.
                unsafe { FwpmFilterDestroyEnumHandle0(self.0, self.1) };
            }
        }
        // A NULL template enumerates all filters, including layers not known to this build.
        // Restrict ownership by BOTH provider and sublayer before touching any returned ID.
        let mut handle = null_mut();
        check(unsafe { FwpmFilterCreateEnumHandle0(self.engine, null(), &mut handle) }, "FwpmFilterCreateEnumHandle0")?;
        let _enumeration = EnumHandle(self.engine, handle);
        let mut ids = Vec::new();
        let mut kill_switch = false;
        let block_all = wide(crate::fwplan::BLOCK_ALL);
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut count = 0;
            let rc = unsafe { FwpmFilterEnum0(self.engine, handle, 256, &mut entries, &mut count) };
            if rc != 0 {
                if !entries.is_null() {
                    unsafe { FwpmFreeMemory0(&mut entries as *mut _ as _) };
                }
                check(rc, "FwpmFilterEnum0")?;
            }
            if count > 0 && !entries.is_null() {
                // SAFETY: successful enumeration returns `count` filter pointers owned by this page.
                for &entry in unsafe { std::slice::from_raw_parts(entries, count as usize) } {
                    let f = unsafe { &*entry };
                    if !f.providerKey.is_null()
                        && same_guid(unsafe { &*f.providerKey }, &PROVIDER_KEY)
                        && same_guid(&f.subLayerKey, &SUBLAYER_KEY) {
                        ids.push(f.filterId);
                        kill_switch |= wide_eq(f.displayData.name, &block_all);
                    }
                }
            }
            if !entries.is_null() {
                unsafe { FwpmFreeMemory0(&mut entries as *mut _ as _) };
            }
            if count < 256 {
                break;
            }
        }
        Ok((ids, kill_switch))
    }

    pub fn persisted() -> Result<Persisted, String> {
        let w = Self::open()?;
        let (ids, kill_switch) = w.txn(|| w.owned_filters())?;
        Ok(match (ids.is_empty(), kill_switch) {
            (true, _) => Persisted::Nothing,
            (false, true) => Persisted::KillSwitch,
            (false, false) => Persisted::ProxyGuard,
        })
    }

    /// Installer recovery path, including when the service is already stopped. Only our
    /// provider/sublayer is touched. Persistent objects cannot be left behind on uninstall.
    pub fn uninstall() -> Result<(), String> {
        let mut w = Self::open()?;
        w.clear()?;
        check(unsafe { FwpmSubLayerDeleteByKey0(w.engine, &SUBLAYER_KEY) }, "FwpmSubLayerDeleteByKey0")?;
        check(unsafe { FwpmProviderDeleteByKey0(w.engine, &PROVIDER_KEY) }, "FwpmProviderDeleteByKey0")
    }

    fn txn<T>(&self, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        // SAFETY: engine is open for the lifetime of self.
        check(unsafe { FwpmTransactionBegin0(self.engine, 0) }, "FwpmTransactionBegin0")?;
        match f() {
            Ok(v) => {
                if let Err(e) = check(unsafe { FwpmTransactionCommit0(self.engine) }, "FwpmTransactionCommit0") {
                    unsafe { FwpmTransactionAbort0(self.engine) };
                    return Err(e);
                }
                Ok(v)
            }
            Err(e) => {
                unsafe { FwpmTransactionAbort0(self.engine) };
                Err(e)
            }
        }
    }

    fn delete(&self, ids: &[u64]) -> Result<(), String> {
        for &id in ids {
            // SAFETY: engine open; id came from FwpmFilterAdd0.
            let r = unsafe { FwpmFilterDeleteById0(self.engine, id) };
            if r != 0 && r != FWP_E_FILTER_NOT_FOUND as u32 {
                return Err(format!("FwpmFilterDeleteById0 failed: 0x{r:08x}"));
            }
        }
        Ok(())
    }

    /// Atomically replaces the installed filters with `plan`.
    pub fn apply(&mut self, plan: &Plan) -> Result<(), String> {
        let new = self.txn(|| {
            let (old, _) = self.owned_filters()?;
            self.delete(&old)?;
            let mut ids = Vec::new();
            for r in &plan.rules {
                for layer in layers(r.family).into_iter().take(if r.connect_only { 1 } else { 2 }) {
                    ids.push(add_filter(self.engine, layer, r)?);
                }
            }
            Ok(ids)
        })?;
        self.filters = new;
        Ok(())
    }

    /// Removes our filters explicitly; a failed transaction keeps the previous set intact.
    pub fn clear(&mut self) -> Result<(), String> {
        self.txn(|| self.delete(&self.owned_filters()?.0))?;
        self.filters.clear();
        Ok(())
    }
}

/// Compares a NUL-terminated wide string from the filter engine with `want` (NUL included).
fn wide_eq(p: *const u16, want: &[u16]) -> bool {
    // SAFETY: a non-null name is NUL-terminated; `all` stops at the first difference, so nothing
    // past the terminator is read.
    !p.is_null() && want.iter().enumerate().all(|(i, c)| unsafe { *p.add(i) } == *c)
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

impl Drop for Wfp {
    fn drop(&mut self) {
        // Persistent objects deliberately outlive this handle, including on a service crash.
        // SAFETY: engine came from FwpmEngineOpen0 and is closed exactly once.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

fn layers(f: Family) -> [GUID; 2] {
    match f {
        Family::V4 => [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4],
        Family::V6 => [FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_weight_rejects_values_outside_the_wfp_range() {
        for value in [0, 15] {
            let w = filter_weight(value).unwrap();
            assert_eq!(w.r#type, FWP_UINT8);
            assert_eq!(unsafe { w.Anonymous.uint8 }, value);
        }
        assert!(filter_weight(16).is_err());
        assert!(filter_weight(u8::MAX).is_err());
    }

    /// Uses only an unreachable documentation prefix and the test executable, never a global
    /// block. Still requires an elevated, isolated host with no active ofVPN filters.
    #[test]
    #[ignore = "requires an isolated elevated Windows host and persistent WFP access"]
    fn persistent_filters_survive_a_closed_session_and_are_recovered() {
        let mut first = Wfp::open().unwrap();
        assert!(first.filters.is_empty(), "disconnect the real ofVPN service before this test");
        first.apply(&Plan { rules: vec![Rule {
            name: "ofVPN persistent recovery test".into(), family: Family::V4,
            permit: false, weight: 1, connect_only: true,
            conds: vec![Cond::App(std::env::current_exe().unwrap()), Cond::RemoteAddr(Net::parse("198.51.100.0/24").unwrap())],
        }] }).unwrap();
        drop(first); // models the service losing every handle, without explicit disarm
        let mut recovered = Wfp::open().unwrap();
        assert!(!recovered.filters.is_empty());
        recovered.clear().unwrap();
        assert!(recovered.owned_filters().unwrap().0.is_empty());
        Wfp::uninstall().unwrap();
    }
}

/// Owns everything the condition array points to until FwpmFilterAdd0 returns.
/// Boxed so the pointers stay valid while the Vecs grow.
#[allow(clippy::vec_box)]
#[derive(Default)]
struct CondStore {
    v4: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
    app_ids: Vec<*mut FWP_BYTE_BLOB>,
    /// Self-relative security descriptors (LocalAlloc'ed) + the blobs pointing at them.
    sds: Vec<(Box<FWP_BYTE_BLOB>, *mut c_void)>,
}

impl Drop for CondStore {
    fn drop(&mut self) {
        for p in self.app_ids.drain(..) {
            let mut p = p as *mut c_void;
            // SAFETY: allocated by FwpmGetAppIdFromFileName0.
            unsafe { FwpmFreeMemory0(&mut p) };
        }
        for (_, sd) in self.sds.drain(..) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { windows_sys::Win32::Foundation::LocalFree(sd) };
        }
    }
}

/// `FWPM_CONDITION_ALE_USER_ID` matches when an access check of the connecting process's token
/// against this descriptor grants FWP_ACTRL_MATCH_FILTER (0x1, SDDL "CC"): i.e. the process
/// runs as `sid` (incl. elevated / sandboxed processes of that user). The SID was validated (`S-1-5-21-…`) when the service was installed.
fn user_cond(store: &mut CondStore, sid: &str) -> Result<FWPM_FILTER_CONDITION0, String> {
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::GetSecurityDescriptorLength;
    let system = sid == crate::acl::SID_SYSTEM;
    if !system && !crate::pipe::valid_sid(sid) {
        return Err("proxy guard: invalid owner SID".into());
    }
    // The owner ACE decides WHO; AC / ALL RESTRICTED APP PACKAGES / RESTRICTED only satisfy the
    // second access check that Windows runs for AppContainer / LPAC / restricted tokens (e.g. a
    // sandboxed browser network process of the same user) — they never admit another account.
    let sddl = wide(&if system {
        format!("O:SYG:SYD:(A;;CC;;;{sid})")
    } else {
        format!("O:SYG:SYD:(A;;CC;;;{sid})(A;;CC;;;AC)(A;;CC;;;S-1-15-2-2)(A;;CC;;;RC)")
    });
    let mut sd: *mut c_void = null_mut();
    // SAFETY: sddl is NUL-terminated; sd is freed by CondStore.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
        return Err(format!("proxy guard: bad security descriptor ({})", std::io::Error::last_os_error()));
    }
    let size = unsafe { GetSecurityDescriptorLength(sd) };
    let mut blob = Box::new(FWP_BYTE_BLOB { size, data: sd as *mut u8 });
    let p: *mut FWP_BYTE_BLOB = &mut *blob;
    store.sds.push((blob, sd));
    Ok(cond(FWPM_CONDITION_ALE_USER_ID, FWP_MATCH_EQUAL, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_CONDITION_VALUE0_0 { sd: p }))
}

fn cond(field: GUID, match_type: FWP_MATCH_TYPE, ty: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: match_type, conditionValue: FWP_CONDITION_VALUE0 { r#type: ty, Anonymous: value } }
}

fn addr_cond(store: &mut CondStore, field: GUID, n: &Net) -> FWPM_FILTER_CONDITION0 {
    match n.addr {
        IpAddr::V4(a) => {
            let mut b = Box::new(FWP_V4_ADDR_AND_MASK { addr: u32::from(a), mask: n.v4_mask() });
            let p: *mut FWP_V4_ADDR_AND_MASK = &mut *b;
            store.v4.push(b);
            cond(field, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: p })
        }
        IpAddr::V6(a) => {
            let mut b = Box::new(FWP_V6_ADDR_AND_MASK { addr: a.octets(), prefixLength: n.prefix });
            let p: *mut FWP_V6_ADDR_AND_MASK = &mut *b;
            store.v6.push(b);
            cond(field, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v6AddrMask: p })
        }
    }
}

fn filter_weight(value: u8) -> Result<FWP_VALUE0, String> {
    if value > 15 {
        return Err(format!("WFP filter weight range {value} is outside 0..=15"));
    }
    Ok(FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: value } })
}

fn add_filter(engine: HANDLE, layer: GUID, r: &Rule) -> Result<u64, String> {
    let weight = filter_weight(r.weight).map_err(|e| format!("{}: {e}", r.name))?;
    let mut store = CondStore::default();
    let mut conds = Vec::with_capacity(r.conds.len());
    for c in &r.conds {
        conds.push(match c {
            Cond::Loopback => cond(
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK },
            ),
            Cond::App(path) => {
                let w: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
                let mut blob: *mut FWP_BYTE_BLOB = null_mut();
                // SAFETY: w is NUL-terminated; blob is freed by CondStore.
                check(unsafe { FwpmGetAppIdFromFileName0(w.as_ptr(), &mut blob) }, "FwpmGetAppIdFromFileName0")?;
                store.app_ids.push(blob);
                cond(FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: blob })
            }
            Cond::LocalAddr(n) => addr_cond(&mut store, FWPM_CONDITION_IP_LOCAL_ADDRESS, n),
            Cond::RemoteAddr(n) => addr_cond(&mut store, FWPM_CONDITION_IP_REMOTE_ADDRESS, n),
            Cond::Protocol(p) => {
                cond(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: *p })
            }
            Cond::LocalPort(p) => {
                cond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: *p })
            }
            Cond::RemotePort(p) => {
                cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: *p })
            }
            Cond::User(sid) => user_cond(&mut store, sid)?,
        });
    }
    let mut name = wide(&r.name);
    let mut provider_key = PROVIDER_KEY;
    // SAFETY: plain-old-data; zero = unset.
    let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    f.displayData.name = name.as_mut_ptr();
    f.flags = FWPM_FILTER_FLAG_PERSISTENT | if r.permit { FWPM_FILTER_FLAG_NONE } else { FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT };
    f.providerKey = &mut provider_key;
    f.layerKey = layer;
    f.subLayerKey = SUBLAYER_KEY;
    f.weight = weight;
    f.numFilterConditions = conds.len() as u32;
    f.filterCondition = if conds.is_empty() { null_mut() } else { conds.as_mut_ptr() };
    f.action.r#type = if r.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
    let mut id = 0u64;
    // SAFETY: f, conds, name, provider_key and store all outlive the call.
    check(unsafe { FwpmFilterAdd0(engine, &f, null_mut(), &mut id) }, "FwpmFilterAdd0")?;
    drop(store);
    Ok(id)
}
