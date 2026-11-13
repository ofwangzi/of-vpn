//! Windows Filtering Platform backend of the layer-2 kill switch (see [`crate::fwplan`]).
//!
//! * Dynamic session (`FWPM_SESSION_FLAG_DYNAMIC`): every object we add disappears when the
//!   engine handle is closed — on explicit disarm, on service stop, and also if the service
//!   process dies, so a crashed/uninstalled service can never leave the machine offline.
//! * Own provider + sublayer (weight 0xFFFF, evaluated first). Block filters clear the action
//!   right (hard block: no other sublayer can permit what we block); permit filters are soft, so
//!   Windows Firewall can still block those flows as usual.
//! * Re-arming (new config) swaps old for new filters inside one transaction, so there is no
//!   window without filters.

use crate::fwplan::{Cond, Family, Net, Plan, Rule};
use std::ffi::c_void;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FWP_E_FILTER_NOT_FOUND, HANDLE};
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
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData.name = name.as_mut_ptr();
        session.displayData.description = desc.as_mut_ptr();
        let mut engine: HANDLE = null_mut();
        // SAFETY: valid pointers for the duration of the call.
        check(unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) }, "FwpmEngineOpen0")?;
        let w = Wfp { engine, filters: Vec::new() };
        w.txn(|| {
            let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
            provider.providerKey = PROVIDER_KEY;
            provider.displayData.name = name.as_mut_ptr();
            provider.displayData.description = desc.as_mut_ptr();
            // SAFETY: provider and its strings outlive the call.
            check(unsafe { FwpmProviderAdd0(w.engine, &provider, null_mut()) }, "FwpmProviderAdd0")?;
            let mut provider_key = PROVIDER_KEY;
            let mut sub: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
            sub.subLayerKey = SUBLAYER_KEY;
            sub.displayData.name = name.as_mut_ptr();
            sub.displayData.description = desc.as_mut_ptr();
            sub.providerKey = &mut provider_key;
            sub.weight = 0xFFFF;
            // SAFETY: as above.
            check(unsafe { FwpmSubLayerAdd0(w.engine, &sub, null_mut()) }, "FwpmSubLayerAdd0")
        })?;
        Ok(w)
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
        let old = self.filters.clone();
        let new = self.txn(|| {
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

    /// Removes every filter (the session itself is closed on drop).
    pub fn clear(&mut self) -> Result<(), String> {
        let old = std::mem::take(&mut self.filters);
        self.txn(|| self.delete(&old))
    }
}

impl Drop for Wfp {
    fn drop(&mut self) {
        // Dynamic session: closing the handle removes provider, sublayer and filters.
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
    if !crate::pipe::valid_sid(sid) {
        return Err("proxy guard: invalid owner SID".into());
    }
    // The owner ACE decides WHO; AC / ALL RESTRICTED APP PACKAGES / RESTRICTED only satisfy the
    // second access check that Windows runs for AppContainer / LPAC / restricted tokens (e.g. a
    // sandboxed browser network process of the same user) — they never admit another account.
    let sddl = wide(&format!("O:SYG:SYD:(A;;CC;;;{sid})(A;;CC;;;AC)(A;;CC;;;S-1-15-2-2)(A;;CC;;;RC)"));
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

fn add_filter(engine: HANDLE, layer: GUID, r: &Rule) -> Result<u64, String> {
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
    f.flags = if r.permit { FWPM_FILTER_FLAG_NONE } else { FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT };
    f.providerKey = &mut provider_key;
    f.layerKey = layer;
    f.subLayerKey = SUBLAYER_KEY;
    f.weight = FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: r.weight } };
    f.numFilterConditions = conds.len() as u32;
    f.filterCondition = if conds.is_empty() { null_mut() } else { conds.as_mut_ptr() };
    f.action.r#type = if r.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
    let mut id = 0u64;
    // SAFETY: f, conds, name, provider_key and store all outlive the call.
    check(unsafe { FwpmFilterAdd0(engine, &f, null_mut(), &mut id) }, "FwpmFilterAdd0")?;
    drop(store);
    Ok(id)
}
