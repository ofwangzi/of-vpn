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

use crate::fwplan::{Cond, Family, Net, Plan, Rule};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// {6f8c1d2a-4b3e-4c71-9a0e-0f5e1d7c2b10}
const PROVIDER_KEY: GUID = GUID::from_u128(0x6f8c1d2a_4b3e_4c71_9a0e_0f5e1d7c2b10);
/// {6f8c1d2a-4b3e-4c71-9a0e-0f5e1d7c2b11}
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6f8c1d2a_4b3e_4c71_9a0e_0f5e1d7c2b11);
/// {6f8c1d2a-4b3e-4c71-9a0e-0f5e1d7c2b12} — dedicated sublayer for AI Guard NRPT sinkhole block
/// (isolated from the kill-switch sublayer so tunnel disconnect never removes the sinkhole block).
const NRPT_SUBLAYER_KEY: GUID = GUID::from_u128(0x6f8c1d2a_4b3e_4c71_9a0e_0f5e1d7c2b12);
/// WFP treats `FWP_UINT8` filter weights as range indices `0..=15`.
const MAX_WFP_WEIGHT: u8 = 15;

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
    /// 本服务已登记到系统 AppContainer 环回豁免列表的容器 SID（规范二进制字节）。
    managed_loopback_sids: Vec<Vec<u8>>,
}

// The engine handle is an opaque RPC binding usable from any thread; all access goes through
// the supervisor's mutex.
unsafe impl Send for Wfp {}

impl Wfp {
    /// Opens a non-dynamic WFP engine session without creating persistent provider/sublayer
    /// objects. Used by read-only probes (`has_persisted_filters`) and `uninstall`.
    fn open_engine() -> Result<Wfp, String> {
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
        if engine.is_null() {
            return Err("FwpmEngineOpen0 returned null handle".into());
        }
        Ok(Wfp { engine, filters: Vec::new(), managed_loopback_sids: Vec::new() })
    }

    pub fn open() -> Result<Wfp, String> {
        let mut w = Self::open_engine()?;
        let mut name = wide("ofVPN kill switch");
        let mut desc = wide("Blocks traffic outside the ofVPN tunnel while connected");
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
        let (filters, pkg_sids) = w.txn(|| w.owned_filters())?;
        w.filters = filters;
        w.managed_loopback_sids = pkg_sids;
        Ok(w)
    }

    fn owned_filters(&self) -> Result<(Vec<u64>, Vec<Vec<u8>>), String> {
        self.owned_filters_in(SUBLAYER_KEY)
    }

    fn owned_filters_in(&self, sublayer: GUID) -> Result<(Vec<u64>, Vec<Vec<u8>>), String> {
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
        let mut pkg_sids = Vec::new();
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
                    if entry.is_null() {
                        continue;
                    }
                    let f = unsafe { &*entry };
                    if !f.providerKey.is_null()
                        && same_guid(unsafe { &*f.providerKey }, &PROVIDER_KEY)
                        && same_guid(&f.subLayerKey, &sublayer)
                    {
                        ids.push(f.filterId);
                        if f.numFilterConditions > 0 && !f.filterCondition.is_null() {
                            // SAFETY: 过滤器条目包含 numFilterConditions 个连续条件结构。
                            let conds = unsafe {
                                std::slice::from_raw_parts(f.filterCondition, f.numFilterConditions as usize)
                            };
                            for c in conds {
                                if same_guid(&c.fieldKey, &FWPM_CONDITION_ALE_PACKAGE_ID)
                                    && c.conditionValue.r#type == FWP_SID
                                {
                                    let sid =
                                        unsafe { c.conditionValue.Anonymous.sid } as windows_sys::Win32::Security::PSID;
                                    if let Some(bytes) = sid_bytes(sid) {
                                        if !pkg_sids.contains(&bytes) {
                                            pkg_sids.push(bytes);
                                        }
                                    }
                                }
                            }
                        }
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
        Ok((ids, pkg_sids))
    }

    /// Read-only probe: checks whether persistent ofVPN filters exist without creating a provider
    /// or sublayer in BFE.
    pub fn has_persisted_filters() -> Result<bool, String> {
        let w = Self::open_engine()?;
        let (filters, _) = w.txn(|| w.owned_filters())?;
        Ok(!filters.is_empty())
    }

    /// Read-only probe: checks whether our dedicated `NRPT_SUBLAYER_KEY` already holds the exact
    /// persistent hard-block filter for `ipv4:port` (and no extra/drifted filters).
    pub fn has_nrpt_sinkhole_block(ipv4: Ipv4Addr, port: u16) -> Result<bool, String> {
        let w = Self::open_engine()?;
        struct EnumHandle(HANDLE, HANDLE);
        impl Drop for EnumHandle {
            fn drop(&mut self) {
                // SAFETY: the enumeration and its parent engine are live until this guard drops.
                unsafe { FwpmFilterDestroyEnumHandle0(self.0, self.1) };
            }
        }
        let mut handle = null_mut();
        check(unsafe { FwpmFilterCreateEnumHandle0(w.engine, null(), &mut handle) }, "FwpmFilterCreateEnumHandle0")?;
        let _enumeration = EnumHandle(w.engine, handle);
        let mut total_owned = 0usize;
        let mut exact_matches = 0usize;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut count = 0;
            let rc = unsafe { FwpmFilterEnum0(w.engine, handle, 256, &mut entries, &mut count) };
            if rc != 0 {
                if !entries.is_null() {
                    unsafe { FwpmFreeMemory0(&mut entries as *mut _ as _) };
                }
                check(rc, "FwpmFilterEnum0")?;
            }
            if count > 0 && !entries.is_null() {
                // SAFETY: successful enumeration returns `count` filter pointers owned by this page.
                for &entry in unsafe { std::slice::from_raw_parts(entries, count as usize) } {
                    if entry.is_null() {
                        continue;
                    }
                    let f = unsafe { &*entry };
                    if !f.providerKey.is_null()
                        && same_guid(unsafe { &*f.providerKey }, &PROVIDER_KEY)
                        && same_guid(&f.subLayerKey, &NRPT_SUBLAYER_KEY)
                    {
                        total_owned += 1;
                        if matches_nrpt_sinkhole_filter(f, ipv4, port) {
                            exact_matches += 1;
                        }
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
        Ok(total_owned == 1 && exact_matches == 1)
    }

    /// Hard-blocks outbound/loopback DNS traffic to the AI Guard NRPT sinkhole (`127.0.0.254:53`)
    /// inside our dedicated `NRPT_SUBLAYER_KEY` so local DNS proxies bound to `0.0.0.0:53` cannot
    /// intercept and forward sinkholed AI queries while ofVPN is disconnected.
    pub fn arm_nrpt_sinkhole_block(ipv4: Ipv4Addr, port: u16) -> Result<(), String> {
        let w = Self::open_engine()?;
        let mut prov_name = wide("ofVPN kill switch");
        let mut prov_desc = wide("Blocks traffic outside the ofVPN tunnel while connected");
        let mut sub_name = wide("ofVPN AI Guard NRPT sinkhole");
        let mut sub_desc = wide("Hard-blocks loopback DNS traffic to the ofVPN NRPT sinkhole");
        let rule = Rule {
            name: "ofVPN AI Guard NRPT sinkhole block".into(),
            family: Family::V4,
            permit: false,
            weight: MAX_WFP_WEIGHT,
            connect_only: true,
            conds: vec![
                Cond::RemoteAddr(Net { addr: IpAddr::V4(ipv4), prefix: 32 }),
                Cond::RemotePort(port),
            ],
        };
        w.txn(|| {
            let mut service_name = wide(crate::SERVICE_NAME);
            let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
            provider.providerKey = PROVIDER_KEY;
            provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            provider.serviceName = service_name.as_mut_ptr();
            provider.displayData.name = prov_name.as_mut_ptr();
            provider.displayData.description = prov_desc.as_mut_ptr();
            let rc = unsafe { FwpmProviderAdd0(w.engine, &provider, null_mut()) };
            if rc != FWP_E_ALREADY_EXISTS as u32 {
                check(rc, "FwpmProviderAdd0")?;
            }
            let mut provider_key = PROVIDER_KEY;
            let mut sub: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
            sub.subLayerKey = NRPT_SUBLAYER_KEY;
            sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            sub.displayData.name = sub_name.as_mut_ptr();
            sub.displayData.description = sub_desc.as_mut_ptr();
            sub.providerKey = &mut provider_key;
            sub.weight = 0xFFFF;
            let rc = unsafe { FwpmSubLayerAdd0(w.engine, &sub, null_mut()) };
            if rc != FWP_E_ALREADY_EXISTS as u32 {
                check(rc, "FwpmSubLayerAdd0")?;
            }
            let (old, _) = w.owned_filters_in(NRPT_SUBLAYER_KEY)?;
            w.delete(&old)?;
            add_filter_in_sublayer(w.engine, FWPM_LAYER_ALE_AUTH_CONNECT_V4, NRPT_SUBLAYER_KEY, &rule)?;
            Ok(())
        })
    }

    /// Removes all persistent filters installed in `NRPT_SUBLAYER_KEY` without touching kill-switch filters.
    pub fn clear_nrpt_sinkhole_block() -> Result<(), String> {
        let w = Self::open_engine()?;
        w.txn(|| {
            let (old, _) = w.owned_filters_in(NRPT_SUBLAYER_KEY)?;
            w.delete(&old)
        })
    }

    /// Installer recovery path, including when the service is already stopped. Only our
    /// provider/sublayer is touched. Persistent objects cannot be left behind on uninstall.
    pub fn uninstall() -> Result<(), String> {
        let mut w = Self::open_engine()?;
        let (filters, pkg_sids) = w.txn(|| w.owned_filters())?;
        w.filters = filters;
        w.managed_loopback_sids = pkg_sids;
        w.clear()?;
        w.txn(|| {
            let (nrpt_filters, _) = w.owned_filters_in(NRPT_SUBLAYER_KEY)?;
            w.delete(&nrpt_filters)?;
            let rc = unsafe { FwpmSubLayerDeleteByKey0(w.engine, &NRPT_SUBLAYER_KEY) };
            if rc != FWP_E_SUBLAYER_NOT_FOUND as u32 {
                check(rc, "FwpmSubLayerDeleteByKey0(NRPT)")?;
            }
            let rc = unsafe { FwpmSubLayerDeleteByKey0(w.engine, &SUBLAYER_KEY) };
            if rc != FWP_E_SUBLAYER_NOT_FOUND as u32 {
                check(rc, "FwpmSubLayerDeleteByKey0")?;
            }
            let rc = unsafe { FwpmProviderDeleteByKey0(w.engine, &PROVIDER_KEY) };
            if rc != FWP_E_PROVIDER_NOT_FOUND as u32 {
                check(rc, "FwpmProviderDeleteByKey0")?;
            }
            Ok(())
        })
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
        for r in &plan.rules {
            validate_rule(r)?;
        }
        let desired_sids = plan_package_sids(plan)?;
        // NetworkIsolation is outside the WFP transaction. Keep the old filters (and
        // their persisted package IDs) if updating exemptions fails, even on Stop.
        let mut managed = self.managed_loopback_sids.clone();
        let mut discovered = Vec::new();
        let result = replace_with_exemptions(&mut managed, &desired_sids, sync_loopback_exemptions, || {
            self.txn(|| {
                let (old, persisted) = self.owned_filters()?;
                // An instance opened before a different process committed its filters must
                // not discard the only remaining record of its loopback exemptions.
                discovered = persisted.into_iter().filter(|sid| !self.managed_loopback_sids.contains(sid)).collect();
                if !discovered.is_empty() {
                    return Err("persistent firewall changed during replacement".into());
                }
                self.delete(&old)?;
                let mut ids = Vec::new();
                for r in &plan.rules {
                    for &layer in rule_layers(r) {
                        ids.push(add_filter(self.engine, layer, r)?);
                    }
                }
                Ok(ids)
            })
        });
        for sid in discovered {
            if !managed.contains(&sid) {
                managed.push(sid);
            }
        }
        self.managed_loopback_sids = managed;
        self.filters = result?;
        Ok(())
    }

    /// Explicit disconnect and uninstall use the same rollback path as replacement.
    pub fn clear(&mut self) -> Result<(), String> {
        self.apply(&Plan { rules: Vec::new() })
    }
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn matches_nrpt_sinkhole_filter(f: &FWPM_FILTER0, ipv4: Ipv4Addr, port: u16) -> bool {
    let required_flags = FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
    if !same_guid(&f.layerKey, &FWPM_LAYER_ALE_AUTH_CONNECT_V4)
        || f.action.r#type != FWP_ACTION_BLOCK
        || (f.flags & required_flags) != required_flags
        || f.weight.r#type != FWP_UINT8
        || unsafe { f.weight.Anonymous.uint8 } != MAX_WFP_WEIGHT
        || f.numFilterConditions != 2
        || f.filterCondition.is_null()
    {
        return false;
    }
    let expected_addr = u32::from(ipv4);
    let mut has_addr = false;
    let mut has_port = false;
    // SAFETY: `f.filterCondition` is non-null with `f.numFilterConditions == 2`.
    let conds = unsafe { std::slice::from_raw_parts(f.filterCondition, f.numFilterConditions as usize) };
    for c in conds {
        if c.matchType != FWP_MATCH_EQUAL {
            return false;
        }
        if same_guid(&c.fieldKey, &FWPM_CONDITION_IP_REMOTE_ADDRESS)
            && c.conditionValue.r#type == FWP_V4_ADDR_MASK
        {
            let ptr = unsafe { c.conditionValue.Anonymous.v4AddrMask };
            if !ptr.is_null() {
                let v4 = unsafe { &*ptr };
                if v4.addr == expected_addr && v4.mask == u32::MAX {
                    has_addr = true;
                }
            }
        } else if same_guid(&c.fieldKey, &FWPM_CONDITION_IP_REMOTE_PORT)
            && c.conditionValue.r#type == FWP_UINT16
            && unsafe { c.conditionValue.Anonymous.uint16 } == port
        {
            has_port = true;
        }
    }
    has_addr && has_port
}

impl Drop for Wfp {
    fn drop(&mut self) {
        // Persistent objects deliberately outlive this handle, including on a service crash.
        // SAFETY: engine came from FwpmEngineOpen0 (verified non-null) and is closed exactly once.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

const LAYERS_V4: [GUID; 2] = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4];
const LAYERS_V6: [GUID; 2] = [FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6];

fn rule_layers(r: &Rule) -> &'static [GUID] {
    let all = match r.family {
        Family::V4 => &LAYERS_V4[..],
        Family::V6 => &LAYERS_V6[..],
    };
    if r.connect_only {
        &all[..1]
    } else {
        all
    }
}

fn filter_flags(permit: bool) -> u32 {
    FWPM_FILTER_FLAG_PERSISTENT | if permit { FWPM_FILTER_FLAG_NONE } else { FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT }
}

fn encode_v4_addr_mask(addr: Ipv4Addr, prefix: u8) -> Result<FWP_V4_ADDR_AND_MASK, String> {
    if prefix > 32 {
        return Err(format!("invalid IPv4 prefix length: /{prefix}"));
    }
    let mask = if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix) };
    Ok(FWP_V4_ADDR_AND_MASK { addr: u32::from(addr) & mask, mask })
}

fn encode_v6_addr_mask(addr: Ipv6Addr, prefix: u8) -> Result<FWP_V6_ADDR_AND_MASK, String> {
    if prefix > 128 {
        return Err(format!("invalid IPv6 prefix length: /{prefix}"));
    }
    let mask = if prefix == 0 { 0u128 } else { u128::MAX << (128 - prefix) };
    let masked = Ipv6Addr::from(u128::from(addr) & mask);
    Ok(FWP_V6_ADDR_AND_MASK { addr: masked.octets(), prefixLength: prefix })
}

fn validate_rule(r: &Rule) -> Result<(), String> {
    if r.weight > MAX_WFP_WEIGHT {
        return Err(format!("WFP filter '{}' weight {} exceeds max {}", r.name, r.weight, MAX_WFP_WEIGHT));
    }
    if r.name.contains('\0') {
        return Err("WFP filter name contains interior NUL".into());
    }
    for c in &r.conds {
        match c {
            Cond::LocalAddr(n) | Cond::RemoteAddr(n) => {
                if n.family() != r.family {
                    return Err(format!(
                        "WFP filter '{}' address family {:?} does not match rule family {:?}",
                        r.name,
                        n.family(),
                        r.family
                    ));
                }
                let max = match n.addr {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                };
                if n.prefix > max {
                    return Err(format!("WFP filter '{}' has invalid prefix /{}", r.name, n.prefix));
                }
            }
            Cond::App(path) if path.as_os_str().is_empty() || path.as_os_str().encode_wide().any(|u| u == 0) => {
                return Err(format!("WFP filter '{}' has empty or NUL-containing app path", r.name));
            }
            Cond::Package(name) if name.is_empty() || name.contains('\0') => {
                return Err(format!("WFP filter '{}' has empty or NUL-containing package name", r.name));
            }
            _ => {}
        }
    }
    Ok(())
}

/// 复制合法 Windows SID 的规范二进制字节。
fn sid_bytes(sid: windows_sys::Win32::Security::PSID) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::{GetLengthSid, IsValidSid};
    if sid.is_null() {
        return None;
    }
    // SAFETY: 仅在指针非空且通过 IsValidSid 校验后按 GetLengthSid 读取。
    if unsafe { IsValidSid(sid) } == 0 {
        return None;
    }
    let len = unsafe { GetLengthSid(sid) } as usize;
    if len == 0 {
        return None;
    }
    // SAFETY: 合法 Windows SID 连续占用 len 字节。
    Some(unsafe { std::slice::from_raw_parts(sid as *const u8, len) }.to_vec())
}

/// 按容器名推导对应的 AppContainer SID 字节（不要求容器配置已预先创建）。
fn derive_package_sid(name: &str) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Security::FreeSid;
    use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
    use windows_sys::Win32::Security::PSID;
    let w = wide(name);
    let mut sid: PSID = null_mut();
    // SAFETY: w 以 NUL 结尾；返回的 SID 由 FreeSid 释放。
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(w.as_ptr(), &mut sid) };
    if hr != 0 || sid.is_null() {
        return Err(format!("cage guard: cannot derive the AppContainer SID of '{name}' (0x{hr:08x})"));
    }
    let bytes = sid_bytes(sid);
    // SAFETY: sid 来自 DeriveAppContainerSidFromAppContainerName。
    unsafe { FreeSid(sid) };
    bytes.ok_or_else(|| format!("cage guard: invalid AppContainer SID derived for '{name}'"))
}

/// 从过滤计划中提取所有进程绑定笼的 AppContainer SID（去重、保序）。
fn plan_package_sids(plan: &Plan) -> Result<Vec<Vec<u8>>, String> {
    let mut names = Vec::new();
    for r in &plan.rules {
        for c in &r.conds {
            if let Cond::Package(name) = c {
                if !names.iter().any(|n| n == name) {
                    names.push(name.clone());
                }
            }
        }
    }
    let mut out = Vec::with_capacity(names.len());
    for name in &names {
        let bytes = derive_package_sid(name)?;
        if !out.contains(&bytes) {
            out.push(bytes);
        }
    }
    Ok(out)
}

/// 计算新的 AppContainer 环回豁免列表：
/// 保留所有第三方原有条目（含原 Attributes），移除属于 `previously_managed` 但不在 `desired` 的条目，
/// 并追加缺失的 `desired` 条目。返回 `(目标列表, 相对现有列表是否有变更)`。
fn reconcile_loopback_exemptions(
    existing: &[(Vec<u8>, u32)],
    previously_managed: &[Vec<u8>],
    desired: &[Vec<u8>],
) -> (Vec<(Vec<u8>, u32)>, bool) {
    let mut next: Vec<(Vec<u8>, u32)> = Vec::with_capacity(existing.len() + desired.len());
    for (sid, attrs) in existing {
        if previously_managed.contains(sid) && !desired.contains(sid) {
            continue;
        }
        if !next.iter().any(|(kept, _)| kept == sid) {
            next.push((sid.clone(), *attrs));
        }
    }
    for sid in desired {
        if !next.iter().any(|(kept, _)| kept == sid) {
            next.push((sid.clone(), 0));
        }
    }
    let changed = next.len() != existing.len() || next.iter().zip(existing.iter()).any(|(a, b)| a != b);
    (next, changed)
}

#[derive(Default)]
struct ExemptionChanges {
    added: Vec<Vec<u8>>,
    removed: Vec<Vec<u8>>,
}

impl ExemptionChanges {
    fn between(before: &[(Vec<u8>, u32)], after: &[(Vec<u8>, u32)]) -> Self {
        fn difference(a: &[(Vec<u8>, u32)], b: &[(Vec<u8>, u32)]) -> Vec<Vec<u8>> {
            a.iter().filter(|(id, _)| !b.iter().any(|(other, _)| id == other)).map(|(id, _)| id.clone()).collect()
        }
        Self { added: difference(after, before), removed: difference(before, after) }
    }

    fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

fn replace_with_exemptions<T>(
    managed: &mut Vec<Vec<u8>>,
    desired: &[Vec<u8>],
    mut sync: impl FnMut(&[Vec<u8>], &[Vec<u8>]) -> Result<ExemptionChanges, String>,
    replace: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let changes = sync(managed, desired)?;
    match replace() {
        Ok(value) => {
            *managed = desired.to_vec();
            Ok(value)
        }
        Err(e) => {
            if changes.is_empty() {
                return Err(e);
            }
            // Only undo changes we actually made. A requested SID may already have
            // been exempt before this attempt, even when absent from our last plan.
            if let Err(rollback) = sync(&changes.added, &changes.removed) {
                for sid in changes.added {
                    if !managed.contains(&sid) {
                        managed.push(sid);
                    }
                }
                return Err(format!("{e}; loopback rollback failed: {rollback}"));
            }
            Err(e)
        }
    }
}

/// 增量同步系统 AppContainer 环回豁免列表，仅操作本服务托管的容器 SID。
fn sync_loopback_exemptions(previously_managed: &[Vec<u8>], desired: &[Vec<u8>]) -> Result<ExemptionChanges, String> {
    use windows_sys::Win32::NetworkManagement::WindowsFirewall::{
        NetworkIsolationGetAppContainerConfig, NetworkIsolationSetAppContainerConfig,
    };
    use windows_sys::Win32::Security::{PSID, SID_AND_ATTRIBUTES};
    use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapFree};

    if previously_managed.is_empty() && desired.is_empty() {
        return Ok(ExemptionChanges::default());
    }
    let mut count: u32 = 0;
    let mut raw: *mut SID_AND_ATTRIBUTES = null_mut();
    // SAFETY: 读取当前系统环回豁免列表，返回的数组及其中每个 Sid 需用 HeapFree(GetProcessHeap()) 释放。
    let rc = unsafe { NetworkIsolationGetAppContainerConfig(&mut count, &mut raw) };
    if rc != 0 {
        return Err(format!("NetworkIsolationGetAppContainerConfig failed: 0x{rc:08x}"));
    }
    let mut existing = Vec::new();
    if count > 0 && !raw.is_null() {
        // SAFETY: 成功调用返回的数组含 count 项。
        let slice = unsafe { std::slice::from_raw_parts(raw, count as usize) };
        for item in slice {
            if let Some(bytes) = sid_bytes(item.Sid) {
                existing.push((bytes, item.Attributes));
            }
        }
        // SAFETY: 按微软文档约定，逐项释放 Sid 后再释放外层数组指针。
        let heap = unsafe { GetProcessHeap() };
        for item in slice {
            if !item.Sid.is_null() {
                unsafe { HeapFree(heap, 0, item.Sid as *const c_void) };
            }
        }
        unsafe { HeapFree(heap, 0, raw as *const c_void) };
    } else if !raw.is_null() {
        // SAFETY: 防御性释放非空 0 长度缓冲区。
        let heap = unsafe { GetProcessHeap() };
        unsafe { HeapFree(heap, 0, raw as *const c_void) };
    }

    let (mut next, changed) = reconcile_loopback_exemptions(&existing, previously_managed, desired);
    if !changed {
        return Ok(ExemptionChanges::default());
    }
    let changes = ExemptionChanges::between(&existing, &next);
    let mut entries: Vec<SID_AND_ATTRIBUTES> = next
        .iter_mut()
        .map(|(sid, attrs)| SID_AND_ATTRIBUTES { Sid: sid.as_mut_ptr() as PSID, Attributes: *attrs })
        .collect();
    let len = u32::try_from(entries.len()).map_err(|_| "too many AppContainer loopback exemptions".to_string())?;
    let ptr = if entries.is_empty() { null_mut() } else { entries.as_mut_ptr() };
    // SAFETY: `next` 与 `entries` 在调用期间保持有效且不被重分配。
    let rc = unsafe { NetworkIsolationSetAppContainerConfig(len, ptr) };
    drop(entries);
    drop(next);
    check(rc, "NetworkIsolationSetAppContainerConfig")?;
    Ok(changes)
}

/// Owns everything the condition array points to until `FwpmFilterAdd0` returns.
/// Raw pointers from `Box::into_raw` keep stable provenance across `Vec` reallocations.
#[derive(Default)]
struct CondStore {
    v4: Vec<*mut FWP_V4_ADDR_AND_MASK>,
    v6: Vec<*mut FWP_V6_ADDR_AND_MASK>,
    app_ids: Vec<*mut FWP_BYTE_BLOB>,
    /// Self-relative security descriptors (LocalAlloc'ed) + the blobs pointing at them.
    sds: Vec<(*mut FWP_BYTE_BLOB, *mut c_void)>,
    /// AppContainer SIDs returned by DeriveAppContainerSidFromAppContainerName.
    sids: Vec<windows_sys::Win32::Security::PSID>,
}

impl Drop for CondStore {
    fn drop(&mut self) {
        for p in self.v4.drain(..) {
            // SAFETY: allocated by Box::into_raw in addr_cond.
            unsafe { drop(Box::from_raw(p)) };
        }
        for p in self.v6.drain(..) {
            // SAFETY: allocated by Box::into_raw in addr_cond.
            unsafe { drop(Box::from_raw(p)) };
        }
        for p in self.app_ids.drain(..) {
            let mut p = p as *mut c_void;
            // SAFETY: allocated by FwpmGetAppIdFromFileName0.
            unsafe { FwpmFreeMemory0(&mut p) };
        }
        for (blob, sd) in self.sds.drain(..) {
            // SAFETY: blob allocated by Box::into_raw; sd allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe {
                drop(Box::from_raw(blob));
                windows_sys::Win32::Foundation::LocalFree(sd);
            }
        }
        for sid in self.sids.drain(..) {
            // SAFETY: allocated by DeriveAppContainerSidFromAppContainerName.
            unsafe { windows_sys::Win32::Security::FreeSid(sid) };
        }
    }
}

/// `FWPM_CONDITION_ALE_PACKAGE_ID`: the connecting process runs inside the AppContainer whose
/// profile is `name`. The SID is derived from the name alone, so the profile does not have to
/// exist yet — the client creates it when it launches the app, and a process that is not in a
/// container has no package id at all and never matches.
fn package_cond(store: &mut CondStore, name: &str) -> Result<FWPM_FILTER_CONDITION0, String> {
    use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
    use windows_sys::Win32::Security::PSID;
    let w = wide(name);
    let mut sid: PSID = null_mut();
    // SAFETY: `w` is NUL-terminated; the SID is freed by CondStore.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(w.as_ptr(), &mut sid) };
    if hr != 0 || sid.is_null() {
        return Err(format!("cage guard: cannot derive the AppContainer SID of '{name}' (0x{hr:08x})"));
    }
    store.sids.push(sid);
    Ok(cond(FWPM_CONDITION_ALE_PACKAGE_ID, FWP_MATCH_EQUAL, FWP_SID, FWP_CONDITION_VALUE0_0 { sid: sid as *mut _ }))
}

/// `FWPM_CONDITION_ALE_USER_ID` matches when an access check of the connecting process's token
/// against this descriptor grants FWP_ACTRL_MATCH_FILTER (0x1, SDDL "CC"): i.e. the process
/// runs as `sid` (incl. elevated / sandboxed processes of that user). The SID was validated (`S-1-5-21-…`) when the service was installed.
fn user_cond(store: &mut CondStore, sid: &str) -> Result<FWPM_FILTER_CONDITION0, String> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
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
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
    } == 0
        || sd.is_null()
    {
        return Err(format!("proxy guard: bad security descriptor ({})", std::io::Error::last_os_error()));
    }
    let size = unsafe { GetSecurityDescriptorLength(sd) };
    let p = Box::into_raw(Box::new(FWP_BYTE_BLOB { size, data: sd as *mut u8 }));
    store.sds.push((p, sd));
    Ok(cond(
        FWPM_CONDITION_ALE_USER_ID,
        FWP_MATCH_EQUAL,
        FWP_SECURITY_DESCRIPTOR_TYPE,
        FWP_CONDITION_VALUE0_0 { sd: p },
    ))
}

fn cond(
    field: GUID,
    match_type: FWP_MATCH_TYPE,
    ty: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 { r#type: ty, Anonymous: value },
    }
}

fn addr_cond(store: &mut CondStore, field: GUID, n: &Net) -> Result<FWPM_FILTER_CONDITION0, String> {
    match n.addr {
        IpAddr::V4(a) => {
            let p = Box::into_raw(Box::new(encode_v4_addr_mask(a, n.prefix)?));
            store.v4.push(p);
            Ok(cond(field, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: p }))
        }
        IpAddr::V6(a) => {
            let p = Box::into_raw(Box::new(encode_v6_addr_mask(a, n.prefix)?));
            store.v6.push(p);
            Ok(cond(field, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v6AddrMask: p }))
        }
    }
}

fn add_filter(engine: HANDLE, layer: GUID, r: &Rule) -> Result<u64, String> {
    add_filter_in_sublayer(engine, layer, SUBLAYER_KEY, r)
}

fn add_filter_in_sublayer(engine: HANDLE, layer: GUID, sublayer: GUID, r: &Rule) -> Result<u64, String> {
    validate_rule(r)?;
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
                if blob.is_null() {
                    return Err("FwpmGetAppIdFromFileName0 returned null blob".into());
                }
                store.app_ids.push(blob);
                cond(
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_MATCH_EQUAL,
                    FWP_BYTE_BLOB_TYPE,
                    FWP_CONDITION_VALUE0_0 { byteBlob: blob },
                )
            }
            Cond::LocalAddr(n) => addr_cond(&mut store, FWPM_CONDITION_IP_LOCAL_ADDRESS, n)?,
            Cond::RemoteAddr(n) => addr_cond(&mut store, FWPM_CONDITION_IP_REMOTE_ADDRESS, n)?,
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
            Cond::Package(name) => package_cond(&mut store, name)?,
        });
    }
    let mut name = wide(&r.name);
    let mut provider_key = PROVIDER_KEY;
    // SAFETY: plain-old-data; zero = unset.
    let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    f.displayData.name = name.as_mut_ptr();
    f.flags = filter_flags(r.permit);
    f.providerKey = &mut provider_key;
    f.layerKey = layer;
    f.subLayerKey = sublayer;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Uses only an unreachable documentation prefix and the test executable, never a global
    /// block. Still requires an elevated, isolated host with no active ofVPN filters.
    #[test]
    #[ignore = "requires an isolated elevated Windows host and persistent WFP access"]
    fn persistent_filters_survive_a_closed_session_and_are_recovered() {
        let mut first = Wfp::open().unwrap();
        assert!(first.filters.is_empty(), "disconnect the real ofVPN service before this test");
        first
            .apply(&Plan {
                rules: vec![Rule {
                    name: "ofVPN persistent recovery test".into(),
                    family: Family::V4,
                    permit: false,
                    weight: 1,
                    connect_only: true,
                    conds: vec![
                        Cond::App(std::env::current_exe().unwrap()),
                        Cond::RemoteAddr(Net::parse("198.51.100.0/24").unwrap()),
                    ],
                }],
            })
            .unwrap();
        drop(first); // models the service losing every handle, without explicit disarm
        let mut recovered = Wfp::open().unwrap();
        assert!(!recovered.filters.is_empty());
        recovered.clear().unwrap();
        assert!(recovered.owned_filters().unwrap().0.is_empty());
        Wfp::uninstall().unwrap();
    }

    #[test]
    fn package_condition_sid_lives_until_its_store_is_released() {
        let name = "ofvpn.cage.sample";
        let expected = derive_package_sid(name).unwrap();
        let mut store = CondStore::default();
        let condition = package_cond(&mut store, name).unwrap();
        // SAFETY: the condition was constructed with FWP_SID and its store is still alive.
        let sid = unsafe { condition.conditionValue.Anonymous.sid };
        assert_eq!(sid_bytes(sid.cast()).unwrap(), expected);
        drop(store);
    }

    #[test]
    fn encode_v4_addr_mask_normalizes_and_bounds_prefix() {
        let host = encode_v4_addr_mask(Ipv4Addr::new(172, 19, 0, 1), 30).unwrap();
        assert_eq!(host.addr, u32::from(Ipv4Addr::new(172, 19, 0, 0)));
        assert_eq!(host.mask, 0xffff_fffc);

        let all = encode_v4_addr_mask(Ipv4Addr::new(10, 1, 2, 3), 0).unwrap();
        assert_eq!(all.addr, 0);
        assert_eq!(all.mask, 0);

        let exact = encode_v4_addr_mask(Ipv4Addr::new(127, 0, 0, 1), 32).unwrap();
        assert_eq!(exact.addr, u32::from(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(exact.mask, u32::MAX);

        assert!(encode_v4_addr_mask(Ipv4Addr::new(10, 0, 0, 1), 33).is_err());
    }

    #[test]
    fn encode_v6_addr_mask_normalizes_and_bounds_prefix() {
        let ip: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let tun = encode_v6_addr_mask(ip, 126).unwrap();
        assert_eq!(tun.addr, "fdfe:dcba:9876::".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(tun.prefixLength, 126);

        let all = encode_v6_addr_mask(ip, 0).unwrap();
        assert_eq!(all.addr, [0u8; 16]);
        assert_eq!(all.prefixLength, 0);

        let exact = encode_v6_addr_mask(Ipv6Addr::LOCALHOST, 128).unwrap();
        assert_eq!(exact.addr, Ipv6Addr::LOCALHOST.octets());
        assert_eq!(exact.prefixLength, 128);

        assert!(encode_v6_addr_mask(ip, 129).is_err());
    }

    #[test]
    fn validate_rule_accepts_full_fwplan_and_rejects_invalid_rules() {
        let plan = crate::fwplan::build(
            std::path::Path::new(r"C:\Program Files\ofVPN\sing-box.exe"),
            &[Net::parse("172.19.0.1/30").unwrap(), Net::parse("fdfe:dcba:9876::1/126").unwrap()],
            true,
            Some(17890),
        );
        for r in &plan.rules {
            validate_rule(r).unwrap_or_else(|e| panic!("rule '{}' should be valid: {e}", r.name));
        }

        // Weight > 15 must be rejected before FwpmFilterAdd0.
        let mut bad_weight = plan.rules[0].clone();
        bad_weight.weight = 16;
        assert!(validate_rule(&bad_weight).is_err());

        // Address family mismatch (V6 condition on V4 rule) must be rejected.
        let bad_family = Rule {
            name: "mismatch".into(),
            family: Family::V4,
            permit: true,
            weight: 9,
            conds: vec![Cond::RemoteAddr(Net::parse("fe80::/10").unwrap())],
            connect_only: false,
        };
        assert!(validate_rule(&bad_family).is_err());

        // Out-of-bounds prefix constructed via struct literal must be rejected.
        let bad_prefix = Rule {
            name: "bad-prefix".into(),
            family: Family::V4,
            permit: true,
            weight: 9,
            conds: vec![Cond::LocalAddr(Net { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), prefix: 33 })],
            connect_only: false,
        };
        assert!(validate_rule(&bad_prefix).is_err());

        // Empty package name or app path must be rejected.
        let bad_pkg = Rule {
            name: "bad-pkg".into(),
            family: Family::V4,
            permit: true,
            weight: 15,
            conds: vec![Cond::Package(String::new())],
            connect_only: true,
        };
        assert!(validate_rule(&bad_pkg).is_err());
    }

    #[test]
    fn rule_layers_and_filter_flags_match_wfp_contract() {
        let mut r = Rule {
            name: "guard".into(),
            family: Family::V4,
            permit: false,
            weight: 14,
            conds: vec![],
            connect_only: true,
        };
        let connect_v4 = rule_layers(&r);
        assert_eq!(connect_v4.len(), 1);
        assert!(same_guid(&connect_v4[0], &FWPM_LAYER_ALE_AUTH_CONNECT_V4));

        r.connect_only = false;
        r.family = Family::V6;
        let both_v6 = rule_layers(&r);
        assert_eq!(both_v6.len(), 2);
        assert!(same_guid(&both_v6[0], &FWPM_LAYER_ALE_AUTH_CONNECT_V6));
        assert!(same_guid(&both_v6[1], &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6));

        let block = filter_flags(false);
        assert_ne!(block & FWPM_FILTER_FLAG_PERSISTENT, 0);
        assert_ne!(block & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, 0);

        let permit = filter_flags(true);
        assert_ne!(permit & FWPM_FILTER_FLAG_PERSISTENT, 0);
        assert_eq!(permit & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, 0);
    }

    #[test]
    fn failed_clear_retains_the_filters_for_another_attempt() {
        let mut managed = vec![vec![1]];
        let result = replace_with_exemptions(
            &mut managed,
            &[],
            |_, _| Err("busy".into()),
            || panic!("must not commit a deletion before exemption cleanup"),
        );
        assert_eq!(result, Err::<(), _>("busy".to_owned()));
        assert_eq!(managed, vec![vec![1]]);
    }

    #[test]
    fn replace_with_exemptions_skips_noop_rollback_when_nothing_changed() {
        let mut managed = vec![vec![1]];
        let desired = vec![vec![1]];
        let mut calls = 0;
        let result = replace_with_exemptions(
            &mut managed,
            &desired,
            |_, _| {
                calls += 1;
                Ok(ExemptionChanges::default())
            },
            || Err::<(), _>("commit failed".into()),
        );
        assert_eq!(result, Err("commit failed".to_owned()));
        assert_eq!(calls, 1, "no-op rollback sync must not be invoked when exemptions did not change");
        assert_eq!(managed, vec![vec![1]]);
    }

    #[test]
    fn filter_rollback_only_reverses_actual_exemption_changes() {
        let mut managed = vec![vec![1]];
        let desired = vec![vec![2], vec![3]];
        let mut calls = 0;
        let result = replace_with_exemptions(
            &mut managed,
            &desired,
            |remove, add| {
                calls += 1;
                if calls == 1 {
                    // 2 was already exempt. Only 3 was added.
                    let existing = vec![(vec![1], 0), (vec![2], 7)];
                    let (next, _) = reconcile_loopback_exemptions(&existing, remove, add);
                    Ok(ExemptionChanges::between(&existing, &next))
                } else {
                    assert_eq!(remove, &[vec![3]]);
                    assert_eq!(add, &[vec![1]]);
                    Err("busy".into())
                }
            },
            || Err::<(), _>("commit".into()),
        );
        assert!(result.unwrap_err().contains("rollback failed"));
        assert_eq!(calls, 2);
        assert_eq!(managed, vec![vec![1], vec![3]], "retry cleanup must include the remaining addition");
    }

    #[test]
    fn loopback_exemption_reconciliation_preserves_third_party_entries() {
        let third_party = (vec![1, 2, 3, 4], 7u32);
        let cage_a = vec![10, 20, 30, 40];
        let cage_b = vec![50, 60, 70, 80];

        // 1. 无托管容器且无目标容器时，保持原样且不触发写入。
        let (next, changed) = reconcile_loopback_exemptions(std::slice::from_ref(&third_party), &[], &[]);
        assert!(!changed);
        assert_eq!(next, vec![third_party.clone()]);

        // 2. 新增两个笼容器：保留第三方条目及其 Attributes，并追加新容器。
        let (next, changed) =
            reconcile_loopback_exemptions(std::slice::from_ref(&third_party), &[], &[cage_a.clone(), cage_b.clone()]);
        assert!(changed);
        assert_eq!(next, vec![third_party.clone(), (cage_a.clone(), 0), (cage_b.clone(), 0)]);

        // 3. 再次同步同一集合：幂等，不触发写入。
        let (same, changed) =
            reconcile_loopback_exemptions(&next, &[cage_a.clone(), cage_b.clone()], &[cage_a.clone(), cage_b.clone()]);
        assert!(!changed);
        assert_eq!(same, next);

        // 4. 移除 cage_a，仅保留第三方与 cage_b。
        let (after_drop, changed) =
            reconcile_loopback_exemptions(&next, &[cage_a.clone(), cage_b.clone()], std::slice::from_ref(&cage_b));
        assert!(changed);
        assert_eq!(after_drop, vec![third_party.clone(), (cage_b.clone(), 0)]);

        // 5. 彻底清理：所有 ofVPN 托管容器移除，第三方条目完好无损。
        let (cleared, changed) = reconcile_loopback_exemptions(&after_drop, std::slice::from_ref(&cage_b), &[]);
        assert!(changed);
        assert_eq!(cleared, vec![third_party]);
    }
}
