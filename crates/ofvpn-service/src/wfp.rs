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

use crate::fwplan::{Cond, DisarmError, Family, Net, Plan, Rule};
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

/// 注册表中记录本服务托管 AppContainer 环回豁免 SID 的值名（位于服务 Parameters 键下，仅 SYSTEM+Administrators 可写）。
const LOOPBACK_EXEMPT_REG_KEY: &str = r"SYSTEM\CurrentControlSet\Services\ofVPNCore\Parameters";
const LOOPBACK_EXEMPT_REG_VALUE: &str = "LoopbackExemptSids";
/// 防止异常注册表内容无限膨胀的安全上限。
const MAX_PERSISTED_LOOPBACK_SIDS: usize = ofvpn_core::cage::MAX_CAGES * 4;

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

struct OwnedFilters {
    ids: Vec<u64>,
    pkg_sids: Vec<Vec<u8>>,
    has_kill_switch: bool,
}

pub struct Wfp {
    engine: HANDLE,
    filters: Vec<u64>,
    /// 本服务已登记到系统 AppContainer 环回豁免列表的容器 SID（规范二进制字节）。
    managed_loopback_sids: Vec<Vec<u8>>,
    /// 持久化过滤器中是否包含整机断网保护（`fwplan::BLOCK_ALL`），用于区分全隧道 Kill Switch 与仅端口 guard。
    has_kill_switch: bool,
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
        let mut w = Wfp { engine, filters: Vec::new(), managed_loopback_sids: Vec::new(), has_kill_switch: false };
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
        let owned = w.txn(|| w.owned_filters())?;
        w.filters = owned.ids;
        w.managed_loopback_sids = merge_sid_lists(&owned.pkg_sids, &load_persisted_loopback_sids()?);
        w.has_kill_switch = owned.has_kill_switch;
        Ok(w)
    }

    fn owned_filters(&self) -> Result<OwnedFilters, String> {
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
        let mut has_ks = false;
        let ks_name = wide(crate::fwplan::BLOCK_ALL);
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
                        if !has_ks && wide_eq(f.displayData.name, &ks_name) {
                            has_ks = true;
                        }
                        if f.numFilterConditions > 0 && !f.filterCondition.is_null() {
                            // SAFETY: 过滤器条目包含 numFilterConditions 个连续条件结构。
                            let conds = unsafe { std::slice::from_raw_parts(f.filterCondition, f.numFilterConditions as usize) };
                            for c in conds {
                                if same_guid(&c.fieldKey, &FWPM_CONDITION_ALE_PACKAGE_ID)
                                    && c.conditionValue.r#type == FWP_SID
                                {
                                    let sid = unsafe { c.conditionValue.Anonymous.sid } as windows_sys::Win32::Security::PSID;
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
        Ok(OwnedFilters { ids, pkg_sids, has_kill_switch: has_ks })
    }

    /// 持久化过滤器中是否包含全量断网保护（`BLOCK_ALL`），避免仅系统代理模式的端口 guard 在崩溃重启后误触发整机断网。
    pub fn has_persisted_kill_switch() -> Result<bool, String> {
        Ok(Self::open()?.has_kill_switch)
    }

    /// 服务重启且不存在 `protect.json` 与 Kill Switch 时，清理无主的旧端口 guard 及残留的环回豁免。
    pub fn clear_orphaned_guards() -> Result<(), String> {
        let mut w = Self::open()?;
        if (!w.filters.is_empty() || !w.managed_loopback_sids.is_empty()) && !w.has_kill_switch {
            w.clear()?;
        }
        Ok(())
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
        let desired_sids = plan_package_sids(plan)?;
        // Windows 内核的 AppContainer 网络隔离默认在独立子层阻止容器访问 127.0.0.1；
        // 必须先为目标笼容器增量开启环回豁免，否则即便本子层放行，容器仍无法连上笼口。
        let added_sids: Vec<Vec<u8>> =
            desired_sids.iter().filter(|s| !self.managed_loopback_sids.contains(s)).cloned().collect();
        if !added_sids.is_empty() {
            // 先写后改（Write-Ahead）：即使在登记环回豁免与提交 WFP 事务之间发生崩溃，重启后也能按清单补清。
            let ahead = merge_sid_lists(&self.managed_loopback_sids, &added_sids);
            save_persisted_loopback_sids(&ahead);
            if let Err(e) = sync_loopback_exemptions(&[], &added_sids) {
                save_persisted_loopback_sids(&self.managed_loopback_sids);
                return Err(e);
            }
        }
        let result = self.txn(|| {
            let owned = self.owned_filters()?;
            self.delete(&owned.ids)?;
            let mut ids = Vec::new();
            for r in &plan.rules {
                for layer in layers(r.family).into_iter().take(if r.connect_only { 1 } else { 2 }) {
                    ids.push(add_filter(self.engine, layer, r)?);
                }
            }
            Ok((ids, owned.pkg_sids))
        });
        let (new, persisted_sids) = match result {
            Ok(v) => v,
            Err(e) => {
                if !added_sids.is_empty() && sync_loopback_exemptions(&added_sids, &[]).is_ok() {
                    save_persisted_loopback_sids(&self.managed_loopback_sids);
                }
                return Err(e);
            }
        };
        let mut previously_managed = merge_sid_lists(&self.managed_loopback_sids, &persisted_sids);
        let stale: Vec<Vec<u8>> =
            previously_managed.iter().filter(|s| !desired_sids.contains(s)).cloned().collect();
        if !stale.is_empty() {
            if let Err(e) = sync_loopback_exemptions(&stale, &desired_sids) {
                log::warn!("failed to remove stale AppContainer loopback exemptions: {e}");
                for sid in desired_sids {
                    if !previously_managed.contains(&sid) {
                        previously_managed.push(sid);
                    }
                }
                self.managed_loopback_sids = previously_managed;
            } else {
                self.managed_loopback_sids = desired_sids;
            }
        } else {
            self.managed_loopback_sids = desired_sids;
        }
        save_persisted_loopback_sids(&self.managed_loopback_sids);
        self.filters = new;
        self.has_kill_switch = plan.is_kill_switch();
        Ok(())
    }

    /// Removes our filters explicitly; a failed transaction keeps the previous set intact.
    pub fn clear(&mut self) -> Result<(), String> {
        self.clear_tracked().map_err(|e| e.message)
    }

    pub(crate) fn clear_tracked(&mut self) -> Result<(), DisarmError> {
        let mut pending = merge_sid_lists(&self.managed_loopback_sids, &load_persisted_loopback_sids()?);
        self.txn(|| {
            let owned = self.owned_filters()?;
            pending = merge_sid_lists(&pending, &owned.pkg_sids);
            // Preserve the full retry set before deleting the last durable evidence of ownership.
            if !pending.is_empty() {
                try_save_persisted_loopback_sids(&pending)?;
            }
            self.delete(&owned.ids)
        })?;
        self.filters.clear();
        self.has_kill_switch = false;
        self.managed_loopback_sids = pending;
        finish_loopback_cleanup(&mut self.managed_loopback_sids,
            |sids| sync_loopback_exemptions(sids, &[]), || try_save_persisted_loopback_sids(&[]))
    }
}

// Only forget managed SIDs after both Windows and the retry ledger acknowledge cleanup.
fn finish_loopback_cleanup(
    pending: &mut Vec<Vec<u8>>,
    remove: impl FnOnce(&[Vec<u8>]) -> Result<(), String>,
    forget: impl FnOnce() -> Result<(), String>,
) -> Result<(), DisarmError> {
    remove(pending).and_then(|()| forget()).map_err(|e| DisarmError {
        filters_removed: true,
        message: format!("managed loopback cleanup pending: {e}"),
    })?;
    pending.clear();
    Ok(())
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// 比较 NUL 结尾的 Win32 UTF-16 指针与已知带 NUL 结尾的宽切片是否完全一致。
fn wide_eq(ptr: *const u16, expected_nul: &[u16]) -> bool {
    if ptr.is_null() || expected_nul.is_empty() {
        return false;
    }
    for (i, &want) in expected_nul.iter().enumerate() {
        // SAFETY: 只要前一项不为 0，NUL 结尾字符串就仍可安全读取下一项。
        let got = unsafe { *ptr.add(i) };
        if got != want {
            return false;
        }
        if want == 0 {
            return true;
        }
    }
    false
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
        assert!(recovered.owned_filters().unwrap().ids.is_empty());
        Wfp::uninstall().unwrap();
    }

    #[test]
    fn recovery_status_loopback_failures_keep_retry_set_until_both_steps_succeed() {
        let original = vec![vec![1, 2], vec![3, 4]];
        let mut pending = original.clone();
        let e = finish_loopback_cleanup(&mut pending, |sids| {
            assert_eq!(sids, original);
            Err("sync failed".into())
        }, || panic!("must not forget failed cleanup")).unwrap_err();
        assert!(e.filters_removed && e.message.contains("sync failed"));
        assert_eq!(pending, original);
        let e = finish_loopback_cleanup(&mut pending, |_| Ok(()), || Err("ledger failed".into())).unwrap_err();
        assert!(e.filters_removed && e.message.contains("ledger failed"));
        assert_eq!(pending, original);
        finish_loopback_cleanup(&mut pending, |sids| {
            assert_eq!(sids, original);
            Ok(())
        }, || Ok(())).unwrap();
        assert!(pending.is_empty());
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
        let (next, changed) = reconcile_loopback_exemptions(
            std::slice::from_ref(&third_party),
            &[],
            &[cage_a.clone(), cage_b.clone()],
        );
        assert!(changed);
        assert_eq!(next, vec![third_party.clone(), (cage_a.clone(), 0), (cage_b.clone(), 0)]);

        // 3. 再次同步同一集合：幂等，不触发写入。
        let (same, changed) = reconcile_loopback_exemptions(
            &next,
            &[cage_a.clone(), cage_b.clone()],
            &[cage_a.clone(), cage_b.clone()],
        );
        assert!(!changed);
        assert_eq!(same, next);

        // 4. 移除 cage_a，仅保留第三方与 cage_b。
        let (after_drop, changed) = reconcile_loopback_exemptions(
            &next,
            &[cage_a.clone(), cage_b.clone()],
            std::slice::from_ref(&cage_b),
        );
        assert!(changed);
        assert_eq!(after_drop, vec![third_party.clone(), (cage_b.clone(), 0)]);

        // 5. 彻底清理：所有 ofVPN 托管容器移除，第三方条目完好无损。
        let (cleared, changed) = reconcile_loopback_exemptions(
            &after_drop,
            std::slice::from_ref(&cage_b),
            &[],
        );
        assert!(changed);
        assert_eq!(cleared, vec![third_party]);
    }

    #[test]
    fn wide_eq_matches_exact_nul_terminated_filter_names() {
        let block = wide(crate::fwplan::BLOCK_ALL);
        let guard = wide(crate::fwplan::NAME_CAGE_BLOCK);
        assert!(wide_eq(block.as_ptr(), &block));
        assert!(!wide_eq(guard.as_ptr(), &block));
        assert!(!wide_eq(null(), &block));
    }

    #[test]
    fn persisted_loopback_sid_codec_round_trips_dedups_and_ignores_corrupt_entries() {
        let sid_a = vec![1u8, 2, 0xab, 0xcd];
        let sid_b = vec![0x10, 0x20, 0x30];
        let encoded = encode_sid_list(&[sid_a.clone(), sid_b.clone(), sid_a.clone()]);
        assert_eq!(encoded, "0102abcd,102030");
        assert_eq!(decode_sid_list(&encoded), vec![sid_a.clone(), sid_b.clone()]);
        // 非法 hex、空项与重复项不得破坏正常条目
        assert_eq!(decode_sid_list(" ,0102abcd,not-hex,102030,0102ABCD,"), vec![sid_a.clone(), sid_b.clone()]);
        assert_eq!(
            merge_sid_lists(std::slice::from_ref(&sid_a), &[sid_a.clone(), sid_b.clone()]),
            vec![sid_a, sid_b]
        );
    }
}

/// 合并两份 SID 字节列表并保序去重。
fn merge_sid_lists(a: &[Vec<u8>], b: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    for sid in a.iter().chain(b.iter()) {
        if !sid.is_empty() && !out.contains(sid) {
            out.push(sid.clone());
        }
    }
    out
}

/// 将 SID 字节列表编码为逗号分隔的小写十六进制字符串（写入受 SYSTEM+Admins 保护的服务参数注册表）。
fn encode_sid_list(sids: &[Vec<u8>]) -> String {
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    for sid in sids {
        if sid.is_empty() || seen.contains(&sid.as_slice()) {
            continue;
        }
        seen.push(sid.as_slice());
        parts.push(hex::encode(sid));
        if parts.len() >= MAX_PERSISTED_LOOPBACK_SIDS {
            break;
        }
    }
    parts.join(",")
}

/// 解析注册表中持久化的 SID 十六进制列表，自动跳过损坏或重复条目并限制上限。
fn decode_sid_list(raw: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(bytes) = hex::decode(trimmed) else {
            continue;
        };
        if !bytes.is_empty() && !out.contains(&bytes) {
            out.push(bytes);
            if out.len() >= MAX_PERSISTED_LOOPBACK_SIDS {
                break;
            }
        }
    }
    out
}

/// Only an absent ledger is empty. Read faults must not turn into a false clean result.
fn load_persisted_loopback_sids() -> Result<Vec<Vec<u8>>, String> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    // At most 68 bytes per Windows SID, hex-encoded plus a separator or NUL.
    let mut buf = vec![0u16; MAX_PERSISTED_LOOPBACK_SIDS * (68 * 2 + 1)];
    let mut len = (buf.len() * 2) as u32;
    let key = wide(LOOPBACK_EXEMPT_REG_KEY);
    let val = wide(LOOPBACK_EXEMPT_REG_VALUE);
    // SAFETY: key / val 以 NUL 结尾，buf 容量至少 len 字节。
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
        )
    };
    if matches!(rc, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
        return Ok(Vec::new());
    }
    if rc != ERROR_SUCCESS || len < 2 {
        return Err(format!("read managed loopback ledger: {rc}"));
    }
    let n = (len as usize / 2).saturating_sub(1);
    Ok(decode_sid_list(&String::from_utf16_lossy(&buf[..n])))
}

/// 将受管环回豁免 SID 清单写入服务参数注册表；为空时删除该注册表值。
fn save_persisted_loopback_sids(sids: &[Vec<u8>]) {
    if let Err(e) = try_save_persisted_loopback_sids(sids) {
        log::warn!("{e}");
    }
}

fn try_save_persisted_loopback_sids(sids: &[Vec<u8>]) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{RegDeleteKeyValueW, RegSetKeyValueW, HKEY_LOCAL_MACHINE, REG_SZ};
    let key = wide(LOOPBACK_EXEMPT_REG_KEY);
    let val = wide(LOOPBACK_EXEMPT_REG_VALUE);
    if sids.is_empty() {
        // SAFETY: key / val 以 NUL 结尾。
        let rc = unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), val.as_ptr()) };
        if !matches!(rc, ERROR_SUCCESS | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
            return Err(format!("clear managed loopback ledger: {rc}"));
        }
        return Ok(());
    }
    if sids.len() > MAX_PERSISTED_LOOPBACK_SIDS {
        return Err("managed loopback ledger capacity exceeded".into());
    }
    let data = wide(&encode_sid_list(sids));
    // SAFETY: key / val / data 以 NUL 结尾，长度按字节计。
    let rc = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            val.as_ptr(),
            REG_SZ,
            data.as_ptr() as *const c_void,
            (data.len() * 2) as u32,
        )
    };
    check(rc, "persist managed loopback ledger")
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
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
    use windows_sys::Win32::Security::PSID;
    let w = wide(name);
    let mut sid: PSID = null_mut();
    // SAFETY: w 以 NUL 结尾；返回的 SID 由 LocalFree 释放。
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(w.as_ptr(), &mut sid) };
    if hr != 0 || sid.is_null() {
        return Err(format!("cage guard: cannot derive the AppContainer SID of '{name}' (0x{hr:08x})"));
    }
    let bytes = sid_bytes(sid);
    // SAFETY: sid 来自 DeriveAppContainerSidFromAppContainerName。
    unsafe { LocalFree(sid) };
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

/// 增量同步系统 AppContainer 环回豁免列表，仅操作本服务托管的容器 SID。
fn sync_loopback_exemptions(previously_managed: &[Vec<u8>], desired: &[Vec<u8>]) -> Result<(), String> {
    use windows_sys::Win32::NetworkManagement::WindowsFirewall::{
        NetworkIsolationGetAppContainerConfig, NetworkIsolationSetAppContainerConfig,
    };
    use windows_sys::Win32::Security::{PSID, SID_AND_ATTRIBUTES};
    use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapFree};

    if previously_managed.is_empty() && desired.is_empty() {
        return Ok(());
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
        return Ok(());
    }
    let mut entries: Vec<SID_AND_ATTRIBUTES> = next
        .iter_mut()
        .map(|(sid, attrs)| SID_AND_ATTRIBUTES { Sid: sid.as_mut_ptr() as PSID, Attributes: *attrs })
        .collect();
    let ptr = if entries.is_empty() { null_mut() } else { entries.as_mut_ptr() };
    // SAFETY: `next` 与 `entries` 在调用期间保持有效且不被重分配。
    let rc = unsafe { NetworkIsolationSetAppContainerConfig(entries.len() as u32, ptr) };
    drop(entries);
    drop(next);
    check(rc, "NetworkIsolationSetAppContainerConfig")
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
    /// AppContainer SIDs (LocalAlloc'ed by DeriveAppContainerSidFromAppContainerName).
    sids: Vec<windows_sys::Win32::Security::PSID>,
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
        for sid in self.sids.drain(..) {
            // SAFETY: allocated by DeriveAppContainerSidFromAppContainerName.
            unsafe { windows_sys::Win32::Foundation::LocalFree(sid) };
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
            Cond::Package(name) => package_cond(&mut store, name)?,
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
