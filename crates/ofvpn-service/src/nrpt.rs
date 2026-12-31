//! Windows NRPT (Name Resolution Policy Table) disconnected AI domain blocking & cleanup.
//!
//! When ofVPN is open (including minimized to tray) while disconnected and AI Guard is enabled,
//! the service installs NRPT rules under:
//! `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\ofvpn-aiguard-*`
//! pointing protected AI domains to the loopback sinkhole `127.0.0.254` so DNS resolution fails
//! fast without touching or colliding with Windows / corporate VPN / third-party NRPT policies.
//!
//! Ownership isolation: every key created by ofVPN starts with [`NRPT_KEY_PREFIX`]
//! (`"ofvpn-aiguard-"`), and [`is_owned_nrpt_key`] strictly restricts all deletion and replacement
//! logic to keys carrying that prefix.

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Registry subkey prefix exclusively owned by ofVPN AI Anti-Leak.
pub const NRPT_KEY_PREFIX: &str = "ofvpn-aiguard-";

/// Windows registry path under `HKEY_LOCAL_MACHINE` storing local NRPT policies.
pub const NRPT_POLICY_PATH: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

/// NRPT policy schema version (`REG_DWORD`).
pub const NRPT_VERSION: u32 = 2;

/// NRPT `ConfigOptions` bitmask enabling `GenericDNSServers` (`0x00000008`).
pub const NRPT_CONFIG_GENERIC_DNS: u32 = 0x0000_0008;

/// Loopback sinkhole DNS server address (avoids colliding with local DNS resolvers on 127.0.0.1:53).
pub const NRPT_SINKHOLE_DNS: &str = "127.0.0.254";

/// Comment recorded on each ofVPN-managed NRPT key (`REG_SZ`).
pub const NRPT_COMMENT: &str = "Managed by ofVPN AI Anti-Leak";

/// Upper bound on generated NRPT subkey names (well below Windows' 255-char registry key limit).
pub const MAX_NRPT_KEY_LEN: usize = 64;

/// Hard upper bound on domains accepted by a single `SetAiDnsBlock` IPC call, preventing
/// `HKLM\SYSTEM` registry hive exhaustion and Windows `Dnscache` DoS.
pub const MAX_NRPT_DOMAINS: usize = 256;

/// Allowed `REG_DWORD` values for `HKLM\SYSTEM\CurrentControlSet\Services\tzautoupdate\Start`:
/// `2` (Automatic), `3` (Manual / Windows default), `4` (Disabled).
pub const AUTO_TZ_ALLOWED_STARTS: &[u32] = &[2, 3, 4];

const MAX_SLUG_LEN: usize = 32;
const HASH_HEX_LEN: usize = 16;

/// Validates and normalizes a single DNS domain for NRPT blocking.
///
/// Rules:
/// - Rejects empty strings, whitespace, wildcards (`*`), control/non-ASCII chars, and IP literals.
/// - Strips leading/trailing `.` and lowercases ASCII characters.
/// - Requires at least two RFC 1035/1123 labels (`1..=63` chars each, `[a-z0-9-]`, no leading or
///   trailing `-`), total length `<= 253`, and a non-numeric TLD so top-level domains or IPv4
///   addresses cannot be accidentally sinkholed.
pub fn normalize_domain(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) || raw.contains('*') {
        return None;
    }
    let trimmed = raw.trim_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let lowered = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = lowered.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return None;
        }
    }
    let tld = labels.last()?;
    if tld.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(lowered)
}

/// Normalizes and deduplicates a list of domains into canonical sorted order, discarding any
/// invalid entries.
pub fn normalize_domains(domains: &[String]) -> Vec<String> {
    domains.iter().filter_map(|d| normalize_domain(d)).collect::<BTreeSet<_>>().into_iter().collect()
}

/// Formats the Windows NRPT `Name` (`REG_MULTI_SZ`) entries for a normalized domain.
///
/// Includes both the exact apex (`chatgpt.com`) and the leading-dot suffix (`.chatgpt.com`) so
/// Windows DNS Client policy matches both apex lookups and all nested subdomains consistently.
pub fn nrpt_name_entries(normalized_domain: &str) -> Vec<String> {
    let clean = normalized_domain.trim_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return Vec::new();
    }
    vec![clean.clone(), format!(".{clean}")]
}

/// Encodes a list of strings as a Windows `REG_MULTI_SZ` UTF-16 buffer (each string NUL-terminated,
/// followed by an extra terminating NUL).
pub fn encode_multi_sz(entries: &[String]) -> Vec<u16> {
    let mut out = Vec::new();
    for entry in entries {
        if entry.is_empty() {
            continue;
        }
        out.extend(entry.encode_utf16());
        out.push(0);
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    out
}

/// Generates a deterministic, safe, bounded-length Windows registry subkey name under
/// [`NRPT_POLICY_PATH`] starting with [`NRPT_KEY_PREFIX`].
///
/// Format: `ofvpn-aiguard-<sanitized-slug>-<16-hex-sha256>` (strictly ASCII lowercase alphanumeric
/// and hyphen, max length `<= 64`). Including a SHA-256 suffix guarantees collision resistance even
/// when long domains share a prefix or differ only by `.` vs `-`.
pub fn nrpt_key_name(normalized_domain: &str) -> String {
    let canonical = normalized_domain.trim_matches('.').to_ascii_lowercase();
    let digest = Sha256::digest(canonical.as_bytes());
    let hash_hex = hex::encode(&digest[..HASH_HEX_LEN / 2]);

    let mut slug = String::with_capacity(MAX_SLUG_LEN);
    let mut last_dash = false;
    for ch in canonical.chars() {
        let mapped = if ch.is_ascii_alphanumeric() {
            ch.to_ascii_lowercase()
        } else if ch == '.' || ch == '-' {
            '-'
        } else {
            continue;
        };
        if mapped == '-' {
            if slug.is_empty() || last_dash {
                continue;
            }
            last_dash = true;
        } else {
            last_dash = false;
        }
        if slug.len() >= MAX_SLUG_LEN {
            break;
        }
        slug.push(mapped);
    }
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        format!("{NRPT_KEY_PREFIX}{hash_hex}")
    } else {
        format!("{NRPT_KEY_PREFIX}{slug}-{hash_hex}")
    }
}

/// Ownership isolation predicate: returns `true` ONLY for registry subkey names starting with
/// [`NRPT_KEY_PREFIX`] (case-insensitive ASCII, matching Windows registry key semantics) with a
/// non-empty suffix and no path separators or NUL bytes.
///
/// Every delete/update operation MUST gate on this predicate so Windows, corporate VPN, and
/// third-party NRPT policies are never touched.
pub fn is_owned_nrpt_key(name: &str) -> bool {
    if name.len() <= NRPT_KEY_PREFIX.len() {
        return false;
    }
    if name.contains(['\\', '/', '\0']) {
        return false;
    }
    name.get(..NRPT_KEY_PREFIX.len()).is_some_and(|prefix| prefix.eq_ignore_ascii_case(NRPT_KEY_PREFIX))
}

/// Computes which existing registry subkeys are stale ofVPN-owned NRPT keys that should be deleted
/// after `desired_keys` have been written. Never returns any non-owned key.
#[cfg(any(windows, test))]
pub(crate) fn stale_owned_keys(existing_keys: &[String], desired_keys: &[String]) -> Vec<String> {
    let desired: std::collections::HashSet<String> = desired_keys.iter().map(|k| k.to_ascii_lowercase()).collect();
    existing_keys
        .iter()
        .filter(|name| is_owned_nrpt_key(name) && !desired.contains(&name.to_ascii_lowercase()))
        .cloned()
        .collect()
}

/// Filters `existing_keys` down to ONLY keys owned by ofVPN AI Guard.
#[cfg(any(windows, test))]
pub(crate) fn owned_keys_to_clear(existing_keys: &[String]) -> Vec<String> {
    existing_keys.iter().filter(|name| is_owned_nrpt_key(name)).cloned().collect()
}

/// Summary of mutations performed while reconciling NRPT rules and the WFP sinkhole block.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReconcileOutcome {
    pub active_domains: usize,
    pub wfp_rearmed: bool,
    pub keys_written: usize,
    pub keys_removed: usize,
    pub dns_flushed: bool,
}

/// Storage abstraction used by [`reconcile_non_empty`] so Windows registry/WFP drift-checking
/// and Linux unit tests share the exact same reconciliation logic.
#[cfg(any(windows, test))]
pub(crate) trait NrptStore {
    fn is_sinkhole_armed(&mut self) -> Result<bool, String>;
    fn arm_sinkhole(&mut self) -> Result<(), String>;
    fn key_matches(&mut self, key_name: &str, domain: &str) -> Result<bool, String>;
    fn write_key(&mut self, key_name: &str, domain: &str) -> Result<(), String>;
    fn list_subkeys(&mut self) -> Result<Vec<String>, String>;
    fn delete_owned_key(&mut self, key_name: &str) -> Result<bool, String>;
    fn flush_dns(&mut self);
}

/// Reconciles a non-empty normalized domain list against live NRPT + WFP state.
///
/// Only arms WFP, writes NRPT registry keys, removes stale owned keys, and flushes the Windows
/// DNS resolver cache when the live state is missing, drifted, or differs from `normalized`.
#[cfg(any(windows, test))]
pub(crate) fn reconcile_non_empty(
    normalized: &[String],
    store: &mut impl NrptStore,
) -> Result<ReconcileOutcome, String> {
    // Hard-block 127.0.0.254:53 in WFP BEFORE writing NRPT rules so local DNS services bound
    // to `0.0.0.0:53` (ICS, AdGuard Home, SmartDNS, etc.) cannot forward sinkholed AI queries.
    let mut wfp_rearmed = false;
    let mut wfp_err: Option<String> = None;
    match store.is_sinkhole_armed() {
        Ok(true) => {}
        Ok(false) => match store.arm_sinkhole() {
            Ok(()) => wfp_rearmed = true,
            Err(e) => {
                let msg = format!("failed to arm WFP sinkhole block for {NRPT_SINKHOLE_DNS}:53: {e}");
                log::warn!("{msg}");
                wfp_err = Some(msg);
            }
        },
        Err(e) => {
            log::warn!("failed to inspect WFP sinkhole block for {NRPT_SINKHOLE_DNS}:53: {e}");
            match store.arm_sinkhole() {
                Ok(()) => wfp_rearmed = true,
                Err(arm_err) => {
                    let msg = format!("failed to arm WFP sinkhole block for {NRPT_SINKHOLE_DNS}:53: {arm_err}");
                    log::warn!("{msg}");
                    wfp_err = Some(msg);
                }
            }
        }
    }

    // Write any missing or drifted desired keys FIRST so there is never an unprotected gap,
    // even if WFP arming failed (NRPT still provides defense-in-depth while the caller retries WFP).
    let mut desired_keys = Vec::with_capacity(normalized.len());
    let mut keys_written = 0usize;
    for domain in normalized {
        let key_name = nrpt_key_name(domain);
        let matches = match store.key_matches(&key_name, domain) {
            Ok(m) => m,
            Err(e) => {
                if wfp_rearmed || keys_written > 0 {
                    store.flush_dns();
                }
                return Err(e);
            }
        };
        if !matches {
            if let Err(e) = store.write_key(&key_name, domain) {
                if wfp_rearmed || keys_written > 0 {
                    store.flush_dns();
                }
                return Err(e);
            }
            keys_written += 1;
        }
        desired_keys.push(key_name);
    }

    // Remove only stale `ofvpn-aiguard-*` keys not in the desired set.
    let existing = match store.list_subkeys() {
        Ok(keys) => keys,
        Err(e) => {
            if wfp_rearmed || keys_written > 0 {
                store.flush_dns();
            }
            return Err(e);
        }
    };
    let mut keys_removed = 0usize;
    for stale in stale_owned_keys(&existing, &desired_keys) {
        match store.delete_owned_key(&stale) {
            Ok(true) => keys_removed += 1,
            Ok(false) => {}
            Err(e) => {
                if wfp_rearmed || keys_written > 0 || keys_removed > 0 {
                    store.flush_dns();
                }
                return Err(e);
            }
        }
    }

    let dns_flushed = wfp_rearmed || keys_written > 0 || keys_removed > 0;
    if dns_flushed {
        store.flush_dns();
    }

    // Never report success when WFP sinkhole arming failed so callers treat protection as incomplete
    // and retry arming on the next tick.
    if let Some(err) = wfp_err {
        return Err(err);
    }

    Ok(ReconcileOutcome {
        active_domains: normalized.len(),
        wfp_rearmed,
        keys_written,
        keys_removed,
        dns_flushed,
    })
}

/// Applies disconnected AI domain DNS blocking for `domains`.
///
/// Rejects oversized domain lists (`> MAX_NRPT_DOMAINS`) before any normalization or Registry I/O.
/// If the normalized domain list is empty, clears all existing ofVPN-owned NRPT rules and returns
/// `Ok(0)`. Otherwise writes all new rules before removing stale owned rules (no unprotected gap)
/// and returns the number of active blocked domains.
pub fn apply_ai_dns_block(domains: &[String]) -> Result<usize, String> {
    reconcile_ai_dns_block(domains).map(|(count, _)| count)
}

/// Like [`apply_ai_dns_block`], also returning whether live NRPT/WFP state actually changed so
/// periodic verification ticks can keep service logs quiet when protection is already intact.
pub(crate) fn reconcile_ai_dns_block(domains: &[String]) -> Result<(usize, bool), String> {
    if domains.len() > MAX_NRPT_DOMAINS {
        return Err(format!(
            "too many NRPT domains: {} exceeds maximum of {MAX_NRPT_DOMAINS}",
            domains.len()
        ));
    }
    platform::reconcile_ai_dns_block(domains)
}

/// Narrowly scoped privileged helper: updates ONLY the `Start` DWORD of the hardcoded
/// `HKLM\SYSTEM\CurrentControlSet\Services\tzautoupdate` key to one of [`AUTO_TZ_ALLOWED_STARTS`]
/// (`2`, `3`, or `4`).
pub fn set_auto_timezone_start(start: u32) -> Result<(), String> {
    if !AUTO_TZ_ALLOWED_STARTS.contains(&start) {
        return Err(format!("invalid tzautoupdate Start value: {start} (allowed: 2, 3, 4)"));
    }
    platform::set_auto_timezone_start(start)
}

/// Removes all ofVPN-owned NRPT rules (`ofvpn-aiguard-*`) without touching any other NRPT entries.
/// Returns the number of removed rules.
pub fn clear_ai_dns_block() -> Result<usize, String> {
    platform::clear_ai_dns_block()
}

/// Returns the currently active in-memory blocked domain list on non-Windows platforms (for tests
/// and Linux dev mode).
#[cfg(not(windows))]
pub fn active_ai_dns_block() -> Vec<String> {
    platform::active_ai_dns_block()
}

/// Synchronizes unit/IPC tests that inspect the process-global non-Windows NRPT state.
#[cfg(all(test, not(windows)))]
pub(crate) static TEST_STATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(windows)]
mod platform {
    use super::{
        encode_multi_sz, is_owned_nrpt_key, normalize_domains, nrpt_name_entries, owned_keys_to_clear,
        reconcile_non_empty, NrptStore, NRPT_COMMENT, NRPT_CONFIG_GENERIC_DNS, NRPT_POLICY_PATH, NRPT_SINKHOLE_DNS,
        NRPT_VERSION,
    };
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::ptr::{null, null_mut};
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::{FreeLibrary, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
        RRF_RT_REG_DWORD, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const POLICY_ACCESS: u32 = KEY_READ | KEY_WRITE | DELETE;

    static NRPT_LOCK: Mutex<()> = Mutex::new(());

    struct RegKey(HKEY);

    impl Drop for RegKey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned registry key handle opened/created by Reg*KeyExW.
                unsafe { RegCloseKey(self.0) };
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn create_or_open_policy_key() -> Result<RegKey, String> {
        let mut hkey: HKEY = null_mut();
        let subkey = wide(NRPT_POLICY_PATH);
        // SAFETY: `subkey` is NUL-terminated; `hkey` receives the opened/created handle.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                POLICY_ACCESS,
                null(),
                &mut hkey,
                null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("open/create NRPT policy key failed (win32={rc})"));
        }
        Ok(RegKey(hkey))
    }

    fn open_policy_key_if_exists() -> Result<Option<RegKey>, String> {
        let mut hkey: HKEY = null_mut();
        let subkey = wide(NRPT_POLICY_PATH);
        // SAFETY: `subkey` is NUL-terminated; `hkey` receives the opened handle.
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, POLICY_ACCESS, &mut hkey) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("open NRPT policy key failed (win32={rc})"));
        }
        Ok(Some(RegKey(hkey)))
    }

    fn set_dword(key: HKEY, name: &str, value: u32) -> Result<(), String> {
        let wname = wide(name);
        let bytes = value.to_le_bytes();
        // SAFETY: `key` is valid; `wname` is NUL-terminated; `bytes` has length 4.
        let rc = unsafe { RegSetValueExW(key, wname.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), bytes.len() as u32) };
        if rc != ERROR_SUCCESS {
            return Err(format!("set NRPT DWORD value {name} failed (win32={rc})"));
        }
        Ok(())
    }

    fn set_sz(key: HKEY, name: &str, value: &str) -> Result<(), String> {
        let wname = wide(name);
        let wval = wide(value);
        let byte_len = u32::try_from(wval.len() * std::mem::size_of::<u16>())
            .map_err(|_| format!("NRPT string value {name} too large"))?;
        // SAFETY: `key` is valid; `wname` and `wval` are NUL-terminated UTF-16 buffers.
        let rc = unsafe { RegSetValueExW(key, wname.as_ptr(), 0, REG_SZ, wval.as_ptr() as *const u8, byte_len) };
        if rc != ERROR_SUCCESS {
            return Err(format!("set NRPT SZ value {name} failed (win32={rc})"));
        }
        Ok(())
    }

    fn set_multi_sz(key: HKEY, name: &str, entries: &[String]) -> Result<(), String> {
        let wname = wide(name);
        let wval = encode_multi_sz(entries);
        let byte_len = u32::try_from(wval.len() * std::mem::size_of::<u16>())
            .map_err(|_| format!("NRPT MULTI_SZ value {name} too large"))?;
        // SAFETY: `key` is valid; `wname` is NUL-terminated; `wval` is double-NUL-terminated UTF-16.
        let rc = unsafe { RegSetValueExW(key, wname.as_ptr(), 0, REG_MULTI_SZ, wval.as_ptr() as *const u8, byte_len) };
        if rc != ERROR_SUCCESS {
            return Err(format!("set NRPT MULTI_SZ value {name} failed (win32={rc})"));
        }
        Ok(())
    }

    fn write_rule_key(parent: HKEY, key_name: &str, domain: &str) -> Result<(), String> {
        if !is_owned_nrpt_key(key_name) {
            return Err(format!("refusing to write non-owned NRPT key: {key_name}"));
        }
        let mut child: HKEY = null_mut();
        let wsub = wide(key_name);
        // SAFETY: `parent` is valid; `wsub` is NUL-terminated.
        let rc = unsafe {
            RegCreateKeyExW(
                parent,
                wsub.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &mut child,
                null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("create NRPT rule key {key_name} failed (win32={rc})"));
        }
        let child = RegKey(child);
        let names = nrpt_name_entries(domain);
        set_dword(child.0, "Version", NRPT_VERSION)?;
        set_multi_sz(child.0, "Name", &names)?;
        set_dword(child.0, "ConfigOptions", NRPT_CONFIG_GENERIC_DNS)?;
        set_sz(child.0, "GenericDNSServers", NRPT_SINKHOLE_DNS)?;
        set_sz(child.0, "Comment", NRPT_COMMENT)?;
        Ok(())
    }

    fn enumerate_subkeys(parent: HKEY) -> Result<Vec<String>, String> {
        let mut keys = Vec::new();
        let mut buf = vec![0u16; 512];
        let mut index = 0u32;
        loop {
            let mut len = buf.len() as u32;
            // SAFETY: `parent` is valid; `buf` holds `len` UTF-16 code units.
            let rc = unsafe {
                RegEnumKeyExW(parent, index, buf.as_mut_ptr(), &mut len, null_mut(), null_mut(), null_mut(), null_mut())
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS {
                return Err(format!("enumerate NRPT policy subkeys failed (win32={rc})"));
            }
            keys.push(String::from_utf16_lossy(&buf[..len as usize]));
            index += 1;
        }
        Ok(keys)
    }

    fn delete_owned_subkey(parent: HKEY, key_name: &str) -> Result<bool, String> {
        // Defense in depth: never pass an empty or non-owned key name to RegDeleteTreeW.
        if !is_owned_nrpt_key(key_name) {
            return Err(format!("refusing to delete non-owned NRPT key: {key_name}"));
        }
        let wsub = wide(key_name);
        // SAFETY: `parent` is valid; `wsub` is non-empty, owned, and NUL-terminated.
        let rc = unsafe { RegDeleteTreeW(parent, wsub.as_ptr()) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("delete NRPT rule key {key_name} failed (win32={rc})"));
        }
        Ok(true)
    }

    fn flush_dns_cache_api() -> bool {
        let dll = wide("dnsapi.dll");
        // SAFETY: `dll` is NUL-terminated; LOAD_LIBRARY_SEARCH_SYSTEM32 avoids DLL search hijacking.
        let module = unsafe { LoadLibraryExW(dll.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return false;
        }
        let symbol = b"DnsFlushResolverCache\0";
        // SAFETY: `module` is a valid loaded library handle; `symbol` is NUL-terminated ASCII.
        let proc = unsafe { GetProcAddress(module, symbol.as_ptr()) };
        let ok = if let Some(func) = proc {
            // SAFETY: `DnsFlushResolverCache` in dnsapi.dll has signature `BOOL WINAPI DnsFlushResolverCache(void)`.
            let flush: unsafe extern "system" fn() -> i32 = unsafe { std::mem::transmute(func) };
            unsafe { flush() != 0 }
        } else {
            false
        };
        // SAFETY: `module` was returned by LoadLibraryExW above.
        unsafe { FreeLibrary(module) };
        ok
    }

    fn flush_dns_cache() {
        if flush_dns_cache_api() {
            return;
        }
        let system_root =
            std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let ipconfig = system_root.join("System32").join("ipconfig.exe");
        match Command::new(ipconfig)
            .arg("/flushdns")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) if status.success() => {}
            Ok(status) => log::warn!("ipconfig /flushdns exited with {status}"),
            Err(e) => log::warn!("failed to flush Windows DNS resolver cache: {e}"),
        }
    }

    fn read_dword(key: HKEY, name: &str) -> Option<u32> {
        let wname = wide(name);
        let mut val: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        // SAFETY: `key` is valid; `wname` is NUL-terminated; `val` is 4 bytes.
        let rc = unsafe {
            RegGetValueW(
                key,
                null(),
                wname.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                (&mut val as *mut u32).cast(),
                &mut len,
            )
        };
        (rc == ERROR_SUCCESS && len == std::mem::size_of::<u32>() as u32).then_some(val)
    }

    fn read_wide_value(key: HKEY, name: &str, flags: u32) -> Option<Vec<u16>> {
        let wname = wide(name);
        let mut byte_len: u32 = 0;
        // SAFETY: querying required buffer size first with null output buffer.
        let rc = unsafe { RegGetValueW(key, null(), wname.as_ptr(), flags, null_mut(), null_mut(), &mut byte_len) };
        if rc != ERROR_SUCCESS || byte_len == 0 || (byte_len & 1) != 0 {
            return None;
        }
        let mut buf = vec![0u16; (byte_len as usize) / 2];
        // SAFETY: `buf` holds `byte_len` bytes and `byte_len` is even.
        let rc = unsafe {
            RegGetValueW(key, null(), wname.as_ptr(), flags, null_mut(), buf.as_mut_ptr().cast(), &mut byte_len)
        };
        if rc != ERROR_SUCCESS || (byte_len & 1) != 0 {
            return None;
        }
        buf.truncate((byte_len as usize) / 2);
        Some(buf)
    }

    fn rule_key_matches(parent: HKEY, key_name: &str, domain: &str) -> bool {
        if !is_owned_nrpt_key(key_name) {
            return false;
        }
        let mut child: HKEY = null_mut();
        let wsub = wide(key_name);
        // SAFETY: `parent` is valid; `wsub` is NUL-terminated.
        let rc = unsafe { RegOpenKeyExW(parent, wsub.as_ptr(), 0, KEY_READ, &mut child) };
        if rc != ERROR_SUCCESS {
            return false;
        }
        let child = RegKey(child);
        if read_dword(child.0, "Version") != Some(NRPT_VERSION) {
            return false;
        }
        if read_dword(child.0, "ConfigOptions") != Some(NRPT_CONFIG_GENERIC_DNS) {
            return false;
        }
        let expected_names = encode_multi_sz(&nrpt_name_entries(domain));
        if read_wide_value(child.0, "Name", RRF_RT_REG_MULTI_SZ).as_deref() != Some(expected_names.as_slice()) {
            return false;
        }
        let expected_dns = wide(NRPT_SINKHOLE_DNS);
        if read_wide_value(child.0, "GenericDNSServers", RRF_RT_REG_SZ).as_deref() != Some(expected_dns.as_slice()) {
            return false;
        }
        let expected_comment = wide(NRPT_COMMENT);
        read_wide_value(child.0, "Comment", RRF_RT_REG_SZ).as_deref() == Some(expected_comment.as_slice())
    }

    struct WindowsNrptStore {
        parent: RegKey,
        sinkhole_ip: Option<std::net::Ipv4Addr>,
    }

    impl NrptStore for WindowsNrptStore {
        fn is_sinkhole_armed(&mut self) -> Result<bool, String> {
            match self.sinkhole_ip {
                Some(ip) => crate::wfp::Wfp::has_nrpt_sinkhole_block(ip, 53),
                None => Ok(true),
            }
        }

        fn arm_sinkhole(&mut self) -> Result<(), String> {
            match self.sinkhole_ip {
                Some(ip) => crate::wfp::Wfp::arm_nrpt_sinkhole_block(ip, 53),
                None => Ok(()),
            }
        }

        fn key_matches(&mut self, key_name: &str, domain: &str) -> Result<bool, String> {
            Ok(rule_key_matches(self.parent.0, key_name, domain))
        }

        fn write_key(&mut self, key_name: &str, domain: &str) -> Result<(), String> {
            write_rule_key(self.parent.0, key_name, domain)
        }

        fn list_subkeys(&mut self) -> Result<Vec<String>, String> {
            enumerate_subkeys(self.parent.0)
        }

        fn delete_owned_key(&mut self, key_name: &str) -> Result<bool, String> {
            delete_owned_subkey(self.parent.0, key_name)
        }

        fn flush_dns(&mut self) {
            flush_dns_cache();
        }
    }

    pub fn reconcile_ai_dns_block(domains: &[String]) -> Result<(usize, bool), String> {
        let normalized = normalize_domains(domains);
        if normalized.is_empty() {
            let removed = clear_ai_dns_block()?;
            return Ok((0, removed > 0));
        }
        let _guard = NRPT_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let parent = create_or_open_policy_key()?;
        let mut store = WindowsNrptStore {
            parent,
            sinkhole_ip: NRPT_SINKHOLE_DNS.parse::<std::net::Ipv4Addr>().ok(),
        };
        let outcome = reconcile_non_empty(&normalized, &mut store)?;
        if outcome.dns_flushed {
            log::info!(
                "ai_guard NRPT reconciled: active={}, wfp_rearmed={}, keys_written={}, keys_removed={}",
                outcome.active_domains,
                outcome.wfp_rearmed,
                outcome.keys_written,
                outcome.keys_removed,
            );
        }
        Ok((outcome.active_domains, outcome.dns_flushed))
    }

    pub fn clear_ai_dns_block() -> Result<usize, String> {
        let _guard = NRPT_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut removed = 0usize;
        if let Some(parent) = open_policy_key_if_exists()? {
            let existing = enumerate_subkeys(parent.0)?;
            for owned in owned_keys_to_clear(&existing) {
                if delete_owned_subkey(parent.0, &owned)? {
                    removed += 1;
                }
            }
        }
        if let Err(e) = crate::wfp::Wfp::clear_nrpt_sinkhole_block() {
            log::warn!("failed to clear WFP sinkhole block: {e}");
        }
        if removed > 0 {
            flush_dns_cache();
        }
        Ok(removed)
    }

    pub fn set_auto_timezone_start(start: u32) -> Result<(), String> {
        let mut hkey: HKEY = null_mut();
        let subkey = wide(r"SYSTEM\CurrentControlSet\Services\tzautoupdate");
        // SAFETY: `subkey` is NUL-terminated; `hkey` receives the opened handle.
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if rc != ERROR_SUCCESS {
            return Err(format!("open tzautoupdate key failed (win32={rc})"));
        }
        let key = RegKey(hkey);
        set_dword(key.0, "Start", start)
    }
}

#[cfg(not(windows))]
mod platform {
    use super::normalize_domains;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Mutex;

    static ACTIVE_DOMAINS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static LAST_AUTO_TZ_START: AtomicU32 = AtomicU32::new(3);

    pub fn reconcile_ai_dns_block(domains: &[String]) -> Result<(usize, bool), String> {
        let normalized = normalize_domains(domains);
        if normalized.is_empty() {
            let removed = clear_ai_dns_block()?;
            return Ok((0, removed > 0));
        }
        let count = normalized.len();
        let mut guard = ACTIVE_DOMAINS.lock().unwrap_or_else(|p| p.into_inner());
        let changed = *guard != normalized;
        if changed {
            *guard = normalized;
        }
        Ok((count, changed))
    }

    pub fn clear_ai_dns_block() -> Result<usize, String> {
        let mut guard = ACTIVE_DOMAINS.lock().unwrap_or_else(|p| p.into_inner());
        let removed = guard.len();
        guard.clear();
        Ok(removed)
    }

    pub fn active_ai_dns_block() -> Vec<String> {
        ACTIVE_DOMAINS.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn set_auto_timezone_start(start: u32) -> Result<(), String> {
        LAST_AUTO_TZ_START.store(start, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_deduplicates_and_rejects_invalid_domains() {
        assert_eq!(normalize_domain("ChatGPT.COM"), Some("chatgpt.com".into()));
        assert_eq!(normalize_domain(".chatgpt.com."), Some("chatgpt.com".into()));
        assert_eq!(normalize_domain("..api2.Cursor.sh.."), Some("api2.cursor.sh".into()));
        assert_eq!(
            normalize_domain("alkalimakersuite-pa.clients6.google.com"),
            Some("alkalimakersuite-pa.clients6.google.com".into())
        );

        // Reject empty, whitespace, wildcards, single labels, bad hyphens, empty labels, IPs, non-ASCII
        for bad in [
            "",
            "   ",
            ".",
            "...",
            " chatgpt.com",
            "chatgpt.com ",
            "chat gpt.com",
            "chatgpt.com\n",
            "*.chatgpt.com",
            "*",
            "a.*.com",
            "localhost",
            "com",
            "chatgpt..com",
            "-chatgpt.com",
            "chatgpt-.com",
            "chatgpt.-com",
            "chat_gpt.com",
            "chatgpt.com/path",
            "chatgpt.com:443",
            "127.0.0.1",
            "::1",
            "例子.com",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}.{}.{}.{}.com", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(63)),
        ] {
            assert_eq!(normalize_domain(bad), None, "expected {bad:?} to be rejected");
        }

        let input = vec![
            "ChatGPT.com".into(),
            ".chatgpt.com.".into(),
            "gemini.google.com".into(),
            "*.openai.com".into(),
            "".into(),
            "  ".into(),
            "GEMINI.GOOGLE.COM".into(),
            "127.0.0.1".into(),
        ];
        assert_eq!(normalize_domains(&input), vec!["chatgpt.com".to_string(), "gemini.google.com".to_string()]);
    }

    #[test]
    fn formats_nrpt_name_entries_and_multi_sz() {
        let entries = nrpt_name_entries("chatgpt.com");
        assert_eq!(entries, vec!["chatgpt.com", ".chatgpt.com"]);

        let encoded = encode_multi_sz(&entries);
        // Must end with double NUL terminator.
        assert!(encoded.ends_with(&[0, 0]));
        let decoded: Vec<String> = encoded[..encoded.len() - 1]
            .split(|&u| u == 0)
            .filter(|part| !part.is_empty())
            .map(String::from_utf16_lossy)
            .collect();
        assert_eq!(decoded, vec!["chatgpt.com", ".chatgpt.com"]);

        assert_eq!(encode_multi_sz(&[]), vec![0, 0]);
    }

    #[test]
    fn key_naming_is_deterministic_safe_bounded_and_collision_free() {
        let k1 = nrpt_key_name("chatgpt.com");
        let k2 = nrpt_key_name("chatgpt.com");
        assert_eq!(k1, k2);
        assert!(k1.starts_with(NRPT_KEY_PREFIX));
        assert!(is_owned_nrpt_key(&k1));
        assert!(k1.len() <= MAX_NRPT_KEY_LEN);
        assert!(k1.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));

        // Distinct domains that sanitize to the same slug still get distinct hashes.
        let hyphenated = nrpt_key_name("a-b.example.com");
        let dotted = nrpt_key_name("a.b.example.com");
        assert_ne!(hyphenated, dotted);

        // Long domains sharing a long prefix remain bounded and distinct.
        let long_a = format!("{}.sub-a.example.com", "a".repeat(50));
        let long_b = format!("{}.sub-b.example.com", "a".repeat(50));
        let ka = nrpt_key_name(&long_a);
        let kb = nrpt_key_name(&long_b);
        assert_ne!(ka, kb);
        assert!(ka.len() <= MAX_NRPT_KEY_LEN);
        assert!(kb.len() <= MAX_NRPT_KEY_LEN);
        assert!(ka.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
        assert!(kb.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    }

    #[test]
    fn prefix_isolation_never_matches_foreign_or_malformed_keys() {
        assert!(is_owned_nrpt_key("ofvpn-aiguard-chatgpt-com-0123456789abcdef"));
        assert!(is_owned_nrpt_key("OFVPN-AIGUARD-chatgpt-com-0123456789abcdef"));
        assert!(is_owned_nrpt_key("OfVpn-AiGuard-1"));

        for foreign in [
            "",
            "ofvpn-aiguard-",
            "ofvpn-aiguard",
            "ofvpn-other-123",
            "x-ofvpn-aiguard-foo",
            "{12345678-1234-1234-1234-1234567890AB}",
            "CorpVPN-DNS-Policy",
            "Tailscale-NRPT",
            "WireGuard-DNS",
            "DirectAccess-Policy",
            "ofvpn-aiguard-foo\\bar",
            "ofvpn-aiguard-foo/bar",
            "ofvpn-aiguard-foo\0bar",
        ] {
            assert!(!is_owned_nrpt_key(foreign), "expected {foreign:?} NOT to be owned");
        }
    }

    #[test]
    fn stale_and_clear_filters_preserve_all_non_owned_keys() {
        let keep_a = nrpt_key_name("chatgpt.com");
        let stale_b = nrpt_key_name("grok.com");
        let existing = vec![
            "{99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD}".to_string(),
            "CorpVPN-SplitDNS".to_string(),
            keep_a.to_uppercase(),
            stale_b.clone(),
        ];
        let desired = vec![keep_a.clone(), nrpt_key_name("gemini.google.com")];

        assert_eq!(stale_owned_keys(&existing, &desired), vec![stale_b.clone()]);
        assert_eq!(owned_keys_to_clear(&existing), vec![keep_a.to_uppercase(), stale_b]);
    }

    #[cfg(not(windows))]
    #[test]
    fn apply_update_empty_and_clear_flows() {
        let _lock = TEST_STATE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _ = clear_ai_dns_block();
        assert!(active_ai_dns_block().is_empty());

        let count = apply_ai_dns_block(&[
            "ChatGPT.com".into(),
            ".gemini.google.com.".into(),
            "chatgpt.com".into(),
            "*.invalid.com".into(),
        ])
        .unwrap();
        assert_eq!(count, 2);
        assert_eq!(active_ai_dns_block(), vec!["chatgpt.com", "gemini.google.com"]);

        // Updating replaces the active set cleanly.
        let count = apply_ai_dns_block(&["x.ai".into(), "grok.com".into()]).unwrap();
        assert_eq!(count, 2);
        assert_eq!(active_ai_dns_block(), vec!["grok.com", "x.ai"]);

        // Applying an empty (or all-invalid) list clears existing rules and returns 0.
        let count = apply_ai_dns_block(&["*.bad.com".into(), " ".into()]).unwrap();
        assert_eq!(count, 0);
        assert!(active_ai_dns_block().is_empty());

        // Re-apply and test explicit clear.
        assert_eq!(apply_ai_dns_block(&["chatgpt.com".into()]).unwrap(), 1);
        // Reconciling the identical set reports changed = false; changing it reports changed = true.
        assert_eq!(reconcile_ai_dns_block(&["chatgpt.com".into()]).unwrap(), (1, false));
        assert_eq!(reconcile_ai_dns_block(&["chatgpt.com".into(), "grok.com".into()]).unwrap(), (2, true));
        assert_eq!(clear_ai_dns_block().unwrap(), 2);
        assert!(active_ai_dns_block().is_empty());
        assert_eq!(clear_ai_dns_block().unwrap(), 0);
    }

    #[test]
    fn reconcile_skips_redundant_writes_and_dns_flush_when_intact_and_repairs_drift() {
        use std::collections::BTreeMap;

        #[derive(Debug, Clone, PartialEq, Eq)]
        struct RuleRecord {
            version: u32,
            names: Vec<String>,
            config_options: u32,
            dns_server: String,
            comment: String,
        }

        impl RuleRecord {
            fn expected(domain: &str) -> Self {
                Self {
                    version: NRPT_VERSION,
                    names: nrpt_name_entries(domain),
                    config_options: NRPT_CONFIG_GENERIC_DNS,
                    dns_server: NRPT_SINKHOLE_DNS.into(),
                    comment: NRPT_COMMENT.into(),
                }
            }
        }

        #[derive(Default)]
        struct MockStore {
            wfp_armed: bool,
            keys: BTreeMap<String, RuleRecord>,
            foreign_keys: Vec<String>,
            wfp_arm_calls: usize,
            write_calls: usize,
            delete_calls: usize,
            flush_calls: usize,
        }

        impl NrptStore for MockStore {
            fn is_sinkhole_armed(&mut self) -> Result<bool, String> {
                Ok(self.wfp_armed)
            }
            fn arm_sinkhole(&mut self) -> Result<(), String> {
                self.wfp_arm_calls += 1;
                self.wfp_armed = true;
                Ok(())
            }
            fn key_matches(&mut self, key_name: &str, domain: &str) -> Result<bool, String> {
                Ok(self.keys.get(key_name) == Some(&RuleRecord::expected(domain)))
            }
            fn write_key(&mut self, key_name: &str, domain: &str) -> Result<(), String> {
                assert!(is_owned_nrpt_key(key_name));
                self.write_calls += 1;
                self.keys.insert(key_name.to_owned(), RuleRecord::expected(domain));
                Ok(())
            }
            fn list_subkeys(&mut self) -> Result<Vec<String>, String> {
                let mut all: Vec<String> = self.keys.keys().cloned().collect();
                all.extend(self.foreign_keys.iter().cloned());
                Ok(all)
            }
            fn delete_owned_key(&mut self, key_name: &str) -> Result<bool, String> {
                assert!(is_owned_nrpt_key(key_name));
                self.delete_calls += 1;
                Ok(self.keys.remove(key_name).is_some())
            }
            fn flush_dns(&mut self) {
                self.flush_calls += 1;
            }
        }

        let mut store = MockStore {
            foreign_keys: vec!["CorpVPN-SplitDNS".into(), "{11111111-2222-3333-4444-555555555555}".into()],
            ..Default::default()
        };
        let initial = vec!["chatgpt.com".to_string(), "gemini.google.com".to_string()];

        // 1. Initial apply arms WFP, writes both keys, and flushes DNS once.
        let r1 = reconcile_non_empty(&initial, &mut store).unwrap();
        assert_eq!(
            r1,
            ReconcileOutcome {
                active_domains: 2,
                wfp_rearmed: true,
                keys_written: 2,
                keys_removed: 0,
                dns_flushed: true,
            }
        );

        // 2. Repeated identical apply when protection is intact does ZERO work and ZERO DNS flush.
        let r2 = reconcile_non_empty(&initial, &mut store).unwrap();
        assert_eq!(
            r2,
            ReconcileOutcome {
                active_domains: 2,
                wfp_rearmed: false,
                keys_written: 0,
                keys_removed: 0,
                dns_flushed: false,
            }
        );
        assert_eq!((store.wfp_arm_calls, store.write_calls, store.delete_calls, store.flush_calls), (1, 2, 0, 1));

        // 3. External drift: one NRPT key removed -> rewrites ONLY the missing key and flushes DNS.
        let chatgpt_key = nrpt_key_name("chatgpt.com");
        store.keys.remove(&chatgpt_key);
        let r3 = reconcile_non_empty(&initial, &mut store).unwrap();
        assert_eq!(
            r3,
            ReconcileOutcome {
                active_domains: 2,
                wfp_rearmed: false,
                keys_written: 1,
                keys_removed: 0,
                dns_flushed: true,
            }
        );

        // 4. External drift: one NRPT key value tampered -> rewrites ONLY that key and flushes DNS.
        store.keys.get_mut(&chatgpt_key).unwrap().dns_server = "8.8.8.8".into();
        let r4 = reconcile_non_empty(&initial, &mut store).unwrap();
        assert_eq!(
            r4,
            ReconcileOutcome {
                active_domains: 2,
                wfp_rearmed: false,
                keys_written: 1,
                keys_removed: 0,
                dns_flushed: true,
            }
        );
        assert_eq!(store.keys[&chatgpt_key].dns_server, NRPT_SINKHOLE_DNS);

        // 5. External drift: WFP sinkhole filter removed -> re-arms WFP without rewriting intact keys.
        store.wfp_armed = false;
        let r5 = reconcile_non_empty(&initial, &mut store).unwrap();
        assert_eq!(
            r5,
            ReconcileOutcome {
                active_domains: 2,
                wfp_rearmed: true,
                keys_written: 0,
                keys_removed: 0,
                dns_flushed: true,
            }
        );

        // 6. Domain list changed -> adds new key, removes stale owned key, preserves foreign keys.
        let updated = vec!["chatgpt.com".to_string(), "grok.com".to_string()];
        let r6 = reconcile_non_empty(&updated, &mut store).unwrap();
        assert_eq!(
            r6,
            ReconcileOutcome {
                active_domains: 2,
                wfp_rearmed: false,
                keys_written: 1,
                keys_removed: 1,
                dns_flushed: true,
            }
        );
        assert!(store.keys.contains_key(&nrpt_key_name("chatgpt.com")));
        assert!(store.keys.contains_key(&nrpt_key_name("grok.com")));
        assert!(!store.keys.contains_key(&nrpt_key_name("gemini.google.com")));
        assert_eq!(
            store.foreign_keys,
            vec!["CorpVPN-SplitDNS".to_string(), "{11111111-2222-3333-4444-555555555555}".to_string()]
        );
    }

    #[test]
    fn reconcile_reports_wfp_arm_failure_retries_and_preserves_stale_keys_on_write_error() {
        use std::collections::BTreeMap;

        #[derive(Default)]
        struct FaultyStore {
            wfp_armed: bool,
            fail_inspect: bool,
            fail_arm: bool,
            fail_write_domain: Option<String>,
            keys: BTreeMap<String, String>,
            wfp_arm_attempts: usize,
            write_calls: usize,
            delete_calls: usize,
            flush_calls: usize,
        }

        impl NrptStore for FaultyStore {
            fn is_sinkhole_armed(&mut self) -> Result<bool, String> {
                if self.fail_inspect {
                    return Err("wfp enum failed".into());
                }
                Ok(self.wfp_armed)
            }
            fn arm_sinkhole(&mut self) -> Result<(), String> {
                self.wfp_arm_attempts += 1;
                if self.fail_arm {
                    return Err("bfe unavailable".into());
                }
                self.wfp_armed = true;
                Ok(())
            }
            fn key_matches(&mut self, key_name: &str, domain: &str) -> Result<bool, String> {
                Ok(self.keys.get(key_name).map(String::as_str) == Some(domain))
            }
            fn write_key(&mut self, key_name: &str, domain: &str) -> Result<(), String> {
                if self.fail_write_domain.as_deref() == Some(domain) {
                    return Err(format!("registry write failed for {domain}"));
                }
                self.write_calls += 1;
                self.keys.insert(key_name.to_owned(), domain.to_owned());
                Ok(())
            }
            fn list_subkeys(&mut self) -> Result<Vec<String>, String> {
                Ok(self.keys.keys().cloned().collect())
            }
            fn delete_owned_key(&mut self, key_name: &str) -> Result<bool, String> {
                self.delete_calls += 1;
                Ok(self.keys.remove(key_name).is_some())
            }
            fn flush_dns(&mut self) {
                self.flush_calls += 1;
            }
        }

        let domains = vec!["chatgpt.com".to_string(), "gemini.google.com".to_string()];

        // 1. L1: WFP arm fails -> reconcile MUST return Err (never report false success),
        //    while still writing NRPT keys and flushing DNS once for defense-in-depth.
        let mut store = FaultyStore { fail_arm: true, ..Default::default() };
        let err = reconcile_non_empty(&domains, &mut store).unwrap_err();
        assert!(err.contains("bfe unavailable"), "unexpected error: {err}");
        assert!(!store.wfp_armed);
        assert_eq!(store.keys.len(), 2, "NRPT keys must still be written despite WFP failure");
        assert_eq!((store.wfp_arm_attempts, store.write_calls, store.flush_calls), (1, 2, 1));

        // 2. Subsequent tick while WFP arm still fails -> retries arm_sinkhole, still returns Err,
        //    and avoids redundant registry writes or DNS flushes while NRPT keys are intact.
        let err2 = reconcile_non_empty(&domains, &mut store).unwrap_err();
        assert!(err2.contains("bfe unavailable"), "unexpected error: {err2}");
        assert_eq!((store.wfp_arm_attempts, store.write_calls, store.flush_calls), (2, 2, 1));

        // 3. Once WFP recovers, the next tick arms WFP, flushes DNS once, and returns Ok without rewriting keys.
        store.fail_arm = false;
        let ok = reconcile_non_empty(&domains, &mut store).unwrap();
        assert_eq!(
            ok,
            ReconcileOutcome {
                active_domains: 2,
                wfp_rearmed: true,
                keys_written: 0,
                keys_removed: 0,
                dns_flushed: true,
            }
        );
        assert!(store.wfp_armed);
        assert_eq!((store.wfp_arm_attempts, store.write_calls, store.flush_calls), (3, 2, 2));

        // 4. Inspect failure followed by successful arm succeeds and flushes; inspect + arm failure errors.
        store.fail_inspect = true;
        let recovered = reconcile_non_empty(&domains, &mut store).unwrap();
        assert!(recovered.wfp_rearmed && recovered.dns_flushed);
        store.fail_arm = true;
        let both_failed = reconcile_non_empty(&domains, &mut store).unwrap_err();
        assert!(both_failed.contains("bfe unavailable"));

        // 5. Partial registry write failure flushes already-written keys and MUST NOT delete stale owned keys.
        store.fail_inspect = false;
        store.fail_arm = false;
        store.wfp_armed = true;
        let stale_key = nrpt_key_name("claude.ai");
        store.keys.insert(stale_key.clone(), "claude.ai".into());
        let writes_before = store.write_calls;
        let flushes_before = store.flush_calls;
        store.fail_write_domain = Some("x.ai".into());
        let next = vec!["grok.com".to_string(), "x.ai".to_string()];
        let write_err = reconcile_non_empty(&next, &mut store).unwrap_err();
        assert!(write_err.contains("x.ai"));
        assert_eq!(store.write_calls, writes_before + 1, "first key should have been written");
        assert_eq!(store.flush_calls, flushes_before + 1, "partial write must flush DNS for applied key");
        assert_eq!(store.delete_calls, 0, "stale keys must not be deleted when desired writes fail");
        assert!(store.keys.contains_key(&stale_key));
    }
}
