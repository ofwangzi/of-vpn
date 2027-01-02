//! Secret handling.
//!
//! [`Secret`] wraps sensitive strings (subscription URL/token, upload key, clash secret); its
//! `Debug`/`Display` are redacted so secrets cannot end up in logs by accident.
//! [`SecretStore`] abstracts persistent storage:
//! * [`FileStore`] — plaintext JSON, **tests / dev only**.
//! * `CredManStore` (Windows) — Windows Credential Manager, for small secrets.
//! * `DpapiStore` (Windows) — each value encrypted with `CryptProtectData` (current user scope)
//!   and stored in one JSON file of base64 blobs under `%APPDATA%\ofVPN`.

use crate::error::Result;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

#[cfg(test)]
thread_local! {
    static WIPED_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: a valid exclusive byte reference. Volatile stores keep the
        // compiler from eliding the wipe just before deallocation.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    #[cfg(test)]
    {
        assert!(bytes.iter().all(|&b| b == 0));
        WIPED_BYTES.set(WIPED_BYTES.get() + bytes.len());
    }
}

/// Scratch storage for unencoded bytes. Covers partial reads and failed
/// conversions, which cannot yet be owned by a UTF-8 Secret.
pub(crate) struct SecretBytes<T: AsMut<[u8]>>(pub T);

impl<T: AsMut<[u8]>> Drop for SecretBytes<T> {
    fn drop(&mut self) {
        wipe_bytes(self.0.as_mut());
    }
}

// Validate the OS-owned plaintext before copying it into its final owner.
// The caller releases the now-wiped allocation with the matching Windows API.
#[cfg(any(windows, test))]
fn read_plaintext(bytes: &mut [u8]) -> Option<Secret> {
    let plain = SecretBytes(bytes);
    std::str::from_utf8(plain.0).ok().map(Secret::new)
}

pub(crate) fn wipe(value: &mut String) {
    let mut bytes = std::mem::take(value).into_bytes();
    // Include any bytes left over from a shorter edit.
    bytes.resize(bytes.capacity(), 0);
    wipe_bytes(&mut bytes);
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    /// Transfer the allocation to another owner responsible for wiping it.
    pub fn into_string(mut self) -> String {
        std::mem::take(&mut self.0)
    }
    /// 32 random bytes, hex-encoded (64 chars). Used for the clash_api secret.
    pub fn random_hex32() -> Self {
        use rand::TryRng;
        let mut b = SecretBytes([0u8; 32]);
        rand::rngs::SysRng.try_fill_bytes(&mut b.0).expect("OS randomness unavailable");
        Secret(hex::encode(b.0.as_slice()))
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}
impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

/// Well-known secret keys.
pub mod keys {
    pub const SUBSCRIPTION_URL: &str = "subscription_url";
    pub const UPLOAD_KEY: &str = "upload_key";
    pub const CLASH_SECRET: &str = "clash_secret";
    pub const ISP_PASSWORD: &str = "isp_password";
    /// DPAPI file store only: cached raw subscription body (contains node credentials).
    pub const SUBSCRIPTION_CACHE: &str = "subscription_cache";
    /// DPAPI file store only: node server name → pinned IP (client `nodepin`; node information).
    pub const NODE_IPS: &str = "node_ips";
}

pub trait SecretStore {
    fn get(&self, key: &str) -> Result<Option<Secret>>;
    fn set(&self, key: &str, value: &Secret) -> Result<()>;
    fn delete(&self, key: &str) -> Result<()>;

    /// Returns the clash secret, generating + persisting a random one on first use.
    fn clash_secret(&self) -> Result<Secret> {
        // The controller's concurrent starters must not generate different bearer secrets.
        static CREATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _create = CREATE.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(s) = self.get(keys::CLASH_SECRET)? {
            return Ok(s);
        }
        let s = Secret::random_hex32();
        self.set(keys::CLASH_SECRET, &s)?;
        Ok(s)
    }
}

// The development store holds plaintext here. Give even unrequested and
// replaced entries a wiping owner without making Secret serializable.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
struct StoredValue(String);

impl Drop for StoredValue {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Map of key → encoded value stored as JSON with atomic replace.
fn read_map(path: &Path) -> Result<BTreeMap<String, StoredValue>> {
    match std::fs::read(path) {
        Ok(b) => Ok(serde_json::from_slice(&SecretBytes(b).0)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e.into()),
    }
}

/// A separate, stable lock file coordinates the entire read/modify/replace transaction, even
/// between different store objects or processes. Never unlink it: that would split the lock.
struct StoreLock(std::fs::File);

impl StoreLock {
    fn acquire(path: &Path) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let lock_path = path.with_extension("lock");
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true).create(true).truncate(false);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                options.share_mode(0);
            }
            match options.open(&lock_path) {
                Ok(file) => {
                    #[cfg(unix)]
                    {
                        use std::os::fd::AsRawFd;
                        // SAFETY: the open file stays alive in StoreLock until the transaction ends.
                        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                            let e = std::io::Error::last_os_error();
                            if e.kind() != std::io::ErrorKind::WouldBlock || std::time::Instant::now() >= until {
                                return Err(e);
                            }
                            std::thread::sleep(std::time::Duration::from_millis(10));
                            continue;
                        }
                    }
                    return Ok(Self(file));
                }
                Err(e) => {
                    let busy = matches!(e.raw_os_error(), Some(32 | 33));
                    if !busy || std::time::Instant::now() >= until {
                        return Err(e);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: this guard still owns the locked file descriptor.
            unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
        }
        #[cfg(windows)]
        let _ = &self.0; // Closing the non-shared handle releases the Windows lock.
    }
}

/// Called only with StoreLock held by the caller.
fn write_map(path: &Path, map: &BTreeMap<String, StoredValue>) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("{}.{}.tmp", std::process::id(), rand::random::<u64>()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Set permissions at creation so a separate chmod cannot fail and strand the temp file.
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let result = (|| -> std::io::Result<()> {
        serde_json::to_writer_pretty(&mut file, map)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result?;
    Ok(())
}

/// Plaintext file store — for tests and development only. Do not ship.
pub struct FileStore {
    path: PathBuf,
}

impl FileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FileStore { path: path.into() }
    }
}

impl SecretStore for FileStore {
    fn get(&self, key: &str) -> Result<Option<Secret>> {
        let _lock = StoreLock::acquire(&self.path)?;
        Ok(read_map(&self.path)?.remove(key).map(|mut v| Secret(std::mem::take(&mut v.0))))
    }
    fn set(&self, key: &str, value: &Secret) -> Result<()> {
        let _lock = StoreLock::acquire(&self.path)?;
        let mut m = read_map(&self.path)?;
        m.insert(key.into(), StoredValue(value.0.clone()));
        write_map(&self.path, &m)
    }
    fn delete(&self, key: &str) -> Result<()> {
        let _lock = StoreLock::acquire(&self.path)?;
        let mut m = read_map(&self.path)?;
        m.remove(key);
        write_map(&self.path, &m)
    }
}

#[cfg(windows)]
pub use credman::CredManStore;
#[cfg(windows)]
pub use dpapi::DpapiStore;

/// Windows Credential Manager store (generic credentials, `CRED_PERSIST_LOCAL_MACHINE`, i.e.
/// this user on this machine, not roaming). Target names are `ofVPN/<key>`. Blobs are limited
/// to 2560 bytes by Windows — fine for URLs, keys and passwords. Large data (subscription cache)
/// uses [`DpapiStore`].
#[cfg(windows)]
mod credman {
    use super::*;
    use crate::error::Error;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    const MAX_BLOB: usize = 2560;

    pub struct CredManStore {
        prefix: String,
    }

    impl Default for CredManStore {
        fn default() -> Self {
            CredManStore { prefix: "ofVPN/".into() }
        }
    }

    impl CredManStore {
        pub fn with_prefix(prefix: impl Into<String>) -> Self {
            CredManStore { prefix: prefix.into() }
        }
        fn target(&self, key: &str) -> Vec<u16> {
            format!("{}{}", self.prefix, key).encode_utf16().chain(Some(0)).collect()
        }
    }

    impl SecretStore for CredManStore {
        fn get(&self, key: &str) -> Result<Option<Secret>> {
            let target = self.target(key);
            let mut pcred: *mut CREDENTIALW = std::ptr::null_mut();
            // SAFETY: target is NUL-terminated; pcred is freed with CredFree.
            let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return if err == ERROR_NOT_FOUND {
                    Ok(None)
                } else {
                    Err(Error::Secret(format!("CredReadW failed ({err})")))
                };
            }
            let value = unsafe {
                let c = &*pcred;
                // CredReadW returns a private allocation. A zero-length
                // credential can have a null blob pointer.
                let value = if c.CredentialBlobSize == 0 {
                    Some(Secret::new(""))
                } else {
                    read_plaintext(std::slice::from_raw_parts_mut(c.CredentialBlob, c.CredentialBlobSize as usize))
                };
                CredFree(pcred as _);
                value
            };
            value.map(Some).ok_or_else(|| Error::Secret("corrupt credential".into()))
        }

        fn set(&self, key: &str, value: &Secret) -> Result<()> {
            let blob = value.0.as_bytes();
            if blob.len() > MAX_BLOB {
                return Err(Error::Secret("value too large for Credential Manager".into()));
            }
            let mut target = self.target(key);
            let mut user: Vec<u16> = "ofVPN".encode_utf16().chain(Some(0)).collect();
            // SAFETY: zeroed CREDENTIALW is a valid "empty" struct; pointers outlive the call.
            let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
            cred.Type = CRED_TYPE_GENERIC;
            cred.TargetName = target.as_mut_ptr();
            cred.UserName = user.as_mut_ptr();
            cred.CredentialBlobSize = blob.len() as u32;
            cred.CredentialBlob = blob.as_ptr() as *mut u8;
            cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
            let ok = unsafe { CredWriteW(&cred, 0) };
            if ok == 0 {
                return Err(Error::Secret(format!("CredWriteW failed ({})", unsafe { GetLastError() })));
            }
            Ok(())
        }

        fn delete(&self, key: &str) -> Result<()> {
            let target = self.target(key);
            let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_NOT_FOUND {
                    return Err(Error::Secret(format!("CredDeleteW failed ({err})")));
                }
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
mod dpapi {
    use super::*;
    use crate::error::Error;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    const ENTROPY: &[u8] = b"ofVPN-secret-store-v1";

    /// DPAPI-protected store (CurrentUser scope). Note: the elevated core service runs as a
    /// different account, so secrets are read by the UI process and passed to the service over
    /// the local IPC channel, or the service uses its own store (see docs/DESIGN.md).
    pub struct DpapiStore {
        path: PathBuf,
    }

    impl DpapiStore {
        pub fn new(path: impl Into<PathBuf>) -> Self {
            DpapiStore { path: path.into() }
        }
        /// `%APPDATA%\ofVPN\secrets.dpapi.json`
        pub fn default_location() -> Result<Self> {
            let base = std::env::var_os("APPDATA").ok_or_else(|| Error::Secret("APPDATA not set".into()))?;
            Ok(Self::new(PathBuf::from(base).join("ofVPN").join("secrets.dpapi.json")))
        }
    }

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
    }

    fn protect(plain: &[u8]) -> Result<Vec<u8>> {
        let input = blob(plain);
        let entropy = blob(ENTROPY);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        // SAFETY: all pointers are valid for the duration of the call; out is freed with LocalFree.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(Error::Secret("CryptProtectData failed".into()));
        }
        let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
        unsafe { LocalFree(out.pbData as _) };
        Ok(v)
    }

    fn unprotect(cipher: &[u8]) -> Result<Secret> {
        let input = blob(cipher);
        let entropy = blob(ENTROPY);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        // SAFETY: as above.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(Error::Secret("CryptUnprotectData failed".into()));
        }
        // SAFETY: this successful call returned an exclusively owned output
        // allocation. Avoid making a slice from a null pointer for empty data.
        let value = if out.cbData == 0 {
            Some(Secret::new(""))
        } else {
            read_plaintext(unsafe { std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize) })
        };
        unsafe { LocalFree(out.pbData as _) };
        value.ok_or_else(|| Error::Secret("corrupt entry".into()))
    }

    impl SecretStore for DpapiStore {
        fn get(&self, key: &str) -> Result<Option<Secret>> {
            let _lock = StoreLock::acquire(&self.path)?;
            let m = read_map(&self.path)?;
            let Some(enc) = m.get(key) else { return Ok(None) };
            let raw = STANDARD.decode(&enc.0).map_err(|_| Error::Secret("corrupt entry".into()))?;
            unprotect(&raw).map(Some)
        }
        fn set(&self, key: &str, value: &Secret) -> Result<()> {
            let _lock = StoreLock::acquire(&self.path)?;
            let mut m = read_map(&self.path)?;
            m.insert(key.into(), StoredValue(STANDARD.encode(protect(value.0.as_bytes())?)));
            write_map(&self.path, &m)
        }
        fn delete(&self, key: &str) -> Result<()> {
            let _lock = StoreLock::acquire(&self.path)?;
            let mut m = read_map(&self.path)?;
            m.remove(key);
            write_map(&self.path, &m)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_plaintext_buffer_is_wiped_even_on_invalid_utf8() {
        let mut valid = *b"dummy";
        let value = read_plaintext(&mut valid).unwrap();
        assert!(value.expose() == "dummy");
        assert_eq!(valid, [0; 5]);
        let mut invalid = [b'x', u8::MAX];
        assert!(read_plaintext(&mut invalid).is_none());
        assert_eq!(invalid, [0; 2]);
    }

    #[test]
    fn sync_secret_and_protocol_clones_are_wiped_on_early_return() {
        use crate::node::NodeKind;
        let secret = Secret::new("dummy");
        let kind = NodeKind::Shadowsocks { method: "test".into(), password: "dummy".into() };
        let fail = || -> std::result::Result<(), ()> {
            let _staged = secret.clone();
            let _parsed = kind.clone();
            Err(())
        };
        // Observe the zeroed allocations before release, never read freed memory.
        WIPED_BYTES.set(0);
        assert!(fail().is_err());
        assert!(WIPED_BYTES.get() >= 2 * secret.expose().len());
        let before = WIPED_BYTES.get();
        drop((secret, kind));
        assert!(WIPED_BYTES.get() >= before + 2 * "dummy".len());
    }

    fn concurrent_updates(make: fn(PathBuf) -> Box<dyn SecretStore + Send + Sync>, label: &str) {
        use std::sync::{Arc, Barrier};
        let dir = std::env::temp_dir().join(format!("ofvpn-store-race-{label}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("values.json");
        let _ = std::fs::remove_file(&path);
        let barrier = Arc::new(Barrier::new(24));
        let threads: Vec<_> = (0..24)
            .map(|i| {
                let store = make(path.clone()); // independent store objects, sharing only the file
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    store.set(&format!("key-{i}"), &Secret::new(format!("dummy-{i}"))).unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let store = make(path);
        for i in 0..24 {
            assert_eq!(store.get(&format!("key-{i}")).unwrap().unwrap().expose(), format!("dummy-{i}"));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_file_store_updates_preserve_every_acknowledged_key() {
        concurrent_updates(|p| Box::new(FileStore::new(p)), "plain");
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_dpapi_updates_preserve_every_acknowledged_key() {
        concurrent_updates(|p| Box::new(DpapiStore::new(p)), "dpapi");
    }

    #[test]
    fn redacted() {
        let s = Secret::new("topsecret-value");
        assert_eq!(format!("{s:?}"), "Secret(***)");
        assert_eq!(format!("{s}"), "***");
    }

    #[test]
    fn random_secret_is_64_hex() {
        let a = Secret::random_hex32();
        assert_eq!(a.expose().len(), 64);
        assert!(a.expose().chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, Secret::random_hex32());
    }

    #[test]
    fn failed_store_replacement_leaves_no_temp_file() {
        let dir = std::env::temp_dir().join(format!("ofvpn-store-failure-{}", std::process::id()));
        let path = dir.join("values.json");
        std::fs::create_dir_all(&path).unwrap(); // cannot rename a file over a directory
        let lock = StoreLock::acquire(&path).unwrap();
        assert!(write_map(&path, &BTreeMap::new()).is_err());
        assert!(path.is_dir());
        for entry in std::fs::read_dir(&dir).unwrap() {
            let p = entry.unwrap().path();
            assert!(p == path || p == path.with_extension("lock"), "unexpected leftover {p:?}");
        }
        drop(lock);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn file_store_roundtrip() {
        let dir = std::env::temp_dir().join(format!("ofvpn-test-{}", std::process::id()));
        let store = FileStore::new(dir.join("s.json"));
        assert!(store.get("k").unwrap().is_none());
        store.set("k", &Secret::new("v")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&store.path).unwrap().permissions().mode() & 0o077, 0);
        }
        assert_eq!(store.get("k").unwrap().unwrap().expose(), "v");
        let c1 = store.clash_secret().unwrap();
        assert_eq!(store.clash_secret().unwrap(), c1);
        store.delete("k").unwrap();
        assert!(store.get("k").unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
