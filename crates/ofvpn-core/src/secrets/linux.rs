//! Linux desktop storage using the Secret Service through libsecret 0.19+.
//! Values (including the subscription cache) travel only in the binary SecretValue.
//! No helper processes, plaintext files, or secret data in searchable item attributes.
use super::{Secret, SecretStore};
use crate::error::{Error, Result};
use libc::{c_char, c_int, c_void};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

pub struct SecretServiceStore {
    scope: Sha256,
}

impl SecretServiceStore {
    pub fn new(config_dir: &Path, namespace: &str) -> Self {
        // Keep independent config directories and the small and large stores distinct.
        let mut scope = Sha256::new();
        scope.update(config_dir.as_os_str().as_bytes());
        scope.update([0]);
        scope.update(namespace.as_bytes());
        scope.update([0]);
        Self { scope }
    }

    fn attribute(&self, key: &str) -> CString {
        let id = self.scope.clone().chain_update(key).finalize();
        CString::new(hex::encode(id)).expect("hex contains no NUL")
    }
}

// GError messages may include service-controlled strings. Report a fixed, typed
// error instead of forwarding them to the UI or logs.
type Ptr = *mut c_void;
type Str = *const c_char;
type ErrorOut = *mut Ptr;
type Unref = unsafe extern "C" fn(Ptr);

// Resolve the stable libsecret-1 ABI at runtime so the client can start on a machine
// without the library. An absent library or symbol fails every storage operation.
macro_rules! libsecret_api {
    ($($name:ident: $ty:ty),+ $(,)?) => {
        struct Api {
            $($name: $ty,)+
        }

        impl Api {
            fn load() -> Option<Self> {
                // SAFETY: All names are NUL terminated. Signatures below follow libsecret
                // and its GLib dependencies. Keep this single library handle loaded for
                // the lifetime of the process, including GLib's registered types.
                unsafe {
                    let lib = libc::dlopen(c"libsecret-1.so.0".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
                    if lib.is_null() {
                        return None;
                    }
                    Some(Self {
                        $($name: {
                            let symbol = libc::dlsym(lib, concat!(stringify!($name), "\0").as_ptr().cast());
                            if symbol.is_null() {
                                return None;
                            }
                            std::mem::transmute::<Ptr, $ty>(symbol)
                        },)+
                    })
                }
            }
        }
    };
}

libsecret_api! {
    secret_schema_new: unsafe extern "C" fn(Str, c_int, ...) -> Ptr,
    secret_schema_unref: Unref,
    secret_password_store_binary_sync: unsafe extern "C" fn(Ptr, Str, Str, Ptr, Ptr, ErrorOut, ...) -> c_int,
    secret_password_lookup_binary_sync: unsafe extern "C" fn(Ptr, Ptr, ErrorOut, ...) -> Ptr,
    secret_password_clear_sync: unsafe extern "C" fn(Ptr, Ptr, ErrorOut, ...) -> c_int,
    secret_password_search_sync: unsafe extern "C" fn(Ptr, c_int, Ptr, ErrorOut, ...) -> Ptr,
    secret_value_new: unsafe extern "C" fn(Str, isize, Str) -> Ptr,
    secret_value_get: unsafe extern "C" fn(Ptr, *mut usize) -> Str,
    secret_value_unref: Unref,
    g_error_free: Unref,
    g_list_free_full: unsafe extern "C" fn(Ptr, Unref),
    g_object_unref: Unref,
}

struct Item {
    api: &'static Api,
    schema: Ptr,
    id: CString,
}

impl Item {
    fn new(id: CString) -> Result<Self> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        let api = API.get_or_init(Api::load).as_ref().ok_or(Error::KeyringUnavailable)?;
        // SAFETY: SECRET_SCHEMA_NONE, one string attribute (SECRET_SCHEMA_ATTRIBUTE_STRING),
        // then the required null sentinel. The schema is owned until Item::drop.
        let schema = unsafe {
            (api.secret_schema_new)(
                c"app.ofvpn.client.Secret".as_ptr(),
                0,
                c"id".as_ptr(),
                0 as c_int,
                null::<c_char>(),
            )
        };
        if schema.is_null() {
            return Err(Error::KeyringUnavailable);
        }
        Ok(Self { api, schema, id })
    }

    fn check(&self, error: Ptr) -> Result<()> {
        if error.is_null() {
            return Ok(());
        }
        // SAFETY: callers pass the owned GError returned by one synchronous call.
        unsafe { (self.api.g_error_free)(error) };
        Err(Error::KeyringUnavailable)
    }

    // A locked item may be skipped by lookup or clear. Never treat it as missing:
    // doing so could generate a new API secret or report a deletion that didn't happen.
    fn ensure_absent(&self) -> Result<()> {
        let mut error = null_mut();
        // SAFETY: matching attribute pair and null sentinel. Search without unlocking
        // or loading any values. The returned list owns one reference per item.
        unsafe {
            let items = (self.api.secret_password_search_sync)(
                self.schema,
                0,
                null_mut(),
                &mut error,
                c"id".as_ptr(),
                self.id.as_ptr(),
                null::<c_char>(),
            );
            self.check(error)?;
            if !items.is_null() {
                (self.api.g_list_free_full)(items, self.api.g_object_unref);
                return Err(Error::KeyringUnavailable);
            }
        }
        Ok(())
    }
}

impl Drop for Item {
    fn drop(&mut self) {
        // SAFETY: each successful secret_schema_new transfers one reference to Item.
        unsafe { (self.api.secret_schema_unref)(self.schema) }
    }
}

impl SecretStore for SecretServiceStore {
    fn get(&self, key: &str) -> Result<Option<Secret>> {
        let item = Item::new(self.attribute(key))?;
        let mut error = null_mut();
        // SAFETY: item and its attribute strings outlive this synchronous call. Copy
        // the borrowed bytes before releasing the single owned SecretValue reference.
        unsafe {
            let value = (item.api.secret_password_lookup_binary_sync)(
                item.schema,
                null_mut(),
                &mut error,
                c"id".as_ptr(),
                item.id.as_ptr(),
                null::<c_char>(),
            );
            item.check(error)?;
            if value.is_null() {
                item.ensure_absent()?;
                return Ok(None);
            }
            let mut len = 0;
            let data = (item.api.secret_value_get)(value, &mut len);
            let result = if data.is_null() || len > isize::MAX as usize {
                Err(Error::KeyringUnavailable)
            } else {
                std::str::from_utf8(std::slice::from_raw_parts(data.cast(), len))
                    .map(|s| Some(Secret::new(s)))
                    .map_err(|_| Error::KeyringUnavailable)
            };
            (item.api.secret_value_unref)(value);
            result
        }
    }

    fn set(&self, key: &str, secret: &Secret) -> Result<()> {
        let item = Item::new(self.attribute(key))?;
        let text = secret.expose();
        let mut error = null_mut();
        // SAFETY: secret_value_new copies exactly len bytes. The value, schema and
        // null-terminated attribute list live through the synchronous store call.
        unsafe {
            let value = (item.api.secret_value_new)(
                text.as_ptr().cast(),
                text.len() as isize,
                c"application/octet-stream".as_ptr(),
            );
            if value.is_null() {
                return Err(Error::KeyringUnavailable);
            }
            let stored = (item.api.secret_password_store_binary_sync)(
                item.schema,
                c"default".as_ptr(),
                c"ofVPN".as_ptr(),
                value,
                null_mut(),
                &mut error,
                c"id".as_ptr(),
                item.id.as_ptr(),
                null::<c_char>(),
            );
            (item.api.secret_value_unref)(value);
            item.check(error)?;
            if stored == 0 {
                return Err(Error::KeyringUnavailable);
            }
        }
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<()> {
        let item = Item::new(self.attribute(key))?;
        let mut error = null_mut();
        // SAFETY: same schema and terminated attribute list as store. A false return
        // without GError means no unlocked matches, including an already absent item.
        unsafe {
            (item.api.secret_password_clear_sync)(
                item.schema,
                null_mut(),
                &mut error,
                c"id".as_ptr(),
                item.id.as_ptr(),
                null::<c_char>(),
            );
        }
        item.check(error)?;
        item.ensure_absent()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::process::Command;

    #[test]
    fn attribute_distinguishes_profiles_namespaces_and_keys() {
        let store = SecretServiceStore::new(Path::new("/test"), "credentials");
        let same = SecretServiceStore::new(Path::new("/test"), "credentials");
        let cache = SecretServiceStore::new(Path::new("/test"), "cache");
        let other = SecretServiceStore::new(Path::new("/other"), "credentials");
        let id = store.attribute("demo");
        assert!(id == same.attribute("demo"));
        assert!(id != store.attribute("demo2"));
        assert!(id != cache.attribute("demo"));
        assert!(id != other.attribute("demo"));
    }

    // libsecret and GLib cache process-wide state. Keep test buses, directories
    // and environment variables out of the host desktop and parallel unit tests.
    fn isolated_test(mode: &str, script: &str) {
        let home = std::env::temp_dir().join(format!("ofvpn-keyring-{}", rand::random::<u64>()));
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        let status = Command::new("sh")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("XDG_RUNTIME_DIR", &home)
            .env("OFVPN_TEST_KEYRING", mode)
            .args(["-ec", script, "keyring-test"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", std::thread::current().name().unwrap()])
            .status();
        fs::remove_dir_all(home).unwrap();
        assert!(status.unwrap().success());
    }

    #[test]
    fn missing_bus_fails_closed_without_plaintext() {
        if std::env::var("OFVPN_TEST_KEYRING").as_deref() != Ok("offline") {
            return isolated_test(
                "offline",
                r#"export DBUS_SESSION_BUS_ADDRESS="unix:path=$HOME/missing"
                exec "$@""#,
            );
        }
        let dir = std::env::var_os("HOME").unwrap();
        let root = Path::new(&dir);
        assert_eq!(std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap(), format!("unix:path={}/missing", root.display()));
        let store = SecretServiceStore::new(root, "credentials");
        for err in [
            store.get("demo").unwrap_err(),
            store.set("demo", &Secret::new("dummy")).unwrap_err(),
            store.delete("demo").unwrap_err(),
            store.clash_secret().unwrap_err(),
        ] {
            assert!(matches!(err, Error::KeyringUnavailable));
            assert!(!err.to_string().contains("dummy"));
            assert_eq!(crate::user_error::classify(&err.to_string()).code, "LINUX_KEYRING");
        }
        assert!(!root.join("dev-secrets.json").exists());
        assert!(!root.join("dev-cache.json").exists());
    }

    #[test]
    fn private_secret_service_round_trip() {
        if std::env::var("OFVPN_TEST_KEYRING").as_deref() != Ok("online") {
            if ["/usr/bin/dbus-run-session", "/usr/bin/gnome-keyring-daemon", "/usr/bin/gdbus", "/usr/bin/timeout"]
                .iter()
                .any(|p| !Path::new(p).is_file())
            {
                eprintln!("Skipping private keyring test without GNOME Keyring and D-Bus tools");
                return;
            }
            return isolated_test(
                "online",
                r#"
                exec timeout 40 dbus-run-session -- sh -ec '
                    printf dummy | gnome-keyring-daemon --unlock --components=secrets >/dev/null
                    gdbus wait --session --timeout 5 org.freedesktop.secrets
                    exec "$@"
                ' private-keyring "$@"
            "#,
            );
        }
        let dir = std::env::var_os("HOME").unwrap();
        let root = Path::new(&dir);
        assert_eq!(std::env::var_os("XDG_RUNTIME_DIR").as_deref(), Some(root.as_os_str()));
        let store = SecretServiceStore::new(root, "credentials");
        let cache = SecretServiceStore::new(root, "cache");
        let key = "demo";
        assert!(store.get(key).unwrap().is_none());
        store.delete(key).unwrap();
        for text in ["dummy", "更新\0test", ""] {
            let value = Secret::new(text);
            store.set(key, &value).unwrap();
            let reopened = SecretServiceStore::new(root, "credentials");
            assert_eq!(reopened.get(key).unwrap().as_ref(), Some(&value));
        }
        assert!(cache.get(key).unwrap().is_none());
        let large = Secret::new("x".repeat(5 * 1024 * 1024));
        cache.set(key, &large).unwrap();
        assert_eq!(cache.get(key).unwrap().as_ref(), Some(&large));
        cache.delete(key).unwrap();
        assert!(cache.get(key).unwrap().is_none());
        assert!(store.get(key).unwrap().is_some());
        store.delete(key).unwrap();
        assert!(store.get(key).unwrap().is_none());
        store.set(key, &Secret::new("dummy")).unwrap();
        let lock = Command::new("gdbus")
            .args([
                "call",
                "--session",
                "--dest",
                "org.freedesktop.secrets",
                "--object-path",
                "/org/freedesktop/secrets",
                "--method",
                "org.freedesktop.Secret.Service.Lock",
                "['/org/freedesktop/secrets/collection/login']",
            ])
            .output()
            .unwrap();
        assert!(lock.status.success());
        assert!(store.set(key, &Secret::new("other")).is_err());
        assert!(store.delete(key).is_err());
        assert!(store.get(key).is_err());
        assert!(!root.join("dev-secrets.json").exists());
        assert!(!root.join("dev-cache.json").exists());
    }
}
