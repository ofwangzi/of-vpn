//! Install-directory protection (security review round 3, item 1).
//!
//! The service runs as LocalSystem and starts `ofvpn-service.exe` (SCM), `sing-box.exe` and the
//! rule sets from the install directory. If an unprivileged user could write there, replacing
//! one of them would run their code as SYSTEM. Therefore:
//!
//! * the service is only installed / repaired from a directory under `%ProgramFiles%` (read from
//!   HKLM, not from the caller's environment) — the service path never follows a portable or
//!   per-user copy;
//! * install / repair resets that directory tree to owner Administrators and a protected DACL
//!   (SYSTEM + Administrators full control, Users read & execute, no inheritance from above,
//!   explicit ACEs on children replaced; `core-data` is reset to SYSTEM/Administrators only —
//!   it holds node credentials, so nobody else may even read it);
//! * before installing and before every core start the service re-checks the directory, the
//!   service exe, `sing-box.exe`, `rules\` and every file in it, plus every parent directory:
//!   owner must be SYSTEM / Administrators / TrustedInstaller and no other SID may hold a right
//!   that allows changing, deleting or re-permissioning them (parents: renaming / deleting
//!   children). Anything else refuses with a readable reason.
//!
//! The policy ([`check`]) is pure and unit tested everywhere; reading / writing the security
//! descriptors is Windows only and NEEDS REAL-WINDOWS TESTING.

use std::path::{Path, PathBuf};

pub const SID_SYSTEM: &str = "S-1-5-18";
pub const SID_ADMINS: &str = "S-1-5-32-544";
pub const SID_TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Principals allowed to own or modify the protected files.
pub const TRUSTED: &[&str] = &[SID_SYSTEM, SID_ADMINS, SID_TRUSTED_INSTALLER];

/// DACL written by [`harden`]: protected (P), SYSTEM + Administrators full, Users read+execute
/// (0x1200a9 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE), inherited by files and subfolders.
pub const HARDENED_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

const FILE_WRITE_DATA_ADD_FILE: u32 = 0x2;
const FILE_APPEND_DATA_ADD_SUBDIR: u32 = 0x4;
const FILE_DELETE_CHILD: u32 = 0x40;
const DELETE: u32 = 0x1_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

/// Rights that let a principal replace / change a protected file or directory.
pub const TARGET_WRITE: u32 = FILE_WRITE_DATA_ADD_FILE
    | FILE_APPEND_DATA_ADD_SUBDIR
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_ALL
    | GENERIC_WRITE;
/// Rights on a parent directory that let a principal move the protected tree away and put
/// another one in its place (creating new sibling folders, e.g. on `C:\`, is harmless).
pub const ANCESTOR_WRITE: u32 = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub allow: bool,
    pub inherit_only: bool,
    pub mask: u32,
    pub sid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecInfo {
    pub owner: String,
    /// None = NULL DACL (everyone full control).
    pub dacl: Option<Vec<Ace>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Everything in the install dir except `core-data`.
    Target,
    /// `core-data` and its entries (node config with credentials, core cache): only SYSTEM /
    /// Administrators may own them or hold ANY access to them — not even read, and not even
    /// TrustedInstaller. The client never reads these files: it talks to the service over the
    /// pipe only (status, start/stop); sing-box runs as a child of the service (LocalSystem).
    Private,
    /// Every parent directory of the install dir.
    Ancestor,
}

/// Checks one object's owner and DACL against the policy.
pub fn check(label: &str, s: &SecInfo, kind: Kind) -> Result<(), String> {
    let trusted: &[&str] = if kind == Kind::Private { &[SID_SYSTEM, SID_ADMINS] } else { TRUSTED };
    if !trusted.contains(&s.owner.as_str()) {
        return Err(format!("{label}: owned by {} (only {} allowed)", s.owner, trusted.join(" / ")));
    }
    let Some(dacl) = &s.dacl else {
        return Err(format!("{label}: no DACL (everyone has full control)"));
    };
    let bad = match kind {
        Kind::Ancestor => ANCESTOR_WRITE,
        Kind::Target => TARGET_WRITE,
        Kind::Private => u32::MAX, // any right at all, reading included
    };
    for a in dacl {
        // deny ACEs only take rights away. Inherit-only ACEs do not apply to this object (the
        // children they would apply to are checked themselves) — except in core-data, where
        // they would hand access to files the service creates later.
        if !a.allow || trusted.contains(&a.sid.as_str()) || (a.inherit_only && kind != Kind::Private) {
            continue;
        }
        if a.mask & bad != 0 {
            let what = if kind == Kind::Private { "may access it" } else { "may modify it" };
            return Err(format!("{label}: {} {what} (access mask 0x{:x})", a.sid, a.mask));
        }
    }
    Ok(())
}

/// Case-insensitive "dir is root or below root" for Windows path strings (`\\?\\` and
/// `.`/`..` must already be resolved by the caller, e.g. by `canonicalize` + [`strip_verbatim`]).
pub fn is_under(dir: &Path, root: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase();
    let (d, r) = (norm(dir), norm(root));
    !r.is_empty() && (d == r || d.starts_with(&format!("{r}\\")))
}

/// Strips the `\\?\` prefix `canonicalize` adds on Windows (and `\\?\UNC\`, which is refused
/// later anyway because it is not under Program Files).
pub fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

/// Name of the service work dir inside the install dir (node config, cache): SYSTEM +
/// Administrators only, see [`Kind::Private`].
pub const CORE_DATA: &str = "core-data";

/// Objects to check for an install dir: (path, kind, must exist). Covers the WHOLE install tree
/// (service exe, sing-box, rule sets, the app exe, DLLs, resources, uninstaller …): any file
/// the installer put there could be swapped for code that SYSTEM or the user later runs.
/// `core-data` and its entries are checked as [`Kind::Private`]; links / junctions anywhere in
/// the tree are refused (they could point into a user-writable place).
pub fn objects(dir: &Path) -> Result<Vec<(PathBuf, Kind, bool)>, String> {
    let mut v = vec![
        (dir.to_path_buf(), Kind::Target, true),
        (dir.join("ofvpn-service.exe"), Kind::Target, true),
        (dir.join("sing-box.exe"), Kind::Target, true),
        (dir.join("rules"), Kind::Target, true),
    ];
    fn walk(p: &Path, kind: Kind, out: &mut Vec<(PathBuf, Kind, bool)>) -> Result<(), String> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(p)
            .map_err(|e| format!("{}: {e}", p.display()))?
            .map(|e| e.map(|e| e.path()).map_err(|e| format!("{}: {e}", p.display())))
            .collect::<Result<_, _>>()?;
        entries.sort();
        for e in entries {
            let m = std::fs::symlink_metadata(&e).map_err(|x| format!("{}: {x}", e.display()))?;
            if m.file_type().is_symlink() {
                return Err(format!("{}: links / junctions are not allowed in the install dir", e.display()));
            }
            let k = if kind == Kind::Target
                && e.file_name().is_some_and(|n| n.eq_ignore_ascii_case(CORE_DATA))
                && e.parent() == Some(p)
            {
                Kind::Private
            } else {
                kind
            };
            if !out.iter().any(|(q, _, _)| *q == e) {
                out.push((e.clone(), k, false));
            } else if let Some(x) = out.iter_mut().find(|(q, _, _)| *q == e) {
                x.1 = k;
            }
            if m.is_dir() {
                walk(&e, k, out)?;
            }
        }
        Ok(())
    }
    if dir.is_dir() {
        walk(dir, Kind::Target, &mut v)?;
    }
    let mut p = dir.parent();
    while let Some(a) = p {
        if a.as_os_str().is_empty() {
            break;
        }
        v.push((a.to_path_buf(), Kind::Ancestor, true));
        p = a.parent();
    }
    Ok(v)
}

#[cfg(windows)]
pub(crate) use win::descriptor_dacl;
#[cfg(windows)]
pub use win::{harden, program_files, read, require_program_files, verify};

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorDacl, ACCESS_ALLOWED_ACE, ACL,
        ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    fn wide_path(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    }
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    unsafe fn sid_string(sid: PSID) -> String {
        let mut s: *mut u16 = std::ptr::null_mut();
        if sid.is_null() || ConvertSidToStringSidW(sid, &mut s) == 0 {
            return "?".into();
        }
        let mut n = 0;
        while *s.add(n) != 0 {
            n += 1;
        }
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
        LocalFree(s as _);
        out
    }

    /// `%ProgramFiles%` from HKLM (admin-only), never from the (user-controlled) environment.
    pub fn program_files() -> Result<PathBuf, String> {
        let mut buf = vec![0u16; 1024];
        let mut len = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion").as_ptr(),
                wide("ProgramFilesDir").as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as _,
                &mut len,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("cannot read ProgramFilesDir ({rc})"));
        }
        let n = (len as usize / 2).saturating_sub(1);
        Ok(PathBuf::from(String::from_utf16_lossy(&buf[..n])))
    }

    /// The canonical install dir of `exe` if it is under Program Files.
    pub fn require_program_files(exe: &Path) -> Result<PathBuf, String> {
        let exe = strip_verbatim(&exe.canonicalize().map_err(|e| format!("cannot resolve {}: {e}", exe.display()))?);
        let dir = exe.parent().ok_or("executable has no directory")?.to_path_buf();
        let pf = program_files()?;
        let pf = pf.canonicalize().map(|p| strip_verbatim(&p)).unwrap_or(pf);
        if !is_under(&dir, &pf) || is_under(&pf, &dir) {
            return Err(format!("not under Program Files: {}", dir.display()));
        }
        Ok(dir)
    }

    // SAFETY: sd must be a live security descriptor. The returned ACL borrows its storage.
    pub(crate) unsafe fn descriptor_dacl(sd: PSECURITY_DESCRIPTOR) -> std::io::Result<*mut ACL> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl = std::ptr::null_mut();
        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "missing DACL"));
        }
        Ok(dacl)
    }

    unsafe fn acl_count(dacl: *mut ACL) -> std::io::Result<u32> {
        let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
        if GetAclInformation(
            dacl,
            &mut info as *mut _ as _,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(info.AceCount)
    }

    unsafe fn acl_entry(dacl: *mut ACL, index: u32) -> std::io::Result<*const ACCESS_ALLOWED_ACE> {
        let mut p = std::ptr::null_mut();
        if GetAce(dacl, index, &mut p) == 0 || p.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(p.cast())
    }

    #[test]
    fn descriptor_requires_an_explicit_dacl() {
        for (sddl, expected) in [("O:SY", false), (HARDENED_SDDL, true)] {
            let mut sd = std::ptr::null_mut();
            unsafe {
                assert_ne!(
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        wide(sddl).as_ptr(),
                        SDDL_REVISION_1,
                        &mut sd,
                        std::ptr::null_mut(),
                    ),
                    0
                );
                let result = descriptor_dacl(sd);
                assert_eq!(result.is_ok(), expected);
                if let Ok(dacl) = result {
                    let count = acl_count(dacl).unwrap();
                    assert_eq!(count, 3);
                    assert!(acl_entry(dacl, count - 1).is_ok());
                    assert!(acl_entry(dacl, count).is_err(), "must report an unreadable ACE");
                }
                LocalFree(sd);
            }
        }
    }

    /// Owner + DACL of a file or directory.
    pub fn read(path: &Path) -> Result<SecInfo, String> {
        let w = wide_path(path);
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("{}: cannot read permissions ({rc})", path.display()));
        }
        let out = unsafe {
            let owner_s = sid_string(owner);
            let aces = if dacl.is_null() {
                None
            } else {
                let count = acl_count(dacl).map_err(|e| {
                    LocalFree(sd);
                    format!("{}: cannot read DACL ({e})", path.display())
                })?;
                let mut v = Vec::new();
                for i in 0..count {
                    let p = acl_entry(dacl, i).map_err(|e| {
                        LocalFree(sd);
                        format!("{}: cannot read DACL entry {i} ({e})", path.display())
                    })?;
                    let a = &*p;
                    let ty = a.Header.AceType as u32;
                    // 0 = ACCESS_ALLOWED, 9 = ACCESS_ALLOWED_CALLBACK, 1 = DENIED, 10 = DENIED_CALLBACK;
                    // object ACE types (5/6/11/12) do not occur on files — treated as allow (strict)
                    let allow = !matches!(ty, 1 | 10);
                    let sid = if matches!(ty, 0 | 1 | 9 | 10) {
                        sid_string(&a.SidStart as *const u32 as PSID)
                    } else {
                        format!("object-ace-type-{ty}")
                    };
                    v.push(Ace {
                        allow,
                        inherit_only: (a.Header.AceFlags as u32) & INHERIT_ONLY_ACE != 0,
                        mask: a.Mask,
                        sid,
                    });
                }
                Some(v)
            };
            LocalFree(sd as _);
            SecInfo { owner: owner_s, dacl: aces }
        };
        Ok(out)
    }

    /// Checks every protected object of `dir` (see the module docs).
    pub fn verify(dir: &Path) -> Result<(), String> {
        for (p, kind, must) in objects(dir)? {
            if !p.exists() {
                if must {
                    return Err(format!("{}: missing", p.display()));
                }
                continue;
            }
            check(&p.display().to_string(), &read(&p)?, kind)?;
        }
        Ok(())
    }

    /// Resets `dir` and everything below it (except `core-data`, which [`crate::winsvc::secure_dir`]
    /// keeps SYSTEM/Administrators-only because it holds the node config): owner
    /// Administrators and the protected [`HARDENED_SDDL`] DACL, replacing any explicit ACEs.
    /// Symlinks / junctions are not followed (their own security descriptor is replaced).
    pub fn harden(dir: &Path) -> Result<(), String> {
        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(HARDENED_SDDL).as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(format!("bad SDDL ({})", std::io::Error::last_os_error()));
            }
            let dacl = descriptor_dacl(sd).map_err(|e| {
                LocalFree(sd);
                format!("cannot read install DACL ({e})")
            })?;
            let mut admins: PSID = std::ptr::null_mut();
            if ConvertStringSidToSidW(wide(SID_ADMINS).as_ptr(), &mut admins) == 0 {
                LocalFree(sd as _);
                return Err("cannot build the Administrators SID".into());
            }
            let r = set_tree(dir, &dir.join("core-data"), admins, dacl);
            LocalFree(admins as _);
            LocalFree(sd as _);
            r
        }
    }

    unsafe fn set_tree(p: &Path, skip: &Path, owner: PSID, dacl: *mut ACL) -> Result<(), String> {
        if p.to_string_lossy().eq_ignore_ascii_case(&skip.to_string_lossy()) {
            return Ok(());
        }
        // 先检查符号链接/联接点，拒绝后再修改安全描述符，防止 SetNamedSecurityInfoW 跟随链接改写外部目标权限。
        let meta = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("{}: links / junctions are not allowed in the install dir", p.display()));
        }
        let rc = SetNamedSecurityInfoW(
            wide_path(p).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        );
        if rc != ERROR_SUCCESS {
            return Err(format!("{}: cannot set permissions ({rc})", p.display()));
        }
        if meta.is_dir() {
            for e in std::fs::read_dir(p).map_err(|e| format!("{}: {e}", p.display()))? {
                let e = e.map_err(|e| format!("{}: {e}", p.display()))?;
                set_tree(&e.path(), skip, owner, dacl)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ace(sid: &str, mask: u32) -> Ace {
        Ace { allow: true, inherit_only: false, mask, sid: sid.into() }
    }
    const USERS: &str = "S-1-5-32-545";
    const AUTH_USERS: &str = "S-1-5-11";
    const SOMEONE: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn hardened_and_program_files_defaults_pass() {
        let hardened = SecInfo {
            owner: SID_ADMINS.into(),
            dacl: Some(vec![ace(SID_SYSTEM, 0x1f01ff), ace(SID_ADMINS, 0x1f01ff), ace(USERS, 0x1200a9)]),
        };
        assert!(check("dir", &hardened, Kind::Target).is_ok());
        // C:\ : Authenticated Users may create folders (AppendData) and get Modify on new
        // children (inherit-only) — fine for a parent
        let root = SecInfo {
            owner: SID_SYSTEM.into(),
            dacl: Some(vec![
                ace(SID_ADMINS, 0x1f01ff),
                ace(AUTH_USERS, 0x4),
                Ace { allow: true, inherit_only: true, mask: 0x1301bf, sid: AUTH_USERS.into() },
                ace(USERS, 0x1200a9),
            ]),
        };
        assert!(check(r"C:\", &root, Kind::Ancestor).is_ok());
        // Program Files: TrustedInstaller owner, CREATOR OWNER inherit-only
        let pf = SecInfo {
            owner: SID_TRUSTED_INSTALLER.into(),
            dacl: Some(vec![
                ace(SID_TRUSTED_INSTALLER, 0x1f01ff),
                Ace { allow: true, inherit_only: true, mask: GENERIC_ALL, sid: "S-1-3-0".into() },
                ace(USERS, 0x1200a9),
            ]),
        };
        assert!(check(r"C:\Program Files", &pf, Kind::Ancestor).is_ok());
        assert!(check(r"C:\Program Files", &pf, Kind::Target).is_ok());
    }

    #[test]
    fn user_writable_or_user_owned_is_refused() {
        // %LOCALAPPDATA% style: the user owns it and has full control
        let mine =
            SecInfo { owner: SOMEONE.into(), dacl: Some(vec![ace(SOMEONE, 0x1f01ff), ace(SID_SYSTEM, 0x1f01ff)]) };
        assert!(check("d", &mine, Kind::Target).unwrap_err().contains("owned by"));
        for mask in [0x2, 0x4, 0x40, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE, GENERIC_ALL, 0x1301bf] {
            let s = SecInfo { owner: SID_ADMINS.into(), dacl: Some(vec![ace(USERS, mask)]) };
            assert!(check("f", &s, Kind::Target).is_err(), "mask 0x{mask:x}");
        }
        let s = SecInfo { owner: SID_ADMINS.into(), dacl: None };
        assert!(check("f", &s, Kind::Target).unwrap_err().contains("no DACL"));
        // a parent that lets users delete / rename children
        let s = SecInfo { owner: SID_SYSTEM.into(), dacl: Some(vec![ace(USERS, FILE_DELETE_CHILD)]) };
        assert!(check("p", &s, Kind::Ancestor).is_err());
        // deny ACEs never count
        let s = SecInfo {
            owner: SID_ADMINS.into(),
            dacl: Some(vec![Ace { allow: false, inherit_only: false, mask: GENERIC_ALL, sid: USERS.into() }]),
        };
        assert!(check("f", &s, Kind::Target).is_ok());
        // core-data: SYSTEM / Administrators only — nobody else (not even TrustedInstaller)
        // may own it or hold any access, reading included
        let private = SecInfo {
            owner: SID_SYSTEM.into(),
            dacl: Some(vec![ace(SID_SYSTEM, 0x1f01ff), ace(SID_ADMINS, 0x1f01ff)]),
        };
        assert!(check("core-data", &private, Kind::Private).is_ok());
        let ti = SecInfo { owner: SID_SYSTEM.into(), dacl: Some(vec![ace(SID_TRUSTED_INSTALLER, 0x1f01ff)]) };
        assert!(check("core-data", &ti, Kind::Private).is_err());
        let users = SecInfo { owner: SID_SYSTEM.into(), dacl: Some(vec![ace(USERS, 0x1200a9 | 0x2)]) };
        assert!(check("core-data", &users, Kind::Private).is_err());
        let ti_owner = SecInfo { owner: SID_TRUSTED_INSTALLER.into(), dacl: Some(vec![]) };
        assert!(check("core-data", &ti_owner, Kind::Private).is_err());
        // read-only access for Users / the installing user / Everyone: refused (credentials)
        for (sid, mask) in [(USERS, 0x1200a9), ("S-1-5-21-1-2-3-1001", 0x1), ("S-1-1-0", 0x20000)] {
            let r = SecInfo { owner: SID_SYSTEM.into(), dacl: Some(vec![ace(SID_SYSTEM, 0x1f01ff), ace(sid, mask)]) };
            let e = check("core-data", &r, Kind::Private).unwrap_err();
            assert!(e.contains("may access it"), "{e}");
            // the same read-only ACE is fine on the install dir itself
            assert!(check("f", &SecInfo { owner: SID_ADMINS.into(), ..r }, Kind::Target).is_ok());
        }
        // an inherit-only read ACE on core-data would reach files created later: refused too
        let inh = SecInfo {
            owner: SID_SYSTEM.into(),
            dacl: Some(vec![Ace { allow: true, inherit_only: true, mask: 0x1200a9, sid: USERS.into() }]),
        };
        assert!(check("core-data", &inh, Kind::Private).is_err());
        assert!(check("f", &SecInfo { owner: SID_ADMINS.into(), ..inh }, Kind::Target).is_ok());
    }

    #[test]
    fn program_files_containment() {
        let pf = Path::new(r"C:\Program Files");
        assert!(is_under(Path::new(r"C:\Program Files\ofVPN"), pf));
        assert!(is_under(Path::new(r"c:\program files\OFVPN\"), pf));
        assert!(!is_under(Path::new(r"C:\Program Files (x86)\ofVPN"), pf));
        assert!(!is_under(Path::new(r"C:\Users\me\AppData\Local\ofVPN"), pf));
        assert!(!is_under(Path::new(r"C:\Program"), pf));
        assert_eq!(strip_verbatim(Path::new(r"\\?\C:\Program Files\ofVPN")), PathBuf::from(r"C:\Program Files\ofVPN"));
        assert_eq!(strip_verbatim(Path::new(r"\\?\UNC\srv\share")), PathBuf::from(r"\\?\UNC\srv\share"));
    }

    #[test]
    fn objects_cover_binaries_rules_and_parents() {
        let d = std::env::temp_dir().join(format!("ofvpn-acl-{}", std::process::id()));
        std::fs::create_dir_all(d.join("rules")).unwrap();
        std::fs::write(d.join("rules").join("geoip-cn.srs"), b"x").unwrap();
        std::fs::create_dir_all(d.join("core-data")).unwrap();
        std::fs::write(d.join("core-data").join("cache.db"), b"x").unwrap();
        std::fs::write(d.join("ofvpn.exe"), b"x").unwrap();
        std::fs::write(d.join("WebView2Loader.dll"), b"x").unwrap();
        let o = objects(&d).unwrap();
        let has = |p: PathBuf, k: Kind| o.iter().any(|(q, kk, _)| *q == p && *kk == k);
        // the whole tree, not a fixed list
        assert!(has(d.join("ofvpn.exe"), Kind::Target));
        assert!(has(d.join("WebView2Loader.dll"), Kind::Target));
        assert!(has(d.join("rules"), Kind::Target));
        assert!(has(d.join("core-data"), Kind::Private));
        assert!(has(d.join("core-data").join("cache.db"), Kind::Private));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/tmp", d.join("rules").join("evil")).unwrap();
            assert!(objects(&d).unwrap_err().contains("links / junctions"));
            std::fs::remove_file(d.join("rules").join("evil")).unwrap();
        }
        assert!(has(d.clone(), Kind::Target));
        assert!(has(d.join("ofvpn-service.exe"), Kind::Target));
        assert!(has(d.join("sing-box.exe"), Kind::Target));
        assert!(has(d.join("rules").join("geoip-cn.srs"), Kind::Target));
        assert!(has(d.parent().unwrap().to_path_buf(), Kind::Ancestor));
        let _ = std::fs::remove_dir_all(&d);
    }
}
