//! 客户端应用更新引擎：拉取更新清单（支持多源回退）、Ed25519 验签、SHA-256 流式校验下载与安装前二次核验。

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const GITHUB_REPO_URL: &str = "https://github.com/ofwangzi/of-vpn";
pub const GITHUB_RELEASES_LATEST_URL: &str = "https://github.com/ofwangzi/of-vpn/releases/latest";
pub const DEFAULT_ENDPOINTS: &[&str] = &["https://github.com/ofwangzi/of-vpn/releases/latest/download/latest.json"];
/// 发布流水线专用 Ed25519 签名公钥（对应私钥保存在仓库 Secrets `OFVPN_UPDATE_SIGNING_KEY`）。
pub const DEFAULT_PUBLIC_KEY_HEX: &str = "9428b59f7f0ed7d47db541ce5449afbdc181fa53fac1cdabe13e72d0027e6eff";
/// 自动静默检查更新的最小间隔（24 小时）。
pub const CHECK_INTERVAL_SECS: u64 = 24 * 3600;
/// 清单最大字节限制（防止异常响应耗尽内存）。
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
/// 安装包最大字节限制（128 MiB）。
pub const MAX_INSTALLER_BYTES: u64 = 128 * 1024 * 1024;

/// Only the selected installer travels through the controller, download cache and launch checks.
/// Its fields have the same shape as the original top-level x64 manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateManifest {
    pub version: String,
    #[serde(default)]
    pub pub_date: String,
    #[serde(default)]
    pub notes: String,
    pub url: String,
    #[serde(default)]
    pub mirrors: Vec<String>,
    pub sha256: String,
    pub size: u64,
    pub signature: String,
}

const ARM64_PLATFORM: &str = "windows-aarch64";
pub(crate) const MISSING_ARM64_INSTALLER: &str = "update manifest has no windows-aarch64 installer";

// Deserialize only the selected fields. In particular x64 must ignore even an unfamiliar
// platforms schema, and ARM64 must never inherit any top-level installer fields.
fn select_manifest(bytes: &[u8], arch: &str) -> Result<UpdateManifest, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Release {
        version: String,
        #[serde(default)]
        pub_date: String,
        #[serde(default)]
        notes: String,
        platforms: Option<Platforms>,
    }
    #[derive(Deserialize)]
    struct Platforms {
        #[serde(rename = "windows-aarch64")]
        arm64: Option<Installer>,
    }
    #[derive(Deserialize)]
    struct Installer {
        url: String,
        #[serde(default)]
        mirrors: Vec<String>,
        sha256: String,
        size: u64,
        signature: String,
    }

    let invalid = |e| format!("invalid manifest JSON: {e}");
    if arch != "aarch64" {
        let mut manifest: UpdateManifest = serde_json::from_slice(bytes).map_err(invalid)?;
        // Preserve v1 normalization for existing releases.
        manifest.sha256 = manifest.sha256.trim().to_ascii_lowercase();
        let version = manifest.version.trim();
        manifest.version = version.strip_prefix('v').unwrap_or(version).to_string();
        return Ok(manifest);
    }

    let release: Release = serde_json::from_slice(bytes).map_err(invalid)?;
    let entry = release.platforms.and_then(|p| p.arm64).ok_or(MISSING_ARM64_INSTALLER)?;
    Ok(UpdateManifest {
        version: release.version,
        pub_date: release.pub_date,
        notes: release.notes,
        url: entry.url,
        mirrors: entry.mirrors,
        sha256: entry.sha256,
        size: entry.size,
        signature: entry.signature,
    })
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UiUpdateState {
    /// "idle" | "checking" | "latest" | "downloading" | "ready" | "error"
    pub status: String,
    /// 是否亮起侧栏/关于页红点提示（发现新版本并自动下载或已就绪且未被用户跳过时为 true）。
    pub has_badge: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub notes: Option<String>,
    pub pub_date: Option<String>,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub downloaded_path: Option<String>,
    pub last_checked_at: Option<u64>,
    pub error: Option<String>,
    pub release_url: String,
}

impl Default for UiUpdateState {
    fn default() -> Self {
        UiUpdateState {
            status: "idle".into(),
            has_badge: false,
            current_version: env!("CARGO_PKG_VERSION").into(),
            latest_version: None,
            notes: None,
            pub_date: None,
            downloaded_bytes: 0,
            total_bytes: 0,
            downloaded_path: None,
            last_checked_at: None,
            error: None,
            release_url: GITHUB_RELEASES_LATEST_URL.into(),
        }
    }
}

/// 解析标准三段式语义版本号（`major.minor.patch`，允许带可选前导 `v`）。
pub fn parse_semver(s: &str) -> Option<(u64, u64, u64)> {
    let clean = s.trim().strip_prefix('v').unwrap_or(s.trim());
    let mut parts = clean.split('.');
    let parse_part = |part: &str| -> Option<u64> {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let major = parse_part(parts.next()?)?;
    let minor = parse_part(parts.next()?)?;
    let patch = parse_part(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// 仅当远端版本严格大于当前版本时返回 `true`（天然防止同版本重复触发与降级攻击）。
pub fn is_newer(remote: &str, current: &str) -> bool {
    match (parse_semver(remote), parse_semver(current)) {
        (Some(r), Some(c)) => r > c,
        _ => false,
    }
}

/// 与 `scripts/sign-update.mjs` 完全一致的规范待签文本，绑定版本号、文件摘要与字节大小。
pub fn canonical_payload(version: &str, sha256: &str, size: u64) -> String {
    format!("ofvpn-update-v1\nversion={version}\nsha256={sha256}\nsize={size}\n")
}

fn installer_payload(manifest: &UpdateManifest, arch: &str) -> String {
    if arch != "aarch64" {
        return canonical_payload(&manifest.version, &manifest.sha256.trim().to_ascii_lowercase(), manifest.size);
    }
    // Match scripts/sign-update.mjs. Validation excludes line breaks in URLs.
    let mut payload = format!(
        "ofvpn-update-v2\nversion={}\nplatform={ARM64_PLATFORM}\nsha256={}\nsize={}\nurl={}\n",
        manifest.version, manifest.sha256, manifest.size, manifest.url
    );
    for mirror in &manifest.mirrors {
        payload.push_str("mirror=");
        payload.push_str(mirror);
        payload.push('\n');
    }
    payload
}

/// 校验更新清单与安装包下载地址是否安全合法：生产环境仅允许 `https://`，测试允许回环 `http://`。
pub fn validate_download_url(raw: &str, allow_http_loopback: bool) -> Result<(), String> {
    if raw.chars().any(char::is_control) {
        return Err("invalid update URL".into());
    }
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed).map_err(|_| "invalid update URL".to_string())?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if allow_http_loopback => {
            let host = parsed.host_str().unwrap_or("");
            if host == "127.0.0.1" || host == "localhost" || host == "[::1]" {
                Ok(())
            } else {
                Err("non-loopback http update URL is forbidden".into())
            }
        }
        _ => Err("update URL must use https://".into()),
    }
}

/// 使用内置 Ed25519 公钥对更新清单做严格验签。
pub fn verify_manifest_signature(
    manifest: &UpdateManifest,
    pubkey_hex: &str,
    allow_http_loopback: bool,
) -> Result<(), String> {
    verify_manifest_for_arch(manifest, pubkey_hex, allow_http_loopback, std::env::consts::ARCH)
}

fn verify_manifest_for_arch(
    manifest: &UpdateManifest,
    pubkey_hex: &str,
    allow_http_loopback: bool,
    arch: &str,
) -> Result<(), String> {
    if manifest.version != manifest.version.trim() || parse_semver(&manifest.version).is_none() {
        return Err("invalid manifest version".into());
    }
    if manifest.size == 0 || manifest.size > MAX_INSTALLER_BYTES {
        return Err("manifest installer size out of range".into());
    }
    let sha_norm = manifest.sha256.trim().to_ascii_lowercase();
    if sha_norm.len() != 64
        || !sha_norm.bytes().all(|b| b.is_ascii_hexdigit())
        || (arch == "aarch64" && manifest.sha256 != sha_norm)
    {
        return Err("invalid manifest sha256".into());
    }
    validate_download_url(&manifest.url, allow_http_loopback)?;
    for m in &manifest.mirrors {
        validate_download_url(m, allow_http_loopback)?;
    }

    let pub_bytes = hex::decode(pubkey_hex.trim()).map_err(|_| "invalid public key hex".to_string())?;
    let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| "public key must be 32 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pub_arr).map_err(|_| "malformed Ed25519 public key".to_string())?;

    let sig_bytes = hex::decode(manifest.signature.trim()).map_err(|_| "invalid signature hex".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| "signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);

    let payload = installer_payload(manifest, arch);
    vk.verify_strict(payload.as_bytes(), &sig).map_err(|_| "Ed25519 signature verification failed".to_string())
}

/// 手动跟踪有限次数的安全重定向，禁止由 `https://` 降级跳转到 `http://` 或非回环明文地址。
fn get_checked(agent: &ureq::Agent, raw_url: &str, allow_http_loopback: bool) -> Result<ureq::Response, String> {
    validate_download_url(raw_url, allow_http_loopback)?;
    let mut current = url::Url::parse(raw_url.trim()).map_err(|_| "invalid update URL".to_string())?;
    for hop in 0..=5 {
        let resp = agent.get(current.as_str()).call().map_err(|e| format!("{e}"))?;
        if matches!(resp.status(), 301 | 302 | 303 | 307 | 308) {
            if hop == 5 {
                return Err("too many redirects".into());
            }
            let loc = resp
                .header("location")
                .ok_or_else(|| format!("redirect HTTP {} missing Location header", resp.status()))?;
            let next = current.join(loc.trim()).map_err(|_| "redirect URL is malformed".to_string())?;
            validate_download_url(next.as_str(), allow_http_loopback)?;
            if current.scheme() == "https" && next.scheme() != "https" {
                return Err("redirect downgrade from https to non-https is forbidden".into());
            }
            current = next;
            continue;
        }
        if resp.status() != 200 {
            return Err(format!("unexpected HTTP status {}", resp.status()));
        }
        return Ok(resp);
    }
    Err("too many redirects".into())
}

/// 按序轮询更新源列表，首个拉取且通过 Ed25519 验签的清单即返回。
pub fn fetch_manifest(
    agent: &ureq::Agent,
    endpoints: &[String],
    pubkey_hex: &str,
    allow_http_loopback: bool,
) -> Result<UpdateManifest, String> {
    if endpoints.is_empty() {
        return Err("no update endpoints configured".into());
    }
    let mut last_err = String::from("no update endpoint succeeded");
    for ep in endpoints {
        let resp = match get_checked(agent, ep, allow_http_loopback) {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("{ep}: {e}");
                continue;
            }
        };
        let mut buf = Vec::new();
        let mut reader = resp.into_reader().take((MAX_MANIFEST_BYTES + 1) as u64);
        if let Err(e) = reader.read_to_end(&mut buf) {
            last_err = format!("{ep}: read manifest failed: {e}");
            continue;
        }
        if buf.len() > MAX_MANIFEST_BYTES {
            last_err = format!("{ep}: manifest too large");
            continue;
        }
        let manifest = match select_manifest(&buf, std::env::consts::ARCH) {
            Ok(m) => m,
            Err(e) => {
                last_err = format!("{ep}: {e}");
                continue;
            }
        };
        if let Err(e) = verify_manifest_signature(&manifest, pubkey_hex, allow_http_loopback) {
            last_err = format!("{ep}: {e}");
            continue;
        }
        return Ok(manifest);
    }
    Err(last_err)
}

/// 以只读共享锁打开本地安装包（Windows 下禁止写入、重命名与删除），消除校验后到 UAC 提权执行前的 TOCTOU 窗口。
fn open_locked_installer(path: &Path) -> Result<std::fs::File, String> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(0x1); // FILE_SHARE_READ: 允许 OS 映射执行，拒绝同权限进程写入/替换/删除
    }
    o.open(path).map_err(|e| format!("open {}: {e}", path.display()))
}

/// 通过已打开的锁定文件句柄校验精确字节长度与 SHA-256 摘要。
fn verify_open_file_digest(
    f: &mut std::fs::File,
    path: &Path,
    expected_sha256: &str,
    expected_size: u64,
) -> Result<(), String> {
    use std::io::{Seek, SeekFrom};
    let meta = f.metadata().map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() || meta.len() != expected_size {
        return Err(format!("size mismatch: got {}, want {expected_size}", meta.len()));
    }
    f.seek(SeekFrom::Start(0)).map_err(|e| format!("seek {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let got = hex::encode(hasher.finalize());
    if got != expected_sha256.trim().to_ascii_lowercase() {
        return Err("sha256 mismatch".into());
    }
    Ok(())
}

/// 验证落盘文件的精确字节长度与 SHA-256 摘要。
pub fn verify_file_digest(path: &Path, expected_sha256: &str, expected_size: u64) -> Result<(), String> {
    let mut f = open_locked_installer(path)?;
    verify_open_file_digest(&mut f, path, expected_sha256, expected_size)
}

/// Installer asset arch suffix for this build target, matching the NSIS bundle naming
/// (`ofVPN_<version>_<arch>-setup.exe`). Unknown arches fall back to x64 so existing
/// x64 installs keep updating exactly as before.
pub fn installer_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "x64",
    }
}

pub fn installer_filename(version: &str) -> String {
    let clean = version.trim();
    let clean = clean.strip_prefix('v').unwrap_or(clean);
    format!("ofVPN_{clean}_{}-setup.exe", installer_arch())
}

/// 下载并校验安装包；若本地已存在同版本且摘要完全匹配的包则直接复用。
pub fn download_and_verify(
    agent: &ureq::Agent,
    manifest: &UpdateManifest,
    updates_dir: &Path,
    pubkey_hex: &str,
    allow_http_loopback: bool,
    cancel: &AtomicBool,
    on_progress: impl Fn(u64, u64),
) -> Result<PathBuf, String> {
    verify_manifest_signature(manifest, pubkey_hex, allow_http_loopback)?;
    std::fs::create_dir_all(updates_dir).map_err(|e| format!("create updates dir: {e}"))?;

    let final_name = installer_filename(&manifest.version);
    let final_path = updates_dir.join(&final_name);
    if final_path.exists() && verify_file_digest(&final_path, &manifest.sha256, manifest.size).is_ok() {
        on_progress(manifest.size, manifest.size);
        cleanup_old_files(updates_dir, &final_name);
        return Ok(final_path);
    }

    let mut urls = Vec::with_capacity(1 + manifest.mirrors.len());
    urls.push(manifest.url.clone());
    urls.extend(manifest.mirrors.iter().cloned());

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let part_path = updates_dir.join(format!("{final_name}.part.{}.{stamp}", std::process::id()));
    let mut last_err = String::from("no installer URL succeeded");

    for url in urls {
        if cancel.load(Ordering::Relaxed) {
            let _ = std::fs::remove_file(&part_path);
            return Err("cancelled".into());
        }
        let resp = match get_checked(agent, &url, allow_http_loopback) {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("request failed: {e}");
                continue;
            }
        };
        let mut reader = resp.into_reader().take(MAX_INSTALLER_BYTES + 1);
        let mut file = match std::fs::File::create(&part_path) {
            Ok(f) => f,
            Err(e) => {
                last_err = format!("create temp file: {e}");
                continue;
            }
        };
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut written = 0u64;
        let mut stream_err: Option<String> = None;
        on_progress(0, manifest.size);

        loop {
            if cancel.load(Ordering::Relaxed) {
                stream_err = Some("cancelled".into());
                break;
            }
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    written = written.saturating_add(n as u64);
                    if written > manifest.size || written > MAX_INSTALLER_BYTES {
                        stream_err = Some("downloaded size exceeded manifest limit".into());
                        break;
                    }
                    if let Err(e) = file.write_all(&buf[..n]) {
                        stream_err = Some(format!("write temp file: {e}"));
                        break;
                    }
                    hasher.update(&buf[..n]);
                    on_progress(written, manifest.size);
                }
                Err(e) => {
                    stream_err = Some(format!("read stream: {e}"));
                    break;
                }
            }
        }
        drop(file);
        if let Some(e) = stream_err {
            let _ = std::fs::remove_file(&part_path);
            if e == "cancelled" {
                return Err(e);
            }
            last_err = e;
            continue;
        }
        if written != manifest.size {
            let _ = std::fs::remove_file(&part_path);
            last_err = format!("incomplete download: got {written}, expected {}", manifest.size);
            continue;
        }
        let digest = hex::encode(hasher.finalize());
        if digest != manifest.sha256.trim().to_ascii_lowercase() {
            let _ = std::fs::remove_file(&part_path);
            last_err = "downloaded installer sha256 mismatch".into();
            continue;
        }
        if final_path.exists() {
            let _ = std::fs::remove_file(&final_path);
        }
        std::fs::rename(&part_path, &final_path).map_err(|e| {
            let _ = std::fs::remove_file(&part_path);
            format!("commit installer file: {e}")
        })?;
        cleanup_old_files(updates_dir, &final_name);
        return Ok(final_path);
    }

    let _ = std::fs::remove_file(&part_path);
    Err(last_err)
}

/// 在提权拉起安装程序前的最后一道防线：同时复验清单签名与本地磁盘文件的 SHA-256，
/// 并返回持有的只读共享锁句柄（Windows 下在启动子进程完成前保持打开以杜绝 TOCTOU 替换）。
pub fn verify_and_lock_installer_before_exec(
    path: &Path,
    manifest: &UpdateManifest,
    pubkey_hex: &str,
    allow_http_loopback: bool,
) -> Result<std::fs::File, String> {
    verify_manifest_signature(manifest, pubkey_hex, allow_http_loopback)?;
    let mut f = open_locked_installer(path)?;
    verify_open_file_digest(&mut f, path, &manifest.sha256, manifest.size)?;
    Ok(f)
}

/// 在提权拉起安装程序前的最后一道防线：同时复验清单签名与本地磁盘文件的 SHA-256。
pub fn verify_installer_before_exec(
    path: &Path,
    manifest: &UpdateManifest,
    pubkey_hex: &str,
    allow_http_loopback: bool,
) -> Result<(), String> {
    verify_and_lock_installer_before_exec(path, manifest, pubkey_hex, allow_http_loopback).map(|_| ())
}

fn cleanup_old_files(dir: &Path, keep_name: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for ent in entries.flatten() {
        let name = ent.file_name();
        if name.to_string_lossy() != keep_name && ent.file_type().is_ok_and(|t| t.is_file()) {
            let _ = std::fs::remove_file(ent.path());
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    pub(crate) fn test_sign(seed: [u8; 32], version: &str, body: &[u8], url: &str) -> (UpdateManifest, String) {
        sign_for_arch(seed, version, body, url, std::env::consts::ARCH)
    }

    fn sign_for_arch(seed: [u8; 32], version: &str, body: &[u8], url: &str, arch: &str) -> (UpdateManifest, String) {
        let sk = SigningKey::from_bytes(&seed);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        let mut manifest = UpdateManifest {
            version: version.into(),
            pub_date: "2026-12-04T08:00:00Z".into(),
            notes: "test release".into(),
            url: url.into(),
            mirrors: Vec::new(),
            sha256: hex::encode(Sha256::digest(body)),
            size: body.len() as u64,
            signature: String::new(),
        };
        let sig = sk.sign(installer_payload(&manifest, arch).as_bytes());
        manifest.signature = hex::encode(sig.to_bytes());
        (manifest, pub_hex)
    }

    fn multi_arch_json(x64: &UpdateManifest, arm: &UpdateManifest) -> serde_json::Value {
        let mut release = serde_json::to_value(x64).unwrap();
        release["platforms"] = json!({ "windows-aarch64": {
            "url": arm.url, "mirrors": arm.mirrors, "sha256": arm.sha256,
            "size": arm.size, "signature": arm.signature,
        }});
        release
    }

    // Exercise the same release format on either host. The server only serves the native URL.
    pub(crate) fn test_release(seed: [u8; 32], version: &str, body: &[u8], base: &str) -> (Vec<u8>, String) {
        let url = |arch| format!("{base}/ofVPN_{version}_{arch}-setup.exe");
        let other = b"other installer".as_slice();
        let (x64_body, arm_body) = if installer_arch() == "arm64" { (other, body) } else { (body, other) };
        let (x64, key) = sign_for_arch(seed, version, x64_body, &url("x64"), "x86_64");
        let (arm, _) = sign_for_arch(seed, version, arm_body, &url("arm64"), "aarch64");
        (serde_json::to_vec(&multi_arch_json(&x64, &arm)).unwrap(), key)
    }

    #[test]
    fn legacy_manifest_works_only_for_x64_and_ignores_unknown_platforms() {
        let (legacy, key) = sign_for_arch([1; 32], "1.2.3", b"x64", "https://example.invalid/x64", "x86_64");
        let mut release = serde_json::to_value(&legacy).unwrap();
        for platforms in [None, Some(json!({})), Some(json!({"windows-other": {}})), Some(json!(null))] {
            if let Some(value) = platforms {
                release["platforms"] = value;
            }
            let bytes = serde_json::to_vec(&release).unwrap();
            let x64 = select_manifest(&bytes, "x86_64").unwrap();
            assert_eq!(x64, legacy);
            verify_manifest_for_arch(&x64, &key, false, "x86_64").unwrap();
            assert!(select_manifest(&bytes, "aarch64").unwrap_err().contains("windows-aarch64"));
        }
        // A malformed ARM release must not break x64 or be filled in from the x64 fields.
        release["platforms"] = json!({"windows-aarch64": {"size": "bad"}});
        let bytes = serde_json::to_vec(&release).unwrap();
        assert_eq!(select_manifest(&bytes, "x86_64").unwrap(), legacy);
        assert!(select_manifest(&bytes, "aarch64").is_err());
    }

    #[test]
    fn selected_installer_is_independent_and_signatures_cannot_cross_platforms() {
        let (x64, key) = sign_for_arch([2; 32], "1.2.3", b"x64", "https://example.invalid/x64", "x86_64");
        let (arm, _) = sign_for_arch([2; 32], "1.2.3", b"arm64", "https://example.invalid/arm64", "aarch64");
        let bytes = serde_json::to_vec(&multi_arch_json(&x64, &arm)).unwrap();
        for (arch, expected) in [("x86_64", &x64), ("aarch64", &arm)] {
            let selected = select_manifest(&bytes, arch).unwrap();
            assert_eq!(&selected, expected);
            verify_manifest_for_arch(&selected, &key, false, arch).unwrap();
        }
        // Replay the entire signed entry, including the digest and length, on the other platform.
        let swapped = serde_json::to_vec(&multi_arch_json(&arm, &x64)).unwrap();
        for arch in ["x86_64", "aarch64"] {
            let selected = select_manifest(&swapped, arch).unwrap();
            assert!(verify_manifest_for_arch(&selected, &key, false, arch).unwrap_err().contains("signature"));
        }
    }

    #[test]
    fn arm64_binds_all_installer_fields_and_validates_urls_and_limits() {
        let (mut arm, key) = sign_for_arch([3; 32], "1.2.3", b"arm64", "https://example.invalid/arm64", "aarch64");
        arm.mirrors = vec!["https://example.invalid/a".into(), "https://example.invalid/b".into()];
        let payload = format!(
            "ofvpn-update-v2\nversion=1.2.3\nplatform=windows-aarch64\nsha256={}\nsize=5\nurl=https://example.invalid/arm64\nmirror=https://example.invalid/a\nmirror=https://example.invalid/b\n",
            arm.sha256
        );
        arm.signature = hex::encode(SigningKey::from_bytes(&[3; 32]).sign(payload.as_bytes()).to_bytes());
        let verify = |m: &UpdateManifest| verify_manifest_for_arch(m, &key, false, "aarch64");
        verify(&arm).unwrap();
        for tamper in [
            |m: &mut UpdateManifest| m.version = "1.2.4".into(),
            |m: &mut UpdateManifest| m.size += 1,
            |m: &mut UpdateManifest| m.sha256 = "ab".repeat(32),
            |m: &mut UpdateManifest| m.signature = "ab".repeat(64),
            |m: &mut UpdateManifest| m.url.push_str("/other"),
            |m: &mut UpdateManifest| m.mirrors.reverse(),
        ] {
            let mut changed = arm.clone();
            tamper(&mut changed);
            assert!(verify(&changed).unwrap_err().contains("signature"));
        }
        for size in [0, MAX_INSTALLER_BYTES + 1] {
            assert!(verify(&UpdateManifest { size, ..arm.clone() }).unwrap_err().contains("size"));
        }
        let insecure = "http://example.invalid/arm64".to_string();
        assert!(verify(&UpdateManifest { url: insecure.clone(), ..arm.clone() }).unwrap_err().contains("http"));
        assert!(verify(&UpdateManifest { mirrors: vec![insecure], ..arm.clone() }).unwrap_err().contains("http"));
        assert!(verify(&UpdateManifest { sha256: "bad".into(), ..arm }).unwrap_err().contains("sha256"));
    }

    #[test]
    fn semver_ordering_and_downgrade_protection() {
        assert!(is_newer("0.4.4", "0.4.3"));
        assert!(is_newer("v0.5.0", "0.4.9"));
        assert!(is_newer("1.0.0", "0.9.99"));
        assert!(!is_newer("0.4.3", "0.4.3"));
        assert!(!is_newer("0.4.2", "0.4.3"));
        assert!(!is_newer("0.4.4-rc1", "0.4.3"));
        assert!(!is_newer("+0.4.4", "0.4.3"));
        assert!(!is_newer("0.+4.4", "0.4.3"));
        assert!(!is_newer("invalid", "0.4.3"));
    }

    #[test]
    fn url_control_chars_padded_version_and_non_200_responses_are_rejected() {
        use std::io::{Read as _, Write as _};
        assert!(validate_download_url("https://example.com/a\r\nb", false).is_err());
        assert_eq!(installer_filename(" v1.2.3 "), format!("ofVPN_1.2.3_{}-setup.exe", installer_arch()));

        let body = b"installer";
        let (mut manifest, pub_hex) = test_sign([3u8; 32], "0.6.1", body, "https://example.com/setup.exe");
        manifest.version = " 0.6.1 ".into();
        assert!(verify_manifest_signature(&manifest, &pub_hex, false).is_err());

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = write!(s, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        });
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(5)).redirects(0).build();
        let err = get_checked(&agent, &format!("http://{addr}/latest.json"), true).unwrap_err();
        assert!(err.contains("204"), "unexpected error: {err}");
        let _ = srv.join();
    }

    #[test]
    fn signature_verification_rejects_tampered_fields_and_http() {
        let body = b"fake-nsis-installer-payload";
        let (manifest, pub_hex) = test_sign(
            [7u8; 32],
            "0.4.4",
            body,
            "https://github.com/ofwangzi/of-vpn/releases/download/v0.4.4/setup.exe",
        );
        assert!(verify_manifest_signature(&manifest, &pub_hex, false).is_ok());

        let mut bad_ver = manifest.clone();
        bad_ver.version = "0.4.5".into();
        assert!(verify_manifest_signature(&bad_ver, &pub_hex, false).is_err());

        let mut bad_sha = manifest.clone();
        bad_sha.sha256 = "0".repeat(64);
        assert!(verify_manifest_signature(&bad_sha, &pub_hex, false).is_err());

        let mut bad_size = manifest.clone();
        bad_size.size += 1;
        assert!(verify_manifest_signature(&bad_size, &pub_hex, false).is_err());

        let mut bad_sig = manifest.clone();
        let mut bytes = hex::decode(&manifest.signature).unwrap();
        bytes[0] ^= 1;
        bad_sig.signature = hex::encode(&bytes);
        assert!(verify_manifest_signature(&bad_sig, &pub_hex, false).is_err());
        bad_sig.signature = hex::encode(&bytes[1..]);
        assert!(verify_manifest_signature(&bad_sig, &pub_hex, false).is_err());

        let mut bad_url = manifest.clone();
        bad_url.url = "http://evil.example/setup.exe".into();
        assert!(verify_manifest_signature(&bad_url, &pub_hex, false).is_err());

        let wrong_pub = hex::encode(SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes());
        assert!(verify_manifest_signature(&manifest, &wrong_pub, false).is_err());
    }

    #[test]
    fn fetch_download_reuse_and_tamper_detection_over_local_http() {
        use std::io::{Read as _, Write as _};
        let payload = b"ofVPN installer binary bytes v0.4.4".to_vec();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let filename = installer_filename("0.4.4");
        let (manifest_json, pub_hex) = test_release([42u8; 32], "0.4.4", &payload, &format!("http://{addr}"));
        let expected_url = format!("http://{addr}/{filename}");

        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits2 = hits.clone();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let payload2 = payload.clone();
        let srv = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop2.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut s) = stream else { break };
                let mut req_buf = [0u8; 1024];
                let n = s.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET /latest.json ") {
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        manifest_json.len()
                    );
                    let _ = s.write_all(&manifest_json);
                } else if first_line.starts_with(&format!("GET /{filename} ")) {
                    hits2.fetch_add(1, Ordering::Relaxed);
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload2.len()
                    );
                    let _ = s.write_all(&payload2);
                } else {
                    let _ = write!(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            }
        });

        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(5)).redirects(0).build();
        let endpoints = vec![format!("http://{addr}/missing.json"), format!("http://{addr}/latest.json")];
        let fetched = fetch_manifest(&agent, &endpoints, &pub_hex, true).expect("fallback endpoint should succeed");
        assert_eq!(fetched.url, expected_url);

        let dir = std::env::temp_dir().join(format!("ofvpn-upd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cancel = AtomicBool::new(false);
        let path = download_and_verify(&agent, &fetched, &dir, &pub_hex, true, &cancel, |_, _| {}).unwrap();
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert!(verify_installer_before_exec(&path, &fetched, &pub_hex, true).is_ok());

        // 同版本且哈希一致的文件直接复用，不再重复请求下载
        let path2 = download_and_verify(&agent, &fetched, &dir, &pub_hex, true, &cancel, |_, _| {}).unwrap();
        assert_eq!(path, path2);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // 本地安装包被篡改后，执行前二次校验必须拒绝
        std::fs::write(&path, b"corrupted installer bytes!!").unwrap();
        assert!(verify_installer_before_exec(&path, &fetched, &pub_hex, true).is_err());

        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        let _ = srv.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn locked_installer_handle_blocks_toctou_overwrite_until_released() {
        let body = b"signed-installer-bytes-for-lock-test";
        let (manifest, pub_hex) = test_sign(
            [11u8; 32],
            "0.5.1",
            body,
            "https://github.com/ofwangzi/of-vpn/releases/download/v0.5.1/setup.exe",
        );
        let dir = std::env::temp_dir().join(format!("ofvpn-upd-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(installer_filename("0.5.1"));
        std::fs::write(&path, body).unwrap();

        let locked = verify_and_lock_installer_before_exec(&path, &manifest, &pub_hex, false).unwrap();
        // 持有锁定句柄期间，其他写入或替换尝试必须被 Windows 共享锁拒绝
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
        drop(locked);
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn installer_filename_carries_target_arch() {
        let name = installer_filename("9.9.9");
        assert_eq!(name, format!("ofVPN_9.9.9_{}-setup.exe", installer_arch()));
        #[cfg(target_arch = "x86_64")]
        assert_eq!(name, "ofVPN_9.9.9_x64-setup.exe");
        #[cfg(target_arch = "aarch64")]
        assert_eq!(name, "ofVPN_9.9.9_arm64-setup.exe");
    }

    #[test]
    fn redirect_to_non_loopback_http_is_refused() {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = write!(
                    s,
                    "HTTP/1.1 302 Found\r\nLocation: http://evil.example/latest.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(5)).redirects(0).build();
        let err = get_checked(&agent, &format!("http://{addr}/latest.json"), true).unwrap_err();
        assert!(err.contains("forbidden"), "unexpected error: {err}");
        let _ = srv.join();
    }
}
