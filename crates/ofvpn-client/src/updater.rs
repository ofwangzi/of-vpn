//! 客户端应用更新引擎：拉取更新清单（支持多源回退）、Ed25519 验签、SHA-256 流式校验下载与安装前二次核验。

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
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
// AppImages also carry the WebKitGTK runtime and its shared libraries.
const MAX_APPIMAGE_BYTES: u64 = 256 * 1024 * 1024;
const ARM64_PLATFORM: &str = "windows-aarch64";
pub(crate) const MISSING_ARM64_INSTALLER: &str = "update manifest has no windows-aarch64 installer";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateManifest {
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pub_date: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    // The signing tool treats the presence of ANY legacy field as a Windows v1 asset.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub size: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub platforms: BTreeMap<String, PlatformAsset>,
}

fn is_zero(size: &u64) -> bool {
    *size == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformAsset {
    pub url: String,
    #[serde(default)]
    pub mirrors: Vec<String>,
    pub sha256: String,
    pub size: u64,
    pub signature: String,
}

/// Keep the selected key together with the asset throughout download and installation.
/// Only a legacy Windows signature omits the platform line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUpdate {
    pub version: String,
    pub pub_date: String,
    pub notes: String,
    pub asset: PlatformAsset,
    target: Target,
    legacy: bool,
}

/// The manifest key and the corresponding Tauri bundle suffix must follow the
/// selected package, even when only the alternate Linux format is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Target {
    key: &'static str,
    arch: &'static str,
    suffix: &'static str,
}

impl Target {
    fn windows(arch: &str) -> Self {
        match arch {
            "aarch64" => Self { key: ARM64_PLATFORM, arch: "arm64", suffix: "-setup.exe" },
            _ => Self { key: "windows-x86_64", arch: "x64", suffix: "-setup.exe" },
        }
    }

    fn linux(arch: &str, is_appimage: bool) -> Result<(Self, Self), String> {
        let (arch, image_key, deb_key) = match arch {
            "x86_64" => ("amd64", "linux-x86_64-appimage", "linux-x86_64-deb"),
            "aarch64" => ("arm64", "linux-aarch64-appimage", "linux-aarch64-deb"),
            _ => return Err(format!("unsupported Linux update architecture: {arch}")),
        };
        let image = Self { key: image_key, arch, suffix: ".AppImage" };
        let deb = Self { key: deb_key, arch, suffix: ".deb" };
        Ok(if is_appimage { (image, deb) } else { (deb, image) })
    }

    fn select(os: &str, arch: &str, is_appimage: bool, has: impl Fn(&str) -> bool) -> Result<Self, String> {
        match os {
            "linux" => {
                let (preferred, alternate) = Self::linux(arch, is_appimage)?;
                Ok(if has(preferred.key) { preferred } else { alternate })
            }
            "windows" => Ok(Self::windows(arch)),
            _ => Err(format!("unsupported update platform: {os}")),
        }
    }

    fn filename(self, version: &str) -> String {
        let clean = version.trim();
        let clean = clean.strip_prefix('v').unwrap_or(clean);
        format!("ofVPN_{clean}_{}{}", self.arch, self.suffix)
    }

    fn max_bytes(self) -> u64 {
        if self.suffix == ".AppImage" {
            MAX_APPIMAGE_BYTES
        } else {
            MAX_INSTALLER_BYTES
        }
    }
}

// Other platforms may use different metadata. Parse only the selected installer, and
// never let a malformed preferred entry silently fall back to another signature.
fn select_manifest(bytes: &[u8], os: &str, arch: &str, is_appimage: bool) -> Result<ResolvedUpdate, String> {
    let invalid = |e| format!("invalid manifest JSON: {e}");
    let mut raw: serde_json::Value = serde_json::from_slice(bytes).map_err(invalid)?;
    let release = raw.as_object_mut().ok_or("expected an update manifest")?;
    let platforms = release.remove("platforms");
    let entries = platforms.as_ref().and_then(serde_json::Value::as_object);
    let target = Target::select(os, arch, is_appimage, |key| entries.is_some_and(|p| p.contains_key(key)))?;
    if target.key != "windows-x86_64" || entries.is_some_and(|p| p.contains_key(target.key)) {
        release.retain(|k, _| matches!(k.as_str(), "version" | "notes" | "pubDate"));
        if let Some(asset) = entries.and_then(|p| p.get(target.key)) {
            release.insert("platforms".into(), serde_json::json!({(target.key): asset}));
        }
    }
    let manifest: UpdateManifest = serde_json::from_value(raw).map_err(invalid)?;
    manifest.resolve_target(target)
}

impl UpdateManifest {
    fn resolve(self) -> Result<ResolvedUpdate, String> {
        self.resolve_for(std::env::consts::OS, std::env::consts::ARCH, std::env::var_os("APPIMAGE").is_some())
    }

    fn resolve_for(self, os: &str, arch: &str, is_appimage: bool) -> Result<ResolvedUpdate, String> {
        let target = Target::select(os, arch, is_appimage, |key| self.platforms.contains_key(key))?;
        self.resolve_target(target)
    }

    fn resolve_target(mut self, target: Target) -> Result<ResolvedUpdate, String> {
        let selected = self.platforms.remove(target.key);
        let legacy = selected.is_none();
        let mut asset = match selected {
            Some(asset) => asset,
            None if target.key == ARM64_PLATFORM => return Err(MISSING_ARM64_INSTALLER.into()),
            None if target.key == "windows-x86_64" => PlatformAsset {
                url: self.url,
                mirrors: self.mirrors,
                sha256: self.sha256,
                size: self.size,
                signature: self.signature,
            },
            None => return Err(format!("missing Linux update for {}", target.arch)),
        };
        if legacy {
            asset.sha256 = asset.sha256.trim().to_ascii_lowercase();
        }
        Ok(ResolvedUpdate { version: self.version, pub_date: self.pub_date, notes: self.notes, asset, target, legacy })
    }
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

fn canonical_platform_payload(version: &str, platform: &str, asset: &PlatformAsset) -> String {
    let PlatformAsset { sha256, size, url, mirrors, .. } = asset;
    // The existing Windows ARM64 v2 format also binds the URL and ordered mirrors.
    if platform == ARM64_PLATFORM {
        let mut payload = format!(
            "ofvpn-update-v2\nversion={version}\nplatform={platform}\nsha256={sha256}\nsize={size}\nurl={url}\n"
        );
        for mirror in mirrors {
            payload.push_str("mirror=");
            payload.push_str(mirror);
            payload.push('\n');
        }
        return payload;
    }
    format!("ofvpn-update-v1\nversion={version}\nplatform={platform}\nsha256={sha256}\nsize={size}\n")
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
    manifest.clone().resolve()?.verify(pubkey_hex, allow_http_loopback)
}

impl ResolvedUpdate {
    fn verify(&self, pubkey_hex: &str, allow_http_loopback: bool) -> Result<(), String> {
        let asset = &self.asset;
        if self.version != self.version.trim() || parse_semver(&self.version).is_none() {
            return Err("invalid manifest version".into());
        }
        if asset.size == 0 || asset.size > self.target.max_bytes() {
            return Err("manifest installer size out of range".into());
        }
        if asset.sha256.len() != 64 || !asset.sha256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Err("invalid manifest sha256".into());
        }
        validate_download_url(&asset.url, allow_http_loopback)?;
        for m in &asset.mirrors {
            validate_download_url(m, allow_http_loopback)?;
        }

        let pub_bytes = hex::decode(pubkey_hex.trim()).map_err(|_| "invalid public key hex".to_string())?;
        let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| "public key must be 32 bytes".to_string())?;
        let vk = VerifyingKey::from_bytes(&pub_arr).map_err(|_| "malformed Ed25519 public key".to_string())?;

        let sig_bytes = hex::decode(asset.signature.trim()).map_err(|_| "invalid signature hex".to_string())?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| "signature must be 64 bytes".to_string())?;
        let sig = Signature::from_bytes(&sig_arr);

        let payload = if self.legacy {
            canonical_payload(&self.version, &asset.sha256, asset.size)
        } else {
            canonical_platform_payload(&self.version, self.target.key, asset)
        };
        vk.verify_strict(payload.as_bytes(), &sig).map_err(|_| "Ed25519 signature verification failed".to_string())
    }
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
) -> Result<ResolvedUpdate, String> {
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
        let mut manifest = match select_manifest(
            &buf,
            std::env::consts::OS,
            std::env::consts::ARCH,
            std::env::var_os("APPIMAGE").is_some(),
        ) {
            Ok(m) => m,
            Err(e) => {
                last_err = format!("{ep}: {e}");
                continue;
            }
        };
        // Older Windows feeds sometimes prefixed the original signed version with "v".
        // Platform signatures instead cover the exact version as published.
        if manifest.legacy {
            let version = manifest.version.trim();
            manifest.version = version.strip_prefix('v').unwrap_or(version).to_string();
        }
        if let Err(e) = manifest.verify(pubkey_hex, allow_http_loopback) {
            last_err = format!("{ep}: {e}");
            continue;
        }
        return Ok(manifest);
    }
    Err(last_err)
}

/// 以只读共享锁打开本地安装包（Windows 下禁止写入、重命名与删除），消除校验后到 UAC 提权执行前的 TOCTOU 窗口。
fn open_locked_installer(path: &Path) -> Result<std::fs::File, String> {
    #[cfg(target_os = "linux")]
    if !std::fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?.is_file() {
        return Err("installer must be a regular file".into());
    }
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

/// Default bundle name before a manifest is available. Once resolved, always
/// use the actual selected package's filename, including on fallback.
pub fn installer_filename(version: &str) -> String {
    if cfg!(target_os = "linux") {
        let is_appimage = std::env::var_os("APPIMAGE").is_some();
        if let Ok((preferred, _)) = Target::linux(std::env::consts::ARCH, is_appimage) {
            return preferred.filename(version);
        }
        let ext = if is_appimage { "AppImage" } else { "deb" };
        return format!("ofVPN_{version}_{}.{ext}", installer_arch());
    }
    Target::windows(std::env::consts::ARCH).filename(version)
}

pub fn installer_arch() -> &'static str {
    if cfg!(target_os = "linux") {
        let arch = std::env::consts::ARCH;
        return Target::linux(arch, false).map_or(arch, |(target, _)| target.arch);
    }
    Target::windows(std::env::consts::ARCH).arch
}

impl ResolvedUpdate {
    pub fn installer_filename(&self) -> String {
        self.target.filename(&self.version)
    }
}

/// 下载并校验安装包；若本地已存在同版本且摘要完全匹配的包则直接复用。
pub fn download_and_verify(
    agent: &ureq::Agent,
    manifest: &ResolvedUpdate,
    updates_dir: &Path,
    pubkey_hex: &str,
    allow_http_loopback: bool,
    cancel: &AtomicBool,
    on_progress: impl Fn(u64, u64),
) -> Result<PathBuf, String> {
    manifest.verify(pubkey_hex, allow_http_loopback)?;
    let asset = &manifest.asset;
    std::fs::create_dir_all(updates_dir).map_err(|e| format!("create updates dir: {e}"))?;

    let final_name = manifest.installer_filename();
    let final_path = updates_dir.join(&final_name);
    if final_path.exists() && verify_file_digest(&final_path, &asset.sha256, asset.size).is_ok() {
        on_progress(asset.size, asset.size);
        cleanup_old_files(updates_dir, &final_name);
        return Ok(final_path);
    }

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let part_path = updates_dir.join(format!("{final_name}.part.{}.{stamp}", std::process::id()));
    let mut last_err = String::from("no installer URL succeeded");

    for url in std::iter::once(&asset.url).chain(&asset.mirrors) {
        if cancel.load(Ordering::Relaxed) {
            let _ = std::fs::remove_file(&part_path);
            return Err("cancelled".into());
        }
        let resp = match get_checked(agent, url, allow_http_loopback) {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("request failed: {e}");
                continue;
            }
        };
        // The signature check already bounded this size for the selected package.
        let mut reader = resp.into_reader().take(asset.size + 1);
        let mut file = match std::fs::File::create_new(&part_path) {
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
        on_progress(0, asset.size);

        loop {
            if cancel.load(Ordering::Relaxed) {
                stream_err = Some("cancelled".into());
                break;
            }
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    written = written.saturating_add(n as u64);
                    if written > asset.size {
                        stream_err = Some("downloaded size exceeded manifest limit".into());
                        break;
                    }
                    if let Err(e) = file.write_all(&buf[..n]) {
                        stream_err = Some(format!("write temp file: {e}"));
                        break;
                    }
                    hasher.update(&buf[..n]);
                    on_progress(written, asset.size);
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
        if written != asset.size {
            let _ = std::fs::remove_file(&part_path);
            last_err = format!("incomplete download: got {written}, expected {}", asset.size);
            continue;
        }
        let digest = hex::encode(hasher.finalize());
        if digest != asset.sha256 {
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
    manifest: &ResolvedUpdate,
    pubkey_hex: &str,
    allow_http_loopback: bool,
) -> Result<std::fs::File, String> {
    manifest.verify(pubkey_hex, allow_http_loopback)?;
    let asset = &manifest.asset;
    let mut f = open_locked_installer(path)?;
    verify_open_file_digest(&mut f, path, &asset.sha256, asset.size)?;
    Ok(f)
}

/// 在提权拉起安装程序前的最后一道防线：同时复验清单签名与本地磁盘文件的 SHA-256。
pub fn verify_installer_before_exec(
    path: &Path,
    manifest: &ResolvedUpdate,
    pubkey_hex: &str,
    allow_http_loopback: bool,
) -> Result<(), String> {
    verify_and_lock_installer_before_exec(path, manifest, pubkey_hex, allow_http_loopback).map(|_| ())
}

fn cleanup_old_files(dir: &Path, keep_name: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for ent in entries.flatten() {
        #[cfg(target_os = "linux")]
        crate::platform::cleanup_handoff(&ent);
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

    fn signed_asset(sk: &SigningKey, version: &str, key: Option<&str>, body: &[u8], url: &str) -> PlatformAsset {
        let sha256 = hex::encode(Sha256::digest(body));
        let size = body.len() as u64;
        let mut asset = PlatformAsset { url: url.into(), mirrors: Vec::new(), sha256, size, signature: String::new() };
        let payload = match key {
            Some(key) => canonical_platform_payload(version, key, &asset),
            None => canonical_payload(version, &asset.sha256, size),
        };
        asset.signature = hex::encode(sk.sign(payload.as_bytes()).to_bytes());
        asset
    }

    fn legacy_manifest(sk: &SigningKey, version: &str, body: &[u8], url: &str) -> UpdateManifest {
        let asset = signed_asset(sk, version, None, body, url);
        UpdateManifest {
            version: version.into(),
            pub_date: "2026-12-04T08:00:00Z".into(),
            notes: "test release".into(),
            url: asset.url,
            mirrors: asset.mirrors,
            sha256: asset.sha256,
            size: asset.size,
            signature: asset.signature,
            platforms: BTreeMap::new(),
        }
    }

    pub(crate) fn test_sign(seed: [u8; 32], version: &str, body: &[u8], url: &str) -> (UpdateManifest, String) {
        let sk = SigningKey::from_bytes(&seed);
        let manifest = if cfg!(target_os = "linux") || cfg!(all(windows, target_arch = "aarch64")) {
            // Deliberately different legacy metadata catches accidental use of the Windows fields.
            let mut manifest = legacy_manifest(&sk, version, b"Windows", "https://example.invalid/setup.exe");
            let key = Target::select(
                std::env::consts::OS,
                std::env::consts::ARCH,
                std::env::var_os("APPIMAGE").is_some(),
                |_| true,
            )
            .unwrap()
            .key;
            manifest.platforms.insert(key.into(), signed_asset(&sk, version, Some(key), body, url));
            manifest
        } else {
            legacy_manifest(&sk, version, body, url)
        };
        (manifest, hex::encode(sk.verifying_key().to_bytes()))
    }

    pub(crate) fn test_installer(dir: &Path, seed: u8, payload: &[u8]) -> (ResolvedUpdate, PathBuf, String) {
        let (manifest, public_key) = test_sign([seed; 32], "9.9.9", payload, "https://example.com/update");
        let update = manifest.resolve().unwrap();
        let path = dir.join(update.installer_filename());
        std::fs::write(&path, payload).unwrap();
        (update, path, public_key)
    }

    #[test]
    fn node_signatures_cover_windows_v1_and_both_linux_formats() {
        // Produced with scripts/sign-update.mjs genkey, sign and --merge. No private key is needed.
        let public = "f95e3a4de7bbb9ed4f055da9d2f865712e9f76a9e335c51fdb7b3198feef4917";
        let mut manifest: UpdateManifest = serde_json::from_str(r#"{
            "version":"2.3.4",
            "url":"https://example.org/setup.exe",
            "sha256":"14dd0bd5ed39e903f65b5b13537cf16928e6c69a0394002976b41be3c855ff67",
            "size":22,
            "signature":"f3ed7eee0321b404b036f5a9c0e322a37184fa37bd8b96716a5000962f7892542730225fd0c0ab0a23ff898b440539fb10f3c78d2bf45b5b41fda87ab90d4a07",
            "platforms":{
                "linux-x86_64-deb":{
                    "url":"https://example.org/update.deb",
                    "sha256":"4514519a35331bf1a3c9546e5596598ba57aaa2cec612b0513dbc1c040748f5e",
                    "size":21,
                    "signature":"ca48450e9f7ad8900b307673591f892dec054911bdc708154f90d4606e856d70cb7d409ff2f6064685bfed410ccab8781c7db4022eceff88b4673541a212570d"
                },
                "linux-x86_64-appimage":{
                    "url":"https://example.org/update.AppImage",
                    "sha256":"ea19e954ab4e38746c37918ac0e58a212fc0ff8c037dfda1be7d8b5e3d29822e",
                    "size":23,
                    "signature":"ef649355b388cbeaa3f1b3de3c0456aeba3fc28e2c2aacab0c9f7acbd8a00bb25d9b5c99743578ec8f67851e225301893f056190a4253ef6de0d3af0ebf6f106"
                }
            }
        }"#).unwrap();
        let windows = manifest.clone().resolve_for("windows", "x86_64", false).unwrap();
        windows.verify(public, false).unwrap();
        assert_eq!(windows.asset.size, 22);
        assert_eq!(windows.installer_filename(), "ofVPN_2.3.4_x64-setup.exe");

        for (is_appimage, size, ext) in [(true, 23, "AppImage"), (false, 21, "deb")] {
            let update = manifest.clone().resolve_for("linux", "x86_64", is_appimage).unwrap();
            update.verify(public, false).unwrap();
            assert_eq!(update.asset.size, size);
            assert_eq!(update.asset.url, format!("https://example.org/update.{ext}"));
            assert_eq!(update.installer_filename(), format!("ofVPN_2.3.4_amd64.{ext}"));
        }
        // A missing preferred package falls back to the actual format and its signed key.
        manifest.platforms.remove("linux-x86_64-deb");
        let fallback = manifest.resolve_for("linux", "x86_64", false).unwrap();
        fallback.verify(public, false).unwrap();
        assert_eq!(fallback.installer_filename(), "ofVPN_2.3.4_amd64.AppImage");
    }

    #[test]
    fn platform_only_manifest_round_trips_without_legacy_windows_fields() {
        let sk = SigningKey::from_bytes(&[27; 32]);
        let key = "linux-x86_64-deb";
        let asset = signed_asset(&sk, "1.2.3", Some(key), b"deb", "https://example.org/update.deb");
        let raw = serde_json::json!({ "version": "1.2.3", "platforms": { (key): asset } });
        let parsed: UpdateManifest = serde_json::from_value(raw.clone()).unwrap();
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert_eq!(serialized, raw);
        let round_trip: UpdateManifest = serde_json::from_value(serialized).unwrap();
        let selected = round_trip.resolve_for("linux", "x86_64", false).unwrap();
        selected.verify(&hex::encode(sk.verifying_key().to_bytes()), false).unwrap();
    }

    #[test]
    fn linux_accepts_platform_only_arm64_and_never_uses_windows_or_another_arch() {
        let sk = SigningKey::from_bytes(&[41; 32]);
        let public = hex::encode(sk.verifying_key().to_bytes());
        let legacy = legacy_manifest(&sk, "1.2.3", b"win", "https://example.org/setup.exe");
        let raw = serde_json::to_value(&legacy).unwrap();
        assert!(raw.get("platforms").is_none());
        let mut parsed: UpdateManifest = serde_json::from_value(raw).unwrap();
        parsed.clone().resolve_for("windows", "x86_64", false).unwrap().verify(&public, false).unwrap();
        assert!(parsed.clone().resolve_for("linux", "x86_64", false).is_err());
        let windows = "windows-x86_64";
        parsed.platforms.insert(windows.into(), signed_asset(&sk, "1.2.3", Some(windows), b"win", &legacy.url));
        assert!(parsed.resolve_for("linux", "x86_64", true).is_err());

        let deb = "linux-aarch64-deb";
        let image = "linux-aarch64-appimage";
        let asset = signed_asset(&sk, "1.2.3", Some(deb), b"deb", "https://example.org/update.deb");
        let mut linux: UpdateManifest = serde_json::from_value(serde_json::json!({
            "version": "1.2.3", "platforms": { (deb): asset }
        }))
        .unwrap();
        for arch in ["x86_64", "unsupported"] {
            assert!(linux.clone().resolve_for("linux", arch, true).is_err());
        }
        let fallback = linux.clone().resolve_for("linux", "aarch64", true).unwrap();
        fallback.verify(&public, false).unwrap();
        assert_eq!(fallback.installer_filename(), "ofVPN_1.2.3_arm64.deb");
        linux
            .platforms
            .insert(image.into(), signed_asset(&sk, "1.2.3", Some(image), b"app", "https://example.org/app"));
        let selected = linux.resolve_for("linux", "aarch64", true).unwrap();
        selected.verify(&public, false).unwrap();
        assert_eq!(selected.installer_filename(), "ofVPN_1.2.3_arm64.AppImage");
    }

    #[test]
    fn platform_key_and_contents_are_signed_and_invalid_entries_never_downgrade() {
        let sk = SigningKey::from_bytes(&[81; 32]);
        let public = hex::encode(sk.verifying_key().to_bytes());
        let url = "https://example.org/update";
        let mut manifest = legacy_manifest(&sk, "1.2.3", b"legacy", url);
        for key in ["windows-x86_64", "windows-aarch64", "linux-x86_64-deb", "linux-x86_64-appimage"] {
            manifest.platforms.insert(key.into(), signed_asset(&sk, "1.2.3", Some(key), key.as_bytes(), url));
        }
        for (os, arch, key, filename) in [
            ("windows", "x86_64", "windows-x86_64", "ofVPN_1.2.3_x64-setup.exe"),
            ("windows", "aarch64", "windows-aarch64", "ofVPN_1.2.3_arm64-setup.exe"),
            ("linux", "x86_64", "linux-x86_64-deb", "ofVPN_1.2.3_amd64.deb"),
        ] {
            let selected = manifest.clone().resolve_for(os, arch, false).unwrap();
            selected.verify(&public, false).unwrap();
            assert_eq!(selected.asset.size, key.len() as u64);
            assert_eq!(selected.installer_filename(), filename);
            let mut swapped = manifest.clone();
            swapped.platforms.insert(key.into(), manifest.platforms["linux-x86_64-appimage"].clone());
            assert!(swapped.resolve_for(os, arch, false).unwrap().verify(&public, false).is_err());
            let mut unsigned = manifest.clone();
            unsigned.platforms.insert(key.into(), signed_asset(&sk, "1.2.3", None, b"legacy", url));
            assert!(unsigned.resolve_for(os, arch, false).unwrap().verify(&public, false).is_err());
        }

        let update = manifest.resolve_for("linux", "x86_64", true).unwrap();
        for change in [
            |u: &mut ResolvedUpdate| u.version = "1.2.4".into(),
            |u: &mut ResolvedUpdate| u.asset.size += 1,
            |u: &mut ResolvedUpdate| u.asset.sha256 = "0".repeat(64),
            |u: &mut ResolvedUpdate| u.asset.signature = "0".repeat(128),
            |u: &mut ResolvedUpdate| u.asset.url = "http://example.org/installer".into(),
            |u: &mut ResolvedUpdate| u.asset.mirrors.push("file:///tmp/installer".into()),
        ] {
            let mut bad = update.clone();
            change(&mut bad);
            assert!(bad.verify(&public, false).is_err());
        }
    }

    #[test]
    fn only_signed_appimages_can_exceed_the_standard_installer_limit() {
        let sk = SigningKey::from_bytes(&[90; 32]);
        let public = hex::encode(sk.verifying_key().to_bytes());
        let url = "https://example.org/update";
        let mut manifest = legacy_manifest(&sk, "1.2.3", b"win", url);
        for key in ["windows-x86_64", "linux-x86_64-deb", "linux-x86_64-appimage"] {
            let mut asset = signed_asset(&sk, "1.2.3", Some(key), b"data", url);
            asset.size = MAX_INSTALLER_BYTES + 1;
            let payload = canonical_platform_payload("1.2.3", key, &asset);
            asset.signature = hex::encode(sk.sign(payload.as_bytes()).to_bytes());
            manifest.platforms.insert(key.into(), asset);
        }
        for os in ["windows", "linux"] {
            let update = manifest.clone().resolve_for(os, "x86_64", false).unwrap();
            assert!(update.verify(&public, false).unwrap_err().contains("size"));
        }
        let mut update = manifest.resolve_for("linux", "x86_64", true).unwrap();
        update.verify(&public, false).unwrap();
        update.asset.size = MAX_APPIMAGE_BYTES + 1;
        assert!(update.verify(&public, false).unwrap_err().contains("size"));
    }

    #[test]
    fn windows_selects_independent_assets_and_preserves_arm64_v2() {
        let sk = SigningKey::from_bytes(&rand::random());
        let public = hex::encode(sk.verifying_key().to_bytes());
        let legacy = legacy_manifest(&sk, "1.2.3", b"x64", "https://example.invalid/x64");
        let mut release = serde_json::to_value(&legacy).unwrap();
        let select = |release: &serde_json::Value, arch| {
            select_manifest(&serde_json::to_vec(release).unwrap(), "windows", arch, false)
        };
        for platforms in [serde_json::Value::Null, serde_json::json!({}), serde_json::json!({"windows-other": {}})] {
            release["platforms"] = platforms;
            select(&release, "x86_64").unwrap().verify(&public, false).unwrap();
            assert_eq!(select(&release, "aarch64").unwrap_err(), MISSING_ARM64_INSTALLER);
        }
        release["platforms"][ARM64_PLATFORM] = serde_json::json!({"size":"bad"});
        select(&release, "x86_64").unwrap().verify(&public, false).unwrap();
        assert!(select(&release, "aarch64").is_err());

        let mut arm = signed_asset(&sk, "1.2.3", Some(ARM64_PLATFORM), b"arm64", "https://example.invalid/arm64");
        arm.mirrors = vec!["https://example.invalid/a".into(), "https://example.invalid/b".into()];
        let payload = format!(
            "ofvpn-update-v2\nversion=1.2.3\nplatform=windows-aarch64\nsha256={}\nsize=5\nurl=https://example.invalid/arm64\nmirror=https://example.invalid/a\nmirror=https://example.invalid/b\n",
            arm.sha256
        );
        arm.signature = hex::encode(sk.sign(payload.as_bytes()).to_bytes());
        release["platforms"][ARM64_PLATFORM] = serde_json::to_value(&arm).unwrap();
        select(&release, "x86_64").unwrap().verify(&public, false).unwrap();
        release["size"] = serde_json::json!("unrelated");
        let update = select(&release, "aarch64").unwrap();
        update.verify(&public, false).unwrap();
        assert_eq!(update.asset, arm);
        for change in [
            |a: &mut PlatformAsset| a.url.push_str("/other"),
            |a: &mut PlatformAsset| a.mirrors.reverse(),
            |a: &mut PlatformAsset| a.size += 1,
            |a: &mut PlatformAsset| a.sha256.make_ascii_uppercase(),
        ] {
            let mut bad = update.clone();
            change(&mut bad.asset);
            assert!(bad.verify(&public, false).is_err());
        }
        let mut swapped = serde_json::to_value(arm).unwrap();
        swapped["version"] = serde_json::json!("1.2.3");
        swapped["platforms"] = serde_json::json!({(ARM64_PLATFORM): legacy});
        for arch in ["x86_64", "aarch64"] {
            assert!(select(&swapped, arch).unwrap().verify(&public, false).is_err());
        }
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
        assert_eq!(installer_filename(" v1.2.3 "), installer_filename("1.2.3"));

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
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        let manifest = legacy_manifest(
            &sk,
            "0.4.4",
            body,
            "https://github.com/ofwangzi/of-vpn/releases/download/v0.4.4/setup.exe",
        );
        let verify_legacy = |manifest: &UpdateManifest, public_key: &str, allow_http| {
            manifest.clone().resolve_for("windows", "x86_64", false)?.verify(public_key, allow_http)
        };
        assert!(verify_legacy(&manifest, &pub_hex, false).is_ok());

        let mut bad_ver = manifest.clone();
        bad_ver.version = "0.4.5".into();
        assert!(verify_legacy(&bad_ver, &pub_hex, false).is_err());

        let mut bad_sha = manifest.clone();
        bad_sha.sha256 = "0".repeat(64);
        assert!(verify_legacy(&bad_sha, &pub_hex, false).is_err());

        let mut bad_size = manifest.clone();
        bad_size.size += 1;
        assert!(verify_legacy(&bad_size, &pub_hex, false).is_err());

        let mut bad_sig = manifest.clone();
        let mut bytes = hex::decode(&manifest.signature).unwrap();
        bytes[0] ^= 1;
        bad_sig.signature = hex::encode(&bytes);
        assert!(verify_legacy(&bad_sig, &pub_hex, false).is_err());
        bad_sig.signature = hex::encode(&bytes[1..]);
        assert!(verify_legacy(&bad_sig, &pub_hex, false).is_err());

        let mut bad_url = manifest.clone();
        bad_url.url = "http://evil.example/setup.exe".into();
        assert!(verify_legacy(&bad_url, &pub_hex, false).is_err());

        let wrong_pub = hex::encode(SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes());
        assert!(verify_legacy(&manifest, &wrong_pub, false).is_err());
    }

    #[test]
    fn fetch_download_reuse_and_tamper_detection_over_local_http() {
        use std::io::{Read as _, Write as _};
        let payload = b"ofVPN installer binary bytes v0.4.4".to_vec();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let installer_url = format!("http://{addr}/installer");
        let (mut manifest, pub_hex) = test_sign([42u8; 32], "0.4.4", &payload, &installer_url);
        if cfg!(target_os = "linux") {
            // The primary URL fails. Only the selected platform's mirror serves the installer.
            let asset = manifest.platforms.values_mut().next().unwrap();
            asset.mirrors.push(installer_url);
            asset.url = format!("http://{addr}/missing-installer");
        }
        let manifest_json = serde_json::to_vec(&manifest).unwrap();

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
                } else if first_line.starts_with("GET /installer ") {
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
        assert_eq!(fetched, manifest.resolve().unwrap());

        let dir = std::env::temp_dir().join(format!("ofvpn-upd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cancel = AtomicBool::new(false);
        let path = download_and_verify(&agent, &fetched, &dir, &pub_hex, true, &cancel, |_, _| {}).unwrap();
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert_eq!(path, dir.join(installer_filename("0.4.4")));
        assert!(verify_installer_before_exec(&path, &fetched, &pub_hex, true).is_ok());

        // 同版本且哈希一致的文件直接复用，不再重复请求下载
        let path2 = download_and_verify(&agent, &fetched, &dir, &pub_hex, true, &cancel, |_, _| {}).unwrap();
        assert_eq!(path, path2);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        #[cfg(target_os = "linux")]
        {
            let link = dir.join("linked.deb");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(verify_installer_before_exec(&link, &fetched, &pub_hex, true).is_err());
        }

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
        let path = dir.join("ofVPN_0.5.1_x64-setup.exe");
        std::fs::write(&path, body).unwrap();

        let locked =
            verify_and_lock_installer_before_exec(&path, &manifest.resolve().unwrap(), &pub_hex, false).unwrap();
        // 持有锁定句柄期间，其他写入或替换尝试必须被 Windows 共享锁拒绝
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
        drop(locked);
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn installer_filename_carries_target_arch() {
        let name = installer_filename("9.9.9");
        #[cfg(target_os = "linux")]
        {
            let suffix = if std::env::var_os("APPIMAGE").is_some() { "AppImage" } else { "deb" };
            assert_eq!(name, format!("ofVPN_9.9.9_{}.{suffix}", installer_arch()));
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert_eq!(name, "ofVPN_9.9.9_x64-setup.exe");
        #[cfg(all(windows, target_arch = "aarch64"))]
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
