//! User-facing errors. `code` is a stable English id, `msg` is the one Chinese sentence
//! shown in the UI, and `detail` is for logs only.
//!
//! [`all`] is the whole table in one slice so a test or CI job can walk every code.
//! Serialization (what Tauri sends) is only `code` and `msg`.

use serde::ser::{Serialize, SerializeStruct, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorSpec {
    pub code: &'static str,
    pub msg: &'static str,
}

/// `N` in [`LINES_SKIPPED`] is the count placeholder. [`lines_skipped`] substitutes it.
pub const LINES_SKIPPED: &str = "LINES_SKIPPED";

const ERRORS: &[ErrorSpec] = &[
    ErrorSpec { code: "SUB_TOKEN_INVALID", msg: "订阅已失效，请联系订阅提供方" },
    ErrorSpec { code: "SUB_TEMP_DENIED", msg: "订阅服务器暂时拒绝访问，请稍后再试" },
    ErrorSpec { code: "SUB_NOT_FOUND", msg: "订阅链接已失效" },
    ErrorSpec { code: "SUB_SERVER_ERROR", msg: "订阅服务器暂时出问题了，稍后再试" },
    ErrorSpec {
        code: "SUB_REJECTED", msg: "订阅服务器拒绝了，订阅可能已过期或链接不对。请向提供方确认"
    },
    ErrorSpec {
        code: "SUB_UNREACHABLE",
        msg: "连不上订阅服务器。请检查网络；如果需要先连 VPN 才能打开，请先连接再更新",
    },
    ErrorSpec {
        code: "SUB_PROXY_UNAVAILABLE",
        msg: "代理连接不可用，未直连更新。请恢复代理后重试，或主动断开后手动更新。",
    },
    ErrorSpec { code: "SUB_URL_INCOMPLETE", msg: "链接不完整，请重新复制" },
    // client nodepin::ALL_UNRESOLVED (exact text): no node name could be pinned via foreign DoH
    ErrorSpec {
        code: "NODE_DNS_FAILED",
        msg: "无法通过境外加密 DNS（1.1.1.1、8.8.8.8 等）解析节点地址，已拒绝连接，不会改用国内 DNS。请检查网络后重试。",
    },
    ErrorSpec {
        code: "SUB_URL_NOT_HTTPS",
        msg: "当前仅允许 HTTPS 订阅链接。如需使用 HTTP 订阅，请到「设置 → 高级」开启「允许未加密的 HTTP 订阅链接」",
    },
    ErrorSpec {
        code: "SUB_URL_HTTPS_DOWNGRADE",
        msg: "订阅链接从 HTTPS 重定向到了未加密的 HTTP 地址，为保护安全已拦截",
    },
    ErrorSpec { code: "SUB_URL_UNSUPPORTED_SCHEME", msg: "不支持这种订阅链接协议，请使用有效的订阅链接" },
    ErrorSpec {
        code: "SUB_UNRECOGNIZED", msg: "没认出这是订阅内容。请确认复制的是订阅链接或线路链接"
    },
    ErrorSpec { code: "SUB_NOT_OFVPN", msg: "这不是 ofVPN 官方订阅，请取消勾选后再导入" },
    ErrorSpec {
        code: "NO_USABLE_LINES", msg: "没有能用的线路。请先导入订阅，或者打开已停用的订阅"
    },
    ErrorSpec {
        code: "NO_AUTO_LINE", msg: "没有可以自动选择的线路。请手动选一条，或者在订阅里打开『参与自动选择』"
    },
    ErrorSpec {
        code: "NO_AUTO_LINES", msg: "当前没有可自动选择的安全线路，请手动选择"
    },
    ErrorSpec { code: "CORE_TOO_OLD", msg: "需要更新 ofVPN 才能用这条线路" },
    ErrorSpec {
        code: "KILLSWITCH_AUDIT", msg: "安全检查没通过，为了保护你没有连接。请更新或重新安装 ofVPN"
    },
    ErrorSpec {
        code: "CORE_HASH_MISMATCH", msg: "连接组件文件被改动或损坏，为了安全已停止。请重新安装 ofVPN"
    },
    ErrorSpec {
        code: "CORE_START_FAILED", msg: "连接组件没能启动。请重启电脑后再试；还不行请导出诊断信息"
    },
    ErrorSpec {
        code: "NODE_AUTH_FAILED", msg: "节点鉴权或密钥校验失败，请刷新订阅核对账号凭证"
    },
    ErrorSpec {
        code: "NODE_UNREACHABLE", msg: "节点服务器连接超时或握手失败，请切换其它线路后重试"
    },
    ErrorSpec {
        code: "PROTECTION_PAUSED", msg: "所有线路都连不上，已暂停上网保护你。点「断开」可恢复普通上网。"
    },
    ErrorSpec { code: "SERVICE_NOT_RUNNING", msg: "连接组件没在运行" },
    ErrorSpec { code: "SERVICE_IPC", msg: "连接组件出了点问题，请再试一次" },
    ErrorSpec {
        code: "SERVICE_INSTALL_DENIED",
        msg: "没有得到管理员授权，核心服务没有安装或修复，电脑上什么都没改。需要时再点「安装/修复核心服务」，并在 Windows 弹窗里选「是」",
    },
    ErrorSpec {
        code: "SERVICE_INSTALL_FAILED",
        msg: "核心服务没能安装或修复。请再点一次「安装/修复核心服务」；还不行请重新安装 ofVPN",
    },
    ErrorSpec { code: "PROXY_PORT_IN_USE", msg: "本机代理端口被别的程序占用了，请在「流量接管」里换一个端口再连接" },
    ErrorSpec {
        code: "SYSPROXY_FAILED", msg: "没能设置 Windows 系统代理，已停止连接。可以改用「虚拟网卡」模式"
    },
    ErrorSpec {
        code: "CONFLICT_TUN_ADAPTER",
        msg: "检测到其他代理软件的虚拟网卡正在运行，直接连接会导致双网卡套娃和严重高延迟。请先关闭或断开其他代理客户端后再连接。",
    },
    ErrorSpec {
        code: "CONFLICT_EXTERNAL_PROXY",
        msg: "检测到系统已开启其他代理（或残留失效代理），继续使用虚拟网卡会导致应用走错代理或拒绝连接。请先关闭其他代理软件或清空 Windows 系统代理后再连接。",
    },
    // ofvpn-service install exit code 3 (ipc::INSTALL_EXIT_LOCATION)
    ErrorSpec {
        code: "SERVICE_LOCATION_UNSAFE",
        msg: "ofVPN 没有装在 Program Files 里，为了安全不能安装核心服务。请用官方安装包重新安装 ofVPN（会装到 Program Files）",
    },
    // exit code 5 (ipc::INSTALL_EXIT_OWNER_BUSY)
    ErrorSpec {
        code: "SERVICE_OWNER_BUSY",
        msg: "核心服务正在为另一个 Windows 账户保持连接，现在不能交给你。请先在那个账户里断开连接（或重启电脑），再安装/修复核心服务",
    },
    // exit code 4 (ipc::INSTALL_EXIT_ACL) or the service's "install dir not protected" refusal
    ErrorSpec {
        code: "SERVICE_DIR_UNSAFE",
        msg: "ofVPN 安装文件夹的权限不安全，其他账户可能改动核心服务，为了安全已拒绝连接。请在「流量接管」里点「安装/修复核心服务」重新设置权限；还不行请用官方安装包重新安装 ofVPN",
    },
    ErrorSpec {
        code: "WIN_ACCOUNT", msg: "没能读取当前 Windows 账户信息，请用自己的账户登录后再试"
    },
    ErrorSpec { code: "AUTOSTART_FAILED", msg: "开机启动没设置成功，请再试一次" },
    ErrorSpec { code: "CLIPBOARD_FAILED", msg: "复制没成功，请再点一次" },
    ErrorSpec { code: "UPLOAD_KEY_WRONG", msg: "测速结果没能上传：上传密钥不对" },
    ErrorSpec { code: "UPLOAD_KEY_MISSING", msg: "还没有上传密钥，请先在高级里保存" },
    ErrorSpec { code: "UPLOAD_FAILED", msg: "上传没成功" },
    ErrorSpec { code: "UPLOAD_KEY_FORMAT", msg: "上传密钥格式不对，请完整复制管理员给你的密钥" },
    ErrorSpec {
        code: "LINUX_KEYRING", msg: "无法访问 Linux 密钥环。请安装 libsecret，启动并解锁系统密钥环后重试"
    },
    ErrorSpec {
        code: "SECRET_STORE", msg: "没能把信息安全保存到本机，请重试；还不行请重启电脑"
    },
    ErrorSpec { code: "SETTINGS_CORRUPT", msg: "设置文件损坏了，请在设置里『恢复默认设置』" },
    ErrorSpec { code: "SETTINGS_NOT_APPLIED", msg: "刚才的修改没有生效" },
    ErrorSpec { code: "SETTINGS_KEPT_PREVIOUS", msg: "刚才的修改没有生效，之前的配置正在运行" },
    ErrorSpec { code: "HY2_PIN_MISMATCH", msg: "线路证书已更新，请刷新订阅" },
    ErrorSpec { code: LINES_SKIPPED, msg: "有 N 条线路这次用不了，已略过" },
    ErrorSpec { code: "NO_SUCH_LINE", msg: "没有这条线路" },
    ErrorSpec {
        code: "LINE_INSECURE", msg: "这条线路不安全（无法确认对方服务器身份），已略过"
    },
    ErrorSpec { code: "LINE_NO_PIN", msg: "这条线路无法确认对方服务器身份，已略过" },
    ErrorSpec { code: "NO_SUCH_SUB", msg: "没有这个订阅" },
    ErrorSpec { code: "CANNOT_CHANGE", msg: "这项不能这样改" },
    ErrorSpec { code: "MANUAL_NODE_INVALID", msg: "手动节点参数无效" },
    ErrorSpec { code: "REAL_IP_DOMAINS_INVALID", msg: "请检查真实 IP 名单。最多填写 64 个完整域名或带星号的子域名后缀。" },
    ErrorSpec { code: "SPLIT_TUNNEL_INVALID", msg: "请检查共存网卡名称、私有网段和内网 DNS。网段不能重叠，内网 DNS 必须位于其中一个网段内。" },
    ErrorSpec { code: "SPLIT_TUNNEL_NEEDS_DNS", msg: "使用内网 DNS 时，请开启「统一处理应用的 DNS 查询」。" },
    ErrorSpec { code: "SPLIT_TUNNEL_ADAPTER_DOWN", msg: "指定的共存网卡不可用。请检查网卡名称及连接状态。" },
    ErrorSpec { code: "NO_SUB_URL", msg: "没有订阅链接" },
    ErrorSpec { code: "NOT_SELF_SOURCE", msg: "只有自建 VPS 订阅可以查看链接" },
    ErrorSpec { code: "IP_INFO_FAILED", msg: "查询归属失败，请检查网络后重试" },
    ErrorSpec { code: "REFRESH_KEPT_OLD", msg: "订阅里没有能用的线路，仍用之前的" },
    ErrorSpec { code: "OWN_NEEDS_URL", msg: "自己的订阅需要填写订阅链接" },
    ErrorSpec { code: "EMPTY_INPUT", msg: "请先粘贴订阅链接或线路链接" },
    ErrorSpec { code: "NO_OWN_SUB", msg: "请先导入自己的 ofVPN 订阅" },
    ErrorSpec { code: "ISP_INPUT", msg: "请把地址和端口填完整" },
    ErrorSpec { code: "ISP_EXIT_NODE_MISSING", msg: "请先选择一条订阅线路作为链式出口" },
    ErrorSpec { code: "ISP_EXIT_NODE_UNAVAILABLE", msg: "所选出口线路不存在或所属订阅已停用" },
    ErrorSpec { code: "ISP_ENTRY_GROUP_MISSING", msg: "所选入口策略组不存在" },
    ErrorSpec { code: "ISP_SCOPE_NO_OWN", msg: "当前没有已启用的自建订阅，请将作用范围切换为「指定订阅」或「全部线路」" },
    ErrorSpec { code: "ISP_SCOPE_NO_SOURCES", msg: "请至少选择一个已启用的入口订阅来源" },
    ErrorSpec { code: "ISP_SCOPE_NO_ENABLED", msg: "请先导入并启用至少一个订阅来源" },
    ErrorSpec { code: "TEST_BUSY", msg: "正在测速，请等待完成或先取消" },
    ErrorSpec { code: "NODE_UNAVAILABLE", msg: "这条线路不存在或当前不可用，请刷新线路列表" },
    ErrorSpec { code: "CF_EMPTY", msg: "没有测到能用的地址，请检查网络后再试" },
    ErrorSpec { code: "SWITCH_FAILED", msg: "没能换到这条线路，它这次用不了" },
    ErrorSpec { code: "NOT_CONNECTED", msg: "还没有连接。连接后才能看这台电脑上的连接" },
    ErrorSpec { code: "PROFILE_NAME", msg: "方案名字不能为空，也不要超过 40 个字" },
    ErrorSpec { code: "NO_SUCH_PROFILE", msg: "没有这个方案" },
    ErrorSpec { code: "BACKUP_INVALID", msg: "这个备份文件读不了" },
    ErrorSpec { code: "BACKUP_PASSPHRASE_TOO_SHORT", msg: "备份口令至少需要 8 个字符" },
    ErrorSpec { code: "BACKUP_PASSPHRASE_REQUIRED", msg: "这个备份已加密，请输入备份口令" },
    ErrorSpec { code: "BACKUP_WRONG_PASSPHRASE", msg: "备份口令不正确，或备份文件已损坏" },
    ErrorSpec { code: "NO_LINK", msg: "这个链接已经处理过了" },
    ErrorSpec { code: "IMPORT_TOO_LARGE", msg: "这个订阅太大了（超过 4 MB），请用订阅链接而不是整份内容" },
    ErrorSpec { code: "BACKUP_WRITE", msg: "备份没能写到磁盘，请检查磁盘空间" },
    ErrorSpec { code: "UPDATE_CHECK_FAILED", msg: "检查更新失败，请检查网络或稍后重试" },
    ErrorSpec { code: "UPDATE_ARM64_UNAVAILABLE", msg: "此版本未提供 Windows ARM64 安装包，无法更新" },
    ErrorSpec { code: "UPDATE_SIG_INVALID", msg: "安装包安全校验未通过，为保护安全已拒绝更新" },
    ErrorSpec { code: "UPDATE_DOWNLOAD_FAILED", msg: "更新安装包下载失败，请检查网络后重试" },
    ErrorSpec { code: "UPDATE_NOT_READY", msg: "安装包尚未准备就绪，请先检查并下载更新" },
    ErrorSpec { code: "UPDATE_DISCONNECT_FAILED", msg: "安装更新前无法自动断开当前连接，请先手动断开再重试" },
    ErrorSpec { code: "UPDATE_INSTALL_FAILED", msg: "没能启动安装程序，请前往发布页手动下载安装" },
    ErrorSpec { code: "OPEN_URL_FAILED", msg: "无法打开浏览器链接，请稍后再试" },
    ErrorSpec { code: "CAGE_LAUNCH_FAILED", msg: "未能从隔离环境启动应用，请确认环境可用且浏览器或程序已安装" },
    ErrorSpec { code: "NO_SUCH_CAGE", msg: "找不到此隔离环境，请刷新后重试" },
    ErrorSpec { code: "UNKNOWN", msg: "出了点问题，请再试一次" },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserError {
    pub code: &'static str,
    pub msg: String,
    /// Log only. Never serialized to the UI.
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    General,
    Subscription,
    Upload,
    Core,
}

impl UserError {
    pub fn from_code(code: &'static str, detail: impl Into<String>) -> Self {
        let spec = get(code).unwrap_or_else(|| get("UNKNOWN").expect("UNKNOWN"));
        UserError { code: spec.code, msg: spec.msg.to_string(), detail: detail.into() }
    }
}

impl std::fmt::Display for UserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl Serialize for UserError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("UserError", 2)?;
        s.serialize_field("code", self.code)?;
        s.serialize_field("msg", &self.msg)?;
        s.end()
    }
}

/// Every code, in table order. CI walks this.
pub fn all() -> &'static [ErrorSpec] {
    ERRORS
}

pub fn get(code: &str) -> Option<&'static ErrorSpec> {
    ERRORS.iter().find(|e| e.code == code)
}

pub fn msg(code: &str) -> &'static str {
    get(code).map(|e| e.msg).unwrap_or("出了点问题，请再试一次")
}

pub fn lines_skipped(n: usize) -> UserError {
    let spec = get(LINES_SKIPPED).expect("LINES_SKIPPED");
    UserError { code: spec.code, msg: spec.msg.replace('N', &n.to_string()), detail: format!("skipped {n}") }
}

/// True when a sing-box log line is a Hysteria2 SPKI pin mismatch.
/// Callers must not suggest turning certificate checks off.
pub fn is_hy2_pin_mismatch(raw: &str) -> bool {
    let l = raw.to_ascii_lowercase();
    l.contains("certificate public key sha256 mismatch")
        || l.contains("certificate_public_key_sha256 mismatch")
        || (l.contains("public key") && l.contains("sha256") && l.contains("mismatch"))
}

/// Text for a failed `ofvpn-service install` (raw detail; classified by [`classify`]).
pub fn install_exit_message(code: u32) -> String {
    match code {
        crate::ipc::INSTALL_EXIT_LOCATION => {
            "核心服务安装失败：install location unsafe (not under Program Files)".into()
        }
        crate::ipc::INSTALL_EXIT_ACL => "核心服务安装失败：install dir not protected (ACL)".into(),
        crate::ipc::INSTALL_EXIT_OWNER_BUSY => "核心服务安装失败：owner busy (another user is connected)".into(),
        c => format!("核心服务安装失败（退出码 {c}）"),
    }
}

pub fn classify(raw: &str) -> UserError {
    classify_kind(raw, Kind::General)
}

pub fn classify_subscription(raw: &str) -> UserError {
    classify_kind(raw, Kind::Subscription)
}

pub fn classify_upload(raw: &str) -> UserError {
    classify_kind(raw, Kind::Upload)
}

pub fn classify_core(raw: &str) -> UserError {
    classify_kind(raw, Kind::Core)
}

fn classify_kind(raw: &str, kind: Kind) -> UserError {
    let s = raw.trim();
    let l = s.to_ascii_lowercase();
    if let Some(spec) = ERRORS.iter().find(|e| e.msg == s) {
        return UserError { code: spec.code, msg: spec.msg.to_string(), detail: s.to_string() };
    }
    if s.starts_with("有 ") && s.ends_with("条线路这次用不了，已略过") {
        return UserError { code: LINES_SKIPPED, msg: s.to_string(), detail: s.to_string() };
    }
    let code = pick_code(&l, kind);
    if code == "CONFLICT_TUN_ADAPTER" {
        if let Some(msg) = extract_friendly_conflict_msg(s, &l, "conflict: tun:") {
            return UserError { code, msg: msg.to_string(), detail: s.to_string() };
        }
    } else if code == "CONFLICT_EXTERNAL_PROXY" {
        if let Some(msg) = extract_friendly_conflict_msg(s, &l, "conflict: sysproxy:") {
            return UserError { code, msg: msg.to_string(), detail: s.to_string() };
        }
    }
    UserError::from_code(code, s.to_string())
}

/// 若 `conflict: tun:` / `conflict: sysproxy:` 之后已包含面向用户的中文冲突提示（含“正在接管”），
/// 直接保留该精确句子作为展示文案，便于用户看到具体冲突的程序或网卡名称。
fn extract_friendly_conflict_msg<'a>(raw_trimmed: &'a str, lower: &str, prefix: &str) -> Option<&'a str> {
    let idx = lower.find(prefix)?;
    // `to_ascii_lowercase` 仅转换单字节 ASCII，字节偏移与原串完全对齐。
    let payload = raw_trimmed[idx + prefix.len()..].trim();
    payload.contains("正在接管").then_some(payload)
}

fn pick_code(l: &str, kind: Kind) -> &'static str {
    if is_hy2_pin_mismatch(l) {
        return "HY2_PIN_MISMATCH";
    }
    if l.contains("真实 ip 域名") {
        return "REAL_IP_DOMAINS_INVALID";
    }
    if l.contains("需要启用 dns 接管") {
        return "SPLIT_TUNNEL_NEEDS_DNS";
    }
    if l.contains("共存网卡") && l.contains("不存在或未连接") {
        return "SPLIT_TUNNEL_ADAPTER_DOWN";
    }
    if l.contains("共存配置") || l.contains("共存网段") || l.contains("共存网卡") || l.contains("企业 dns")
    {
        return "SPLIT_TUNNEL_INVALID";
    }
    if l.contains("install location unsafe") {
        return "SERVICE_LOCATION_UNSAFE";
    }
    if l.contains("install dir not protected") {
        return "SERVICE_DIR_UNSAFE";
    }
    if l.contains("owner busy") {
        return "SERVICE_OWNER_BUSY";
    }
    if l.contains("sha256 mismatch") || l.contains("refusing to run") {
        return "CORE_HASH_MISMATCH";
    }
    if l.contains("kill-switch") || l.contains("断网保护检查未通过") {
        return "KILLSWITCH_AUDIT";
    }
    if l.contains("无法通过境外加密 dns") || l.contains("dns lookup failed") || l.contains("resolve node") {
        return "NODE_DNS_FAILED";
    }
    if l.contains("no usable nodes") || l.contains("没有可用节点") {
        return "NO_USABLE_LINES";
    }
    if l.contains("no node is eligible") || l.contains("eligible for automatic") {
        return "NO_AUTO_LINE";
    }
    if l.contains("pinning needs") || l.contains("needs newer sing-box") {
        return "CORE_TOO_OLD";
    }
    if l.contains("openprocesstoken") || l.contains("gettokeninformation") || l.contains("convertsidtostringsidw") {
        return "WIN_ACCOUNT";
    }
    if l.contains("autostart:") {
        return "AUTOSTART_FAILED";
    }
    if l.contains("clipboard busy") || l.contains("globalalloc") || l.contains("clipboard not available") {
        return "CLIPBOARD_FAILED";
    }
    if l.contains("linux secret service unavailable") {
        return "LINUX_KEYRING";
    }
    if l.contains("secret store error")
        || l.contains("credread")
        || l.contains("credwrite")
        || l.contains("cryptprotect")
        || l.contains("cryptunprotect")
    {
        return "SECRET_STORE";
    }
    if l.contains("ofvpn service not reachable")
        || l.contains("核心服务没有响应")
        || l.contains("service not reachable")
    {
        return "SERVICE_NOT_RUNNING";
    }
    if l.contains("ipc message too large") || l.contains("service closed connection") || l.contains("bad request") {
        return "SERVICE_IPC";
    }
    if l.contains("core exited") || l.contains("core wait error") {
        return "PROTECTION_PAUSED";
    }
    if l.contains("内核版本设置无效") || l.contains("bad coreversion") {
        return "SETTINGS_CORRUPT";
    }
    if l.contains("conflict: tun:") {
        return "CONFLICT_TUN_ADAPTER";
    }
    if l.contains("conflict: sysproxy:") {
        return "CONFLICT_EXTERNAL_PROXY";
    }
    if l.contains("proxy port in use") {
        return "PROXY_PORT_IN_USE";
    }
    if l.contains("system proxy") {
        return "SYSPROXY_FAILED";
    }
    if l.contains("管理员授权") {
        return "SERVICE_INSTALL_DENIED";
    }
    if l.contains("核心服务安装失败") || l.contains("退出码") {
        return "SERVICE_INSTALL_FAILED";
    }
    if l.contains("not an ofvpn subscription") || l.contains("not ofvpn format") {
        return "SUB_NOT_OFVPN";
    }
    if l.contains("subscription url is malformed")
        || l.contains("redirect url is malformed")
        || l.contains("订阅地址格式不对")
    {
        return "SUB_URL_INCOMPLETE";
    }
    if l.contains("unsupported subscription url scheme") || l.contains("unsupported redirect url scheme") {
        return "SUB_URL_UNSUPPORTED_SCHEME";
    }
    if l.contains("redirect downgraded from https to http") {
        return "SUB_URL_HTTPS_DOWNGRADE";
    }
    if l.contains("must use https") || l.contains("只支持 https") {
        return "SUB_URL_NOT_HTTPS";
    }
    if l.contains("neither base64") || l.contains("not utf-8") || l.contains("decoded subscription is not") {
        return "SUB_UNRECOGNIZED";
    }
    if l.contains("upload key must be hex")
        || l.contains("bad upload key")
        || l.contains("至少 32 位十六进制")
        || (l.contains("32") && l.contains("hex"))
    {
        return "UPLOAD_KEY_FORMAT";
    }
    if l.contains("未设置上传密钥") || l.contains("upload key missing") {
        return "UPLOAD_KEY_MISSING";
    }
    if l.contains("没有自己的订阅") {
        return "NO_OWN_SUB";
    }
    if kind == Kind::Upload {
        return upload_code(l);
    }
    if let Some(code) = http_code(l, kind) {
        return code;
    }
    if l.contains("transport error") {
        return if kind == Kind::Core { "CORE_START_FAILED" } else { "SUB_UNREACHABLE" };
    }
    if kind == Kind::Core {
        if l.contains("authentication failed")
            || l.contains("auth failed")
            || l.contains("invalid uuid")
            || l.contains("password incorrect")
            || l.contains("unauthorized")
        {
            return "NODE_AUTH_FAILED";
        }
        if l.contains("connection refused")
            || l.contains("i/o timeout")
            || l.contains("timed out")
            || l.contains("no route to host")
            || l.contains("tls handshake")
        {
            return "NODE_UNREACHABLE";
        }
    }
    if kind == Kind::Core
        || l.contains("sing-box check")
        || l.contains("spawn core")
        || l.contains("cannot read core")
        || l.contains("write config")
        || l.contains("work dir")
        || l.contains("clash_api")
        || l.contains("clash api")
        || l.contains("内核没有启动")
    {
        return "CORE_START_FAILED";
    }
    if l.contains("没有这个节点") || l.contains("没有这条线路") {
        return "NO_SUCH_LINE";
    }
    if l.contains("没有这个订阅") {
        return "NO_SUCH_SUB";
    }
    if l.contains("没有订阅地址") || l.contains("没有订阅链接") {
        return "NO_SUB_URL";
    }
    "UNKNOWN"
}

fn upload_code(l: &str) -> &'static str {
    if let Some((code, cf)) = http_status(l) {
        if code == 401 || (code == 403 && !cf) {
            return "UPLOAD_KEY_WRONG";
        }
        return "UPLOAD_FAILED";
    }
    if l.contains("密钥") || l.contains("unauthorized") || l.contains("forbidden") {
        return "UPLOAD_KEY_WRONG";
    }
    "UPLOAD_FAILED"
}

fn http_code(l: &str, kind: Kind) -> Option<&'static str> {
    let (code, cf) = http_status(l)?;
    Some(match kind {
        Kind::Core => "CORE_START_FAILED",
        Kind::Upload => upload_code(l),
        Kind::Subscription | Kind::General => map_sub_http(code, cf),
    })
}

fn map_sub_http(code: u16, cf: bool) -> &'static str {
    if code == 401 || (code == 403 && !cf) {
        "SUB_TOKEN_INVALID"
    } else if code == 403 && cf {
        "SUB_TEMP_DENIED"
    } else if code == 404 {
        "SUB_NOT_FOUND"
    } else if (500..600).contains(&code) {
        "SUB_SERVER_ERROR"
    } else if (400..500).contains(&code) {
        "SUB_REJECTED"
    } else {
        "SUB_UNREACHABLE"
    }
}

/// `server returned HTTP 403` / `server returned HTTP 403 cf-ray` / `clash api HTTP 500`.
fn http_status(l: &str) -> Option<(u16, bool)> {
    let key = l
        .find("server returned http ")
        .map(|i| &l[i + "server returned http ".len()..])
        .or_else(|| l.find("clash api http ").map(|i| &l[i + "clash api http ".len()..]))?;
    let digits: String = key.chars().take_while(|c| c.is_ascii_digit()).collect();
    let code: u16 = digits.parse().ok()?;
    Some((code, key.contains("cf-ray")))
}

/// Short Chinese buckets for generator warnings. The English warning stays in `detail` / logs.
pub fn warning_bucket(warning: &str) -> &'static str {
    let l = warning.to_ascii_lowercase();
    // A policy group's pinned member is unrelated to certificate pinning.
    if l.starts_with("policy group '") && l.contains("fail-closed:") {
        "策略组出口不可用，将阻断匹配流量"
    } else if is_hy2_pin_mismatch(&l) {
        "线路证书已更新"
    } else if l.contains("insecure") || l.contains("certificate verification") {
        "不安全的线路"
    } else if l.contains("pin") || l.contains("certificate") || l.contains("1.15") {
        "无法确认服务器身份"
    } else if l.contains("foreign encrypted dns") {
        "境外加密 DNS 解析失败"
    } else if l.contains("reserved") || l.contains("duplicate") {
        "名称不可用"
    } else if l.contains("isp") {
        "固定出口只能走自己的线路"
    } else {
        "这次用不了"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_iterable_and_plain() {
        let mut seen = std::collections::BTreeSet::new();
        assert!(all().len() >= 40, "table shrunk");
        for e in all() {
            assert!(seen.insert(e.code), "duplicate code {}", e.code);
            assert!(!e.msg.is_empty(), "{}", e.code);
            assert!(!e.msg.contains("http://") && !e.msg.contains("https://"), "{}", e.code);
            let lower = e.msg.to_ascii_lowercase();
            for bad in [
                "parse error:",
                "unsupported:",
                "http error:",
                "io error:",
                "json error:",
                "secret store error:",
                "invalid input:",
                "password=",
                "token=",
            ] {
                assert!(!lower.contains(bad), "{} msg contains {bad}", e.code);
            }
        }
        assert!(get("UNKNOWN").is_some());
        assert_eq!(msg("SUB_TOKEN_INVALID"), "订阅已失效，请联系订阅提供方");
        assert_eq!(msg("HY2_PIN_MISMATCH"), "线路证书已更新，请刷新订阅");
        assert!(msg("PROTECTION_PAUSED").contains("点「断开」"));
    }

    #[test]
    fn serialize_drops_detail() {
        let u = UserError::from_code("SUB_TOKEN_INVALID", "http error: server returned HTTP 401 token=SECRET");
        let v = serde_json::to_value(&u).unwrap();
        assert_eq!(v["code"], "SUB_TOKEN_INVALID");
        assert_eq!(v["msg"], "订阅已失效，请联系订阅提供方");
        assert!(v.get("detail").is_none());
        let s = v.to_string();
        assert!(!s.contains("SECRET") && !s.contains("http error") && !s.contains("token"));
        assert_eq!(u.to_string(), u.msg);
    }

    #[test]
    fn maps_the_approved_table() {
        let sub = |s: &str| classify_subscription(s);
        assert_eq!(sub("http error: server returned HTTP 401").code, "SUB_TOKEN_INVALID");
        assert_eq!(sub("http error: server returned HTTP 403").code, "SUB_TOKEN_INVALID");
        assert_eq!(sub("http error: server returned HTTP 403 cf-ray").code, "SUB_TEMP_DENIED");
        assert_eq!(sub("HTTP error: server returned HTTP 403 CF-Ray").code, "SUB_TEMP_DENIED");
        assert_eq!(sub("http error: server returned HTTP 404").code, "SUB_NOT_FOUND");
        assert_eq!(sub("http error: server returned HTTP 503").code, "SUB_SERVER_ERROR");
        assert_eq!(sub("http error: server returned HTTP 429").code, "SUB_REJECTED");
        assert_eq!(sub("http error: transport error (ConnectionFailed)").code, "SUB_UNREACHABLE");
        assert_eq!(sub("invalid input: subscription URL is malformed").code, "SUB_URL_INCOMPLETE");
        assert_eq!(sub("invalid input: subscription URL must use https").code, "SUB_URL_NOT_HTTPS");
        assert!(msg("SUB_URL_NOT_HTTPS").contains("设置 → 高级"));
        assert!(msg("SUB_URL_NOT_HTTPS").contains("允许未加密的 HTTP 订阅链接"));
        assert_eq!(sub("invalid input: redirect target must use https").code, "SUB_URL_NOT_HTTPS");
        assert_eq!(sub("invalid input: redirect downgraded from https to http").code, "SUB_URL_HTTPS_DOWNGRADE");
        assert_eq!(sub("redirect downgraded from https to http").code, "SUB_URL_HTTPS_DOWNGRADE");
        let downgrade_msg = msg("SUB_URL_HTTPS_DOWNGRADE");
        assert!(downgrade_msg.contains("HTTPS") && downgrade_msg.contains("HTTP"), "{downgrade_msg}");
        assert!(!downgrade_msg.contains("设置 → 高级"), "{downgrade_msg}");
        assert!(!downgrade_msg.contains("允许未加密的 HTTP 订阅链接"), "{downgrade_msg}");
        assert_eq!(sub("invalid input: unsupported subscription URL scheme").code, "SUB_URL_UNSUPPORTED_SCHEME");
        assert_eq!(sub("invalid input: unsupported redirect URL scheme").code, "SUB_URL_UNSUPPORTED_SCHEME");
        assert_eq!(sub("parse error: subscription is neither base64 nor plain links").code, "SUB_UNRECOGNIZED");
        assert_eq!(sub("parse error: decoded subscription is not UTF-8").code, "SUB_UNRECOGNIZED");
        assert_eq!(classify("invalid input: no usable nodes").code, "NO_USABLE_LINES");
        assert_eq!(classify("invalid input: no node is eligible for automatic selection").code, "NO_AUTO_LINE");
        assert_eq!(
            classify("unsupported: certificate pinning needs sing-box >= 1.15.0, core is 1.14.4").code,
            "CORE_TOO_OLD"
        );
        assert_eq!(classify("断网保护检查未通过：strict_route").code, "KILLSWITCH_AUDIT");
        assert_eq!(classify("kill-switch audit failed: no tun inbound").code, "KILLSWITCH_AUDIT");
        assert_eq!(classify("core binary sha256 mismatch — refusing to run").code, "CORE_HASH_MISMATCH");
        assert_eq!(classify_core("sing-box check failed: bad json").code, "CORE_START_FAILED");
        assert_eq!(classify_core("cannot read core binary (NotFound)").code, "CORE_START_FAILED");
        assert_eq!(classify_core("fake service: validated, not started").code, "CORE_START_FAILED");
        assert_eq!(classify("core exited (exit status: 1)").code, "PROTECTION_PAUSED");
        assert_eq!(classify("core wait error: broken pipe").code, "PROTECTION_PAUSED");
        assert_eq!(classify("invalid input: ofVPN service not reachable (NotFound)").code, "SERVICE_NOT_RUNNING");
        assert_eq!(classify("核心服务没有响应").code, "SERVICE_NOT_RUNNING");
        assert_eq!(classify("invalid input: ipc message too large").code, "SERVICE_IPC");
        assert_eq!(classify_core("proxy port in use: 17890").code, "PROXY_PORT_IN_USE");
        assert_eq!(classify_core("system proxy: system proxy write failed (5)").code, "SYSPROXY_FAILED");
        assert_eq!(
            classify_core("需要管理员授权才能安装或修复 ofVPN 核心服务（UAC 被拒绝）").code,
            "SERVICE_INSTALL_DENIED"
        );
        assert_eq!(classify_core("核心服务安装失败（退出码 1）").code, "SERVICE_INSTALL_FAILED");
        assert_eq!(classify_core("核心服务安装失败（超时）").code, "SERVICE_INSTALL_FAILED");
        assert_eq!(classify("invalid input: service closed connection").code, "SERVICE_IPC");
        assert_eq!(classify("OpenProcessToken failed").code, "WIN_ACCOUNT");
        assert_eq!(classify("GetTokenInformation failed").code, "WIN_ACCOUNT");
        assert_eq!(classify("ConvertSidToStringSidW failed").code, "WIN_ACCOUNT");
        assert_eq!(classify("autostart: 5").code, "AUTOSTART_FAILED");
        assert_eq!(classify(&crate::user_error::install_exit_message(3)).code, "SERVICE_LOCATION_UNSAFE");
        assert_eq!(classify(&crate::user_error::install_exit_message(4)).code, "SERVICE_DIR_UNSAFE");
        assert_eq!(classify(&crate::user_error::install_exit_message(5)).code, "SERVICE_OWNER_BUSY");
        assert_eq!(classify(&crate::user_error::install_exit_message(1)).code, "SERVICE_INSTALL_FAILED");
        let e = classify_core(r"install dir not protected: C:\x: S-1-5-32-545 may modify it (access mask 0x1301bf)");
        assert_eq!(e.code, "SERVICE_DIR_UNSAFE");
        assert!(!e.msg.contains("S-1-5"));
        assert!(!classify("autostart: 5").msg.contains('5'));
        assert_eq!(classify("clipboard busy").code, "CLIPBOARD_FAILED");
        assert_eq!(classify("GlobalAlloc failed").code, "CLIPBOARD_FAILED");
        assert_eq!(classify_upload("http error: server returned HTTP 401").code, "UPLOAD_KEY_WRONG");
        assert_eq!(classify_upload("http error: server returned HTTP 403").code, "UPLOAD_KEY_WRONG");
        assert_eq!(classify_upload("http error: server returned HTTP 500").code, "UPLOAD_FAILED");
        assert_eq!(classify_upload("http error: transport error (TimedOut)").code, "UPLOAD_FAILED");
        assert_eq!(classify("invalid input: upload key must be hex").code, "UPLOAD_KEY_FORMAT");
        assert_eq!(classify("上传密钥应为至少 32 位十六进制").code, "UPLOAD_KEY_FORMAT");
        assert_eq!(classify("secret store error: CredWriteW failed (5)").code, "SECRET_STORE");
        assert!(!classify("secret store error: CredWriteW failed (5)").msg.contains("Cred"));
        assert_eq!(classify("内核版本设置无效").code, "SETTINGS_CORRUPT");
        assert_eq!(classify("certificate public key sha256 mismatch").code, "HY2_PIN_MISMATCH");
        assert_eq!(classify_core("tls: certificate_public_key_sha256 mismatch").code, "HY2_PIN_MISMATCH");
        assert!(!classify("certificate public key sha256 mismatch").msg.contains("insecure"));
        let skip = lines_skipped(3);
        assert_eq!(skip.code, "LINES_SKIPPED");
        assert_eq!(skip.msg, "有 3 条线路这次用不了，已略过");
        assert_eq!(warning_bucket("node 'a': skipped: certificate verification disabled (insecure)"), "不安全的线路");
        assert_eq!(
            warning_bucket("node 'a': skipped: ISP exit only chains through own nodes"),
            "固定出口只能走自己的线路"
        );
        assert_eq!(classify("无法通过境外加密 DNS 解析节点地址").code, "NODE_DNS_FAILED");
        assert_eq!(classify_core("inbound authentication failed").code, "NODE_AUTH_FAILED");
        assert_eq!(classify_core("dial tcp: i/o timeout").code, "NODE_UNREACHABLE");
        assert_eq!(
            msg("SUB_PROXY_UNAVAILABLE"),
            "代理连接不可用，未直连更新。请恢复代理后重试，或主动断开后手动更新。"
        );
        let sub_proxy_err = serde_json::to_value(UserError::from_code(
            "SUB_PROXY_UNAVAILABLE",
            "subscription fetch via proxy failed: raw detail",
        ))
        .unwrap();
        assert_eq!(sub_proxy_err["code"], "SUB_PROXY_UNAVAILABLE");
        assert_eq!(sub_proxy_err["msg"], "代理连接不可用，未直连更新。请恢复代理后重试，或主动断开后手动更新。");
        assert!(sub_proxy_err.get("detail").is_none());
        assert_eq!(classify_core("conflict: tun: Mihomo").code, "CONFLICT_TUN_ADAPTER");
        assert_eq!(
            classify_core("conflict: sysproxy: dead loopback proxy (127.0.0.1:7890)").code,
            "CONFLICT_EXTERNAL_PROXY"
        );
    }

    #[test]
    fn preserves_friendly_conflict_messages() {
        let tun = classify_core("conflict: tun: Clash Verge 正在接管网络，请先关闭");
        assert_eq!(tun.code, "CONFLICT_TUN_ADAPTER");
        assert_eq!(tun.msg, "Clash Verge 正在接管网络，请先关闭");

        let corp = classify_core("conflict: tun: 公司 VPN（GlobalProtect）正在接管全部流量，请先断开它");
        assert_eq!(corp.code, "CONFLICT_TUN_ADAPTER");
        assert_eq!(corp.msg, "公司 VPN（GlobalProtect）正在接管全部流量，请先断开它");

        let sysproxy = classify_core("conflict: sysproxy: Clash（127.0.0.1:7890）正在接管系统代理，请先关闭");
        assert_eq!(sysproxy.code, "CONFLICT_EXTERNAL_PROXY");
        assert_eq!(sysproxy.msg, "Clash（127.0.0.1:7890）正在接管系统代理，请先关闭");

        // 非用户友好中文提示仍回退到默认文案
        let fallback_tun = classify_core("conflict: tun: Mihomo");
        assert_eq!(fallback_tun.code, "CONFLICT_TUN_ADAPTER");
        assert_eq!(fallback_tun.msg, msg("CONFLICT_TUN_ADAPTER"));

        let fallback_sysproxy = classify_core("conflict: sysproxy: dead loopback proxy (127.0.0.1:7890)");
        assert_eq!(fallback_sysproxy.code, "CONFLICT_EXTERNAL_PROXY");
        assert_eq!(fallback_sysproxy.msg, msg("CONFLICT_EXTERNAL_PROXY"));
    }
}
