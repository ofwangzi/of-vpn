import { getLocale, type Locale } from './index.ts';

/** 与 crates/ofvpn-core/src/user_error.rs 中全部稳定错误码 1:1 对齐的英文翻译表。 */
export const ERROR_CODE_EN: Record<string, string> = {
  SUB_TOKEN_INVALID: 'Subscription is no longer valid. Contact your provider.',
  SUB_TEMP_DENIED: 'Subscription server temporarily denied access. Try again later.',
  SUB_NOT_FOUND: 'Subscription link is no longer valid.',
  SUB_SERVER_ERROR: 'Subscription server is temporarily unavailable. Try again later.',
  SUB_REJECTED: 'Subscription server rejected the request. Your link may have expired—check with your provider.',
  SUB_UNREACHABLE: 'Cannot reach the subscription server. Check your network, or connect VPN first if required.',
  SUB_PROXY_UNAVAILABLE: 'Proxy connection is unavailable; skipped direct fetch. Restore VPN or disconnect before refreshing.',
  SUB_URL_INCOMPLETE: 'Incomplete URL. Please copy the full link again.',
  NODE_DNS_FAILED: 'Could not resolve server addresses via foreign encrypted DNS (1.1.1.1 / 8.8.8.8). Refused to fall back to local DNS.',
  SUB_URL_NOT_HTTPS: 'Only HTTPS subscription URLs are allowed. To use an HTTP subscription, enable "Allow unencrypted HTTP subscription URLs" in Settings → Advanced.',
  SUB_URL_HTTPS_DOWNGRADE: 'This subscription redirected from HTTPS to an unencrypted HTTP address and was blocked for security.',
  SUB_URL_UNSUPPORTED_SCHEME: 'This subscription URL scheme is not supported. Please use a valid subscription link.',
  SUB_UNRECOGNIZED: 'Could not recognize subscription content. Check that you copied a valid subscription or line link.',
  SUB_NOT_OFVPN: 'This is not a self-hosted ofVPN subscription. Uncheck the option and import again.',
  NO_USABLE_LINES: 'No usable lines available. Import a subscription or enable a disabled one.',
  NO_AUTO_LINE: 'No lines eligible for Auto selection. Pick a line manually or enable "Include in Auto" on a source.',
  NO_AUTO_LINES: 'No secure lines eligible for Auto selection. Pick a line manually.',
  CORE_TOO_OLD: 'Update ofVPN to use this line.',
  KILLSWITCH_AUDIT: 'Security audit failed; connection blocked to protect your traffic. Update or reinstall ofVPN.',
  CORE_HASH_MISMATCH: 'Core binary integrity check failed and launch was blocked. Reinstall ofVPN.',
  CORE_START_FAILED: 'Core service failed to start. Restart Windows and retry, or export diagnostics.',
  NODE_AUTH_FAILED: 'Node authentication failed. Refresh your subscription to verify credentials.',
  NODE_UNREACHABLE: 'Node server timed out or handshake failed. Try another line.',
  PROTECTION_PAUSED: 'All lines are unreachable; internet access is paused for your protection. Click "Disconnect" to restore normal access.',
  SERVICE_NOT_RUNNING: 'Core service is not running.',
  SERVICE_IPC: 'Core service communication error. Please try again.',
  SERVICE_INSTALL_DENIED: 'Administrator permission was denied. The core service was not modified. Click "Install / Repair Service" and choose "Yes" in UAC.',
  SERVICE_INSTALL_FAILED: 'Core service installation or repair failed. Retry, or reinstall ofVPN.',
  PROXY_PORT_IN_USE: 'Local proxy port is already in use. Change the port under Traffic Takeover.',
  SYSPROXY_FAILED: 'Failed to apply Windows system proxy; connection stopped. Consider switching to TUN mode.',
  CONFLICT_TUN_ADAPTER: 'Another proxy client TUN adapter is active. Close or disconnect it first to avoid double-TUN conflicts.',
  CONFLICT_EXTERNAL_PROXY: 'Another system proxy is active. Close other proxy apps or clear Windows system proxy settings first.',
  SERVICE_LOCATION_UNSAFE: 'ofVPN is not installed under Program Files; service installation was refused for security. Use the official installer.',
  SERVICE_OWNER_BUSY: 'The core service is currently active for another Windows account. Disconnect there or restart Windows first.',
  SERVICE_DIR_UNSAFE: 'Installation folder permissions are unsafe; connection refused. Run "Install / Repair Service" or reinstall ofVPN.',
  WIN_ACCOUNT: 'Could not read current Windows account info. Sign in with your user account and retry.',
  AUTOSTART_FAILED: 'Could not update Windows startup setting. Please try again.',
  CLIPBOARD_FAILED: 'Failed to copy to clipboard. Please try again.',
  UPLOAD_KEY_WRONG: 'Failed to upload speed test results: invalid upload key.',
  UPLOAD_KEY_MISSING: 'No upload key saved yet. Save it under Advanced settings first.',
  UPLOAD_FAILED: 'Upload failed.',
  UPLOAD_KEY_FORMAT: 'Invalid upload key format. Copy the complete key provided by your server.',
  SECRET_STORE: 'Could not securely save credentials locally. Retry or restart Windows.',
  SETTINGS_CORRUPT: 'Settings file is corrupted. Use "Reset Defaults" in Settings.',
  SETTINGS_NOT_APPLIED: 'The changes could not be applied.',
  SETTINGS_KEPT_PREVIOUS: 'The changes could not be applied. The previous configuration is running.',
  REAL_IP_DOMAINS_INVALID: 'Check the real IP list. Enter up to 64 full domain names or wildcard suffixes.',
  SPLIT_TUNNEL_INVALID: 'Check the adapter name, private networks and private DNS. Network ranges must not overlap, and private DNS must be inside one of them.',
  SPLIT_TUNNEL_NEEDS_DNS: 'Enable app DNS interception to use the private DNS server.',
  SPLIT_TUNNEL_ADAPTER_DOWN: 'The coexistence adapter is unavailable. Check its name and connection status.',
  HY2_PIN_MISMATCH: 'Line certificate has changed. Please refresh your subscription.',
  LINES_SKIPPED: 'Some lines could not be used and were skipped.',
  NO_SUCH_LINE: 'Line not found.',
  LINE_INSECURE: 'Skipped insecure line (server certificate cannot be verified).',
  LINE_NO_PIN: 'Skipped line (server identity cannot be verified).',
  NO_SUCH_SUB: 'Subscription not found.',
  CANNOT_CHANGE: 'This setting cannot be changed as requested.',
  MANUAL_NODE_INVALID: 'Please check the manual node fields.',
  NO_SUB_URL: 'No subscription URL saved.',
  NOT_SELF_SOURCE: 'Only self-hosted VPS subscriptions can reveal their URL.',
  IP_INFO_FAILED: 'Failed to look up IP location. Check your network and retry.',
  REFRESH_KEPT_OLD: 'Subscription returned no usable lines; kept previous lines.',
  OWN_NEEDS_URL: 'Self-hosted subscriptions require a subscription URL.',
  EMPTY_INPUT: 'Paste a subscription URL or share links first.',
  NO_OWN_SUB: 'Import your self-hosted ofVPN subscription first.',
  ISP_INPUT: 'Enter a valid server address and port.',
  ISP_EXIT_NODE_MISSING: 'Select a subscription line as the chained exit first.',
  ISP_EXIT_NODE_UNAVAILABLE: 'The selected exit line does not exist or its subscription is disabled.',
  ISP_ENTRY_GROUP_MISSING: 'The selected entry policy group does not exist.',
  ISP_SCOPE_NO_OWN: 'No enabled self-hosted subscription found. Switch entry scope to "Selected Sources" or "All Lines".',
  ISP_SCOPE_NO_SOURCES: 'Select at least one enabled entry subscription source.',
  ISP_SCOPE_NO_ENABLED: 'Import and enable at least one subscription source first.',
  TEST_BUSY: 'A speed test is already running. Wait for it to finish or cancel it first.',
  NODE_UNAVAILABLE: 'This line is unavailable or no longer exists. Refresh your line list.',
  CF_EMPTY: 'No usable Cloudflare IPs found. Check your network and retry.',
  SWITCH_FAILED: 'Could not switch to this line; it is currently unavailable.',
  NOT_CONNECTED: 'Not connected yet. Connect first to view active connections.',
  PROFILE_NAME: 'Profile name cannot be empty or exceed 40 characters.',
  NO_SUCH_PROFILE: 'Profile not found.',
  BACKUP_INVALID: 'Could not read this backup file.',
  BACKUP_PASSPHRASE_TOO_SHORT: 'Backup passphrase must be at least 8 characters.',
  BACKUP_PASSPHRASE_REQUIRED: 'This backup is encrypted. Enter its passphrase to restore.',
  BACKUP_WRONG_PASSPHRASE: 'Incorrect backup passphrase, or the backup file is damaged.',
  NO_LINK: 'This link has already been handled.',
  IMPORT_TOO_LARGE: 'Subscription content exceeds 4 MB. Use a subscription URL instead.',
  BACKUP_WRITE: 'Failed to write backup to disk. Check available disk space.',
  UPDATE_CHECK_FAILED: 'Update check failed. Check your network or try again later.',
  UPDATE_ARM64_UNAVAILABLE: 'Cannot update because this release has no Windows ARM64 installer.',
  UPDATE_SIG_INVALID: 'Installer signature verification failed; update blocked for your security.',
  UPDATE_DOWNLOAD_FAILED: 'Failed to download update installer. Check your network and retry.',
  UPDATE_NOT_READY: 'Update installer is not ready yet. Check and download the update first.',
  UPDATE_DISCONNECT_FAILED: 'Could not disconnect before installing update. Disconnect manually and retry.',
  UPDATE_INSTALL_FAILED: 'Failed to launch installer. Download it manually from the Releases page.',
  OPEN_URL_FAILED: 'Could not open browser link. Please try again later.',
  CAGE_LAUNCH_FAILED: 'Could not launch this app inside the cage. Make sure the cage is connected and the browser or program is installed.',
  NO_SUCH_CAGE: 'That cage no longer exists. Refresh and try again.',
  AI_GUARD_NO_LINE: 'Select a fixed line for AI Leak Guard first.',
  AI_GUARD_INVALID_LINE: 'AI Leak Guard requires a concrete node or fixed ISP exit; automatic selection and policy groups are not allowed.',
  AI_GUARD_NOT_ENABLED: 'AI Leak Guard is not enabled.',
  AI_GUARD_NO_PENDING_IP: 'There is no pending exit IP change to confirm.',
  AI_GUARD_NO_OBSERVED_IP: 'No new exit IP was detected.',
  AI_GUARD_UNKNOWN_REGION: 'Cannot align timezone and region for an unknown region.',
  AI_GUARD_NO_LOCALE_SNAPSHOT: 'No saved timezone and region snapshot to restore.',
  UNKNOWN: 'Something went wrong. Please try again.',
};

/** 后端（Rust / Mock）发出的静态中文 Toast 与错误提示 → 英文精确映射表。 */
const EXACT_EN: Record<string, string> = {
  'WireGuard 本地地址需为 1–8 个': 'Enter 1 to 8 WireGuard local addresses.',
  'WireGuard 本地地址无效或重复': 'WireGuard local addresses must be valid and unique.',
  '开启 AI 防泄露时需要启用 DNS 接管': 'DNS interception is required while AI Leak Guard is enabled.',
  // UserError 中文正文兜底（当只拿到 msg 字符串而无 code 时）
  '订阅已失效，请联系订阅提供方': ERROR_CODE_EN.SUB_TOKEN_INVALID,
  '订阅服务器暂时拒绝访问，请稍后再试': ERROR_CODE_EN.SUB_TEMP_DENIED,
  '订阅链接已失效': ERROR_CODE_EN.SUB_NOT_FOUND,
  '订阅服务器暂时出问题了，稍后再试': ERROR_CODE_EN.SUB_SERVER_ERROR,
  '订阅服务器拒绝了，订阅可能已过期或链接不对。请向提供方确认': ERROR_CODE_EN.SUB_REJECTED,
  '连不上订阅服务器。请检查网络；如果需要先连 VPN 才能打开，请先连接再更新': ERROR_CODE_EN.SUB_UNREACHABLE,
  '代理连接不可用，未直连更新。请恢复代理后重试，或主动断开后手动更新。': ERROR_CODE_EN.SUB_PROXY_UNAVAILABLE,
  '链接不完整，请重新复制': ERROR_CODE_EN.SUB_URL_INCOMPLETE,
  '无法通过境外加密 DNS（1.1.1.1、8.8.8.8 等）解析节点地址，已拒绝连接，不会改用国内 DNS。请检查网络后重试。': ERROR_CODE_EN.NODE_DNS_FAILED,
  '当前仅允许 HTTPS 订阅链接。如需使用 HTTP 订阅，请到「设置 → 高级」开启「允许未加密的 HTTP 订阅链接」': ERROR_CODE_EN.SUB_URL_NOT_HTTPS,
  '订阅链接从 HTTPS 重定向到了未加密的 HTTP 地址，为保护安全已拦截': ERROR_CODE_EN.SUB_URL_HTTPS_DOWNGRADE,
  '不支持这种订阅链接协议，请使用有效的订阅链接': ERROR_CODE_EN.SUB_URL_UNSUPPORTED_SCHEME,
  '请用 https 开头的链接': ERROR_CODE_EN.SUB_URL_NOT_HTTPS,
  '没认出这是订阅内容。请确认复制的是订阅链接或线路链接': ERROR_CODE_EN.SUB_UNRECOGNIZED,
  '这不是 ofVPN 官方订阅，请取消勾选后再导入': ERROR_CODE_EN.SUB_NOT_OFVPN,
  '没有能用的线路。请先导入订阅，或者打开已停用的订阅': ERROR_CODE_EN.NO_USABLE_LINES,
  '没有可以自动选择的线路。请手动选一条，或者在订阅里打开『参与自动选择』': ERROR_CODE_EN.NO_AUTO_LINE,
  '当前没有可自动选择的安全线路，请手动选择': ERROR_CODE_EN.NO_AUTO_LINES,
  '这条线路不存在或当前不可用，请刷新线路列表': ERROR_CODE_EN.NODE_UNAVAILABLE,
  '请先选择一条订阅线路作为链式出口': ERROR_CODE_EN.ISP_EXIT_NODE_MISSING,
  '所选入口策略组不存在': ERROR_CODE_EN.ISP_ENTRY_GROUP_MISSING,
  '当前没有已启用的自建订阅，请将作用范围切换为「指定订阅」或「全部线路」': ERROR_CODE_EN.ISP_SCOPE_NO_OWN,
  '请至少选择一个已启用的入口订阅来源': ERROR_CODE_EN.ISP_SCOPE_NO_SOURCES,
  '请先导入并启用至少一个订阅来源': ERROR_CODE_EN.ISP_SCOPE_NO_ENABLED,
  '这个备份里没有它的订阅链接，重新填写后再打开': 'This backup does not include the subscription URL. Re-enter it and enable the source.',
  '备份口令至少需要 8 个字符': ERROR_CODE_EN.BACKUP_PASSPHRASE_TOO_SHORT,
  '这个备份已加密，请输入备份口令': ERROR_CODE_EN.BACKUP_PASSPHRASE_REQUIRED,
  '备份口令不正确，或备份文件已损坏': ERROR_CODE_EN.BACKUP_WRONG_PASSPHRASE,
  '需要更新 ofVPN 才能用这条线路': ERROR_CODE_EN.CORE_TOO_OLD,
  '安全检查没通过，为了保护你没有连接。请更新或重新安装 ofVPN': ERROR_CODE_EN.KILLSWITCH_AUDIT,
  '连接组件文件被改动或损坏，为了安全已停止。请重新安装 ofVPN': ERROR_CODE_EN.CORE_HASH_MISMATCH,
  '连接组件没能启动。请重启电脑后再试；还不行请导出诊断信息': ERROR_CODE_EN.CORE_START_FAILED,
  '节点鉴权或密钥校验失败，请刷新订阅核对账号凭证': ERROR_CODE_EN.NODE_AUTH_FAILED,
  '节点服务器连接超时或握手失败，请切换其它线路后重试': ERROR_CODE_EN.NODE_UNREACHABLE,
  '所有线路都连不上，已暂停上网保护你。点「断开」可恢复普通上网。': ERROR_CODE_EN.PROTECTION_PAUSED,
  '连接组件没在运行': ERROR_CODE_EN.SERVICE_NOT_RUNNING,
  '连接组件出了点问题，请再试一次': ERROR_CODE_EN.SERVICE_IPC,
  '没有得到管理员授权，核心服务没有安装或修复，电脑上什么都没改。需要时再点「安装/修复核心服务」，并在 Windows 弹窗里选「是」': ERROR_CODE_EN.SERVICE_INSTALL_DENIED,
  '核心服务没能安装或修复。请再点一次「安装/修复核心服务」；还不行请重新安装 ofVPN': ERROR_CODE_EN.SERVICE_INSTALL_FAILED,
  '核心服务安装或修复失败，请再次尝试；若仍异常，请重新安装 ofVPN': ERROR_CODE_EN.SERVICE_INSTALL_FAILED,
  '本机代理端口被别的程序占用了，请在「流量接管」里换一个端口再连接': ERROR_CODE_EN.PROXY_PORT_IN_USE,
  '没能设置 Windows 系统代理，已停止连接。可以改用「虚拟网卡」模式': ERROR_CODE_EN.SYSPROXY_FAILED,
  '检测到其他代理软件的虚拟网卡正在运行，直接连接会导致双网卡套娃和严重高延迟。请先关闭或断开其他代理客户端后再连接。': ERROR_CODE_EN.CONFLICT_TUN_ADAPTER,
  '检测到系统已开启其他代理（或残留失效代理），继续使用虚拟网卡会导致应用走错代理或拒绝连接。请先关闭其他代理软件或清空 Windows 系统代理后再连接。': ERROR_CODE_EN.CONFLICT_EXTERNAL_PROXY,
  '线路证书已更新，请刷新订阅': ERROR_CODE_EN.HY2_PIN_MISMATCH,
  '刚才的修改没有生效': ERROR_CODE_EN.SETTINGS_NOT_APPLIED,
  '刚才的修改没有生效，之前的配置正在运行': ERROR_CODE_EN.SETTINGS_KEPT_PREVIOUS,
  '这条线路不安全（无法确认对方服务器身份），已略过': ERROR_CODE_EN.LINE_INSECURE,
  '这条线路无法确认对方服务器身份，已略过': ERROR_CODE_EN.LINE_NO_PIN,
  '这条线路没有加密（明文传输），已略过': 'Skipped unencrypted (plaintext) line.',
  '没有这个订阅': ERROR_CODE_EN.NO_SUCH_SUB,
  '只有自建 VPS 订阅可以查看链接': ERROR_CODE_EN.NOT_SELF_SOURCE,
  '不是自建订阅': ERROR_CODE_EN.NOT_SELF_SOURCE,
  '订阅里没有能用的线路，仍用之前的': ERROR_CODE_EN.REFRESH_KEPT_OLD,
  '自己的订阅需要填写订阅链接': ERROR_CODE_EN.OWN_NEEDS_URL,
  '请先粘贴订阅链接或线路链接': ERROR_CODE_EN.EMPTY_INPUT,
  '请把地址和端口填完整': ERROR_CODE_EN.ISP_INPUT,
  '没有测到能用的地址，请检查网络后再试': ERROR_CODE_EN.CF_EMPTY,
  '没能换到这条线路，它这次用不了': ERROR_CODE_EN.SWITCH_FAILED,
  '还没有连接。连接后才能看这台电脑上的连接': ERROR_CODE_EN.NOT_CONNECTED,
  '方案名字不能为空，也不要超过 40 个字': ERROR_CODE_EN.PROFILE_NAME,
  '方案最多 20 个': 'You can save at most 20 profiles.',
  '没有这个方案': ERROR_CODE_EN.NO_SUCH_PROFILE,
  '找不到这个方案': ERROR_CODE_EN.NO_SUCH_PROFILE,
  '这个备份文件读不了': ERROR_CODE_EN.BACKUP_INVALID,
  '备份文件超过 8 MB': 'Backup file exceeds 8 MB.',
  '加密备份文件超过 12 MB': 'Encrypted backup file exceeds 12 MB.',
  '无法读取本机存储，未更改任何备份或设置': 'Could not read local storage. No backups or settings were changed.',
  '本机数据缺失，未导出备份': 'Local data is missing. No backup was exported.',
  '无法生成备份加密参数': 'Could not generate encryption parameters for the backup.',
  '备份加密失败': 'Could not encrypt the backup.',
  '备份没有恢复，已保留原来的设置和密钥': 'Restore failed. Your original settings and keys were preserved.',
  '恢复失败，部分设置或密钥未能还原，请保留备份文件并重试':
    'Restore failed. Some settings or keys could not be restored. Keep the backup file and try again.',
  '这不是一个有效的 JSON 文件': 'This is not a valid JSON file.',
  '不是 ofVPN 的备份文件': 'This is not an ofVPN backup file.',
  '检查更新失败，请检查网络或稍后重试': ERROR_CODE_EN.UPDATE_CHECK_FAILED,
  '此版本未提供 Windows ARM64 安装包，无法更新': ERROR_CODE_EN.UPDATE_ARM64_UNAVAILABLE,
  '安装包安全校验未通过，为保护安全已拒绝更新': ERROR_CODE_EN.UPDATE_SIG_INVALID,
  '更新安装包下载失败，请检查网络后重试': ERROR_CODE_EN.UPDATE_DOWNLOAD_FAILED,
  '安装包尚未准备就绪，请先检查并下载更新': ERROR_CODE_EN.UPDATE_NOT_READY,
  '安装更新前无法自动断开当前连接，请先手动断开再重试': ERROR_CODE_EN.UPDATE_DISCONNECT_FAILED,
  '没能启动安装程序，请前往发布页手动下载安装': ERROR_CODE_EN.UPDATE_INSTALL_FAILED,

  // 连接状态、网络与系统通知 Toast
  '已恢复连接': 'Connection restored',
  '断网保护已恢复': 'Kill switch protection restored',
  '断网保护已失效': 'Kill switch protection lost',
  '后台服务异常，节点断开时流量可能直接出去。请断开后重新连接；仍不行请修复服务。':
    'Background service issue detected; traffic may leak if the line drops. Disconnect and reconnect, or repair the service.',
  '系统代理被其他程序改掉了': 'System proxy was modified by another app',
  '走系统代理的应用现在可能不经过 ofVPN。点横幅里的「恢复」重新接管。':
    'Apps using the system proxy may bypass ofVPN. Click "Restore" on the banner to take over again.',
  '没能还原系统代理': 'Could not restore system proxy',
  '请在 Windows 设置 → 网络和 Internet → 代理 里关闭「使用代理服务器」。':
    'Turn off "Use a proxy server" in Windows Settings → Network & internet → Proxy.',
  '这台电脑没有可用的 IPv6': 'No usable IPv6 route on this computer',
  '已按 IPv4 连接。设置里的「使用 IPv6」保持开启，网络恢复 IPv6 后下次连接自动生效':
    'Connected over IPv4. "Use IPv6" stays enabled and will resume automatically once IPv6 is available.',
  '节点地址经国内加密 DNS 解析': 'Server addresses resolved via domestic encrypted DNS',
  '境外加密 DNS 不可达，本次节点域名由阿里 DNS（223.5.5.5 / 223.6.6.6）解析，国内 DNS 服务商可见节点域名。连接建立后会自动经隧道重新解析替换。':
    'Foreign encrypted DNS was unreachable, so server domains were resolved via AliDNS (223.5.5.5). They will be re-resolved through the tunnel once connected.',
  '核心服务已安装好': 'Core service installed',
  '可以连接了。': 'Ready to connect.',
  '没能确认连接已断开': 'Could not confirm disconnect',
  '后台服务未确认停止，系统代理仍保留。请重试断开，或修复服务后再试。':
    'The background service did not confirm stop and system proxy remains active. Retry disconnecting or repair the service.',

  // 优选 IP 与测速 Toast
  '优选 IP 已更新': 'Optimized IPs updated',
  '仅测 Cloudflare 官方 IP 段，保留前 5 个': 'Tested official Cloudflare IP ranges; kept the top 5',
  '已取消测速': 'Speed test cancelled',
  '已经测到的结果不会保存': 'Partial results will not be saved',
  '正在测速，请等待完成或先取消': 'A speed test is already running. Wait for it to finish or cancel it first.',
  '线路测速已停止': 'Line latency test stopped',
  '已保留完成的延迟结果': 'Completed latency results were kept',
  '已取消线路测速': 'Line latency test cancelled',
  '线路延迟测试完成': 'Line latency test complete',
  '线路测速完成': 'Line latency test complete',

  // 策略组、开机启动与更新 Toast
  '已切换策略组出口': 'Policy group exit switched',
  '已保持当前出口': 'Kept current exit',
  '开机自动连接已跳过': 'Startup auto-connect skipped',
  '开机自动连接失败': 'Startup auto-connect failed',
  '这个链接打不开': 'Cannot open this link',
  '链接里的订阅地址不完整，请让提供方重新复制一次':
    'The subscription URL in the link is incomplete. Ask your provider to copy it again.',
  '已是最新版本': 'Already up to date',
  '新版本已就绪': 'Update ready to install',
  '发现新版本并已就绪': 'New version downloaded and ready',
  '演示模式下不会退出或启动安装程序': 'Preview mode does not quit or launch the installer.',
  '已准备反馈页面（演示模式）': 'Feedback page prepared (preview mode)',
  '已准备发行说明页面（演示模式）': 'Release notes page prepared (preview mode)',

  // AI 防泄露（AI Guard）后端文案、错误与地区/语言标签
  '请选择一条固定的 AI 线路': ERROR_CODE_EN.AI_GUARD_NO_LINE,
  'AI 防泄露只能选择具体单节点或固定 ISP 出口，不能选择自动选择或策略组': ERROR_CODE_EN.AI_GUARD_INVALID_LINE,
  'AI 防泄露未开启': ERROR_CODE_EN.AI_GUARD_NOT_ENABLED,
  '当前没有待确认的出口 IP 变更': ERROR_CODE_EN.AI_GUARD_NO_PENDING_IP,
  '未检测到新的出口 IP': ERROR_CODE_EN.AI_GUARD_NO_OBSERVED_IP,
  '未知地区不允许对齐': ERROR_CODE_EN.AI_GUARD_UNKNOWN_REGION,
  '当前没有可还原的时区和地区原始快照': ERROR_CODE_EN.AI_GUARD_NO_LOCALE_SNAPSHOT,
  '固定 ISP 出口': 'Fixed ISP Exit',
  '外部代理': 'External proxy',
  'AI 已断开': 'AI Disconnected',
  '已断开连接以保持 AI 防泄露阻断': 'Disconnected to keep AI Leak Guard blocked',
  '无管理员权限关闭 Windows 自动时区开关（tzautoupdate），请确认核心服务已运行或手动关闭系统「自动设置时区」':
    'No administrator permission to disable Windows automatic timezone (tzautoupdate); ensure the core service is running or disable "Set time zone automatically" in Windows Settings.',
  '无管理员权限还原 Windows 自动时区开关（tzautoupdate），请确认核心服务已运行或手动调整系统「自动设置时区」':
    'No administrator permission to restore Windows automatic timezone (tzautoupdate); ensure the core service is running or adjust "Set time zone automatically" in Windows Settings.',
  '未选择 AI 固定线路': 'No AI fixed line selected',
  '未选择 AI 固定线路。线路恢复前，AI 服务不会切换线路，也不会直连。':
    'No AI fixed line selected. AI services will not switch lines or connect directly.',
  // locale_align.rs 地区标签与区域格式展示名
  '美国 · 洛杉矶': 'United States · Los Angeles',
  '美国 · 圣何塞': 'United States · San Jose',
  '美国 · 旧金山': 'United States · San Francisco',
  '美国 · 西雅图': 'United States · Seattle',
  '美国 · 凤凰城': 'United States · Phoenix',
  '美国 · 丹佛': 'United States · Denver',
  '美国 · 芝加哥': 'United States · Chicago',
  '美国 · 达拉斯': 'United States · Dallas',
  '美国 · 纽约': 'United States · New York',
  '美国 · 阿什本': 'United States · Ashburn',
  '美国 · 迈阿密': 'United States · Miami',
  '日本 · 大阪': 'Japan · Osaka',
  '日本 · 东京': 'Japan · Tokyo',
  '新加坡': 'Singapore',
  '英国 · 伦敦': 'United Kingdom · London',
  '德国 · 法兰克福': 'Germany · Frankfurt',
  '中国香港': 'Hong Kong',
  '中国台湾 · 台北': 'Taiwan · Taipei',
  '韩国 · 首尔': 'South Korea · Seoul',
  '加拿大 · 温哥华': 'Canada · Vancouver',
  '加拿大 · 多伦多': 'Canada · Toronto',
  '澳大利亚 · 悉尼': 'Australia · Sydney',
  '法国 · 巴黎': 'France · Paris',
  '荷兰 · 阿姆斯特丹': 'Netherlands · Amsterdam',
  '英语（美国）': 'English (US)',
  '日语（日本）': 'Japanese (Japan)',
  '英语（新加坡）': 'English (Singapore)',
  '英语（英国）': 'English (UK)',
  '德语（德国）': 'German (Germany)',
  '中文（香港）': 'Chinese (Hong Kong)',
  '中文（台湾）': 'Chinese (Taiwan)',
  '韩语（韩国）': 'Korean (South Korea)',
  '英语（加拿大）': 'English (Canada)',
  '英语（澳大利亚）': 'English (Australia)',
  '法语（法国）': 'French (France)',
  '荷兰语（荷兰）': 'Dutch (Netherlands)',
};

/** 按稳定错误码返回对应英文提示（中文模式返回 null，交由后端中文文案原样展示）。 */
export function trErrorCode(code: string | null | undefined, locale: Locale = getLocale()): string | null {
  if (!code || locale === 'zh-CN') return null;
  return ERROR_CODE_EN[code] ?? null;
}

/** 映射导入预览中被跳过的协议名或原因（如 xhttp 传输暂不支持、未知）。 */
export function trSkippedLabel(label: string, locale: Locale = getLocale()): string {
  if (!label || locale === 'zh-CN') return label;
  const s = label.trim();
  if (s === 'xhttp 传输暂不支持') return 'xhttp transport not supported';
  if (s === '未知') return 'Unknown';
  return label;
}

/** 映射导入预览中被忽略的订阅字段名（如 Clash YAML 的分流规则等）。 */
export function trIgnoredPart(part: string, locale: Locale = getLocale()): string {
  if (!part || locale === 'zh-CN') return part;
  const s = part.trim();
  if (s === '分流规则') return 'routing rules';
  if (s === '代理提供者') return 'proxy providers';
  if (s === 'DNS 配置') return 'DNS settings';
  if (s === '脚本') return 'scripts';
  return part;
}

/** 后端配置生成警告分桶（user_error::warning_bucket）中文 → 英文映射。 */
const WARNING_BUCKET_EN: Record<string, string> = {
  '策略组出口不可用，将阻断匹配流量': 'Policy group unavailable. Matching traffic will be blocked.',
  '已钉定出口 IP': 'Pinned exit IP',
  '线路证书已更新': 'Line certificate changed',
  '不安全的线路': 'Insecure lines',
  '无法确认服务器身份': 'Unable to verify server identity',
  '境外加密 DNS 解析失败': 'Foreign encrypted DNS lookup failed',
  '名称不可用': 'Reserved or duplicate name',
  '固定出口只能走自己的线路': 'Excluded by Fixed Exit entry scope',
  '这次用不了': 'Unavailable',
};

function plural(n: number | string, singular: string, pluralForm: string): string {
  return Number(n) === 1 ? `1 ${singular}` : `${n} ${pluralForm}`;
}

/** 映射后端或 Mock 推送的中文提示文案（英文模式下匹配精确表与常见参数模板，未命中则原文返回）。 */
export function trBackendText(text: string, locale: Locale = getLocale()): string {
  if (!text || locale === 'zh-CN') return text;
  const s = text.trim();
  const exact = EXACT_EN[s];
  if (exact) return exact;

  // 连接警告分桶（可能由多个桶以「、」拼接）
  const bucketParts = s.split('、').map(p => p.trim()).filter(Boolean);
  if (bucketParts.length > 0 && bucketParts.every(p => p in WARNING_BUCKET_EN)) {
    return bucketParts.map(p => WARNING_BUCKET_EN[p]).join(', ');
  }

  let m: RegExpExecArray | null;
  if ((m = /^这个备份来自更新的 ofVPN（(加密)?备份格式 v(\d+)），当前版本读不了$/.exec(s))) {
    return `This backup requires a newer version of ofVPN (${m[1] ? 'encrypted ' : ''}backup format v${m[2]}).`;
  }
  if ((m = /^有\s*(\d+)\s*条线路这次用不了，已略过$/.exec(s))) {
    return `Skipped ${plural(m[1], 'unusable line', 'unusable lines')}`;
  }
  if ((m = /^所选出口线路「(.+?)」不存在或所属订阅已停用$/.exec(s))) {
    return `Selected exit line "${m[1]}" does not exist or its subscription is disabled.`;
  }
  if ((m = /^当前版本\s+v(.+)$/.exec(s))) {
    return `Current version v${m[1]}`;
  }
  if ((m = /^v(.+?)\s*已完成校验下载，可立即安装$/.exec(s))) {
    return `v${m[1]} verified and downloaded; ready to install`;
  }
  if ((m = /^v(.+?)\s*已自动下载并完成安全校验，可在「关于与帮助」中安装$/.exec(s))) {
    return `v${m[1]} downloaded and verified; install in About & Help`;
  }
  if ((m = /^(\d+)\s*条未测通，请重试或检查线路$/.exec(s))) {
    return `${m[1]} failed — retry or check your lines`;
  }
  if ((m = /^已更新\s*(\d+)\s*条线路$/.exec(s))) {
    return `Updated ${plural(m[1], 'line', 'lines')}`;
  }
  if ((m = /^已完成\s*(\d+)\s*条线路，(\d+)\s*条未测通$/.exec(s))) {
    return `Tested ${plural(m[1], 'line', 'lines')}, ${m[2]} failed`;
  }
  if ((m = /^已保留\s*(\d+)\s*条已完成结果，未完成线路保持原样$/.exec(s))) {
    return `Kept ${plural(m[1], 'completed result', 'completed results')}; pending lines unchanged`;
  }
  if ((m = /^连接或线路已变化，过期结果已忽略；已保留\s*(\d+)\s*条已完成结果$/.exec(s))) {
    return `Connection or lines changed; stale results ignored (${m[1]} kept)`;
  }
  if ((m = /^连接组件的测速接口不可达或响应异常，无法判断线路好坏；已保留\s*(\d+)\s*条已完成结果，其余保持原样$/.exec(s))) {
    return `Core probe API is unreachable; kept ${plural(m[1], 'completed result', 'completed results')}`;
  }
  if ((m = /^策略组「(.+?)」已回退$/.exec(s))) {
    return `Policy group "${m[1]}" failed over`;
  }
  if ((m = /^策略组「(.+?)」所有线路都不可用$/.exec(s))) {
    return `All lines in policy group "${m[1]}" are unavailable`;
  }
  if ((m = /^策略组「(.+?)」需要确认切换出口 IP$/.exec(s))) {
    return `Confirm exit IP switch for "${m[1]}"`;
  }
  if ((m = /^(.+?)\s*→\s*(.+?)（(.+?)\s*→\s*(.+?)）$/.exec(s))) {
    const ip = (v: string) => (v.trim() === '未知' ? 'Unknown' : v.trim());
    return `${m[1]} → ${m[2]} (${ip(m[3])} → ${ip(m[4])})`;
  }
  if ((m = /^切换到\s*(.+)$/.exec(s))) {
    return `Switched to ${m[1]}`;
  }
  if ((m = /^策略组回退暂停，固定使用\s*(.+)$/.exec(s))) {
    return `Group failover paused; pinned to ${m[1]}`;
  }
  if ((m = /^上次连接成功的线路「(.+?)」当前不可用，已跳过开机自动连接$/.exec(s))) {
    return `Last connected line "${m[1]}" is unavailable; skipped startup auto-connect`;
  }
  if ((m = /^已测\s*(\d+)\s*个优选 IP，保留前\s*(\d+)\s*个/.exec(s))) {
    return `Tested ${m[1]} Cloudflare IPs; kept top ${m[2]}`;
  }
  if ((m = /^核心服务安装失败（退出码\s*(\d+)）$/.exec(s))) {
    return `Core service installation failed (exit code ${m[1]})`;
  }
  // AI Guard 告警、冲突与时区对齐动态消息
  if ((m = /^(.+?)线路掉线。线路恢复前，AI 服务不会切换线路，也不会直连。$/.exec(s))) {
    return `${trBackendText(m[1], locale)} is down. AI services will not switch lines or connect directly until it recovers.`;
  }
  if ((m = /^固定线路「(.+?)」不存在或已从订阅移除$/.exec(s))) {
    return `Fixed line "${trBackendText(m[1], locale)}" does not exist or was removed from the subscription.`;
  }
  if ((m = /^固定线路「(.+?)」不可达$/.exec(s))) {
    return `Fixed line "${trBackendText(m[1], locale)}" is unreachable.`;
  }
  if ((m = /^固定线路「(.+?)」无法验证 IPv4 出口地址$/.exec(s))) {
    return `Unable to verify IPv4 exit address for fixed line "${trBackendText(m[1], locale)}".`;
  }
  if ((m = /^固定线路「(.+?)」出口 IP 已变化（(.+?)\s*→\s*(.+?)），请确认$/.exec(s))) {
    return `Fixed line "${trBackendText(m[1], locale)}" exit IP changed (${m[2]} → ${m[3]}). Please confirm.`;
  }
  if ((m = /^应用 AI 防泄露固定路由失败：(.+)$/.exec(s))) {
    return `Failed to apply AI Leak Guard fixed routing: ${m[1]}`;
  }
  if ((m = /^固定线路出口 IP (.+?) 落入公司 VPN 排除网段 (.+?)，AI 流量可能绕过固定线路$/.exec(s))) {
    return `Fixed line exit IP ${m[1]} falls inside corporate VPN excluded range ${m[2]}; AI traffic could bypass the fixed line.`;
  }
  if ((m = /^AI 服务地址 (.+?) 落入公司 VPN 排除网段 (.+?)，可能导致 AI 流量经公司网络或直连发出$/.exec(s))) {
    return `AI service address ${m[1]} falls inside corporate VPN excluded range ${m[2]}; AI traffic could leak via corporate VPN or direct.`;
  }
  // netguard 外部网络接管冲突动态消息
  if ((m = /^公司 VPN（(.+?)）正在接管全部流量，请先断开它$/.exec(s))) {
    return `Corporate VPN (${trBackendText(m[1], locale)}) is taking over all traffic. Please disconnect it first.`;
  }
  if ((m = /^(.+?)（(.+?)）正在接管系统代理，请先关闭$/.exec(s))) {
    return `${trBackendText(m[1], locale)} (${m[2]}) is taking over the system proxy. Please close it first.`;
  }
  if ((m = /^(.+?)\s+正在接管网络，请先关闭$/.exec(s))) {
    return `${trBackendText(m[1], locale)} is taking over the network. Please close it first.`;
  }
  if ((m = /^(Edge|Chrome) 浏览器语言受公司策略管控（(.+?)），对齐时将跳过$/.exec(s))) {
    return `${m[1]} browser language is managed by corporate policy (${m[2]}) and will be skipped during alignment.`;
  }
  if ((m = /^(Edge|Chrome) 浏览器受公司策略管控（(.+?)），已跳过网页首选语言修改$/.exec(s))) {
    return `${m[1]} is managed by corporate policy (${m[2]}); skipped browser language change.`;
  }
  if ((m = /^(Edge|Chrome) 浏览器受公司策略管控（(.+?)），已跳过语言还原$/.exec(s))) {
    return `${m[1]} is managed by corporate policy (${m[2]}); skipped browser language restore.`;
  }
  if ((m = /^(Edge|Chrome) 正在运行，请先完全关闭后再对齐或还原，否则浏览器退出时会覆盖网页语言修改$/.exec(s))) {
    return `${m[1]} is currently running. Please close it completely before aligning or restoring, otherwise it will overwrite language changes on exit.`;
  }
  if ((m = /^(Edge|Chrome) 正在运行，已跳过网页首选语言修改（运行中修改会在退出时被覆盖）；请完全关闭 (Edge|Chrome) 后重新对齐$/.exec(s))) {
    return `${m[1]} is currently running; skipped updating its preferred web languages (changes are overwritten on exit). Close ${m[1]} completely and align again.`;
  }
  if ((m = /^(Edge|Chrome) 正在运行，无法安全还原其网页首选语言，请完全关闭 (Edge|Chrome) 后重试还原$/.exec(s))) {
    return `${m[1]} is currently running and cannot safely restore its web languages. Close ${m[1]} completely and retry restore.`;
  }
  if ((m = /^(.+?)（已自动回滚修改）$/.exec(s))) {
    return `${trBackendText(m[1], locale)} (changes were rolled back automatically)`;
  }
  if ((m = /^(.+?)；部分回滚失败（(.+?)），已保留原始快照，请点击「还原」恢复原始设置$/.exec(s))) {
    return `${trBackendText(m[1], locale)}; partial rollback failed (${m[2]}). Original snapshot was kept — click "Restore" to recover.`;
  }
  if ((m = /^部分还原失败（(.+?)），已保留原始快照以便重试$/.exec(s))) {
    return `Partial restore failed (${m[1]}). Original snapshot was kept so you can retry.`;
  }
  if ((m = /^已恢复系统设置，但清理快照文件失败：(.+)$/.exec(s))) {
    return `System settings were restored, but removing the snapshot file failed: ${m[1]}`;
  }
  if ((m = /^无法读取当前系统时区：(.+)$/.exec(s))) {
    return `Unable to read current system timezone: ${m[1]}`;
  }
  if ((m = /^无法读取当前区域格式：(.+)$/.exec(s))) {
    return `Unable to read current regional format: ${m[1]}`;
  }
  if ((m = /^读取当前系统时区失败：(.+)$/.exec(s))) {
    return `Failed to read current system timezone: ${m[1]}`;
  }
  if ((m = /^读取自动设置时区状态失败：(.+)$/.exec(s))) {
    return `Failed to read automatic timezone state: ${m[1]}`;
  }
  if ((m = /^读取当前系统区域格式失败：(.+)$/.exec(s))) {
    return `Failed to read current system regional format: ${m[1]}`;
  }
  if ((m = /^关闭自动设置时区失败：(.+)$/.exec(s))) {
    return `Failed to disable automatic timezone: ${m[1]}`;
  }
  if ((m = /^设置系统时区失败：(.+)$/.exec(s))) {
    return `Failed to set system timezone: ${m[1]}`;
  }
  if ((m = /^设置区域格式失败：(.+)$/.exec(s))) {
    return `Failed to set regional format: ${m[1]}`;
  }
  if ((m = /^修改 (Edge|Chrome) 浏览器网页首选语言失败：(.+)$/.exec(s))) {
    return `Failed to update ${m[1]} preferred web language: ${m[2]}`;
  }
  if ((m = /^还原系统时区失败：(.+)$/.exec(s))) {
    return `Failed to restore system timezone: ${m[1]}`;
  }
  if ((m = /^还原自动设置时区状态失败：(.+)$/.exec(s))) {
    return `Failed to restore automatic timezone state: ${m[1]}`;
  }
  if ((m = /^还原区域格式失败：(.+)$/.exec(s))) {
    return `Failed to restore regional format: ${m[1]}`;
  }
  if ((m = /^还原 (Edge|Chrome) 浏览器语言失败：(.+)$/.exec(s))) {
    return `Failed to restore ${m[1]} browser language: ${m[2]}`;
  }
  return text;
}

/** 统一翻译后端或 Mock 推送的 Toast 消息对象。 */
export function trToast<T extends { title: string; description?: string }>(msg: T, locale: Locale = getLocale()): T {
  if (locale === 'zh-CN') return msg;
  return {
    ...msg,
    title: trBackendText(msg.title, locale),
    description: msg.description ? trBackendText(msg.description, locale) : msg.description,
  };
}
