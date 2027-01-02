# Changelog

All notable changes to ofVPN. The version in `Cargo.toml` (`[workspace.package]`) is the single
source of truth; `scripts/version.sh` keeps `src-tauri/tauri.conf.json`, `ui/package.json` and
`ui/package-lock.json` in sync and `scripts/version.sh check` fails the build when they drift.

## [0.7.0]

### Changed

- Settings now opens in a two-pane dialog. Cages moved from the main navigation into Settings. Extra spacing around the main window's title bar controls prevents crowding.
- Settings moved out of the main navigation and bottom bar. Use the gear next to Expand in compact windows or at the bottom of the sidebar in larger windows, press `Ctrl+,` (`Cmd+,` on macOS), or choose **Settings…** from the tray. Contextual links and legacy routes open the relevant settings directly.
- Detailed settings open in the right pane with a back button and breadcrumbs. Escape dismisses a short task or confirmation, backs out one page at a time, then closes Settings. Home, optimization, source details, and onboarding also use in-page navigation to avoid stacked dialogs.
- Adding a subscription, choosing an AI protection line from Home, and reviewing Proxy Only coverage in the main window now open in-page details. Long lists scroll independently, and confirmations and DNS fallback prompts wait their turn.
- Liquid Glass frames the settings window and navigation. The detail pane and its controls use opaque surfaces in both Apple and Windows 11 styles, with clearer selection and focus under Reduce Transparency and Increase Contrast.

### Fixed

- Fixed paused log refreshes and overlapping status reads.
- Shortcut warnings now stay visible when recording fails to stop, even after clearing a shortcut. Retry resumes global shortcuts and checks their registration.
- Onboarding requires review when subscription details change, avoids duplicate imports after whitespace-only edits, and prevents backup restores and subscription imports from overlapping.
- Backend warnings and command errors, including fallback messages, now update in place when you change languages.

## [0.6.0] - 2027-01-02

### Added

- **Windows ARM64 版。** 新增原生 ARM64 安装包与自动更新条目；x64 安装包在 ARM 设备上会提示改用 ARM64 包。
- **AI 防泄漏 v1 与防泄漏基础层。** 检测 Clash/Mihomo 等其他代理或 VPN 接管冲突（冲突时拒绝连接，不结束对方程序），企业 VPN 分流自动共存，补齐 IPv6/STUN 防护。
- **导入与协议。** 本地文件拖放导入与可选 Clash 规则迁移；支持 AnyTLS、HTTPUpgrade 与 WireGuard 节点；解析 Clash 策略组；导入预览标出跳过的协议。
- **节点与分流。** 手动新建、编辑、复制、删除节点；按延迟排序与收藏置顶；策略组失败即阻断（failClosed）模式；精选 GEOSITE 分类规则。
- **桌面体验。** 托盘快捷切换连接、接管方式与分流；可选全局快捷键；订阅刷新间隔可调；日志级别筛选；含密钥的备份使用口令加密。
- **订阅安全开关。** 「设置 → 高级 → 订阅安全」新增「允许未加密的 HTTP 订阅链接」，默认关闭。

### Fixed

- 大量稳定性与安全加固：AI 防护死锁与恢复、订阅持久化与编辑回滚、托盘切换保留分流、测试版界面问题（隔离面板、固定线路显示、世界地图偏移、被跳过节点的状态文案）、网卡误判（PPPoE、Teredo/6to4、Hyper-V、TAP/Wintun）等。
- 将内置 sing-box 升级至 1.14.10，并更新多项依赖。

## [0.5.1] - 2026-12-09

### Security

- **升级 Rust 传递依赖 `cookie`（`0.18.2` → `0.18.3`）。** 消除 GitHub Dependabot 告警 `CVE-2026-140014`（`GHSA-8wcq-xq25-7fhm`）。

### Changed

- 同步前端 Mock 预览与工作区版本至 `0.5.1` 并产出正式 Windows NSIS 安装包构建。

## [0.5.0] - 2026-12-09

### Added

- **全新 Apple Liquid Glass + Windows 11 Fluent 2 双外观体系定稿。** 集成共享 WebGL2 液态玻璃折射引擎（改编自 `bilalgursen/liquid-glass`，MIT），采用暖纸色与深灰双套高对比语义调色板、6 档字号阶梯（12–28 px）与 `kit.Section` / `kit.Row` / `kit.Dialog` 统一组件体系；保留 WebGL 光球与自适应净空世界地图，支持在「设置 → 常规与外观」即时切换 Apple 风格与 Windows 11 Fluent 2 风格。
- **全通道中/英双语本地化（i18n）。** 支持「跟随系统 / 简体中文 / English」，完整覆盖主窗口、托盘弹窗、Windows 原生托盘菜单及 83 项结构化后端错误码、警告桶与通知文案，并通过前端自动化契约测试守卫零漏翻与多窗口实时同步。
- **固定出口链式代理增强与开机按历史安全自动建连。** 固定出口支持直接选用已有导入节点作为第二跳出口并按订阅来源筛选入口范围（配置变更时自动校验冲突并回退原手动选中项）；新增可选「开机自动连接上次线路」，严格锁定上次真实连接成功的线路并单次尝试，若线路失效或与链式出口冲突则中止且不篡改原有选线偏好。
- **信息架构升级与交互精修。** 侧栏精简为 6 项一级导航，订阅来源迁入「线路 → 来源」，接管方式常驻「分流」页顶部并整合规则、应用连接、策略组与固定出口页签；「设置」重构为 5 个单列分类页签，重做分析页与三段式首次引导流程；修正侧栏近远距离切换高亮动效、页签平移下划线与弹窗焦点陷阱。
- **接入 0.4.4 签名自动更新与反馈界面。** 「设置 → 常规与外观 → 关于与帮助」接入自动检查开关、版本更新检查、流式下载百分比进度与取消下载、签名核验就绪后的断连确认安装/跳过版本、发行说明查看及脱敏问题反馈入口；发现可用更新时在侧栏底部「设置」项显示红点提示。
- **主题支持按时段 / 离线日出日落自动切换。** 在「设置 → 常规与外观 → 主题」新增「自动」模式，支持自定义深色起止时间（兼容跨午夜）或基于内置城市预设的离线 NOAA 日出日落计算（零外网定位请求），前后端冷启动与运行时跨界同步原生窗口明暗外观。

### Changed

- **后端默认界面风格与冷启动底色同步对齐 Apple 风格。** `ofvpn-client::settings` 将默认 `uiStyle` 从 `win11` 切换为 `classic`（Apple 风格），同步升级 `src-tauri/src/chrome.rs` 的默认窗口底色（`#F3F2EC` / `#141518`）与冷启动防闪边处理，仍完整保留 Windows 11 Mica 与 Snap Layouts 支持。
- **自托管可变字体严格符合 CSP 与开源合规。** 打包 `@fontsource-variable/noto-sans-sc` 与 `@fontsource-variable/plus-jakarta-sans`（附带 `licenses/OFL-1.1.txt` 与 `THIRD_PARTY_NOTICES.md` 声明），通过 Vite `assetsInlineLimit: 0` 输出独立同源 `.woff2` 资产，零放宽 `font-src 'self'` CSP。
- **清理构建警告、CI 门禁与冗余占位。** 在 `.github/workflows/ci.yml` 纳入前端 `npm run lint`（`oxlint`）；抽离纯函数 `lineTail` 至 `ui/src/ui/lineTail.ts`；移除未使用的旧组件与空占位目录 `design/`；同步刷新 Mock 演示数据至 `0.5.0` / `sing-box 1.14.7`。

### Security & Fixed

- **补齐 Tauri 2 ACL 命令权限白名单（主窗与托盘窗）。** 同步登记更新、反馈与主题命令至 `main-window.json`，并为 `tray-window.json` 补齐 `allow-quit-app` 修复托盘退出权限缺失。
- **加固更新器 TOCTOU 防护、HTTP 降级拦截与特权服务生命周期。** 安装更新改为断连后通过 Windows `FILE_SHARE_READ` 独占写/删锁复验 SHA-256 并以 `ShellExecuteExW` 持锁拉起；更新下载禁用非回环 HTTP 重定向；特权服务 `Supervisor` 为 `stderr` 消费绑定代次防旧进程尾行串扰，启动或 `pin()` 失败立即清除含明文凭据的配置并回滚防火墙；`acl::set_tree` 改为大小写不敏感跳过 `core-data` 并前置拦截符号链接/联接点。
- **修复核心状态机与并发阻塞缺陷。** `GroupKind::Auto` 策略组自动剔除不安全节点防止触发 `killswitch::audit` 整机拒连；备份导出/导入清除本机运行时字段 `last_connected_line` / `last_update_check_at` 且凭据读写移出核心互斥锁；`quit_app` 改用 `spawn_blocking` 避免阻塞 Tauri 主线程。
- **修复多自建 VPS 来源筛选为空与最小视口布局问题。** `UiNode` 新增 `sourceId` 修复多自建订阅筛选；消除 `980×640` 最小主窗（`Home` 出口 IP / Cloudflare 标签、`Analysis` 甜甜圈图例、`Onboarding` 上下裁切）与 `360×560` 托盘窗（正常态及断网态底部按钮裁切）的溢出与遮挡问题。
- **消除滚动条宽度抖动与设置页切换跳动。** 主滚动区启用 `scrollbar-gutter: stable` 防止展开/切换内容时卡片宽度跳变；切换设置子页签时不再销毁重挂载整页标题与页签栏。
- **优化线路页、分析页与首页连接体检细节。** 移除线路行上遮挡右侧协议标签与延迟的悬浮按钮浮层，改为独立流式右侧操作列；分析页流量图增加 Y 轴刻度、下载/上传双色柱体与悬停明细，自动换线记录改为左侧时间轴对齐并完整展示切换原因；首页「连接体检」默认展开、标题窄窗不折行，并将优选加速收益以通俗文案归位至网络概览卡片。

## [0.4.4] - 2026-12-04

### Added

- **应用内安全自动更新引擎（`ofvpn-client::updater` + CI 签名）。** 支持多源回退拉取 `latest.json` 并通过内置 Ed25519 公钥（对应发布流水线 Secret `OFVPN_UPDATE_SIGNING_KEY`）严格验签；启动 15 秒后及后台每 24 小时静默检查一次更新，发现新版本后亮起提示红点并自动在后台流式下载、校验 SHA-256 与文件大小；用户安装前二次核验签名与磁盘摘要，并在确认彻底断开连接且服务放行后再以 `/UPDATE` 启动安装程序（支持在设置中通过 `autoCheckUpdate` 与 `skippedUpdateVersion` 控制自动检查与跳过版本）。
- **帮助与反馈一键上报后端支持。** 新增 `open_feedback_issue` 与 `open_release_page` 命令及平台外链白名单校验（仅限 `https://github.com/ofwangzi/of-vpn`）；自动组装脱敏环境摘要（客户端版本、内核版本、系统架构、接管模式、服务状态等，绝不携带订阅地址、节点名称、服务器地址或密钥）预填至 GitHub New Issue。

## [0.4.3] - 2026-12-04

### Fixed

- **策略组回退严格匹配真实生效成员并校验切换结果。** `singbox::generate` 与 `ClashClient::group_members` 同步实际进入内核的成员列表，顺序回退跳过当轮未生效节点；自动切换严格校验 `clash.select` 返回值，失败时不伪造已切换状态、不计入 failover 也不误发成功提示。
- **待确认切换自动失效与合法性校验。** 修改路由策略组或更新订阅源后立即清理旧的待确认弹窗与计数；`confirm_group_switch` 在执行前后复核组存在性、连接状态与成员范围，拒绝切换时仅在原成员有效且通过 `rules::validate` 时写入 `manual_member`。
- **过肩 UAC 跨用户卸载兜底清理。** `ofvpn-service.exe uninstall` 在移除服务前读取已保存的 `OwnerSid`，通过 `HKEY_USERS\<OwnerSid>` 清理原桌面用户的自启项与仅属 `ofVPN` 特征的残留系统代理设置及 `DefaultConnectionSettings`。
- **网络恢复防抖补齐尾随复核。** `on_network_or_power_resume` 改为 leading + trailing 防抖机制，确保 3 秒窗口内因 IPv6 RA 慢收敛触发的尾随通知不再被静默丢弃。
- **诊断导出脱敏与系统代理隔离恢复。** 增强 `redact_diagnostic_text` 以覆盖 JSON 引号（`{"password": "..."}`）、空白分隔及 `is` 连接的敏感凭据键值；`SysProxy::restore` 发现第三方改写代理时将原快照隔离转存至 `sysproxy-backup.displaced.json`，避免失去原 PAC/代理配置且不破坏 `pending()` 语义。

## [0.4.2] - 2026-12-04

### Fixed

- **长路径 Toast 撑出窗口水平滚动条。** 为 `SwipeToast` 内容容器补充 `min-w-0` 与 `break-words [overflow-wrap:anywhere]`，限制 `Toasts` 容器最大宽度并为桌面视口外层加上 `w-screen overflow-hidden`，导出诊断报告等超长无空格路径不再撑宽窗口或推偏侧边栏。
- **Linux CI 单测路径变量笔误。** 修正 `ofvpn-service::supervisor` 中 `#[cfg(unix)]` 测试 `kill_switch_lifecycle` 对 `dir.join("rules")` 的变量引用，确保 Ubuntu 与 Windows CI 一并全绿。

## [0.4.1] - 2026-12-04

### Added

- **Hysteria2 端口跳跃与订阅默认带宽。** 支持解析订阅中的 `mport`/`ports`（规范为 `server_ports` 并自动移除互斥的 `server_port`）、`hop_interval`/`hop-interval`（默认 `30s`）以及服务端建议默认 Brutal 带宽（`upmbps`/`downmbps` / Clash YAML `up`/`down`）；本地手动带宽配置优先于订阅默认值（#7, #8）。
- **连接前冲突预检。** 连接 TUN 前探测其他代理客户端的活跃虚拟网卡（如 Clash / Mihomo / FlClash / Wintun，排除 ofVPN 自身）并拦截提示；纯 TUN 模式下检测外部或残留失效系统代理，防止双 TUN 套娃或拒绝连接错误（#9）。
- **客户端运行日志与脱敏诊断导出。** 新增客户端日志 `ofvpn.log` 查看与「导出诊断报告」功能，自动对代理 URI、HTTPS URL 路径与凭据、Bearer / 上传密钥及 UUID 脱敏。
- **Windows 电源与网络恢复监听。** 新增 `NotifyIpInterfaceChange` 与 `WM_POWERBROADCAST` 监听，带 3 秒防抖自动刷新出口 IP 或在 IPv6 路由可用性变化时重建配置。

### Changed

- **内置核心升级至 `sing-box 1.14.7`。** 同步更新 `scripts/assets.lock` 与锁定版本常量，支持 `X25519MLKEM768` 混合密钥交换，修复连接 `Xray >= 26.9.8` REALITY 节点报 `reality verification failed`（#11）。
- **优选 IP 测速穿透 TUN 本地代答。** 第一阶段候选筛选与节点前后对比改用轻量 TLS 握手（`ClientHello` → `ServerHello`/`Alert`）测端到端真实延迟，并在开启虚拟网卡时提示断开测速建议（#10）。
- **禁用代理失效时订阅静默直连。** 系统代理处于 `on`/`down` 时经本地代理拉取订阅失败明确返回 `SUB_PROXY_UNAVAILABLE`；后台定时刷新失败保留上次可用订阅，不弹窗、不污染缓存与节点状态。
- **连接与前端性能体验优化。** 显式开启 `find_process`、连接页支持过滤/暂停/策略组选路、`Home` 健康卡片区分检测中/异常与空延迟、`nodepin` 并发收敛与 `supervisor` 同规则集热复用、路由级代码拆分与 `oxlint` 零警告。

### Fixed

- **系统代理残留与卸载兜底清理。** 为 `sysproxy-backup` 临时文件增加进程唯一序列；NSIS 卸载前执行 `--cleanup-user-state` 还原孤立残留代理并清理开机自启项。
- **监控误判、自定义 DoH 与解析兼容。** 修复健康监控将历史延迟 `0` 误判为断网（连续 2 次探测失败才置 `down`）；拆分自定义 DoH URL 为 `sing-box 1.14.x` 兼容字段；修复多自建源 `?fmt=ofvpn` 编辑身份丢失、CF 优选副本直选 `NO_SUCH_LINE`、VMess 布尔 TLS/SNI 回退及离线直连测速污染节点延迟的问题。

## [0.4.0] - 2026-12-03

### Added

- **命名策略组。** 连接与分流新增「策略组」：可建「顺序回退」（按成员顺序使用）与「自动选最快」
  （组内按延迟）两类组；分流规则的目标可选组，DNS 仍走隧道解析。生成器与审计会拒绝空组、
  悬空成员和引用不存在的组，组内只允许隧道线路。
- **顺序回退监控。** 每 6 秒对当前成员做 Google + Cloudflare 双目标探测，连续 2 次都失败才切下一条；
  相同出口 IP（同一台 VPS 或已记录相同 IP）自动切换，跨 IP 或 IP 未知时暂停并在策略组行提示
  旧/新 IP，确认后才切换。切换只影响新连接，不打断已有会话。
- **手动固定。** 在策略组里选择「固定某条线路」会暂停自动回退；选回「自动回退」恢复，并回到首选。
  所有线路都失败时停在最后一条并标记「全部不可用」，不循环抖动。

### Changed

- 「AI 出口」可先按模板建组，再勾选自建服务器的 REALITY/Hy2 等线路并排序，不硬编码节点名。
- 节点页与策略组的行内操作按钮统一为固定尺寸（80×32），标签字数变化不再改变按钮宽度。

## [0.3.0] - 2026-12-03

### Added

- **来源类型与多台自建。** 导入时显式选择「自建 VPS / 第三方」，老配置的 `own` 自动迁移为自建；
  每次导入独立 id，自建源置顶、默认参与自动选择、可按来源查看/复制原始链接（第三方仅脱敏复制）。
- **优选按形状生效，副本可见可测。** 任何来源里「服务端为域名 + VLESS + TLS + WS/gRPC」的线路
  都在本地生成 `原名-优选1…N` 副本（订阅本身不改）；线路页原线路标「已优选」，可展开副本查看 IP、
  延迟与原线路差值，并支持单条或整组测速（整组 = 原线路 + 全部副本）。
- **写回目标显式填写。** 优选页新增「写回地址」（HTTPS 根地址，`{base}/upload`），与上传密钥一起
  满足才允许开启；不再从订阅链接推导地址，也不会修改本机订阅。优选页对照表补「来源」列，
  第三方线路同样列出。
- **连接体检。** 首页新增经当前线路的 Google / Cloudflare / GitHub 三目标延迟、最优副本收益摘要；
  IP 归属（国家/城市/ASN/组织）只在用户确认后向 api.ip.sb 查询一次，不自动刷新。

### Fixed

- 「测试全部延迟」只测试当前筛选结果（含这些线路的优选副本），不再偷偷测筛选外的线路。
- 优选行的「测整组 / 收起 / 测延迟」统一为相同按钮尺寸。

## [0.2.8] - 2026-12-03

### Changed

- **Hysteria2 Brutal 带宽从线路行移到 设置 → 高级设置。** 线路列表不再有“带宽”按钮（已设置的行只显示
  一个 Brutal 标记），避免误触；高级设置页按线路列出全部 Hysteria2 线路，附“什么时候用、填多少”
  的说明（填实际稳定速度的 80% 左右、宁小勿大、只在本机生效、不改订阅），支持逐条保存与“恢复自动”。
  同时修正 mock：恢复自动时删除键而不是保留 null，与真实后端一致。

## [0.2.7] - 2026-12-03

### Added

- **测速失败可解释：二次复核目标。** 主探测目标仍是 Google 的 204（与 urltest 同口径），
  失败时用可配置的复核目标（默认 Cloudflare `cp.cloudflare.com/generate_204`）再测一次：
  复核通 ⇒ 黄色「Google 不通」（线路可用，仅该目标不可达；悬停说明里给出备用延迟），
  两次都失败 ⇒ 红色「线路不通」。复核目标的接口故障仍按“整轮停止、保留旧结果”处理。
  复核目标在 设置 → 诊断与修复 → 线路测速 中修改，留空关闭复核；仅接受 https、禁凭据与片段。

## [0.2.6] - 2026-11-21

### Added

- **远端 / 国内 DNS 支持自定义 HTTPS DoH 地址。** 预设之外可填服务商提供的 DoH URL
  （仅 https、禁凭据与 fragment）；自定义远端经隧道内的 `dns-remote-boot` 引导解析，
  自定义国内只解析主机名、查询仍走直连；`killswitch::audit` 规则不变，Claude 防泄漏回归通过。
- **测速结果区分「未测通」与「暂无数据」。** 显式测速失败显示警示徽标，不再与从未测过
  的空值混在一起；失败只影响该线路，API 故障整轮停止且保留旧结果（PR #2）。
- **在应用连接里直接建分流规则。** 选择匹配范围（域名 / 主机 / 进程）与处理方式，
  保存到自定义规则首位并重新应用（PR #5）。
- **Hysteria2 Brutal 带宽。** 自建 Hy2 线路可设上下行带宽，写入 sing-box `brutal` 配置（PR #3）。

### Changed

- **侧栏与首页统计卡不再弹悬停提示**；托盘卡片固定 540px 高，告警叠加时中段内滚，
  底部「打开主窗口」不再被裁掉。移除连接成功气泡（状态栏与信息板已包含同样信息）。
- **经典模式恢复右键菜单**（此前被整体禁用，复制地址等操作只能用鼠标选中）。

### Fixed

- **后台监控线程不再持锁做网络探测。** 连接监控每 3 秒检查当前线路健康；当前线路没有 urltest
  历史时（手动固定线路必然如此）会在持有控制器锁的情况下发一次最长 2.5 秒的 HTTPS 探测，
  期间所有 UI 操作都会卡住。探测提前到加锁之前完成（`ctl.rs` `spawn_monitor`）。
- **「核心服务未运行」横幅有了背景色。** 设置页用到 `--warn-bg`，但深浅两套主题都只定义了
  `--warn`，黄色横幅只剩边框。两个主题各补一个变量，取色与 `--ok-bg`/`--bad-bg` 同规则。
- **「7 天切换」统计不再被 20 条上限截断。** 故障切换记录原来固定 `truncate(20)`，而分析页按
  7 天窗口计数，切换频繁的用户会看到系统性低估的数字。改为按 8 天窗口清理 + 200 条硬上限。
- **客户端进程的 warn 日志不再被丢弃。** 全仓库只有服务进程装过 logger（`log::set_logger`
  是进程级的），客户端 20 处 `log::` 调用全部蒸发，日志页（service.log 尾部）只显示一半的
  故事。客户端启动时现在装一个文件 logger（`ofvpn_client::applog`），warn/error 写入
  `%APPDATA%\app.ofvpn.client\ofvpn.log`，2 MiB 轮转，实现与 `ofvpn-service::logging` 同思路。
- **添加订阅对话框支持 Escape 关闭并把焦点移入对话框。** 之前遮罩只能鼠标点击关闭，键盘
  用户会 Tab 到对话框背后的页面。打开时焦点落到订阅正文输入框，Tab 在对话框内循环。

### Changed

- **去掉每秒一次的全应用重渲染。** `traffic` 事件约每秒一次，但 `speed` 挂在主 store 里，
  每次都让 23 个文件 52 处 `useApp()` 消费者重渲染，而只有首页上传/下载两个数字需要它。
  `speed` 拆进独立的 `useSpeed()` context，其余界面不再随速率事件重渲染。
- **`state()` 少做一次全量节点遍历。** `cf_rows` 复用 `state()` 已取好的节点列表，不再二次
  `all_nodes`（数千节点时每次 emit 省一半遍历）。
- **TypeScript 打开 `strict`。** `tsc --strict` 实测 0 错误；顺手清掉首页两个未使用的解构。
- **主窗口内容区与托盘卡片各加一个 ErrorBoundary。** 页面渲染抛错时显示可恢复的兜底卡片，
  而不是整个 webview 白屏。

### Removed

- **gsap 移出依赖。** `FadeContent` 是全仓库唯一 gsap 使用者，用途只有一个切页 mount 淡入，
  却把 ScrollTrigger/CSSPlugin/Observer 全拉进产物。换成 `ui/PageFade.tsx`（CSS transition，
  时长与减弱动效行为不变），构建产物 896 KB → 780 KB。
- 删除零引用组件 `AnimatedList` / `CallChip` / `GradualBlur`（约 1175 行）。
- 删除 3 个无对应命令的自动生成权限文件（`import_subscription` / `refresh_subscription` /
  `reveal_token`）；`src-tauri/gen/` 与 `src-tauri/permissions/autogenerated/` 不再被 git 跟踪
  （构建时自动再生，曾每次构建弄脏 40+ 文件）。
- CHANGELOG 清理 4 处空 `### Changed` 占位与 0.2.2 的重复标题。

## [0.2.5] - 2026-11-16

### Fixed

- **订阅里的 vmess 线路全部被跳过。** vmess 分享链接的标准形式是 `vmess://<base64>#<名字>`，
  解析时把整段（含 `#名字`）当成 base64 解码，于是每一条带名字的 vmess 都报
  `vmess body is not base64` —— 而订阅里的节点**必然**带名字，等于 vmess 在订阅里完全不可用。
  现在先剥掉 `#片段`（以及部分客户端附加的 `?query`）再解码，并优先用片段作为节点名
  （片段为空时回落到 JSON 里的 `ps`）。新增 `vmess_with_a_name_fragment` 覆盖五种形态。

## [0.2.4] - 2026-11-16

### Added

- 自己的订阅可以**一键复制**了。之前那张卡片只有「显示」，要复制得手动选中；第三方订阅反倒有
  「复制」。现在两者一致：从 Windows 凭据管理器取出真链接放进剪贴板，30 秒后自动清空，并且
  剪贴板提示不会再把自己刚复制的链接当成"检测到订阅"弹一次。

## [0.2.3] - 2026-11-16

### Fixed

- **没有 IPv6 的网络不再刷一屏错误。** 「使用 IPv6」默认开启，而国内分流会把大陆 IPv6 目标直接
  发到物理网卡；如果这台电脑根本没有 IPv6 路由（实测：无全局 IPv6 地址、无 `::/0` 默认路由），
  每一个 AAAA 目标都会以 `connectex: A socket operation was attempted to an unreachable network`
  失败——浏览器靠 Happy Eyeballs 退回 IPv4 看不出来，但日志里是一片 ERROR，部分客户端还会卡一下。
  现在连接前会做一次**路由探测**（UDP `connect` 只做路由查找，不发包），没有 IPv6 路由时本次
  连接按 IPv4 生成配置（TUN 不给 v6 地址、AAAA 回空、v6 目标 reject），并提示一次「这台电脑没有
  可用的 IPv6」。**设置本身不动**，网络恢复 IPv6 后下次连接自动生效。

## [0.2.2] - 2026-11-15

### Added

- **编辑订阅**: 换订阅链接或换粘贴的线路正文，不用再删了重加。id 保持不变，所以开关（启用 /
  参与自动选择 / 允许不安全）和配置方案里的引用都还在。新内容先抓取并解析成功才写入，链接打错
  不会毁掉正在用的订阅；为了安全，对话框不显示当前内容，只能整段替换。
- **线路搜索**: 线路页按名字、协议或分组过滤，右侧显示「匹配 / 总数」。
- **取消测速**: 优选页与设置页的测速按钮在测速中变成「取消测速」。内核测速（32 并发）与下载
  测速逐项检查取消标志，已经测到的结果不保存；界面回到 idle 并给一条提示。

### Changed

- `Btn` 的禁用态现在可见（之前禁用和可用的外观完全一样，编辑对话框的空输入很容易被误点）。

## [0.2.1] - 2026-11-15

### Security

- Accept only the application's supported sing-box configuration dialect in the SYSTEM service.
- Audit outbound group members and detours by their actual semantics, with cycle detection.
- Keep WFP filters through service crashes; bind persistent policy to the auto-start service,
  recover and replace filters transactionally, and refuse uninstall when cleanup fails.
- Restrict named-pipe clients to data/read-control rights, excluding server-instance creation.
- Limit the core's firewall exemption to the pinned executable running as LocalSystem.

### Fixed

- Serialize client Start/Stop and cancellation cleanup, preventing an old Start from stopping
  a newer connection.
- Lock file-backed secret-store read/modify/replace transactions across threads and processes.
- Validate backup secrets and profiles before mutation; restore previous secrets and autostart
  settings when a restore fails, and remove stale credentials from secret-less restores.
- Emit an IPv6 reject action independent of subscription node names.
- Allow an explicitly selected manual-only line without unsafe automatic group membership.
- Serialize Windows settings-file replacement to prevent intermittent access-denied saves.
- Derive release tags from the checked application version and require CI before packaging.
- Check ten generated configurations against the pinned official core in Windows CI.

## [0.2.0] - 2026-11-15

### Added

- **连接 page** (`GET /connections` on the clash_api): what the core is carrying right now — host,
  process, outbound chain, matched rule, up/down bytes, duration — refreshed every 2 s while the
  page is open. One row can be closed (`DELETE /connections/{id}`) or all at once. Read-only with
  respect to the tunnel.
- **允许局域网连接** (`traffic.allowLan`, off by default): the mixed listener can bind `0.0.0.0` so
  phones / consoles on the LAN can use this machine as their proxy. The choice travels with the
  request (`Request::Start { allow_lan }`) and is the only exception the inbound audit accepts —
  wildcard only, mixed listener only, and a specific LAN address is still refused. The service also
  permits that port from the LAN ranges on the WFP recv-accept layer, because the default Windows
  Firewall inbound policy would drop the peers.
- **IPv6 开关** (`traffic.ipv6`, on by default): off removes the v6 address from the TUN, drops
  `inet6_range` from fakeip, answers AAAA empty (apps fall back to IPv4 at once) and rejects any
  leftover IPv6 instead of leaking it.
- **配置方案**: save the whole setup — which subscriptions are enabled, which line, the routing
  table, the takeover mode and the DNS policy — under a name, and switch between them (设置 →
  配置方案). Sources are referenced by id instead of copied, so two profiles can share one
  subscription without fetching or storing it twice. Which profile is 当前 is derived by comparing
  it with the live settings, so the badge disappears (当前：已修改) the moment anything it covers
  changes. Switching restarts the core when connected; a saved line the profile no longer carries
  falls back to 自动.
- **优选 IP page**: the ranked address list (latency, throughput, delta against the last test) and,
  for every own line, whether 优选 touches it and why not when it does not (server written as an
  IP, REALITY / Hysteria2, 优选 off, not in the selected list). `ctl::cf_rows` emits a row per line
  instead of filtering, and third-party CF-shaped lines are reported as a count rather than
  optimized. `ctl::measure_cf_lines` stores `CfLineMeas` per line in `settings.cf_lines`: the pinned
  address the line dials today vs rank 1, both a direct TCP connect to :443, so the delta is what
  优选 actually buys. Non-443 ports are skipped (that leg would run through the tunnel).
- **备份 / 恢复** (设置 → 备份): one JSON file with the whole setup — settings, sources and saved
  profiles — under `%APPDATA%\ofVPN\backups\`. Secrets (subscription URLs, pasted link lists, upload
  key, ISP password) are only included when the box is ticked, and are then in clear text (DPAPI
  would tie the file to this Windows account on this machine). A source restored without its link
  comes back **disabled** with the reason on it, and the report says how many; a restore replaces the
  setup instead of merging, and a bad `traffic` / `dns` / routing section fails the whole restore by
  name instead of half-applying.
- **深链 `clash://` / `ofvpn://`**: a provider's 一键订阅 link now lands in ofVPN. The installer
  registers both schemes (HKLM, so an existing per-user Clash client keeps winning) and removes them
  on uninstall only if they still point at this install. A link never imports by itself — it becomes
  a prompt (host + masked URL + suggested name), because the link comes from a web page.
- **Single instance**: a second launch — a deep link, or another double click while the app sits in
  the tray — hands its intent to the running app through a small handoff file and exits, instead of
  starting a second controller that would lose the service pipe.
- Version management: `scripts/version.sh` (`show` / `check` / `set`), `CHANGELOG.md`, and a
  `check` step in CI. `Cargo.toml` is the single source of truth.
- Service log: `core-data\service.log` (4 MiB rotation, `OFVPN_LOG` level). No logger was ever
  installed before, so every `log::warn!` / `log::error!` in the service was discarded.
- **日志 page**: the tail of the service log, colour-coded (`WARN` / `ERROR`), filterable and
  refreshed every 3 s (自动刷新 can be turned off to read in peace). The client cannot open
  `core-data` itself, so the service answers `Request::Logs` with the tail
  (`logging::tail`: ≤512 KiB read from the end, first partial line dropped, ≤2000 lines).
- sing-box's own output is forwarded into the service log. It writes to `stderr` with `stdout`
  discarded, and the service used to keep only a 4 KiB window to detect a Hysteria2 pin mismatch,
  so a rejected config or a dead node left no trace anywhere.

### Changed

- `ipc::call` has a deadline (30 s, 3 s for `Ping`) enforced by a watchdog that cancels the
  pending pipe IO. A hung service used to block the UI thread forever.
- The client adopts a core the service still runs after a UI restart (crash / update): it
  re-attaches to the recorded clash_api, shows the real 连接 state and resumes monitoring,
  instead of claiming 未连接 over a live tunnel.
- The clash_api port is picked per start and a failed start is retried once on a fresh port;
  it no longer falls back to 9090 (Clash / mihomo) on failure.
- The exit-IP probe goes through the loopback proxy in system-proxy mode; a direct probe reported
  the real local IP as the "exit" because this process does not honour the system proxy.
- Cloudflare speed test measures from the first body byte; the TCP + TLS handshake used to be
  charged to the transfer, which understated fast nodes.

### Security

- **The client now verifies who is on the other end of the pipe.** `\\.\pipe\ofvpn-core` is a
  machine-wide name: any local user can create it first and then receive every request the app
  sends — including `Start`, whose config carries each node's password and UUID. `ipc::connect`
  reads the pipe object's owner and accepts only `LocalSystem` or `BUILTIN\Administrators`
  (neither is forgeable without admin rights). When it refuses, the UI says the pipe is taken by
  another program instead of triggering a pointless service reinstall (UAC prompt).
- **A TUN address can no longer disable the kill switch.** The firewall permits the TUN's own
  addresses as "the tunnel"; a config with `address: ["0.0.0.0/0"]` would have permitted every
  destination while `protected` still reported true. `killswitch::audit` now requires an
  interface-sized prefix (/24…/32, /112…/128) on a private / unique-local range, and
  `fwplan::tun_nets` drops broad prefixes as a second line of defence.
- **`--user-sid` must be a user account.** The old check only validated the SID's syntax, so
  `S-1-1-0` (Everyone) or `S-1-5-32-545` (Users) would have opened the pipe DACL to the whole
  machine. `LookupAccountSidW` now requires `SidTypeUser`.

### Fixed

- 断开 during a connect left a running core under a UI that said 未连接 (and, with TUN, all
  traffic blocked): `Start` was sent after the last cancellation check, and the failure path
  returns without a `Stop` once `conn` is back to `off`. Every post-`Start` cancellation now stops
  the core first.
- `rfc3339_secs` could panic on a multi-byte character in the timezone offset (`+€a`): the offset
  was sliced by byte index. Parsing is boundary-safe now.
- A subscription with many identical node names was O(N²) in `dedupe_names` (40 000 same-named
  nodes ≈ 800 M steps, UI frozen). The suffix probe continues from the last free number.
- A pasted subscription body had no size limit (the URL path caps the fetch at 2 MB): `import` and
  `preview` now refuse anything over 4 MB with a readable error.
- The controller held its lock during slow work: `state()` did two Credential Manager reads per
  call (every 3 s and on every UI request), `build_config()` held it through `generate()` and the
  kill-switch audit, and `clipboard_check()` did one credential read per URL source on every window
  focus. All three now do that work outside the lock.
- Latency samples (`delays`) were never pruned, so every subscription refresh that renamed nodes
  leaked one entry per node for the life of the process.
- `adopt_running_core` adopted a core the service reported as `wanted` but not `running` (crashed,
  restart pending), showing 已连接 over a process nothing restarts.
- 剪贴板 / 深链浮层提示上的「忽略」按钮在深色主题下是浅底白字，几乎看不见：卡片里的
  `backdrop-filter` 子树在切换主题时不会重新解析 `var(--surface)`（Chromium 的老问题），
  按钮颜色改用主题对象的内联值，不再依赖那条路径。
- Subscription fetch: a body over 2 MB was silently truncated by `take()`, so a cut-off list
  parsed "successfully" and was cached over the previous (complete) one. It is now an explicit
  error, and a non-UTF-8 body reports that instead of a generic IO error.
- `settings.json` / stats: saving used a fixed `*.tmp` name, so two concurrent savers (UI thread
  and the background refresh) interleaved into the real file; `Settings::load` then fell back to
  the defaults and dropped every source. Writes are now atomic with a unique temp file.
- Service: `Supervisor::start` / `stop` are serialized. Overlapping starts orphaned the previous
  sing-box (nothing held its `Child`), and a `stop` landing between `arm` and `launch` left a core
  running with the filters removed.
- Service: the restart budget is reset after the core has been healthy for 5 minutes. Five
  unrelated crashes used to disable restarts permanently while `wanted` stayed true.
- Clash YAML: REALITY / `xtls-rprx-vision` are now checked against the transport, like the share
  link path. One such node made sing-box reject the whole generated config.
- Node names: deduplication probes past an existing `A (2)`, so a subscription that already
  contains that name no longer yields duplicate tags (sing-box silently dropped one node).
- Upload: an unset or wrong-length key is rejected up front instead of producing a signature the
  server could only answer with `HTTP 403`.
- `release.yml`: collects the NSIS `*-setup.exe` and requires exactly one. It still required an
  `.msi`, which no longer exists (`bundle.targets` is `["nsis"]`), so every release failed.
- Pipe: the wait for a stale instance after an owner change is bounded (120 s, 100 ms → 5 s
  backoff). It used to retry for ever, leaving the service without a pipe and without a
  diagnostic; with the kill switch armed it keeps protecting and retries every 30 s.
- Service: the `stderr` tail kept for the Hysteria2 pin check was trimmed by a byte count, which
  can land inside a multi-byte character and panic the reading thread — the pin check then stopped
  working for the rest of the core's life. It now trims to a char boundary.
- Service tests: the Unix-only kill-switch test still called `Supervisor::start` with one argument,
  so the Linux CI job (`cargo test --all-targets`) did not compile.

## [0.1.0] - 2026-11-14

First test build (unsigned), core sing-box 1.14.4.

### Added

- Subscriptions: own source plus third-party sources, share-link (base64/plain) and Clash/mihomo
  YAML import, preview before import, scheduled refresh, per-source insecure policy.
- Connection through the LocalSystem service over `\\.\pipe\ofvpn`, TUN takeover, system proxy,
  DNS policy, routing rules, ISP exit, Cloudflare optimized IPs, kill switch (WFP), traffic stats.
- Per-machine NSIS installer that stops the running core, migrates an older install and hardens
  the install directory ACL.
