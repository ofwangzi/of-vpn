> **2026-11-21 repair update:** code is now version 0.2.6. An 18-finding review round was
> verified and 15 items fixed (4 bugs, 4 perf, 7 deletions/robustness) — read
> [REPAIR_2026-11-21.md](REPAIR_2026-11-21.md) for what changed and the test evidence.
> [REPAIR_2026-11-15.md](REPAIR_2026-11-15.md) covers the previous round. Version and test
> counts below are historical.

# ofVPN 项目交接说明

> 交接对象：下一个接手审核 / 继续开发的团队
> 版本：0.2.0（内核 sing-box 1.14.4 pinned）· 分支 `p0-2-tun` · 文档日期 2026-11-15
> 本文与 `docs/DESIGN.md`（架构与安全设计的权威文档）、`CHANGELOG.md`（逐条变更）配套使用。
> 三者冲突时以代码为准，并请顺手修正文档。

---

## 1. 一句话现状

一个能装、能连、能断的 Windows VPN 客户端：Tauri v2 的非特权 UI + LocalSystem 服务托管官方
sing-box 内核。功能层面已覆盖 Clash Verge 的主要能力（订阅、分流、TUN/系统代理、优选 IP、
配置方案、备份、深链导入），**但真实 Windows 环境的验证只做了一部分**（见第 8 节，这是本次
交接最大的风险）。

- 安装包已产出：`dist/0.2.0/ofVPN_0.2.0_x64-setup.exe`（22.25 MiB，
  sha256 `267a3a742512a6d2cf9aeb9420807c7f13c59831313987b85706c48dfb6107d1`）
- **代码尚未提交**：工作区有 104 个变更/新增文件，全部未 commit。接手第一件事请确认提交策略。
- 安装包**未做代码签名**，Windows SmartScreen 会拦。

---

## 2. 用户可见功能

| 页面 | 做什么 |
|---|---|
| 首页 | 连接/断开、当前线路、出口 IP、实时速率、今日流量 |
| 线路 | 按订阅分组的线路列表、延迟、自动选线、手动指定 |
| 连接 | 内核当前承载的连接（host / 进程 / 命中的规则 / 上下行），可单条或全部断开 |
| 优选 | Cloudflare 优选 IP：地址榜、哪些线路生效及原因、每条线路优选前后的实测差值 |
| 日志 | 服务日志尾部（分级着色、可筛选、3 秒自动刷新） |
| 分析 | 8 天流量曲线、分流命中统计、故障切换记录 |
| 设置 | 订阅管理、配置方案、备份/恢复、行为、接管方式、DNS、分流规则、ISP 出口、上传密钥 |

另有托盘卡片窗口、首次引导页、剪贴板订阅提示、`clash://` / `ofvpn://` 深链导入。

---

## 3. 架构：三个进程，一条管道

```
┌───────────────────────────┐         ┌──────────────────────────────┐
│ ofvpn.exe (用户权限)       │         │ ofVPNCore 服务 (LocalSystem)  │
│  Tauri v2 + React UI      │◄───────►│  ofvpn-service.exe            │
│  ofvpn-client::Ctl        │ 命名管道 │   · 校验并启动 sing-box.exe    │
│  密钥：凭据管理器/DPAPI    │  JSON   │   · WFP 防火墙（断网保护）      │
└───────────────────────────┘         │   · 崩溃重启、日志、ACL 加固    │
                                      └──────────────┬───────────────┘
                                                     │ 子进程
                                              ┌──────▼───────┐
                                              │ sing-box.exe │
                                              │ (官方 1.14.4) │
                                              └──────────────┘
```

设计要点（细节见 `docs/DESIGN.md`）：

- **UI 永远非特权**。任何需要管理员的事（装服务、开 TUN、写防火墙）都由服务做。
- **配置在 UI 侧生成，服务侧重新校验**。服务不信任 UI 传来的 sing-box JSON：审计入站/出站/
  规则/路径，再跑一遍 `sing-box check`，通过后才停旧内核。
- **两层断网保护**：第一层是 TUN + `strict_route` + 无 `direct` 成员的代理组；第二层是服务在
  “用户希望连接”期间常驻的 WFP 阻断规则（内核崩了也不放行），只在用户明确断开或服务停止时撤销。
- **密钥不进 settings.json**：订阅链接、上传密钥、ISP 密码在凭据管理器 / DPAPI；生成的配置
  只在服务运行期间落在 `core-data`（SYSTEM + Administrators）。

---

## 4. 代码地图

| 目录 | 行数（含测试） | 职责 |
|---|---:|---|
| `crates/ofvpn-core` | 6 656 | 订阅解析（分享链接 / base64 / Clash YAML）、sing-box 配置生成、断网保护审计、优选 IP、HMAC 上传、密钥存储抽象 |
| `crates/ofvpn-client` | 5 592 | 与 UI 框架无关的控制器 `Ctl`：源管理、导入预览、连接状态机、故障切换、测速、配置方案、备份、深链 |
| `crates/ofvpn-service` | 4 325 | Windows 服务：管道 IPC、内核监督、WFP 规则、ACL 加固、日志 |
| `crates/ofvpn-cli` | 174 | 手工调试用 CLI（不随包发布） |
| `src-tauri` | 1 234 | Tauri 外壳：40 个命令、事件转发、窗口/托盘、CSP、capabilities |
| `ui/` | 15 541 | React 19 + Vite 8 UI（`backend/mock.ts` 是给截图/评审用的假后端） |

其他：`docs/DESIGN.md` 架构与安全权威文档、`docs/motion-spec.md` 动效规格、`scripts/assets.lock`
内核与规则集的 sha256 锁定、`scripts/version.sh` 版本一致性、`dist/` 归档的安装包。

### 状态与并发模型（最容易踩坑的地方）

- `Ctl` 内部是 `Arc<Mutex<Inner>>`，**锁不可重入**。持锁做 IO 会卡住 UI（本轮已修掉三处）。
- 连接状态机：`off → connecting → on / down`。`gen`（世代号）用于作废过期的启动流程；
  `wanted` 是服务的期望状态，`protected` 是防火墙是否真的挂上了。
- 连接期间的重活（生成配置、审计、测速）都在后台线程，UI 只读快照。

---

## 5. 质量现状

| 门禁 | 命令 | 结果 |
|---|---|---|
| Rust 单测/集成 | `cargo test --workspace --all-targets` | **161 通过**，2 忽略，1 项需管理员（见下） |
| Rust 静态检查 | `cargo clippy --workspace --all-targets -- -D warnings` | 干净 |
| UI 单测 | `cd ui && npm test` | 17/17 |
| UI 类型 | `cd ui && npx tsc -b` | 通过 |
| UI lint | `npx oxlint ui/src` | 0 error（50 条既有的 hooks-deps 提示） |
| 版本一致 | `bash scripts/version.sh check` | 0.2.0 一致 |
| CI | `.github/workflows/ci.yml` | windows job（test+clippy+tsc+build）、ubuntu job（core/client/service/cli） |

分布：`ofvpn-core` 48 单测 + 29 集成、`ofvpn-client` 50、`ofvpn-service` 28、`src-tauri` 6。

**唯一失败项**：`ofvpn-service::fwplan::tests::firewall_state` 需要管理员权限（WFP 事务
`FwpmTransactionBegin0` 返回 `0x5`）。以管理员运行即可通过，不是代码缺陷。

**两个被 `#[ignore]` 的测试**（需要真实环境，手动跑）：
- `ofvpn-client::nodepin` 的真实 DoH 解析
- `ofvpn-core::the_real_service_is_accepted`：对**已安装的真实服务**验证管道身份校验。
  跑法：`cargo test -p ofvpn-core --test integration -- --ignored the_real_service_is_accepted`

---

## 6. 本轮安全审查结论（请重点复核）

采用两个并行子代理做广度审查（服务+核心安全 / 客户端+UI 正确性），每条结论人工复核后才改。
共修 9 项，其中 3 个是安全漏洞：

### 已修的安全问题

| # | 问题 | 修法 |
|---|---|---|
| 1 | **管道可被冒充**：`\\.\pipe\ofvpn-core` 是机器级名字，本机任意用户可抢先建同名管道，把 `Start`（含全部节点密码/UUID）骗走 | `ipc::verify_server` 读取管道**对象属主**，只接受 SYSTEM 或 Administrators（普通用户伪造需要 `SeRestorePrivilege`） |
| 2 | **TUN 地址可让断网保护失效**：`address:["0.0.0.0/0"]` 会生成权重高于兜底阻断的 permit 规则，界面仍显示“已保护” | 审计要求 /24…/32、/112…/128 的私有/ULA 接口地址；防火墙侧再过滤一层 |
| 3 | **`--user-sid` 只校验语法**：`S-1-1-0`(Everyone)、`S-1-5-32-545`(Users) 能通过，等于把管道 DACL 开给全机 | 用 `LookupAccountSidW` 要求 `SidTypeUser` |

关于第 1 条的实测经验（避免下个团队重复踩）：服务创建的管道**属主是 BUILTIN\Administrators
而不是 SYSTEM**；且标准用户**没有**权限对 SYSTEM 进程做 `PROCESS_QUERY_LIMITED_INFORMATION`，
所以“读服务端进程镜像名/token”这条思路在非特权客户端里不可行。

### 已修的功能缺陷

- 连接中途点“断开”会留下一个正在跑的内核（UI 显示未连接，TUN 下全机断网）
- `rfc3339_secs` 在时区偏移含多字节字符时 panic
- `dedupe_names` O(N²)，两万同名节点会卡死 UI
- 粘贴订阅正文无大小上限（URL 路径有 2 MB）
- `state()` / `build_config()` / `clipboard_check()` 持锁做凭据读取与配置生成
- `delays` 延迟样本永不清理；`adopt_running_core` 未校验 `st.running`

---

## 7. 明确未做的功能（backlog）

| 项 | 说明 |
|---|---|
| 应用自动更新 | 需要签名密钥 + 发布渠道（未定），未开工 |
| i18n | 全中文硬编码在 `ui/src/copy.ts` 与各页面，未抽 key |
| 代码签名 | 安装包未签名，SmartScreen 会拦 |
| 客户端进程身份校验（服务端） | 见第 8 节第 1 条，需要产品决策 |

---

## 8. 已知风险与未验证项（按严重度）

### 8.1 需要决策的风险

1. **同用户的任意进程都能连管道**（DACL 给的是“安装用户”）。理论上同用户下的恶意程序可以
   指挥 SYSTEM 内核开一个 `0.0.0.0` 代理端口（审计只允许 wildcard + mixed 监听）。彻底封堵要在
   服务端校验客户端进程镜像（`GetNamedPipeClientProcessId` + 路径），但会把 `ofvpn-cli` 等
   工具挡在外面，且本机无法做端到端验证。**未做，等决策。**
2. **WebView2 可被导航到远程页面**：Tauri 的 config 建窗口没有 `on_navigation` 限制，把一个
   网址拖进窗口可能让 webview 跳到远程页。CSP 是 `script-src 'self'` 且没有远程 IPC 授权，
   所以拿不到命令权限，但可以伪装界面钓鱼。建议下个团队用 `WebviewWindowBuilder::on_navigation`
   （或禁用 drop）封掉。
3. **备份可导出明文密钥**：勾选后订阅链接/上传密钥/ISP 密码以明文写入 `%APPDATA%`（这是刻意的，
   DPAPI 会把备份绑死在本机）。请复核文案是否足够醒目。

### 8.2 只有真机才能验证的清单（`docs/DESIGN.md` 最后一节，共 12 组）

最关键的几项，**代码层面无法替代**：

- 服务安装/升级/卸载（UAC、连接中卸载的提示与超时、从旧 per-user 目录迁移）
- TUN 真实行为：`strict_route`、DNS 劫持、IPv6、睡眠唤醒、切 Wi-Fi
- **断网保护真实生效**：连上后 kill 掉 `sing-box.exe` → 应当全阻断；点“断开” → 恢复
- Hysteria2 与真实服务端 + `pinPubSha256`（目前只用假证书在 Linux 上验证过）
- 凭据管理器 / DPAPI 在漫游配置下的读写删
- 托盘在多显示器 / 任务栏靠上靠左 / 125–200% DPI 下的定位
- Mica / 系统强调色 / 强制对比度 / 减少动效
- `netstat -ano | findstr <port>` 只应看到 `127.0.0.1`；局域网其它主机、其他 Windows 账户、
  RDP 会话、`PsExec -s` 都不应能用那个端口

### 8.3 已知的、可接受的小问题

- `free_port()` 是 bind-then-release 的 TOCTOU（代码里已注明，失败会换端口重试一次）
- 订阅刷新失败没有指数退避（调度器 600 秒重试一次）
- `ui/src` 有 50 条 `react-hooks/exhaustive-deps` 提示（历史遗留，不影响行为）

---

## 9. 交接操作手册

### 构建

```bash
export PATH=$HOME/.cargo/bin:$PATH        # 本机 cargo 不在默认 PATH
cargo build --release -p ofvpn-service    # 必须先单独构建服务，tauri build 不会重建它
cp target/release/ofvpn-service.exe src-tauri/bundle-resources/
./ui/node_modules/.bin/tauri build        # 注意：不能在 src-tauri/ 里跑 npx tauri
```

产物：`target/release/bundle/nsis/ofVPN_0.2.0_x64-setup.exe`（归档到 `dist/0.2.0/` 并重算
`SHA256SUMS.txt`）。

**坑**：`tauri build` 不会重新编译 `src-tauri/bundle-resources/ofvpn-service.exe`，忘了复制就会
把旧服务打进包里（本轮踩过一次）。

### 验证

```bash
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cd ui && npm test && npx tsc -b && cd .. && npx oxlint ui/src
bash scripts/version.sh check
```

UI 截图（评审用，不需要真机）：

```bash
cd ui && VITE_BACKEND=mock npx vite build --outDir dist-mock
cd dist-mock && python -m http.server 5199     # 用后台任务起，`(cmd &)` 会被 shell 退出杀掉
# 截图：chrome --headless=new --window-size=1000,820 --virtual-time-budget=3000 \
#        --user-data-dir=<新目录> --screenshot=out.png "http://127.0.0.1:5199/index.html?page=settings&theme=dark"
```

`?page=` 可选 `home|nodes|connections|cf|logs|analysis|settings|rules`，`&theme=light|dark`，
`&link=1` 演示深链提示，`&clip=1` 演示剪贴板提示。

**坑**：headless Chrome 会复用用户目录导致拿到旧 bundle，必须每次换 `--user-data-dir`；窗口高度
超过约 820 时页面不会真的铺满，要看下方内容只能临时把上面的面板挪走/隐藏，看完还原。

### 版本管理

`Cargo.toml` 的 `[workspace.package] version` 是唯一真相源，`scripts/version.sh` 同步
`src-tauri/tauri.conf.json`、`ui/package.json`、`ui/package-lock.json`，`check` 会失败于不一致，
CI 里有这一步。

---

## 10. 建议审查团队从哪里下手

按“投入产出比”排序，前 6 条是真正能找出问题的：

1. **管道身份校验**（`crates/ofvpn-core/src/ipc.rs` 的 `verify_server` / `is_privileged_owner`）：
   属主判断的决策表、`GetSecurityInfo` 失败路径、以及“服务重启后旧客户端重连”的场景。
2. **断网保护审计**（`crates/ofvpn-core/src/killswitch.rs` + `crates/ofvpn-service/src/fwplan.rs`）：
   找一个能让 permit 覆盖全网的配置组合；注意两条防线是否真的独立。
3. **连接状态机**（`crates/ofvpn-client/src/ctl.rs` 的 `connect` / `start_core` / `disconnect` /
   `reapply`）：并发点“连接/断开/换线路”，看是否可能留下跑着的内核或丢失断网保护。
4. **安装器**（`src-tauri/windows/hooks.nsh` + `installer.nsi`）：卸载时协议注册的清理条件、
   升级路径、旧 per-user 目录的处理。
5. **配置生成器**（`crates/ofvpn-core/src/singbox.rs`）：有没有字段来自订阅输入而未经转义/校验；
   tag 冲突、路径注入、非 loopback 监听。
6. **备份/恢复**（`crates/ofvpn-client/src/backup.rs`）：版本校验、坏段落拒绝、`id` 覆盖凭据键。
7. 资源上限：有没有能无限增长的集合（`stats`、`delays`、连接列表、日志行）。
8. 密钥路径：全仓库 `log::` 与错误信息里有没有可能带出订阅 URL / UUID / 密码。
9. UI：`ui/src/store.tsx` 的事件订阅与定时器在切页/隐藏时是否都清理。
10. 文档一致性：`docs/DESIGN.md` 与代码是否已经漂移（本轮新增了 6 个模块，文档已同步，但请复核）。

---

## 11. 术语表

| 术语 | 含义 |
|---|---|
| 断网保护 / kill switch | 内核不可用时由 WFP 阻断全部流量，避免真实 IP 泄露 |
| 接管方式 | TUN / 仅系统代理 / 两者都开（`traffic.mode`） |
| 优选 IP | 从 Cloudflare 地址段测速挑最快的几个地址，替换节点域名 |
| 配置方案 | 命名的一套“启用哪些订阅 + 哪条线路 + 规则 + 接管方式 + DNS” |
| 自有订阅 / 第三方订阅 | 自有（`source` 为空）享受优选 IP、ISP 出口、上传；第三方只导入线路 |
| `gen` / `epoch` | 连接世代号，用于作废过期的启动流程 |
| `wanted` / `protected` | 服务期望连接 / 防火墙是否真的挂上 |
