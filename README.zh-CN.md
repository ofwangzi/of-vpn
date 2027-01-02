<div align="center">

# ofVPN

**面向 Windows 的安全优先代理客户端 —— 基于 Tauri v2、Rust 与官方 `sing-box` 内核构建。**

[English](README.md) | 简体中文

[![CI](https://github.com/ofwangzi/of-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/ofwangzi/of-vpn/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ofwangzi/of-vpn?sort=semver)](https://github.com/ofwangzi/of-vpn/releases)
[![在线体验](https://img.shields.io/badge/%E5%9C%A8%E7%BA%BF%E4%BD%93%E9%AA%8C-GitHub%20Pages-0F766E.svg)](https://ofwangzi.github.io/of-vpn/demo/)
[![官网](https://img.shields.io/badge/%E5%AE%98%E7%BD%91-ofwangzi.github.io%2Fof--vpn-1150F0.svg)](https://ofwangzi.github.io/of-vpn/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![平台：Windows 10/11 x64 和 ARM64](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64%20%2F%20ARM64-0078D6.svg)](#安装使用)

**[点击直接在浏览器体验交互式 UI 演示](https://ofwangzi.github.io/of-vpn/demo/)** *（内置示例数据，无需安装 — 支持实时切换 Apple Liquid Glass / Windows 11 Fluent 2 双外观、浅/深色主题、中/英双语及主窗/托盘/引导页视图）*

</div>

---

## 简介

**ofVPN** 是一款专为 Windows 10/11 打造的轻量级桌面代理客户端。项目采用严格的前后端权限分离设计：非特权桌面界面仅负责交互与配置生成，独立的 Windows 系统服务（`ofvpn-service`）负责托管经过 SHA-256 校验的官方 `sing-box` 内核。所有订阅链接、凭据与规则配置均仅保存在本机。

### 为什么选择 ofVPN？

| 核心工程能力 | ofVPN 的实现方式 |
| --- | --- |
| **彻底的权限分离** | 普通用户权限 Tauri v2 界面（启动无 UAC 弹窗）+ 受 ACL 保护且校验服务端属主的命名管道（`\\.\pipe\ofvpn-core`）通信的独立 `LocalSystem` 服务 |
| **双原生外观与全双语** | 即时切换 **Apple Liquid Glass**（默认）与 **Windows 11 Fluent 2** 双外观，内置离线 NOAA 日出日落自动主题与全通道中/英双语本地化 |
| **官方原版防篡改内核** | 锁定官方原版 `SagerNet/sing-box`，哈希固化于 `scripts/assets.lock`，每次启动内核前强制校验 SHA-256 |
| **系统级防泄漏保护** | Windows 防火墙（WFP）断线保护 Kill Switch + 连接前其他虚拟网卡与系统代理冲突预检 |
| **防串 IP 回退与安全自连** | 双目标探测顺序回退并支持跨 IP 切换确认；固定出口支持指定已有节点串联；开机自动连接严格锁定上次成功线路，不可用时绝不擅自切线 |
| **内置 Cloudflare 优选 IP** | 基于轻量 TLS 握手实测延迟，在本地生成优选副本，绝不篡改原始订阅 |
| **可验证的发布供应链** | Ed25519 签名应用内更新与防 TOCTOU 持锁校验、公开 `SHA256SUMS.txt` 与 GitHub 构建出处证明（Build Attestation） |

## 核心特性

- **双外观设计系统与全通道双语（v0.5.0）**
  - 支持在 **Apple Liquid Glass**（单共享 WebGL2 折射液态玻璃 + 分组内嵌卡片，默认）与 **Windows 11 Fluent 2**（原生 Mica 材质 + Snap Layouts）之间即时切换，支持按自定义时段或内置城市离线 NOAA 日出日落自动切换明暗主题。
  - 完整覆盖 **简体中文 / English** 双语本地化，包括主窗口、托盘弹窗、Windows 原生托盘菜单以及后端结构化错误码与提示文案。
- **权限分离的安全架构**
  - 桌面界面以普通用户权限运行，启用严格 Tauri v2 CSP 与命令级 ACL 白名单（纯本地静态资源与自托管可变字体，无外链 CDN 请求，不向 WebView 暴露任意 Shell 或文件系统权限）。
  - 仅 `ofvpn-service` 以 `LocalSystem` 运行，用于托管虚拟网卡（TUN）与 Windows 防火墙（WFP）断线保护；前后端通过受 ACL 保护且校验服务端属主的命名管道（`\\.\pipe\ofvpn-core`）通信。
- **锁定并校验官方内核**
  - 内置锁定版本的官方 [`SagerNet/sing-box`](https://github.com/SagerNet/sing-box) `1.14.10` 及官方 `geosite-cn` / `geoip-cn` 规则集，所有文件哈希固化于 [`scripts/assets.lock`](scripts/assets.lock)。
  - 构建阶段与服务启动内核前均执行强校验，拒绝任何哈希不匹配的二进制文件。
- **多协议与订阅兼容**
  - 支持导入分享链接列表（Base64 / 纯文本）与 Clash / mihomo YAML 订阅。
  - 支持 **VLESS**（REALITY / TLS，TCP / WS / HTTPUpgrade / gRPC）、**Hysteria2**（支持 SPKI 公钥固定、端口跳跃与 Brutal 带宽配置）、**VMess** / **Trojan**（TCP / WS / HTTPUpgrade / gRPC）、**Shadowsocks**（AEAD / 2022）、**TUIC** 及 **AnyTLS**。
  - Clash 订阅中的 <code>proxy-groups</code> 会自动导入为策略组，并随订阅刷新同步更新，保留严格模式和仍有效的固定成员。忽略订阅中的远程规则或脚本，绝不静默降级为跳过 TLS 校验。
- **灵活接管与精细分流**
  - 支持 **虚拟网卡（TUN）**、**仅系统代理** 与 **两者都开** 三种接管模式，连接前自动执行其他 TUN 网卡及外部系统代理冲突预检。
  - 内置中国大陆直连分流、自定义域名 / IP CIDR / 进程规则、**命名策略组**（支持顺序回退与跨 IP 切换确认、按延迟自动选最快；按应用或站点匹配的规则可固定出口，可选的**失效阻断（fail-closed）**严格模式会在固定线路或整组不可用时阻断匹配流量，而不是回退到主线路）、**固定出口链式代理**（支持手填 SOCKS5/HTTP 或直接选用已导入节点作为第二跳并按订阅来源筛选入口），以及可选的**开机按历史线路自动连接**（仅连回上次真实连接成功的线路，若已失效或与链式入口冲突则直接中止，绝不擅自切线）。
- **Cloudflare 优选 IP**
  - 内置基于轻量 TLS 握手的优选 IP 测速，为符合条件的线路在本地生成优选副本，不改动原始订阅。
- **隐私优先与签名自动更新**
  - 订阅地址、密钥与代理凭据全部保存在 Windows 凭据管理器 / DPAPI 中，绝不以明文写入配置文件或日志；导出包含敏感信息的备份时使用用户口令加密（Argon2id + XChaCha20-Poly1305）。
  - 诊断报告导出与 GitHub 问题反馈模板均内置自动脱敏，过滤订阅 URL、Token、UUID 与密码。
  - 应用内自动更新采用 **Ed25519 签名验证** 与 **SHA-256 完整性校验**，验证通过且确认安全断连后才会启动安装。

## 架构概览

```text
┌────────────────────── 用户会话（非特权）──────────────────────┐
│  Tauri v2 WebView2 界面（React + TypeScript，纯本地资源）      │
│    └─ ofvpn-client（Rust）：订阅解析、测速、配置生成、         │
│       Windows 凭据管理器 / DPAPI 密钥管理、clash_api 客户端    │
└──────────────────────────────┬────────────────────────────────┘
                               │ 命名管道（\\.\pipe\ofvpn-core）
                               │ ACL：仅限 SYSTEM 与安装用户 SID
┌──────────────────────────────▼────────────────────────────────┐
│  ofvpn-service（Windows 系统服务，LocalSystem）               │
│    ├─ 审计防泄漏规则并执行 `sing-box check`                    │
│    ├─ 管理 WFP 防火墙断线保护（Kill Switch）                   │
│    └─ 校验 SHA-256 并托管官方 `sing-box.exe`                   │
└───────────────────────────────────────────────────────────────┘
```

## 安装使用

1. 在 Windows 的「设置 → 系统 → 关于 → 系统类型」中查看处理器架构，然后前往 [GitHub Releases](https://github.com/ofwangzi/of-vpn/releases/latest) 下载对应的安装包。
   - **基于 x64 的处理器（Intel 或 AMD）** — `ofVPN_<version>_x64-setup.exe`
   - **ARM64（Windows on ARM）** — `ofVPN_<version>_arm64-setup.exe`
2. 运行 NSIS 安装程序（将安装至 `Program Files\ofVPN` 并自动注册 `ofvpn-service` 服务）。
3. 启动 **ofVPN**，导入你的订阅链接或节点分享链接，点击连接即可使用。

> **Windows on ARM** 请下载 **ARM64 安装包**。x64 安装包会拒绝在 ARM64 设备上安装。如果你正在通过模拟运行 x64 版客户端，请手动安装 ARM64 版。应用内更新只会下载与当前客户端架构相同的版本。

> **提示：** 应用内自动更新受 Ed25519 签名保护且每个 Release 均附带 GitHub 构建出处证明（Build Provenance Attestation），但安装包本身目前尚未购买商业 Authenticode 代码签名证书，首次安装时 Windows SmartScreen 可能会弹出提示。两种安装包均可对照 `SHA256SUMS.txt` 核验，也可将 `<installer.exe>` 替换为下载的文件名后运行 `gh attestation verify <installer.exe> -R ofwangzi/of-vpn`。

### 系统要求与兼容性说明

- **系统 / 架构：** 支持 **Windows 10/11 x64 和 ARM64**。两种安装包均拒绝 32 位 Windows。安装包未对旧版 Windows 10 做硬拦截，但 **Windows 10 21H2** 之前的版本尚未做完整 AppContainer/WFP 真机实测，建议使用 21H2 或更新版本。
- **Windows 10 降级行为：** 原生 Mica 材质与 DWM 圆角仅在 Windows 11（build ≥ 22000）启用；在 Windows 10（build < 22000）下，Fluent 2 风格会自动回退为纯色不透明背景（`backdrop: "solid"`），避免窗口透出桌面，默认的 Apple Liquid Glass 外观正常渲染。
- **管理员权限与 `perMachine` 限制：** NSIS 安装包固定为每台机器安装（`perMachine` / `RequestExecutionLevel admin`），仅允许安装到 `Program Files\ofVPN`，显式拒绝 `/D=` 自定义目录（返回退出码 2），以确保 `LocalSystem` 系统服务运行在仅管理员可写的目录中。无管理员权限的机器（部分公司/学校电脑）无法安装或升级；安装完成后日常启动与使用均以普通用户权限运行，不弹 UAC。
- **WebView2 与离线安装：** 安装包采用 `downloadBootstrapper` 模式。若系统已存在 WebView2 运行时（Windows 11 默认内置，多数 Windows 10 已随 Edge 安装）或执行应用内更新（`/UPDATE`），会跳过下载并可离线完成；若全新机器缺少 WebView2，安装程序会联网从微软下载 `MicrosoftEdgeWebview2Setup.exe`，在离线或受限网络下可能卡住。完全离线环境请先手动预装与系统架构匹配的微软官方 WebView2 Evergreen Standalone Installer（x64 或 ARM64），再运行 ofVPN 安装包。
- **窗口尺寸：** 默认窗口 `1100×720`，最小窗口已适配为响应式 `360×560`，小屏笔记本与 150% 显示缩放下可完整显示不溢出。桌面界面按窗口宽度采用三档响应式布局：mini（小于 680 px，不显示侧栏）、standard（680–1039 px，紧凑侧栏）和 wide（1040 px 及以上，完整侧栏与主从视图）。

## 目录结构

```text
crates/
  ofvpn-core/      订阅解析、sing-box 配置生成、CF 优选测速、防泄漏审计、凭据存储抽象
  ofvpn-client/    无界面核心控制器：订阅管理、故障切换监控、签名自动更新、定时任务、IPC 客户端
  ofvpn-service/   Windows LocalSystem 服务：内核生命周期托管与 WFP 防火墙规则管理
  ofvpn-cli/       开发者本地调试 CLI（不随安装包发布）
src-tauri/         Tauri v2 桌面壳：IPC 命令、系统托盘、原生窗口外观、权限白名单、NSIS 安装钩子
ui/                React 19 + TypeScript + Tailwind CSS v4 前端（支持生产 Tauri 与本地 Mock 预览）
scripts/           锁定资产拉取与哈希校验、配置合规测试、版本号同步与更新签名脚本
```

## 从源码构建

### 环境要求

- **Windows 10/11 x64 或 ARM64**（完整构建桌面端与系统服务；`ofvpn-core` 与 `ofvpn-client` 亦支持在 Linux 下编译与测试）
- **Rust**（Stable 工具链，含 `clippy`）
- **Node.js 22+** 与 npm
- **WebView2 Runtime**（Windows 11 默认内置）

### 校验与测试

```bash
# 检查 Cargo.toml、tauri.conf.json、ui/package.json 版本号一致性
bash scripts/version.sh check

# 运行 Rust 全工作区单元测试与 Clippy 检查
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings

# 运行脚本回归测试
node --test scripts/regression.test.mjs

# 前端代码检查、单元测试、类型检查与生产构建
cd ui
npm ci
npm run lint
npm test
npm run build
cd ..
```

### 校验生成的配置

先运行 `bash scripts/fetch-assets.sh rules` 下载规则集，再按处理器架构依次执行同一行的两条命令。

| 平台 | 下载锁定版本的内核 | 校验生成的配置 |
| --- | --- | --- |
| Windows x64 | `bash scripts/fetch-assets.sh windows` | `node scripts/check-configs.mjs windows` |
| Windows ARM64 | `bash scripts/fetch-assets.sh windows-arm64` | `node scripts/check-configs.mjs windows-arm64` |

两种内核都会写入 `bin/sing-box.exe`。在 Windows 上，两个脚本省略目标参数时均默认选择 x64。`fetch-assets.sh all` 也会下载 x64 版 Windows 内核。

### 浏览器原型预览与 GitHub Pages 在线演示（Mock 后端）

无需安装 Windows 服务，即可在浏览器中直接预览和调试界面（同一套 Mock 构建由 `.github/workflows/pages.yml` 在 `main` 分支更新后自动发布至 [GitHub Pages 在线演示](https://ofwangzi.github.io/of-vpn/demo/)）：

```bash
cd ui
VITE_BACKEND=mock npm run dev
```

在线预览支持常用查询参数：`?style=classic|win11`、`?theme=light|dark`、`?lang=zh|en`、`?view=main|tray|onboard`、`?demo=0`（隐藏底部演示控制栏）。

### 打包 Windows 安装包

在仓库根目录下，将 `$target` 设为与上面下载的内核匹配的编译目标。x64 使用 `x86_64-pc-windows-msvc`，ARM64 使用 `aarch64-pc-windows-msvc`。

```powershell
$target = 'x86_64-pc-windows-msvc'
# 1. 将已校验的内核与规则集放入打包目录
New-Item -ItemType Directory -Force src-tauri/bundle-resources/rules | Out-Null
Copy-Item bin/sing-box.exe src-tauri/bundle-resources/ -ErrorAction Stop
Copy-Item assets/rules/*.srs src-tauri/bundle-resources/rules/ -ErrorAction Stop
# 2. 为服务静态链接 CRT，检查即将打包的服务程序
cargo build --release --locked -p ofvpn-service --target $target --config "target.$target.rustflags=['-C','target-feature=+crt-static']"
if ($LASTEXITCODE) { throw '服务编译失败' }
Copy-Item "target/$target/release/ofvpn-service.exe" src-tauri/bundle-resources/ -ErrorAction Stop
./scripts/check-service-runtime.ps1 ./src-tauri/bundle-resources/ofvpn-service.exe
# 3. 构建前端并为同一目标生成 NSIS 安装包
cd src-tauri
..\ui\node_modules\.bin\tauri.cmd build --target $target --bundles nsis
```

## 安全说明

请查阅 [SECURITY.md](SECURITY.md) 了解项目的安全边界、支持版本及漏洞私密披露流程。

## 开源协议与第三方声明

- ofVPN 自身源代码基于 [MIT License](LICENSE) 开源。
- 随安装包附带的官方原版 [`SagerNet/sing-box`](https://github.com/SagerNet/sing-box) 与 [`sing-geosite`](https://github.com/SagerNet/sing-geosite) / [`sing-geoip`](https://github.com/SagerNet/sing-geoip) 规则集以未修改形式按聚合方式分发，遵守原项目 **GPL-3.0-or-later** 协议（详见 [`licenses/GPL-3.0-sing-box.txt`](licenses/GPL-3.0-sing-box.txt) 与 [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt)）。
- `ui/src/components/rb/` 中部分改编动效组件源自 [React Bits](https://github.com/DavidHDev/react-bits)，遵守 **MIT + Commons Clause v1.0**（详见 [`licenses/REACT-BITS-LICENSE.md`](licenses/REACT-BITS-LICENSE.md)）。
- `ui/src/components/liquid-glass/` 与 `ui/src/ui/gl/` 中的 WebGL2 液态玻璃组件改编自 [`bilalgursen/liquid-glass`](https://github.com/bilalgursen/liquid-glass)，遵守 **MIT License**。
- 本地打包的可变字体（`@fontsource-variable/noto-sans-sc` 与 `@fontsource-variable/plus-jakarta-sans`）遵守 **SIL Open Font License 1.1**（详见 [`licenses/OFL-1.1.txt`](licenses/OFL-1.1.txt)）。
- 完整第三方版权与协议清单请参阅 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

> **免责声明：** ofVPN 为独立第三方客户端，与 SagerNet 或 `sing-box` 官方无任何隶属、合作或背书关系。
