# ofVPN 0.2.0 代码与安全复核

审查日期：2026-11-15。依据：交接文档 `HANDOVER.md`、`docs/DESIGN.md`、当前 `p0-2-tun` 工作区。基准提交为 `e14abdf`，审查包含工作区尚未提交的实现，结论不只针对该提交。

**结论：实现有可用的基础，但不能认定为已经正确实现、完成安全验收的稳定 VPN。发现 8 项需要修正的问题，其中 4 项为高优先级。此前 AI 的部分修复有效，但并发断开修复仍不完整，服务端配置审计也可以绕过。**

本次没有修改产品实现、提交代码、安装服务或切换当前系统网络。新增的是本报告和独立审查探针。以下“配置验证通过”不等于“真实联网成功”。

## 1. 优先处理的问题

| 编号 | 优先级 | 问题 | 证据等级 |
|---|---|---|---|
| F1 | P1 | SYSTEM 服务接受额外的校时和调试功能，超出产品权限范围 | 当前服务校验和官方内核检查均接受；上游实现确认其用途 |
| F2 | P1 | `direct` 换标签即可绕过断网保护审计 | 当前服务校验和官方内核检查均接受 |
| F3 | P1 | 旧连接流程的清理会停止新连接 | 隔离假服务下确定性复现 |
| F4 | P1 | DPAPI 缓存并发写入丢失已经成功保存的数据 | 真实 Windows DPAPI、虚构内容下复现 |
| F5 | P2 | 关闭 IPv6 的规则错误引用名为 `reject` 的出站 | 配置生成及标签碰撞复现，上游路由实现确认 |
| F6 | P2 | 损坏的备份密钥段被静默忽略，恢复仍报告成功 | 当前备份解析器复现 |
| F7 | P2 | 仅有不安全的第三方节点时，允许并手选也无法连接 | 当前配置生成器复现 |
| F8 | P2 | 手动发布固定使用 `v0.1.0`，可能覆盖错误的 Release | 发布工作流可直接确认 |

P1：发布前应修正的安全、连接状态或数据完整性问题。P2：明确的功能或发布正确性问题。未完成真机利用验证的风险单独列在第 4 节，没有计入以上 8 项。

### F1：用字段黑名单隔离 SYSTEM 权限并不充分

位置：`crates/ofvpn-service/src/supervisor.rs:207`、`:255`、`:304`；启动入口 `:474`。

`walk_forbidden` 仅拒绝一组已知危险字段。`validate_config` 检查了入站和 Clash API，却没有对白名单以外的顶层配置、`experimental` 子项逐一拒绝。结果，下列额外功能可以与正常生成的配置一起通过：

```json
{"ntp":{"enabled":true,"server":"198.51.100.8","server_port":123,"write_to_system":true}}
```

```json
{"experimental":{"debug":{"listen":"0.0.0.0:18086"}}}
```

上述片段分别加到正常配置上，当前 `validate_config` 返回 `Ok(())`，所锁定的官方 sing-box 1.14.4 的 `check` 也通过。

上游 1.14.4 的 `option/ntp.go` 和 `box.go` 会把 `WriteToSystem` 传给 NTP 服务；CLI 没有注册额外限制策略时，`adapter.CheckSecurityFeature` 不会拒绝它。该进程在产品中由 SYSTEM 运行，因此把校时目标交给非特权请求方，越过了本应存在的权限边界。`debug_http.go` 则会建立没有鉴权中间件的调试 HTTP 服务，开放运行时统计、GC 和 pprof 等接口。

**影响与前提：**本机安装用户下、可以访问管道的进程可提交这些配置；不是任意网站或普通订阅正文能自动利用。校时的实际影响取决于 NTP 响应及运行时权限；调试端口是否能从局域网访问，还受 Windows Firewall 策略影响。本次只做配置检查，没有执行校时配置、修改系统时间或向真实 SYSTEM 服务发送请求。

建议：服务接收精简、带类型的业务请求并自行生成配置，或对整个 JSON 使用严格白名单。直接拒绝产品不需要的 `ntp`、`experimental.debug`、`v2ray_api` 等配置。官方 `check` 校验的是 sing-box 的合法性，不能代替应用的权限策略。

### F2：审计识别标签名，没有验证出站的真实类型和引用关系

位置：`crates/ofvpn-core/src/killswitch.rs:59`、`:76`、`:242`、`:258`；`crates/ofvpn-service/src/fwplan.rs:225`。

组成员检查只排除字符串 `direct`/`block`，默认出口也只拒绝名为 `direct` 的标签。给正常配置增加一个出站，并修改引用即可通过：

```json
{"type":"direct","tag":"audited-exit"}
```

把 `auto.outbounds` 改为 `["audited-exit"]`，把 `route.final` 改为 `"audited-exit"` 后，服务审计和实际内核 `check` 均通过。它的默认出口已经是直连，却仍满足当前所谓的“断网保护审计”。DNS 审计里对“隧道出站”的判断也没有递归解析分组及 detour。

WFP 对 sing-box 本身有全局放行规则，因此第二层防线不会纠正这个错误：流量由 sing-box 直发仍被允许。与 F1 相同，前提是可以向本机管道提交 Start，而不是订阅内容可以直接注入 JSON。

建议：建立唯一的 `tag → 出站定义` 映射，拒绝重复标签，并递归验证分组、默认出口和 detour 的最终类型；限制 direct 的数量、标签和用途。增加别名、嵌套分组、不安全节点间接引用的反例测试。

### F3：过期连接请求发送的 Stop 没有世代约束

位置：`crates/ofvpn-client/src/ctl.rs:1878`、`:1888`、`:1898`、`:1916`、`:1970`；协议 `crates/ofvpn-core/src/ipc.rs:35`。

本次按如下顺序协调两个连接流程：

1. A 的 Start 已处理，但暂缓把响应交回 A。
2. 用户断开；随后启动 B，B 的 Start 已处理，服务开始运行新内核。
3. 把 A 的响应交回。A 发现自己已过期，执行 `stop_now()`。
4. 该 Stop 没有携带世代号或内核标识，因此停止的是 B。

隔离探针输出：

```text
stale_start_cleanup: new_core_running=false, UI_state=connecting, starts=2, stops=2
```

这个测试使用假服务，没有真实 TUN。它复现的是客户端对旧响应的清理逻辑。真实服务的 `ops` 互斥锁只串行化 Start/Stop 的执行，不能判断一次迟来的 Stop 属于哪轮连接。多个 `reapply` 也可能共享旧 epoch，再由其中一轮作废另一轮并触发同类清理。

**影响：**新连接被旧任务停止；可能出现界面状态与内核不同步，且服务的 Stop 会撤销 WFP。若发生于已完成连接的新一轮，保护也会被旧任务撤掉。

建议：所有连接、重配、断开进入同一串行状态机；由服务签发运行实例标识，Stop 必须匹配目标实例。仅在客户端再加一次 `gen` 检查仍有检查与实际 Stop 之间的竞争窗口。

### F4：修过 settings 的原子写，却没有修 DPAPI 的读改写竞争

位置：`crates/ofvpn-core/src/secrets.rs:83`、`:314`；使用处 `src-tauri/src/main.rs:296`。

DPAPI 的 `set` 是“读整个 map → 改一个键 → 写回”，没有覆盖整次操作的互斥锁；所有写入还共用同一个 `.tmp` 文件。即使把临时文件改成随机名，也只能减少文件互相覆盖，不能消除两个线程从旧 map 分别写回造成的更新丢失。

用真实 `DpapiStore`，只保存 12 条虚构内容，同时起 12 个线程写不同键。最终记录的一次结果是：

```text
concurrent_dpapi_writes: requested=12, successful=12, surviving=1
```

其他轮次也观察到部分写入返回错误或成功记录丢失。没有读取或操作用户现有密钥。产品中的异步订阅导入、刷新、域名 pin 更新、清除与恢复会访问同一份大密钥存储，具备并发入口。

**影响：**订阅缓存、手动粘贴的节点正文、域名 pin 可能丢失或损坏；有些写入明明返回成功，重启后数据却不在。

建议：对同一存储文件的完整读改写事务串行化，并使用唯一临时文件及可靠替换。若允许多个应用进程同时访问，还需跨进程协调。测试必须检查每个已确认成功的键仍存在，不能只检查文件是合法 JSON。

### F5：关闭 IPv6 时，`reject` 被当成节点名

位置：`crates/ofvpn-core/src/singbox.rs:38`、`:252`；当前断言 `crates/ofvpn-core/tests/integration.rs:979`。

生成器输出的是：

```json
{"ip_version":6,"outbound":"reject"}
```

正确的拒绝动作应使用 `"action":"reject"`。当前配置没有定义固定的拒绝出站，而且保留名称表没有包含 `reject`。普通节点名由订阅提供，可以恰好叫这个名字。

将虚构 Trojan 节点命名为 `reject`，关闭 IPv6，并使用仅系统代理模式，实际生成结果为：

```text
ipv6_disabled_reject_tag_collision: rule_outbound="reject", referenced_outbound_type="trojan"
```

服务校验和内核检查都接受。上游 `option/rule_action.go` 把缺省 action 的规则解释为 route，`route/route.go` 按该字符串查找出站，因此这不是拒绝动作；遇到匹配的 IPv6 目标时会选择真实 Trojan 节点。没有同名节点时，会在匹配流量时出现找不到出站的问题，而不是规范的 reject。`sing-box check` 不会发现这个引用语义问题。

建议：改成显式 reject action，回归测试使用一个名为 `reject` 的正常节点，并验证 IPv6 策略不会因节点名改变。当前集成测试断言了错误字段本身，不能证明功能正确。

### F6：坏备份的 secrets 段被当成空段

位置：`crates/ofvpn-client/src/backup.rs:151`；应用处 `crates/ofvpn-client/src/ctl.rs:1570`。

解析 `secrets` 使用 `unwrap_or_default()`，因此 `{"urls":["broken"]}` 等类型错误会静默变成完全空的密钥集合。探针得到 `Ok(true)`，意思是备份仍被接受，且其中的密钥被视为全部为空。

随后 `import_backup` 会覆盖设置、停用没有恢复 URL 的来源，并报告恢复成功。用户可能因为某个密码字段损坏而丢掉整个备份段，却没有得到“文件损坏”的错误。此外，恢复流程会逐项先写密钥，任一步失败没有回滚，不满足文档所称的完全拒绝半应用。

建议：区分“缺少 secrets”与“secrets 存在但损坏”；后者必须返回明确错误。验证全部数据后再以事务方式应用；至少保留可回滚的旧设置和旧密钥。

### F7：允许的手动节点被空自动组阻止

位置：`crates/ofvpn-core/src/singbox.rs:198`、`:209`；调用 `crates/ofvpn-client/src/ctl.rs:1726`。

文档允许第三方不安全节点在用户明确同意后手动使用，但 `generate` 无条件要求至少一个节点进入自动选择组。如果启用的来源里只有这类节点，即使已经允许并选择它，生成配置仍返回：

```text
no node is eligible for automatic selection
```

不把不安全节点放进 auto 的策略是正确的；问题是“必须存在 auto”又阻止了已承诺的手动使用路径。

建议：把实际选择模式传入生成器。显式手动选择且被允许时可以生成手动配置；自动模式仍严格拒绝不安全节点。不能通过把不安全节点塞进 auto 来修复。

### F8：手动发布仍固定落到 v0.1.0

位置：`.github/workflows/release.yml:142`、`:145`、`:155`。

从分支手动触发 workflow_dispatch 时，代码把 TAG 设为 `v0.1.0`。当前应用版本是 0.2.0。工作流还会对该 Release 上传产物并使用 `--clobber`，从而把新版本安装包和校验文件挂到旧版本下面。当前 Release 工作流也没有单独核对代码版本与目标标签相同。

建议：从唯一版本源读取标签，或要求显式输入且验证；标签、Cargo、Tauri、UI 版本必须一致。发布前接上测试与配置验证门禁。

## 2. 本次实际验证结果

| 验证 | 结果 | 能证明什么 |
|---|---|---|
| 前端 `npm test` | 17/17 通过 | 所覆盖的模型与校验函数通过 |
| 前端 `npm run build` | TypeScript 和 Vite 正式构建通过 | 前端可构建；有 bundle 大小提示 |
| Rust 可执行的工作区测试 | 160 通过，2 忽略，2 排除 | 排除项和环境原因见下文 |
| `cargo clippy --workspace --all-targets --offline -- -D warnings` | 通过 | 没有 Clippy 阻断项 |
| 8 组正常客户端配置 | 官方 sing-box 1.14.4 `check` 全通过 | plain、ISP、rules、global、TUN、proxy、both、DNS-alt 配置可被内核解析初始化 |
| 各版本文件 | 都是 0.2.0 | Cargo、Tauri、UI、package-lock 根版本一致 |
| bin 与待打包的 sing-box.exe | SHA-256 均匹配 assets.lock | 锁定内核字节一致 |
| 归档安装包 | SHA-256 与交接文档一致 | 归档文件没有与交接值漂移；不证明其每个二进制对应当前源码 |
| 独立审查探针 | 复现 F1–F7 的相关反例 | 详见各条证据边界，未执行高权限攻击 |

Rust 完整测试首次受执行环境临时目录权限影响；把 TEMP/TMP 指到可写目录后，文件相关测试通过。连接模式测试 `takeover_modes_drive_the_system_proxy` 仍超时，进一步独立测试确认原生 `TcpStream::connect(127.0.0.1)` 被环境拒绝，Windows 错误为 10013。**因此把它记为环境阻塞，不记为已证实的软件连接失败。**

排除的另一项是会实际安装 WFP 规则的 `firewall_state`，避免改变当前机器网络。两项已有 ignore 分别是 live DoH 和已安装真实服务的管道身份验证。没有把这四项算作通过。

可执行测试使用：

```powershell
$env:TEMP = 'C:\Users\ofwangzi\AppData\Local\Temp'
$env:TMP = $env:TEMP
& 'C:\Users\ofwangzi\.cargo\bin\cargo.exe' test --workspace --all-targets --offline -- --skip firewall_state --skip takeover_modes_drive_the_system_proxy
```

隔离探针位于 `.workbuddy-ai/audit-20261115/`，不属于产品 crate，使用虚构节点、虚构密码和独立 DPAPI 文件。其 `results.txt` 留有观测输出。`system-time-write.json` 等反例只用于 `check`，不要作为真实服务配置执行。

## 3. 对此前修复结论的复核

| 交接文档中的结论 | 本次判断 |
|---|---|
| 管道客户端读取属主，拒绝普通用户抢先创建的独立管道 | 修复方向有效，但仍需处理第 4 节的实例创建权限风险，不能宣称管道冒充已完全解决 |
| TUN 大前缀不能覆盖兜底阻断 | 当前测试通过，IPv4/IPv6 前缀限制和防火墙侧过滤都在；本轮没有再复现原始 `0.0.0.0/0` 漏洞 |
| SID 必须是 SidTypeUser | 当前实现确实查询账户类型；相关 Windows 测试通过 |
| 连接期间断开不会留下/误停内核 | 只补了一部分，F3 说明跨世代清理仍有竞争 |
| UTF-8 时区解析、同名去重、导入大小限制 | 对应代码和现有测试通过，本轮未复现原问题 |
| 锁外做慢操作、延迟集合清理、adopt 检查 running | 对应改动存在；不能据此推导整个连接状态机已正确 |
| 所有数据写入可靠、备份严格恢复 | 不成立，F4、F6 仍需修正 |
| 配置通过自有审计及内核 check 即安全 | 不成立，F1、F2、F5 都能通过这些检查 |

## 4. 独立列出的底层风险和未验收项

### R1：管道 GRGW 权限还包含创建新服务端实例的权限

位置：`crates/ofvpn-service/src/pipe.rs:88`；客户端打开方式 `crates/ofvpn-core/src/ipc.rs:245`。

`pipe_sddl` 给安装用户 `GRGW`。微软明确指出，在命名管道中 FILE_GENERIC_WRITE 包含 FILE_APPEND_DATA，而它与 FILE_CREATE_PIPE_INSTANCE 是同一个权限位。因此这种授权有让客户端创建额外服务端实例的风险；仅检查共享管道对象属主，不足以证明当前连接由预期的服务实例处理。

本次在独立名字上尝试创建第二实例，受到执行环境限制返回 Access Denied（5），没有完成对真实 SYSTEM 管道的冒充或凭据截获，**不把它描述成已经实测成功的利用链**。应优先在无沙箱的标准用户环境复测。

建议同时收紧服务端 DACL 与客户端请求的具体权限：去掉创建实例权限，并避免客户端继续用包含该权限的 GENERIC_WRITE 请求，否则可能把合法客户端一起拒绝。还可增加预期服务端实例身份绑定。不要仅靠服务端校验客户端镜像路径来替代管道权限修正。

参考：[Microsoft：Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)。

### R2：服务崩溃时，动态 WFP 规则会一起消失

位置：`crates/ofvpn-service/src/wfp.rs:54`、`:134`；恢复逻辑 `crates/ofvpn-service/src/supervisor.rs:618`。

这是当前明确存在的架构取舍。WFP 使用动态会话，进程退出时过滤器自动删除。作业对象同时终止 sing-box，TUN 路由也随之消失；SCM 重启服务并重新布防之前存在恢复物理网络直连的窗口。磁盘上的 protect.json 只能帮助事后恢复，不能覆盖这个时间窗口。只杀 sing-box 的测试不能代替杀整个服务进程的测试。

若产品承诺“只要用户未明确断开就绝不直连”，当前架构不满足该承诺。应设计持久防火墙策略及明确的解除/恢复路径，并在隔离测试机上验证；如果保留现状，文案和验收范围必须说明服务崩溃的边界。本次没有强杀用户机器上的服务。

参考：[Microsoft：FWPM_SESSION0 动态会话语义](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0)。

### 仍需真实 Windows 验收

- 安装、升级、卸载、另一账户修复服务、旧 per-user 目录迁移。
- TUN 实际路由、DNS、IPv6、睡眠唤醒、切网后的恢复。
- 杀内核与杀整个服务分别测试，验证断网保护和解除行为。
- 局域网代理是否能穿过 Windows Firewall 默认入站策略，以及跨账户代理隔离。当前 WFP permit 是 soft permit，不能直接等同于 Windows Firewall 已允许入站。
- 真实 Hysteria2 SPKI 固定证书、真实订阅导入、实际代理选择、流量及连接列表。
- 无限制标准用户环境中的管道身份与实例注入验证。

交接文档已经承认的远程页面导航、明文备份、代码签名问题仍在，没有在本次重复计为新增漏洞。没有完成依赖漏洞库的全面比对，也没有做真实节点的端到端测速；本报告不作“没有其他漏洞”的保证。

## 5. 功能验收判断与修正顺序

| 功能 | 当前判断 |
|---|---|
| 前端编译、普通订阅解析、常规配置生成 | 有直接测试支持，基础实现成立 |
| 正常顺序的连接、断开和切模式 | 代码路径与配置存在，但当前环境无法完成端到端验收 |
| 快速连接/断开、并发重配 | 已确认有 F3，不能验收 |
| 服务权限隔离和断网保护审计 | 已确认有 F1/F2，外加 R1/R2，不能验收为严格安全 |
| 数据持久化、备份与恢复 | 有 F4/F6，不能认定可靠 |
| 关闭 IPv6、仅不安全节点手选 | 有 F5/F7，存在可复现的边界错误 |
| 自动化发布 | 有 F8，手动触发路径需要修正 |

建议执行顺序：先修 F1/F2 并处理 R1，再修 F3/F4；随后修 F5–F8。补上针对这些反例的测试后，在隔离 Windows 测试机跑完整的服务和网络验收，再重新打包并记录源代码提交、服务二进制和安装包的对应关系。

**当前适合作为继续开发和隔离验证的测试版，不宜当作已经验证能持续防泄露的正式版。**

上游核对使用的是锁定版本，不是随时变化的默认分支：[sing-box v1.14.4 box.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/box.go)、[debug_http.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/debug_http.go)、[option/ntp.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/option/ntp.go)、[adapter/security.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/adapter/security.go)、[option/rule_action.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/option/rule_action.go)、[route/route.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/route/route.go)。
