# ofVPN 动效方案（v2：Orb 光球 + 液态玻璃 + 点阵世界地图）

Windows 11 客户端（Tauri + React）。动效服务信息：让状态变化被看清，不抢节点、延迟和出口 IP。组件一律用 React Bits 的 TypeScript + Tailwind 变体，通过 shadcn 装入项目。

## 原则

- **效率优先。** 主界面是状态、节点、延迟、出口 IP 和速度。of 是一颗随状态变色的 Orb 光球，只出现在状态胶囊、托盘顶栏和侧栏标识里，不占内容区。
- **时长 150–300ms。** 页面转场、高亮滑动、开关拨动都落在这个区间。测速填充和长按确认按真实耗时走，不人为拉长。
- **弹簧克制。** 默认用低 bounce（0.12–0.16），到位即停。不要弹跳两次，也不要用切纸、撕票、弹弓这类玩味效果。
- **尊重 `prefers-reduced-motion`。** 这些组件大多已内部处理：跳到终态、取消拉伸/抖动/扫光。of 停止眨眼和轻晃。数字直接替换，令牌直接显示或保持掩码。
- **托盘常驻，省电。** 同一时间只跑一个 WebGL：当前可见位置的 Orb 光球（首页胶囊或托盘顶栏）；侧栏小标是 CSS 静态快照。世界地图是静态 SVG，液态玻璃是 SVG 滤镜，都不跑 rAF。Grainient 只出现在首次引导。页面不可见（`document.hidden`、托盘收起、窗口最小化）时停下所有 rAF。

## 色令牌

| 令牌 | 深色 | 浅色 | 用途 |
| --- | --- | --- | --- |
| `--bg` | `#16171C` | `#F5F2E8` | 窗口底（浅色为暖纸白） |
| `--sidebar` | `#121318` | `#EFEBE0` | 侧栏 |
| `--surface` | `#1E2028` | `#FFFCF6` | 卡片、磁贴 |
| `--elevated` | `#252830` | `#FFFFFF` | 浮层、托盘玻璃、Toast |
| `--line` | `rgba(243,240,232,0.08)` | `rgba(26,25,22,0.08)` | 分割线 |
| `--text` | `#F3F0E8` | `#1A1916` | 主文字 |
| `--muted` | `#8E8C86` | `#6F6D66` | 次级文字 |
| `--ok` | `#5ECF8A` | `#1F8A4C` | 已连接、测速成功、对勾 |
| `--bad` | `#E85D6A` | `#C4474A` | 全部节点不可用、失败、危险操作 |
| `--warn` | `#E2D48A` | `#B0892E` | Toast 引信、跳过提示 |
| `--track` | `#2A2C34` | `#D9D4C8` | 开关/分段轨道（关） |
| `--track-on` | `#F3F0E8` | `#1A1916` | 开关打开后的轨道 |
| of / 已连接 | `#3FE0B0 · #38C6EA · #0E5E5A` | 同左 | Orb 三色；地图弧线深色 `#5EE3C8`、浅色 `#138A78` |
| of / 连接中 | `#8B6CFF · #4C8DFF · #2A1F8F` | 同左 | 地图弧线 `#9C8CFF` / `#5B47D6`（流动虚线） |
| of / 测速中 | `#45E3C0 · #5AA8FF · #14506B` | 同左 | Orb 转速加快 |
| of / 全部断开 | `#FF6474 · #E8455A · #5A0F1A` | 同左 | 地图弧线变灰色断点，出口标记变红叉 |
| of / 未连接 | `#9AA6BC · #6B7A94 · #2E3647` | 同左 | 无弧线，只显示「本机」 |

开关打开时，滑块颜色与轨道对调：深色滑块用 `--bg`，浅色滑块用 `--bg` 纸白。不要用 React Bits 默认的紫 `#5227FF`。

---

## 微交互对照

| 组件 | 位置 | 触发 | 推荐 props 与参数 | 色令牌 |
| --- | --- | --- | --- | --- |
| **Squish Switch** | 首页状态栏右侧、托盘卡片顶栏 | 点击或拖动连接/断开 | `width={52}` `height={28}` `radius={14}`（默认 76×38 太大）。`speed={60}`，`stretch={28}`（默认 36，略收），`hoverScale={1.03}`，`colorDuration={240}`。`ariaLabel="连接"`。内部拨动弹簧约 stiffness 170、damping 21.5、mass 0.9，保持即可。 | 深色：`trackColor=--track`，`trackOnColor=--track-on`，`thumbOnColor=--bg`。浅色对偶。 |
| **Status Mark** | 状态文案左侧的状态符，替代原来的光晕 | 连接状态变化 | 不传 `label`，`strike={false}`。`size={18}`，`strokeWidth={2}`，`spinDuration={1100}`，`arcLength={0.68}`，`drawDuration={240}`，`fillOpacity={0.12}`。映射见下方状态矩阵。不要使用内置英文 Pending / Completed 标签。 | `color=--muted`，`doneColor=--ok`，`errorColor=--bad` |
| **Call Chip** | 节点页「测速并更新优选 IP」 | 点击开始测速 | `name="测速"`，`argument="更新优选 IP"`，`icon="search"`，`status` 走 `idle / running / done / error`。`expectedMs` 按预估时长（建议 8000–12000，默认 2500 太短）。`size={36}`，`radius={10}`，`showTimer={true}`，`shake={5}`。失败可点 `onRetry`。 | `surfaceColor=--surface`，`color=--text`，`doneColor=--ok`，`errorColor=--bad`，`progressColor=--text`，`progressOpacity={0.08}` |
| **Glide Select** | 托盘四条快速节点列表（始终展开，不用下拉触发条） | 点击或键盘切换节点 | 用其高亮滑块逻辑做常开列表（可薄封装 `NodeGlideList`）。`showTags={true}` 显示延迟，`size="md"`，`radius={10}`，`glideDuration={200}`，`popDuration={180}`，`rememberPosition={true}`。`options` 如 `{ value, label, tag: "42 ms" }`。 | `surfaceColor` 透明或 `--surface`，`highlightColor=--elevated`，`textColor=--text`，`accentColor=--ok` |
| **Rubber Segment** | 节点页分组；设置里外观；分析页今日/本周（首页节点筛选改用玻璃滑块，见下） | 点击或拖动分段 | 节点：`items` 为 CF WS / CF gRPC / Hysteria2 / REALITY，`equalSlots={false}`（文案长短不一），`size="sm"`，`radius={9}`，`inset={3}`，`stretch={80}`，`squash={3}`，`glide={75}`，`draggable={true}`。外观：`浅色 / 深色 / 跟随系统`。 | `trackColor=--track`，`thumbColor=--elevated`，`textColor=--muted`，`activeTextColor=--text` |
| **Spring Check** | 开机启动、同步到订阅（默认关） | 点击勾选 | **必须** `strike="none"`，且 `doneOpacity={1}`（默认 0.42 会把已选项做成「完成并划掉」）。`boxSize={20}`，`boxRadius={6}`，`fontSize={14}`，`bounce={0.16}`。 | `color=--text`，`fillColor=--text`，`checkColor=--bg` |
| **Swipe Toast** | 窗口右下（相对应用窗口，不是整个桌面） | 节点跳过、ISP 出口失败已断开等 | `duration={5000}`，`fuse="bottom"`，`slideMs={320}`，`settleBounce={0.16}`，`swipeDistance={40}`，`pauseOnHover={true}`，`width={356}`，`radius={12}`。文案示例：`title="已跳过 1 个 Hysteria2 节点"`，`description="证书指纹转换失败"`；ISP：`title="ISP 出口失败，已断开"`，`description="不会回落直连"`。覆盖默认的 `fixed` 定位，把 Portal 挂到窗口根节点。卡片用**磨砂玻璃**（半透明底 + `backdrop-filter: blur(18px) saturate(1.6)` + 顶部 1px 高光），因为要跟手拖动，不做位移折射。 | `background` 深色 `rgba(37,40,48,0.62)`、浅色 `rgba(255,255,255,0.6)`，`color=--text`，`fuseColor` 按语气 `--warn / --bad / --ok` |
| **Hold Button** | 设置里「清除订阅令牌」「重置配置」 | 按住约 1.5s 确认，松手回弹 | `holdTime={1500}`，`releaseTime={200}`，`pressScale={0.98}`，`wave={true}`，`waveAmplitude={5}`，**`glow={false}`**，`size="sm"`，`radius={10}`，`fillDirection="right"`，`resetAfter={1200}`。`doneLabel` 用「已清除」「已重置」。不要用默认紫填充。 | `backgroundColor=--surface`，`fillColor=--bad`，`textColor=--text`，`fillTextColor=#FFFCF6` |
| **Warm Tooltip** | 侧栏图标、延迟数值 | 悬停；同组后续立即出现 | 用 `WarmTooltipGroup` 包住侧栏和磁贴。`delay={280}`，`warmWindow={400}`，`travel={280}`，**`lean={0}`**（不要倾斜）。单条：`size="sm"`，`radius={7}`，`gap={8}`，`arrow={true}`，`popDuration={160}`，`popScale={0.96}`，`popBlur={3}`，`showFuse={false}`。延迟提示：「往返时延，自动选节点的依据」。 | 深色：`surfaceColor=--text`，`inkColor=--bg`。浅色对偶。 |

---

## 首页顶部：点阵世界地图 + 液态玻璃状态胶囊

参考 Proton VPN / Mullvad 的地图 + Apple Liquid Glass。背景不再铺纹理，唯一的「装饰」是一张有信息量的地图：从本机到当前出口的连线。

**世界地图卡**（首页最上方，约 844×204，圆角 14，`--surface` 实底 + `--line` 描边）

- 数据：Natural Earth 110m 陆地（公有领域）离线生成点阵，打包在 `src/worldDots.ts`，不联网加载。经度 15°W → 68°W（360° 制，太平洋居中，中国到美国的连线走太平洋，到欧洲走欧亚大陆），纬度 66°N → 4°S，2° 一格，约 2500 个点，渲染成一条 SVG path（圆头零长线段），零 rAF。
- 点的颜色跟光球状态，透明度很低：深色 已连接 `rgba(120,226,206,0.22)`、连接中 `rgba(160,150,255,0.22)`、全部断开 `rgba(255,120,132,0.17)`、未连接 `rgba(243,240,232,0.13)`；浅色用更深的同色系，透明度 0.15–0.22。切换 300ms `stroke` 过渡。
- 连线：本机（示例：上海）→ 出口城市，二次贝塞尔弧，控制点抬高 `max(18, 距离×0.28)`。
  - 已连接：实线，`pathLength=1`，`stroke-dashoffset 1→0`，300ms `cubic-bezier(.2,.8,.2,1)` 画出。
  - 连接中：0.25 段长的虚线沿弧线循环流动（1.1s 一圈），出口点有 1.2s 的脉冲圈。
  - 全部断开：灰色细点断线，出口标记换成红色叉，标签变红。
  - 未连接：不画线，只有「本机」。
- 切换节点：出口标记 `transform` 平移 300ms，弧线重新画一次（以 `nodeId` 作 key 重挂）。标签「城市 · 出口」靠右边缘时改为右对齐，靠下时放到点的上方。
- 光球颜色的一团柔光（`radial-gradient` + `blur(28px)`，深色 α 0.5、浅色 0.42）铺在胶囊左下方，让光球颜色从玻璃边缘折射出来。
- 减弱动效：弧线直接画好，不流动、不脉冲，标记瞬移。

**状态胶囊**（浮在地图卡底部，左右各内缩 12px，高 78，圆角 16）：Glass Surface 透明档；里面是 58px Orb、`已连接 · 02:14:36`（17px）、`城市 · 协议 · 出口 IP`、Squish Switch。地图点和光球的颜色在胶囊边缘弯折，中间保持清晰可读。

---

## 液态玻璃（Glass Surface）使用规则

依据 Apple HIG：Liquid Glass 只属于浮在内容上的**功能层**（控件、导航、临时浮层），内容层（列表、表格、数据卡片）用实底。Linear 的 iOS 实现也刻意不对文字密集区做折射。

- 组件：React Bits **Glass Surface**，`renderer="svg"`（SVG `feDisplacementMap` 折射 + 边缘高光）。Tauri 在 Windows 上是 WebView2（Chromium），支持 `backdrop-filter: url(#filter)`；Safari / Firefox 会自动退回磨砂，不影响我们。
- **圆角规范（v3，整体收小）**：窗口 12；首页世界地图卡 14；状态胶囊 16；托盘卡片 16；统计磁贴 / 面板 / Magic Bento / Toast 12；光球气泡 11（实底气泡 10，左上角 4）；侧栏选中玻璃、分段滑块 10，分段轨道 9；托盘内部面板与按钮 10；列表行、延迟胶囊等小件 8–10。Glass Surface 的 `borderRadius` 同时用于外形和位移贴图（`rx`），两者始终一致；改圆角只改 `r`，不要另外用 CSS 加圆角。
- 统一封装 `ui/Glass.tsx`：`brightness` 深 50 / 浅 60，`opacity={0.93}`，`displace={0.35}`，`saturation={1.5}`，`distortionScale={-140}`，色散 `redOffset/greenOffset/blueOffset = 0/1/2`（再大会在高瘦的卡片边缘出现一条蓝色伪影）。三档底色：`clear`（深 0.10 / 浅 0.16）、`regular`（0.24 / 0.30）、`card`（0.32 / 0.34）。
- **用在哪里**
  | 位置 | 档位 | 动效 |
  | --- | --- | --- |
  | 首页状态胶囊（地图上） | clear | 静止；光球与地图从边缘折射 |
  | 侧栏选中项 | clear，180×40，圆角 10 | 换页时 `translateY` 滑到目标项，300ms `cubic-bezier(.2,.8,.2,1)`；侧栏顶部铺一层光球色淡光（α 0.2）给它折射 |
  | 首页节点筛选分段（全部 / CF WS / CF gRPC / Hysteria2 / REALITY） | clear，高 34，圆角 10 | 轨道实底 `--sel`（圆角 9，按钮圆角 8）；玻璃滑块按测得的 `offsetLeft/offsetWidth` 平移 300ms |
  | 光球气泡（状态变化时的一句话） | regular，最小高 34、高随内容，圆角 11，最宽 360，整句显示、最多两行（不用省略号截断） | 浮在地图左侧，底边贴在胶囊上方 8px（向上长，不会压住胶囊），不进胶囊；200ms 淡入上移，4s 后淡出（全部断开 6s） |
  | 托盘卡片整体 | 340 宽、高随内容，圆角 16（内部实底面板 10，「打开主窗口」按钮 10），`blur 16`，`distortionScale -80`，色散 0 | 打开 / 收起淡入；托盘收起即卸载 |
  | 通知 Swipe Toast | 磨砂玻璃（不折射） | 见上表 |
- **不叠玻璃**：玻璃里面的东西用实底或半透明填充。托盘里的地图条、信息行、快速切换、按钮都是实底内板（深 `rgba(22,23,28,0.62)` / 浅 `rgba(255,253,248,0.68)`）；托盘里的光球气泡也用实底样式。
- **不用玻璃**：节点列表、统计磁贴、分析页 Magic Bento、设置表单、ISP 表单。
- 省电：SVG 滤镜只在尺寸变化时重算位移图（ResizeObserver），没有 rAF。

---

## 组件（列表、卡片、引导）

| 组件 | 位置 | 用法 | 推荐 props | 备注 |
| --- | --- | --- | --- | --- |
| **Counter** | 首页 / 托盘的延迟、上传、下载 | 数值变化时滚轮翻动 | `locale="zh-CN"`，`tabular={true}`，`duration={0.45}`（默认 0.7 偏慢），`bounce={0.12}`，`stagger={0.03}`，**`motionBlur={false}`**（保持锐利），`intro={false}`。延迟：`decimals={0}`，`suffix=" ms"`，`minDigits={2}`。速度：`decimals={1}`，`suffix=" MB/s"`。`fontSize` 继承磁贴（约 20–22px），`textColor` 继承。 | 断开或不可用时不要空转，直接回到「—」。 |
| **Animated List** | 完整窗口的节点列表（首页摘要 + 节点页） | 行入场、选中高亮滑动、方向键切换 | 用 `renderItem` 画「节点名 + 延迟胶囊」，不要默认文件图标。`frame={false}`，`showGradients={false}`（边缘交给 Gradual Blur），`enableArrowNavigation={true}`，`selectOnHover={false}`（避免划过就切节点），`animation="slide"`（不要默认 `pop`），`animateOnce={true}`，`stagger={0.04}`，`loop={false}`，`gap={4}`，`radius={10}`，`width="100%"`，`theme` 跟随当前外观，`accentColor=--ok`。 | 托盘列表用 Glide Select，完整窗口用 Animated List，不要两套叠在同一列表上。 |
| **Spotlight Card** | 首页统计磁贴 | 指针靠近时有一层很淡的光 | `theme` 跟随外观，`intensity={0.08}`（默认 0.15 偏抢），`spotlightSize={160}`，`softness={0.8}`，`shape="circle"`，`borderGlow={0.35}`，`proximity={48}`，`smoothing={0.3}`，`ambient={false}`，`flare={false}`，`grain={0}`。用 className 把圆角改到 12px，不要用默认 `rounded-3xl`。 | 无指针时完全静止。不要开 ambient 漂移。 |
| **Glass Surface** | 见「液态玻璃使用规则」 | 状态胶囊、侧栏选中项、分段滑块、光球气泡、托盘卡片 | 见上文 `ui/Glass.tsx` 预设 | 只用于功能层；不叠玻璃 |
| **Magic Bento** | 分析页 | 大小不一的卡片：流量（今日/本周）、在线时长与稳定性、节点使用占比、24h 延迟趋势、故障切换记录、优选 IP 测速历史 | `columns={4}`，`rowHeight={150}`，`gap={12}`，`radius={12}`，`theme` 跟随，`glowColor=--ok`，`enableBorderGlow`，`enableSpotlight`，`spotlightRadius={220}`，**`enableStars={false}` `particleCount={0}`**，`enableTilt={false}`，`enableMagnetism={false}`，`clickEffect={false}`，`intro={false}` | 粒子、倾斜、磁吸全关，光效很淡；卡片实底 |
| **Stepper** | 首次导入订阅引导，共 3 步 | 步骤指示 + 内容转场 | `theme="light"`（深色主题对偶），`indicator="numbers"`，`orientation="horizontal"`，`transition="fade"`，`linear={true}`，`showFooter={true}`，`radius={16}`（默认 24 过大），`frame={true}`，`accentColor` 用 `--text`。按钮必须中文化：`backButtonText="上一步"`，`nextButtonText="下一步"`，`completeButtonText="开始使用"`。步骤：① 粘贴订阅地址；② 校验令牌（预览停在这一步）；③ 完成导入。标语 *A space for what if.* 只在此页出现。 | 校验失败停在第 2 步，不要自动跳过。 |
| **Gradual Blur** | 节点列表上下边缘 | 滚动时边缘虚化，提示还有内容 | 列表上下各一条。`position="top" | "bottom"`，`height={48}`（默认 6rem 太高），`strength={1.2}`，`layers={6}`，`curve="ease-out"`，`exponential={true}`，`autoHide={true}`，`tint` 用 `--bg` 或 `--surface`，`duration={0.25}`，`zIndex` 压在列表上、低于 Toast。 | 列表很短、无法滚动时 `autoHide` 会收起，保持干净。 |

---

## 文字与转场

| 组件 | 位置 | 用法 | 推荐 props | 备注 |
| --- | --- | --- | --- | --- |
| **Decrypted Text** | 设置页、首次引导第 2 步的订阅令牌 | 点击「显示」后，掩码揭开为明文 | `animateOn="click"`，`clickMode="toggle"`，`sequential={true}`，`revealDirection="start"`，`effect="scramble"`，`speed={32}`，`maxIterations={8}`，`loop={false}`。`characters` 用令牌字符集（`A-Za-z0-9_-`），不要用默认的符号热闹盘。掩码态显示 `••••••••••••••••`。 | 减弱动效时直接切换掩码 / 明文。令牌只存在本机，动效过程不要写入日志或 Toast。 |
| **Shiny Text** | 仅「连接中…」「测速中…」这两个进行中文案 | 一行很淡的高光扫过，表示过程未结束 | `trigger="loop"`，`speed={3.2}`，`shineWidth={36}`，`softness={0.9}`，`bands={1}`，`glow={0}`，`easing="smooth"`，`angle={120}`，`pauseOnHover={false}`。`color` 用 `--muted`，`shineColor` 用 `--text`。状态结束后立刻 `disabled` 或换成普通文字（「已连接」不加光泽）。 | 隐藏时停扫。不要用在标题、节点名或已完成状态上。 |
| **Fade Content** | 完整窗口的页切换（首页 ⇄ 节点 ⇄ ISP ⇄ 设置） | 内容淡入，不做营销站式滚入 | **`trigger="mount"`**（不要用默认的 scroll）。`effect="fade"`，`blur={4}` 或 `false`，`duration={0.22}`（默认 1s 太慢），`ease="power2.out"`，`delay={0}`，`once={true}`。不要用 `dissolve / mist / pixel`。 | 自研 `ui/PageFade.tsx`（CSS transition，0.2.6 起，gsap 已移除）。减弱动效时跳过。侧栏导航本身不淡出，只换右侧内容。 |

---

## of = Orb 光球

用 React Bits **Orb** 做 of：会随状态变色的「助理光球」，像 Siri 那样用颜色和一句话说明状态。

| 位置 | 尺寸 | 渲染 |
| --- | --- | --- |
| 首页状态胶囊 | 58px | WebGL 实时（唯一的实时光球） |
| 托盘顶栏 | 40px | WebGL 实时（托盘打开时主窗口的光球不可见，同一时间仍只有一个） |
| 侧栏 ofVPN 标识 | 22px | CSS 静态快照（conic 渐变环） |

| 状态 | 颜色 | `speed` | `hoverIntensity` | 备注 |
| --- | --- | --- | --- | --- |
| 未连接 | 灰蓝 | 0.45 | 0.6 | |
| 连接中 | 蓝紫 | 1.8 | 1.2 | `forceHoverState` 让它转起来 |
| 已连接 | 绿青 | 0.75 | 0.8 | 平稳 |
| 测速中 | 青蓝 | 2.4 | 1.5 | 转得更快 |
| 全部断开 | 红 | 0.6 | 0.7 | |

通用 props：`rotateOnHover`，`followCursor={false}`，`clickPulse={false}`，`glow={2}`，`bleed={3}`，`highlight={1.2}`，`dpr={2}`，外圈用 `radial-gradient` 遮罩收边；`backgroundColor` 传它下面的底色（胶囊里用 `--surface`）。

**光球气泡**：状态变化时冒一句话，例如「已连接 洛杉矶 REALITY，延迟 42 ms」「已切换到 东京 Hysteria2，延迟 67 ms」「正在测速，只测 Cloudflare 官方 IP 段」「节点全部失联，我已阻断流量，有可用节点会马上告诉你」。首页是地图上的玻璃气泡，托盘里是实底小气泡。4s 后消失（断开 6s），`aria-live="polite"`。

减弱动效：Orb 换成静态快照，气泡只淡入淡出。

## 状态矩阵

| 状态 | Status Mark | Squish Switch | of（Orb） | 文案 | 地图 / 其他 |
| --- | --- | --- | --- | --- | --- |
| 未连接 | `pending` 空闲圆环 | 关 | 灰蓝慢转 | 未连接 | 只显示「本机」；延迟 / 速度用「—」 |
| 连接中 | `running` 不定弧 | 可先拨到开，过程中禁用直到结果返回 | 蓝紫快转 | **连接中…**（Shiny Text） | 蓝紫虚线沿弧线流动，出口点脉冲 |
| 已连接 | `done` 对勾 | 开 | 绿青平稳 | 已连接 · 02:14:36 | 绿青实线画出；Counter 更新延迟和速度 |
| 测速中 | 保持当前连接态 | 保持 | 青蓝更快 | 测速中…（Shiny Text） | Call Chip `running` + 节点行逐个刷新延迟（未测到的行显示小转圈） |
| 全部节点不可用 | `failed` 红叉 | 关 | 红 | 已断开，不会回落直连 | 地图灰色断线 + 红叉；红色横幅 + Swipe Toast；绝不回落直连 |

节点被跳过（例如 Hysteria2 证书指纹转换失败）不改变总连接态，只发 Toast。

## 安装

```bash
npx shadcn@latest add @react-bits/SquishSwitch-TS-TW
npx shadcn@latest add @react-bits/StatusMark-TS-TW
npx shadcn@latest add @react-bits/CallChip-TS-TW
npx shadcn@latest add @react-bits/GlideSelect-TS-TW
npx shadcn@latest add @react-bits/RubberSegment-TS-TW
npx shadcn@latest add @react-bits/SpringCheck-TS-TW
npx shadcn@latest add @react-bits/SwipeToast-TS-TW
npx shadcn@latest add @react-bits/HoldButton-TS-TW
npx shadcn@latest add @react-bits/WarmTooltip-TS-TW
npx shadcn@latest add @react-bits/Grainient-TS-TW
npx shadcn@latest add @react-bits/Counter-TS-TW
npx shadcn@latest add @react-bits/AnimatedList-TS-TW
npx shadcn@latest add @react-bits/SpotlightCard-TS-TW
npx shadcn@latest add @react-bits/GlassSurface-TS-TW
npx shadcn@latest add @react-bits/Stepper-TS-TW
npx shadcn@latest add @react-bits/GradualBlur-TS-TW
npx shadcn@latest add @react-bits/DecryptedText-TS-TW
npx shadcn@latest add @react-bits/ShinyText-TS-TW
npx shadcn@latest add @react-bits/FadeContent-TS-TW
npx shadcn@latest add @react-bits/Orb-TS-TW
npx shadcn@latest add @react-bits/MagicBento-TS-TW
```

主要依赖：`motion@^12.23.12`、`@hugeicons/react`、`@hugeicons/core-free-icons`（gsap 已于 0.2.6 移除：Fade Content 改用自研 `ui/PageFade.tsx`，CSS transition）。

## 给全栈工程师的备注

- 客户端名是 **ofVPN**。界面中文。协议名（CF WS、gRPC、Hysteria2、REALITY）和单位（ms、MB/s）保留原文。
- Call Chip 内部 `aria` 播报是英文（running / done / failed），接入时改成「测速中 / 已完成 / 失败」。Stepper 默认按钮 Back / Continue / Complete 必须换成中文。
- 「同步到订阅」默认关闭。Spring Check 去掉划线，且不要把已选文字变淡。
- 订阅地址和令牌只存在本机；令牌默认掩码，点「显示」才用 Decrypted Text 揭开。凭据走 Windows 凭据管理器。Toast 和日志里不要出现完整令牌。
- 全部节点不可用时断开并明确「不会回落直连」，不要静默切直连。
- Orb 和 Grainient 要在 `visibilitychange` 和托盘收起时暂停；同一时间只挂一个实时 Orb。Glass Surface 固定 `renderer="svg"`，不要切到 WebGL 渲染。
- 世界地图的点阵数据已离线打包（`src/worldDots.ts`），不要改成运行时拉地图瓦片或 CDN。本机位置在原型里写死为上海，正式版应来自本机 IP 归属地的粗略城市（只在本地用，不上传）。
- 节点需要带出口城市的经纬度（`geo`），原型里在 `data.ts` 手填；正式版从订阅节点名或出口 IP 归属地映射。
- 完整窗口约 1100×720，托盘约 360×520。深浅两套，默认跟随系统。
- 预览图里的节点名、延迟、IP、令牌都是示例数据。

## 已移除（不要再加回来）

- 墨团 of（扁平近黑墨滴）：改为 Orb 光球。
- Noise 纸纹背景：Simon 不要。
- Radar 扫描背景：不好看；测速改用 Call Chip + 行内逐个刷新的延迟。
- Dot Grid 点阵背景、Aurora 流光、跟随光球的大面积淡渐变、Mica 透壁纸：第一轮背景方案都被否了。
- 第二轮里的 Linear 顶光、Light Rays 光束、Arc 彩色窗框、Threads 细线：未选中。
- AnimatedList、CallChip、GradualBlur（0.2.6 从源码删除）：正式版零引用、从未接入；列表用自绘行，测速进度用行内转圈。不要再加回来。

## 组件清单（原型实际使用）

Orb · Glass Surface · Magic Bento · Squish Switch · Status Mark · Call Chip · Glide Select · Rubber Segment · Spring Check · Swipe Toast · Hold Button · Warm Tooltip · Counter · Animated List · Spotlight Card · Gradual Blur · Stepper · Grainient（仅首次引导）· Decrypted Text · Shiny Text · Fade Content。外加自写：`WorldMap`（静态 SVG）、`Glass` 预设、`GlassSegment`（玻璃滑块分段）。全部本地打包，无 CDN、无在线字体。


## 品牌字标（v4）
- 侧栏和托盘顶栏不再放小光球，只放字标「ofVPN」。字标里的 o 是一个渐变圆环，颜色和光球状态同步（`ORB[state].colors`，深色取第 1、2 色，浅色取第 2、3 色），用 `stop-color` 做 300ms 过渡。
- 实时 WebGL Orb 只保留在首页状态胶囊里。
