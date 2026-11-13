# ofVPN 界面原型（仅前端，示例数据）

Vite + React + TypeScript + Tailwind v4。全部依赖本地打包，无 CDN、无在线字体（系统字体栈 Segoe UI Variable / Microsoft YaHei UI）。

```bash
npm i && npm run build && npx vite preview --port 4173 --host 127.0.0.1
```

URL 参数：`view=main|tray|onboard`、`page=home|nodes|analysis|isp|settings`、`theme=system|light|dark`、
`conn=off|connecting|on|down`、`demo=0|open`（演示面板）、`reveal=1`（令牌明文）。

- of = React Bits **Orb**（WebGL）：未连接灰蓝 / 连接中蓝紫加速 / 已连接青绿 / 测速加速 / 全部不可用红。
  同一时间只渲染一个 WebGL 光球（主窗口首页 64px 或托盘 40px）；侧栏和首次引导用 CSS 静态快照；
  页面隐藏时 Orb 内部停 rAF；prefers-reduced-motion 时退回静态渐变。状态变化时冒出助理气泡，几秒后淡出。
- 不使用 Noise、Radar（已按要求移除）。
- 所有节点名、IP（RFC 5737 文档段 203.0.113.x / 198.51.100.x）、令牌均为虚构。
- `src/components/rb/` 是从 reactbits.dev 官方 shadcn registry（`@react-bits/<Name>-TS-TW`）拉下的原始源码，未改动。

## v2（液态玻璃 + 点阵世界地图）
- 首页顶部：`src/ui/WorldMap.tsx`（静态 SVG 点阵地图，数据 `src/worldDots.ts` 由 Natural Earth 110m 公有领域数据离线生成）+ 液态玻璃状态胶囊。
- 液态玻璃预设：`src/ui/Glass.tsx`（React Bits Glass Surface，renderer=svg），用于状态胶囊、侧栏选中项、首页节点筛选滑块、光球气泡、托盘卡片；列表和磁贴保持实底。
- 截图：`python3 shots_v2.py`；录屏：`python3 video_v2.py`（输出 shots/v2/）。动效说明见 `docs/动效方案.md`。

## v3（圆角收小）
- 圆角统一：窗口 12、地图卡 14、状态胶囊 16、托盘卡 16、磁贴/面板 12、光球气泡 11、侧栏选中/分段滑块 10、小件 8–10。
- 光球气泡不再截断：整句显示，最多两行，底边贴在胶囊上方。
- 截图：`python3 shots_v3.py`（输出 shots/v3/）。

## v4（品牌字标）
- 侧栏和托盘顶栏去掉字标左边的小圆圈，换成字标 `ui/Wordmark.tsx`（方向 2「光球 o」）：o 的圆环跟着连接状态变色，变色过渡 300ms。
- 托盘顶栏的 40px 实时光球也一起去掉了，托盘的状态色改由字标的 o 承载。首页状态胶囊里的 Orb 不变。
- 字形路径在 `ui/wordmarkPaths.ts`，由 /workspace/ofvpn-brand/src 生成（Outfit，SIL OFL 1.1）。截图：`python3 shots_v4.py`。

## v5（多订阅导入）
- 设置 → 订阅：订阅源列表，自己的固定在第一位；「＋ 添加订阅」打开添加弹窗（识别分享链接或 Clash YAML 并预览）；剪贴板提示是玻璃小卡；首页和节点页的筛选多了「来源」分组；不校验证书的节点标红并默认跳过。
- 演示用 URL 参数：`page=settings&add=yaml|links|url`、`clip=1`、`clipdemo=1`（窗口获得焦点时触发）、`filter=src`（首页）、`page=nodes&group=src`、`insecure=1`。演示面板的「事件」里也加了「剪贴板」和「添加订阅」。
- 截图：`python3 shots_v5.py`（输出 shots/v5/）。
