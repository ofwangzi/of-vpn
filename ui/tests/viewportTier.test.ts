import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_EXPANDED_SIZE,
  VIEWPORT_BREAKPOINTS,
  isMasterDetailTier,
  sidebarWidthForTier,
  viewportTierForWidth,
} from '../src/hooks/useViewportTier.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

test('viewportTierForWidth 精确覆盖三档断点边界（360 / 679 / 680 / 1039 / 1040 / 1100）', () => {
  assert.equal(VIEWPORT_BREAKPOINTS.standard, 680);
  assert.equal(VIEWPORT_BREAKPOINTS.wide, 1040);

  assert.equal(viewportTierForWidth(360), 'mini');
  assert.equal(viewportTierForWidth(679), 'mini');
  assert.equal(viewportTierForWidth(680), 'standard');
  assert.equal(viewportTierForWidth(1039), 'standard');
  assert.equal(viewportTierForWidth(1040), 'wide');
  assert.equal(viewportTierForWidth(1100), 'wide');

  // 非正数与非有限值在 SSR/测试环境下安全回落至 wide
  assert.equal(viewportTierForWidth(0), 'wide');
  assert.equal(viewportTierForWidth(-100), 'wide');
  assert.equal(viewportTierForWidth(Number.NaN), 'wide');
  assert.equal(viewportTierForWidth(Number.POSITIVE_INFINITY), 'wide');
});

test('侧栏宽度与 Master-Detail 判定随三档断点一致联动', () => {
  assert.equal(sidebarWidthForTier('mini'), 0);
  assert.equal(sidebarWidthForTier('standard'), 72);
  assert.equal(sidebarWidthForTier('wide'), 212);

  assert.equal(isMasterDetailTier('mini'), false);
  assert.equal(isMasterDetailTier('standard'), false);
  assert.equal(isMasterDetailTier('wide'), true);
});

test('tauri.conf.json 主窗口最小尺寸与托盘卡片尺寸 360×560 对齐，默认尺寸保持 1100×720', () => {
  const conf = JSON.parse(fs.readFileSync(path.join(ROOT, 'src-tauri/tauri.conf.json'), 'utf8')) as {
    app: { windows: Array<{ label: string; width: number; height: number; minWidth?: number; minHeight?: number }> };
  };
  const main = conf.app.windows.find(w => w.label === 'main');
  const tray = conf.app.windows.find(w => w.label === 'tray');
  assert.ok(main && tray, 'tauri.conf.json 必须同时声明 main 与 tray 窗口');
  assert.equal(main.minWidth, tray.width);
  assert.equal(main.minHeight, tray.height);
  assert.equal(main.minWidth, 360);
  assert.equal(main.minHeight, 560);
  assert.equal(main.width, DEFAULT_EXPANDED_SIZE.width);
  assert.equal(main.height, DEFAULT_EXPANDED_SIZE.height);
});

test('MainWindow 侧栏高亮测量随 tier 变化重新挂载，避免 Mini/Standard 拉伸到 Wide 后高亮丢失', () => {
  const src = fs.readFileSync(path.join(ROOT, 'ui/src/screens/MainWindow.tsx'), 'utf8');
  assert.ok(src.includes('}, [navPage, uiStyle, tier]);'));
});

test('Home 宽屏策略组卡片切换 failClosed 使用 normalizePolicyGroup，防止失效固定节点阻塞关闭严格模式', () => {
  const src = fs.readFileSync(path.join(ROOT, 'ui/src/screens/Home.tsx'), 'utf8');
  assert.ok(src.includes('normalizePolicyGroup({ ...g, failClosed })'));
});
