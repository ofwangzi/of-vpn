// Regression checks for the UI parity / a11y / loading-state fixes and the scripts guards.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { zhCN } from '../src/i18n/zh-CN.ts';
import { en } from '../src/i18n/en.ts';

const UI = fileURLToPath(new URL('..', import.meta.url));
const ROOT = path.join(UI, '..');
const read = (rel: string) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

test('连接页在本会话首次拉取完成前显示读取中，而不是“暂无活跃连接”', () => {
  const store = read('ui/src/store.tsx');
  assert.match(store, /conns: !liveConn \? \[\] : connsSession === since \? conns : null,/);
  const page = read('ui/src/screens/Connections.tsx');
  assert.match(page, /const loading = !paused && conns === null && !connsErr;/);
  assert.match(page, /data-testid="conns-loading"/);
});

test('暂停刷新时关闭失败不会把连接从冻结快照中移除', () => {
  const store = read('ui/src/store.tsx');
  assert.match(store, /const ok = await callVoid\(api\.closeConnection\(id\)/);
  assert.match(store, /const ok = await callVoid\(api\.closeAllConnections\(\)/);
  const page = read('ui/src/screens/Connections.tsx');
  assert.match(page, /if \(ok && paused\) setFrozenSnap\(prev => \(prev \? \{ \.\.\.prev, list: prev\.list\.filter/);
  assert.match(page, /if \(ok && paused\) setFrozenSnap\(prev => \(prev \? \{ \.\.\.prev, list: \[\] \} : prev\)\)/);
});

test('筛选切换按钮向读屏暴露 aria-pressed', () => {
  assert.match(read('ui/src/screens/Connections.tsx'), /aria-pressed=\{scope === key\}/);
  const cages = read('ui/src/screens/Cages.tsx');
  assert.match(cages, /aria-pressed=\{filter === key\}/);
  assert.match(cages, /aria-pressed=\{preset === p\}/);
});

test('托盘快速切换列表的无障碍名称与可见标题 tray.quickSwitch 一致', () => {
  const list = read('ui/src/ui/NodeGlideList.tsx');
  assert.match(list, /aria-label=\{tr\('tray\.quickSwitch'\)\}/);
  assert.doesNotMatch(list, /home\.quickSwitch/);
  assert.equal(zhCN['tray.quickSwitch'], '快速切换');
  assert.equal(en['tray.quickSwitch'], 'Quick Switch');
});

test('fetch-assets.sh 对未知目标和非预期参数以非零退出', () => {
  const script = path.join(ROOT, 'scripts', 'fetch-assets.sh');
  const bad = spawnSync('bash', [script, 'windwos'], { encoding: 'utf8' });
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /usage:/);
  const extra = spawnSync('bash', [script, 'rules', 'extra'], { encoding: 'utf8' });
  assert.equal(extra.status, 2);
});

test('sign-update 提取更新说明时不会把 0.5.1 匹配到 0.5.10 的标题', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ofvpn-notes-'));
  try {
    const changelog = path.join(dir, 'CHANGELOG.md');
    fs.writeFileSync(changelog, [
      '# Changelog',
      '',
      '## [0.5.10] - 2026-12-20',
      '',
      '- notes for the later patch release',
      '',
      '## [0.5.1] - 2026-12-09',
      '',
      '- notes for the earlier patch release',
      '',
    ].join('\n'));
    const installer = path.join(dir, 'setup.bin');
    fs.writeFileSync(installer, 'installer-bytes');
    const keys = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'sign-update.mjs'), 'genkey'], { encoding: 'utf8' });
    assert.equal(keys.status, 0);
    const seed = JSON.parse(keys.stdout).privateKeyHex as string;
    const out = path.join(dir, 'latest.json');
    const signed = spawnSync(process.execPath, [
      path.join(ROOT, 'scripts', 'sign-update.mjs'), 'sign',
      '--version', '0.5.1',
      '--installer', installer,
      '--url', 'https://example.com/setup.bin',
      '--changelog', changelog,
      '--out', out,
    ], { encoding: 'utf8', env: { ...process.env, OFVPN_UPDATE_SIGNING_KEY: seed } });
    assert.equal(signed.status, 0, signed.stderr);
    const manifest = JSON.parse(fs.readFileSync(out, 'utf8')) as { notes: string };
    assert.match(manifest.notes, /earlier patch release/);
    assert.doesNotMatch(manifest.notes, /later patch release/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
