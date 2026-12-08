import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

function read(rel: string): string {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

test('Tauri 命令清单、build.rs、前端 invoke 与托盘窗口 ACL 严格一致', () => {
  const mainRs = read('src-tauri/src/main.rs');
  const handlerMatch = mainRs.match(/tauri::generate_handler!\[([\s\S]*?)\]/);
  assert.ok(handlerMatch, 'main.rs 缺少 generate_handler!');
  const handlers = [...handlerMatch[1].matchAll(/\b([a-z][a-z0-9_]+)\b/g)]
    .map(m => m[1])
    .filter(x => x !== 'crate')
    .sort();

  const buildRs = read('src-tauri/build.rs');
  const buildMatch = buildRs.match(/const COMMANDS:\s*&\[&str\]\s*=\s*&\[([\s\S]*?)\];/);
  assert.ok(buildMatch, 'build.rs 缺少 COMMANDS');
  const buildCmds = [...buildMatch[1].matchAll(/"([a-z0-9_]+)"/g)].map(m => m[1]).sort();
  assert.deepEqual(buildCmds, handlers, 'build.rs COMMANDS 必须与 main.rs generate_handler! 严格一致');

  const tauriTs = read('ui/src/backend/tauri.ts');
  const feInvokes = [...new Set([...tauriTs.matchAll(/invoke(?:<[^>]+>)?\(\s*'([a-z0-9_]+)'/g)].map(m => m[1]))].sort();
  assert.deepEqual(feInvokes, handlers, 'ui/src/backend/tauri.ts invoke 命令必须与 main.rs 严格一致');

  // 托盘窗口直接调用的命令必须在 tray-window.json 中全部授权（防止点击退出/连接等被 Tauri ACL 静默拒绝）
  const trayCap = JSON.parse(read('src-tauri/capabilities/tray-window.json')) as { permissions: string[] };
  const trayAllow = new Set(trayCap.permissions.filter(p => p.startsWith('allow-')).map(p => p.slice(6)));
  for (const required of ['get-state', 'select-node', 'connect', 'disconnect', 'open-main', 'hide-window', 'quit-app', 'get-chrome', 'restore-system-proxy']) {
    assert.ok(trayAllow.has(required), `tray-window.json 缺少必需权限 allow-${required}`);
  }
});

test('Vite 配置禁用了字体内联，且已构建产物 CSS 不含违反 CSP font-src self 的 data:font URI', () => {
  const viteCfg = read('ui/vite.config.ts');
  assert.match(viteCfg, /assetsInlineLimit\s*:\s*0/, 'ui/vite.config.ts 必须配置 assetsInlineLimit: 0 避免内联字体触发 CSP 拦截');

  for (const dir of ['ui/dist/assets', 'ui/dist-mock/assets']) {
    const abs = path.join(ROOT, dir);
    if (!fs.existsSync(abs)) continue;
    for (const file of fs.readdirSync(abs)) {
      if (!file.endsWith('.css')) continue;
      const css = fs.readFileSync(path.join(abs, file), 'utf8');
      assert.equal(css.includes('data:font/'), false, `${dir}/${file} 不得包含被 CSP 拦截的 data:font/ 内联 URI`);
    }
  }
});

test('开源声明 THIRD_PARTY_NOTICES.md 与打包资源覆盖全部内置字体及许可文本', () => {
  const notices = read('THIRD_PARTY_NOTICES.md');
  const pkg = JSON.parse(read('ui/package.json')) as { dependencies?: Record<string, string> };
  const tauriConf = JSON.parse(read('src-tauri/tauri.conf.json')) as {
    bundle?: { resources?: Record<string, string> };
  };

  for (const dep of Object.keys(pkg.dependencies ?? {})) {
    if (dep.startsWith('@fontsource')) {
      assert.ok(notices.includes(dep), `THIRD_PARTY_NOTICES.md 未声明打包字体依赖 ${dep}`);
    }
  }
  assert.ok(fs.existsSync(path.join(ROOT, 'licenses/OFL-1.1.txt')), '缺少 licenses/OFL-1.1.txt 许可全文');
  assert.ok(
    Object.values(tauriConf.bundle?.resources ?? {}).includes('licenses/OFL-1.1.txt'),
    'src-tauri/tauri.conf.json bundle.resources 必须打包 licenses/OFL-1.1.txt',
  );
  // 校验 THIRD_PARTY_NOTICES.md 中引用的所有本地相对路径（Markdown 链接与行内文件路径）均存在
  for (const m of notices.matchAll(/\]\(((?!https?:\/\/)[^)#]+)\)/g)) {
    const target = path.join(ROOT, m[1]);
    assert.ok(fs.existsSync(target), `THIRD_PARTY_NOTICES.md 引用的路径不存在: ${m[1]}`);
  }
  for (const m of notices.matchAll(/`((?:ui|crates|src-tauri|licenses|scripts)\/[^`]+)`/g)) {
    const target = path.join(ROOT, m[1]);
    assert.ok(fs.existsSync(target), `THIRD_PARTY_NOTICES.md 声明的文件不存在: ${m[1]}`);
  }
});
