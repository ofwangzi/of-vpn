import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { zhCN } from '../src/i18n/zh-CN.ts';
import { en } from '../src/i18n/en.ts';
import {
  ERROR_CODE_EN,
  getLocale,
  resolveLocale,
  setCurrentLocale,
  tr,
  trBackendText,
  trCfReason,
  trCityLabel,
  trClipHint,
  trConnStage,
  trErrorCode,
  trFailoverWhy,
  trIgnoredPart,
  trPreviewFormat,
  trRelTime,
  trSourceName,
  trToast,
} from '../src/i18n/index.ts';
import { dnsSummary, localizedCnDns, localizedRemoteDns, validateCustomDns, validateDns, validatePort, validateProbeUrl } from '../src/screens/trafficModel.ts';
import { decideIspToggle } from '../src/screens/ispForm.ts';
import { localizedActionLabel, localizedKindLabel, normalizeValue, summary } from '../src/screens/rulesModel.ts';

function extractPlaceholders(s: string): string[] {
  return [...s.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map(m => m[1]).sort();
}

test('中英文词典键集合 100% 对齐、无空字符串、且插值占位符一致', () => {
  const zhKeys = Object.keys(zhCN).sort();
  const enKeys = Object.keys(en).sort();
  assert.deepEqual(enKeys, zhKeys, 'en 词典与 zhCN 词典键集合必须完全一致');

  // 英文部分量词无需后缀（例如 7d Failovers 直接展示数字即可）
  const ALLOW_EMPTY_EN = new Set(['analysis.timesUnit']);
  // 字面量占位示例文案（非 tr 插值变量）
  const LITERAL_BRACE_KEYS = new Set(['opt.syncBasePlaceholderToken']);
  for (const key of zhKeys as (keyof typeof zhCN)[]) {
    const zhVal = zhCN[key];
    const enVal = en[key];
    assert.ok(typeof zhVal === 'string' && zhVal.trim().length > 0, `zhCN[${key}] 不能为空`);
    assert.ok(typeof enVal === 'string' && (ALLOW_EMPTY_EN.has(key) || enVal.trim().length > 0), `en[${key}] 不能为空`);
    if (!LITERAL_BRACE_KEYS.has(key)) {
      assert.deepEqual(
        extractPlaceholders(enVal),
        extractPlaceholders(zhVal),
        `词条 ${key} 的插值占位符在中英文间不一致`,
      );
    }
  }
});

test('confirmation prompts and import results preserve literal names in both languages', () => {
  const name = '東京 $$ $& 🌐';
  assert.equal(tr('nodes.deleteManualConfirm', { name }, 'en'), `Delete manual node "${name}"? This cannot be undone.`);
  assert.equal(tr('nodes.deleteManualConfirm', { name }, 'zh-CN'), `确定删除手动节点「${name}」？删除后无法撤销。`);
  const vars = { name: 'Line {count}', count: 2 };
  assert.equal(tr('subs.importedToast', vars, 'en'), 'Imported Line {count} · 2 line(s)');
  assert.equal(tr('subs.importedToast', vars, 'zh-CN'), '已导入 Line {count} · 2 条线路');
});

test('resolveLocale 正确解析 system / zh-CN / en 与常见浏览器语言代码', () => {
  assert.equal(resolveLocale('zh-CN', 'en-US'), 'zh-CN');
  assert.equal(resolveLocale('en', 'zh-CN'), 'en');
  assert.equal(resolveLocale('system', 'zh-CN'), 'zh-CN');
  assert.equal(resolveLocale('system', 'zh-Hans-CN'), 'zh-CN');
  assert.equal(resolveLocale('system', 'zh-TW'), 'zh-CN');
  assert.equal(resolveLocale('system', 'en-US'), 'en');
  assert.equal(resolveLocale('system', 'en-GB'), 'en');
  assert.equal(resolveLocale('system', 'ja-JP'), 'en');
});

test('relative update times only say yesterday for the previous calendar date', t => {
  t.mock.method(Date, 'now', () => new Date(2027, 0, 1, 9, 30).getTime());
  const previous = new Date(2026, 11, 31, 8).getTime() / 1000;
  const older = new Date(2026, 11, 30, 20).getTime() / 1000;
  assert.equal(trRelTime(previous, 'en'), 'Yesterday 08:00');
  assert.equal(trRelTime(older, 'en'), '12/30');
  assert.equal(trRelTime(older, 'zh-CN'), '12月30日');
});

test('a long local day during the autumn clock change does not shift yesterday', t => {
  const previous = process.env.TZ;
  try {
    process.env.TZ = 'America/New_York';
    t.mock.method(Date, 'now', () => new Date(2026, 10, 1, 23, 30).getTime());
    assert.equal(trRelTime(new Date(2026, 10, 1, 0, 0).getTime() / 1000, 'en'), '24h ago');
    assert.equal(trRelTime(new Date(2026, 9, 31, 0, 0).getTime() / 1000, 'zh-CN'), '昨天 00:00');
  } finally {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  }
});

test('tr 参数插值与辅助翻译函数在中英文下均输出正确', () => {
  assert.equal(tr('nodes.testedProgress', { done: 3, total: 10 }, 'zh-CN'), '已测 3/10');
  assert.equal(tr('nodes.testedProgress', { done: 3, total: 10 }, 'en'), 'Tested 3/10');

  assert.equal(trRelTime(0, 'zh-CN'), '从未');
  assert.equal(trRelTime(0, 'en'), 'Never');
  assert.equal(trRelTime(Math.floor(Date.now() / 1000) - 10, 'en'), 'Just now');

  assert.equal(trConnStage('解析节点地址', 'en'), 'Resolving server');
  assert.equal(trConnStage('启动内核', 'en'), 'Starting core');
  assert.equal(trConnStage('接管流量', 'en'), 'Applying routing');
  assert.equal(trPreviewFormat('订阅地址', 'en'), 'Subscription URL');
  assert.equal(trPreviewFormat('自建订阅', 'en'), 'Self-hosted');
  assert.equal(trClipHint('3 条分享链接', 'en'), '3 share links');
  assert.equal(trFailoverWhy('自动切换（延迟 / 超时）', 'en'), 'Auto switch (latency / timeout)');
  assert.equal(trFailoverWhy('3 次超时', 'en'), '3 timeouts');
  assert.equal(trFailoverWhy('丢包 20%', 'en'), '20% packet loss');
  assert.equal(trFailoverWhy('握手失败', 'en'), 'Handshake failed');
  assert.equal(trFailoverWhy('延迟过高', 'en'), 'High latency');
  assert.equal(trCfReason('该协议暂不支持优选加速', 'en'), 'Protocol does not support IP optimization');
  assert.equal(trCfReason('Hysteria2 换不了 IP（需要 VLESS + TLS + WS/gRPC）', 'en'), 'Hysteria2 does not support IP optimization (requires VLESS + TLS + WS/gRPC)');
  assert.equal(trSourceName('自建订阅', 'en'), 'Self-hosted');
  assert.equal(trSourceName('自建 VPS', 'en'), 'Self-hosted');
  assert.equal(
    trBackendText('所有线路都连不上，已暂停上网保护你。点「断开」可恢复普通上网。', 'en'),
    'All lines are unreachable; internet access is paused for your protection. Click "Disconnect" to restore normal access.',
  );
  assert.deepEqual(
    trToast({ title: '优选 IP 已更新', description: '仅测 Cloudflare 官方 IP 段，保留前 5 个', tone: 'ok' }, 'en'),
    { title: 'Optimized IPs updated', description: 'Tested official Cloudflare IP ranges; kept the top 5', tone: 'ok' },
  );
  assert.equal(trBackendText('当前版本 v0.5.0', 'en'), 'Current version v0.5.0');
  assert.equal(localizedRemoteDns('en')[0].label, 'Cloudflare (1.1.1.1)');
  assert.doesNotMatch(localizedCnDns('en')[0].label, /[\u4e00-\u9fff]/);
  assert.equal(trCityLabel('auto', 'en'), 'Auto (by timezone)');
  assert.equal(trCityLabel('上海', 'en'), 'Shanghai');
  assert.equal(trCityLabel('上海', 'zh-CN'), '上海');
});

test('切换当前语言为 en 时纯模型校验函数自动输出英文并可无损恢复为 zh-CN', () => {
  const prev = getLocale();
  try {
    setCurrentLocale('en');
    const portErr = validatePort('80');
    assert.ok('error' in portErr);
    assert.match(portErr.error, /1024/);
    assert.doesNotMatch(portErr.error, /[\u4e00-\u9fff]/);

    const dnsErr = validateCustomDns('http://1.1.1.1/dns-query');
    assert.ok('error' in dnsErr);
    assert.doesNotMatch(dnsErr.error, /[\u4e00-\u9fff]/);

    const probeErr = validateProbeUrl('ftp://example.com');
    assert.ok('error' in probeErr);
    assert.doesNotMatch(probeErr.error, /[\u4e00-\u9fff]/);

    const ruleErr = normalizeValue('domain', 'proxy', 'bad host');
    assert.ok('error' in ruleErr);
    assert.doesNotMatch(ruleErr.error, /[\u4e00-\u9fff]/);

    const ispDec = decideIspToggle(
      true,
      {
        scope: 'own',
        entrySources: [],
        entryGroup: '',
        exitKind: 'server',
        exitNode: '',
        proto: 'socks',
        server: '',
        port: '1080',
        user: '',
        pass: '',
      },
      { hasOwn: false, enabledSourceIds: [], availableNodeNames: [] },
      null,
    );
    assert.equal(ispDec.kind, 'warn');
    assert.doesNotMatch(ispDec.title, /[\u4e00-\u9fff]/);

    assert.equal(localizedKindLabel('en').domainSuffix, 'Domain Suffix');
    assert.equal(localizedActionLabel('en').reject, 'Block');
    assert.equal(summary({ cnDirect: true, rules: [] }), 'China Direct · No custom rules');
  } finally {
    setCurrentLocale(prev);
  }
});

test('crates/ofvpn-core/src/user_error.rs 全部稳定错误码在 ERROR_CODE_EN 中 100% 有英文映射', () => {
  const rs = fs.readFileSync(new URL('../../crates/ofvpn-core/src/user_error.rs', import.meta.url), 'utf8');
  const codes = [...rs.matchAll(/ErrorSpec\s*\{\s*code:\s*(?:"([A-Z0-9_]+)"|LINES_SKIPPED)/g)]
    .map(m => m[1] ?? 'LINES_SKIPPED');
  assert.ok(codes.length >= 60, `预期至少 60 个错误码，实际 ${codes.length}`);
  for (const code of codes) {
    const enMsg = trErrorCode(code, 'en');
    assert.ok(enMsg && enMsg.trim().length > 0, `缺少错误码 ${code} 的英文映射`);
    assert.doesNotMatch(enMsg, /[\u4e00-\u9fff]/, `错误码 ${code} 英文映射混入了中文`);
  }
  assert.equal(Object.keys(ERROR_CODE_EN).length >= codes.length, true);
  assert.equal(trIgnoredPart('分流规则', 'en'), 'routing rules');
  assert.equal(trBackendText('这台电脑没有可用的 IPv6', 'en'), 'No usable IPv6 route on this computer');
  // 警告分桶（单桶与多桶顿号组合）、备份缺链提示、跨 IP 确认（含未知）与英文单复数回归
  assert.equal(
    trBackendText('不安全的线路、无法确认服务器身份', 'en'),
    'Insecure lines, Unable to verify server identity',
  );
  assert.equal(
    trBackendText('这个备份里没有它的订阅链接，重新填写后再打开', 'en'),
    'This backup does not include the subscription URL. Re-enter it and enable the source.',
  );
  assert.equal(
    trBackendText('NodeA → NodeB（未知 → 203.0.113.5）', 'en'),
    'NodeA → NodeB (Unknown → 203.0.113.5)',
  );
  assert.equal(trBackendText('有 1 条线路这次用不了，已略过', 'en'), 'Skipped 1 unusable line');
  assert.equal(trBackendText('有 3 条线路这次用不了，已略过', 'en'), 'Skipped 3 unusable lines');
  assert.equal(trBackendText('已更新 1 条线路', 'en'), 'Updated 1 line');
  assert.equal(trBackendText('已完成 1 条线路，0 条未测通', 'en'), 'Tested 1 line, 0 failed');
  assert.equal(trErrorCode('NO_AUTO_LINES', 'en'), 'No secure lines eligible for Auto selection. Pick a line manually.');
  assert.equal(trErrorCode('ISP_EXIT_NODE_MISSING', 'en'), 'Select a subscription line as the chained exit first.');
  assert.equal(trErrorCode('TEST_BUSY', 'en'), 'A speed test is already running. Wait for it to finish or cancel it first.');
  assert.equal(trErrorCode('NODE_UNAVAILABLE', 'en'), 'This line is unavailable or no longer exists. Refresh your line list.');
});

test('validateDns 与 dnsSummary 随 locale 输出对应中英文文案', () => {
  const prev = getLocale();
  try {
    setCurrentLocale('en');
    const remoteErr = validateDns({ remote: 'http://bad.example', cn: 'alidns', fakeip: true, hijack: true });
    assert.ok(remoteErr && !/[\u4e00-\u9fff]/.test(remoteErr));
    const cnErr = validateDns({ remote: 'cloudflare', cn: 'http://bad.example', fakeip: true, hijack: true });
    assert.ok(cnErr && !/[\u4e00-\u9fff]/.test(cnErr));
    assert.equal(
      dnsSummary({ remote: 'cloudflare', cn: 'alidns', fakeip: true, hijack: false }),
      'Cloudflare (1.1.1.1) · Fast DNS On · Unified DNS Off',
    );
    assert.equal(
      dnsSummary({ remote: 'https://dns.example/dns-query', cn: 'alidns', fakeip: false, hijack: true }),
      'Custom DNS · Fast DNS Off · Unified DNS On',
    );
  } finally {
    setCurrentLocale(prev);
  }
  assert.match(dnsSummary({ remote: 'cloudflare', cn: 'alidns', fakeip: true, hijack: true }, 'zh-CN'), /加速查询开/);
});

test('所有 TSX 视图不包含硬编码字面量 aria-label / title / placeholder 文案', () => {
  const srcRoot = new URL('../src/', import.meta.url);
  const violations: string[] = [];
  const walk = (dir: URL) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const child = new URL(entry.name + (entry.isDirectory() ? '/' : ''), dir);
      if (entry.isDirectory()) walk(child);
      else if (entry.name.endsWith('.tsx')) {
        const text = fs.readFileSync(child, 'utf8');
        for (const m of text.matchAll(/\b(aria-label|title|placeholder)="([^"]+)"/g)) {
          const val = m[2].trim();
          if (/^(https?:\/\/|10\.|192\.|127\.|\d+$|ofVPN$)/.test(val)) continue;
          violations.push(`${entry.name}: ${m[1]}="${val}"`);
        }
      }
    }
  };
  walk(srcRoot);
  assert.deepEqual(violations, [], `发现未国际化的字面量属性: ${violations.join(', ')}`);
});
