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
  trSkippedKinds,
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
import { localizedCnDns, localizedRemoteDns, validateCustomDns, validatePort, validateProbeUrl } from '../src/screens/trafficModel.ts';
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
  assert.equal(
    trBackendText('线路证书指纹不匹配、当前内核不支持 Hysteria2 证书固定、线路网络连接失败', 'en'),
    'Line certificate pin mismatch, Hysteria2 certificate pinning requires a newer core, Line connection failed',
  );
  const unsupported = '当前内核不支持 Hysteria2 证书固定。请选择提供方支持公钥固定的线路或换用其他线路，并保留证书校验。';
  assert.equal(trBackendText(unsupported, 'en'), trErrorCode('HY2_CERT_PIN_UNSUPPORTED', 'en'));
  assert.match(trBackendText(unsupported, 'en'), /public-key pinning.*Keep certificate verification enabled/);
  assert.equal(trBackendText(unsupported, 'zh-CN'), unsupported);
  assert.equal(trBackendText('有 1 条线路这次用不了，已略过', 'en'), 'Skipped 1 unusable line');
  assert.equal(trBackendText('有 3 条线路这次用不了，已略过', 'en'), 'Skipped 3 unusable lines');
  assert.equal(trBackendText('已更新 1 条线路', 'en'), 'Updated 1 line');
  assert.equal(trBackendText('已完成 1 条线路，0 条未测通', 'en'), 'Tested 1 line, 0 failed');
  assert.equal(trErrorCode('NO_AUTO_LINES', 'en'), 'No secure lines eligible for Auto selection. Pick a line manually.');
  assert.equal(trErrorCode('ISP_EXIT_NODE_MISSING', 'en'), 'Select a subscription line as the chained exit first.');
  assert.equal(trErrorCode('TEST_BUSY', 'en'), 'A speed test is already running. Wait for it to finish or cancel it first.');
  assert.equal(trErrorCode('NODE_UNAVAILABLE', 'en'), 'This line is unavailable or no longer exists. Refresh your line list.');
});

test('连接体检、链式入口与出口密码的错误码和中文提示使用相同英文译文', () => {
  for (const [code, message] of [
    ['PROBE_FAILED', '连接体检失败，请稍后重试'],
    ['ISP_ENTRY_EXCLUDED', '这条线路不在当前链式代理的入口范围内'],
    ['ISP_PASSWORD_READ_FAILED', '无法读取固定出口密码，请重新保存密码后重试'],
    ['ISP_AUTH_FAILED', '固定出口拒绝了 SOCKS5 认证，请核对用户名和密码'],
    ['ISP_ROUTE_FAILED', '固定出口连接异常，请检查入口线路和出口服务'],
  ]) {
    assert.equal(trBackendText(message, 'zh-CN'), message);
    assert.equal(trBackendText(message, 'en'), trErrorCode(code, 'en'));
  }
  assert.equal(
    trBackendText('当前内核不支持 Hysteria2 证书固定、不在链式代理入口范围内', 'en'),
    'Hysteria2 certificate pinning requires a newer core, Outside the proxy chain’s entry scope',
  );
  assert.equal(trBackendText('固定出口只能走自己的线路', 'en'), 'Excluded by Fixed Exit entry scope');
});

test('略过的线路按种类去重并翻译', () => {
  const labels = ['VLESS XHTTP', '未知', 'VLESS XHTTP', 'Trojan 证书指纹'];
  assert.equal(trSkippedKinds(labels, 'zh-CN'), 'VLESS XHTTP、未知、Trojan 证书指纹');
  assert.equal(trSkippedKinds(labels, 'en'), 'VLESS XHTTP, unknown, Trojan certificate pin');
});
