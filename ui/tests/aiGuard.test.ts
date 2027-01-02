import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import type { AiGuardConfig, AiLineCandidate, LocalePreview } from '../src/backend/types.ts';
import {
  AI_SERVICES,
  aiServiceName,
  buildLocaleActionToast,
  formatEnabledServices,
  formatLineType,
  formatLocaleCurrentSummary,
  formatLocaleTargetSummary,
  formatProtectedHomeLine,
  formatUptime24h,
  isLocaleAlignDisabled,
  needsLinePickerOnEnable,
  pickDefaultCandidateId,
  pinnedLineLabel,
  shouldDedupeHomeConflictBanner,
  shouldKeepHomeLinePickerOpen,
  shouldShowLocaleRestoreWhenDisabled,
  withServiceToggled,
} from '../src/screens/aiGuardModel.ts';
import { ERROR_CODE_EN, trBackendText, trErrorCode } from '../src/i18n/index.ts';

const CANDIDATES: AiLineCandidate[] = [
  { id: 'us-la', name: '美国 · 洛杉矶', lineType: 'residential', uptime24hPct: 99.9, jitterMs: 3, currentLatencyMs: 42, insufficientData: false, recommended: true, regionHint: '美国 · 洛杉矶' },
  { id: 'jp-tyo', name: '日本 · 东京', lineType: 'residential', uptime24hPct: 99.2, jitterMs: 5, currentLatencyMs: 67, insufficientData: false, recommended: false, regionHint: '日本 · 东京' },
  { id: 'sg', name: '新加坡', lineType: 'datacenter', uptime24hPct: 98.6, jitterMs: 8, currentLatencyMs: 74, insufficientData: false, recommended: false, regionHint: '新加坡' },
  { id: 'de-fra', name: '德国 · 法兰克福', lineType: 'unknown', uptime24hPct: null, jitterMs: null, currentLatencyMs: 128, insufficientData: true, recommended: false, regionHint: '德国 · 法兰克福' },
];

test('AI_SERVICES order and v1 availability match spec (Claude locked off)', () => {
  assert.deepEqual(
    AI_SERVICES.map(s => [s.id, s.name, s.availableInV1]),
    [
      ['gemini', 'Gemini', true],
      ['chat_gpt', 'ChatGPT', true],
      ['claude', 'Claude', false],
      ['cursor', 'Cursor', true],
      ['grok', 'Grok', true],
    ],
  );
  assert.equal(aiServiceName('chat_gpt'), 'ChatGPT');

  const baseCfg: AiGuardConfig = {
    enabled: true,
    pinned_node_id: 'us-la',
    pinned_egress_ip: '203.0.113.42',
    block_telemetry: true,
    services: { gemini: true, chat_gpt: true, claude: false, cursor: false, grok: false },
  };
  const withCursor = withServiceToggled(baseCfg, 'cursor', true);
  assert.equal(withCursor.services.cursor, true);
  assert.equal(withCursor.services.claude, false);

  const attemptClaude = withServiceToggled(baseCfg, 'claude', true);
  assert.equal(attemptClaude.services.claude, false);
});

test('line type, uptime, and service list formatting work in zh-CN and en', () => {
  assert.equal(formatLineType('residential', 'zh-CN'), '家宽');
  assert.equal(formatLineType('datacenter', 'zh-CN'), '机房');
  assert.equal(formatLineType('unknown', 'zh-CN'), '未知');
  assert.equal(formatLineType('residential', 'en'), 'Residential');
  assert.equal(formatLineType('datacenter', 'en'), 'Datacenter');
  assert.equal(formatLineType('unknown', 'en'), 'Unknown');

  assert.equal(formatUptime24h(99.9, false), '99.9%');
  assert.equal(formatUptime24h(100, false), '100.0%');
  assert.equal(formatUptime24h(99.9, true), null);
  assert.equal(formatUptime24h(null, false), null);

  assert.equal(formatEnabledServices(['gemini', 'chat_gpt'], 'zh-CN'), 'Gemini、ChatGPT');
  assert.equal(formatEnabledServices(['gemini', 'chat_gpt'], 'en'), 'Gemini, ChatGPT');
});

test('line picker selection and first-enable vs repeat-enable behavior', () => {
  assert.equal(needsLinePickerOnEnable({ pinned_node_id: null }), true);
  assert.equal(needsLinePickerOnEnable({ pinned_node_id: '   ' }), true);
  assert.equal(needsLinePickerOnEnable({ pinned_node_id: 'us-la' }), false);

  assert.equal(pickDefaultCandidateId([], null), null);
  assert.equal(pickDefaultCandidateId(CANDIDATES, null), 'us-la');
  assert.equal(pickDefaultCandidateId(CANDIDATES, 'sg'), 'sg');
  assert.equal(pickDefaultCandidateId(CANDIDATES, 'deleted-node'), 'us-la');
});

test('locale preview summaries and align button disable state', () => {
  const unaligned: LocalePreview = {
    aligned: false,
    alignedRegion: null,
    currentTz: 'China Standard Time',
    currentLocale: 'zh-CN',
    currentBrowserLang: 'zh-CN,zh,en',
    target: {
      regionLabel: '美国 · 洛杉矶',
      windowsTzId: 'Pacific Standard Time',
      tzDisplay: 'UTC−08:00',
      localeTag: 'en-US',
      localeDisplay: '英语（美国）',
      browserLang: 'en-US,en',
      browserLangDisplay: 'English (US)',
    },
    canAlign: true,
    canRestore: false,
    warnings: [],
  };
  assert.equal(isLocaleAlignDisabled(unaligned, false), false);
  assert.equal(isLocaleAlignDisabled(unaligned, true), true);
  assert.match(formatLocaleCurrentSummary(unaligned, 'zh-CN'), /China Standard Time.*zh-CN/);
  assert.match(formatLocaleTargetSummary(unaligned, 'zh-CN'), /美国 · 洛杉矶.*UTC−08:00/);

  const alignedSame: LocalePreview = {
    ...unaligned,
    aligned: true,
    alignedRegion: '美国 · 洛杉矶',
    canRestore: true,
  };
  assert.equal(isLocaleAlignDisabled(alignedSame, false), true);
  assert.match(formatLocaleTargetSummary(alignedSame, 'zh-CN'), /已对齐到美国 · 洛杉矶.*原设置已保存/);

  const alignedDifferentTarget: LocalePreview = {
    ...alignedSame,
    target: {
      regionLabel: '日本 · 东京',
      windowsTzId: 'Tokyo Standard Time',
      tzDisplay: 'UTC+09:00',
      localeTag: 'ja-JP',
      localeDisplay: '日语（日本）',
      browserLang: 'ja-JP,ja,en-US,en',
      browserLangDisplay: '日本語 (日本)',
    },
  };
  assert.equal(isLocaleAlignDisabled(alignedDifferentTarget, false), false);
  assert.match(formatLocaleTargetSummary(alignedDifferentTarget, 'zh-CN'), /已对齐到美国 · 洛杉矶.*日本 · 东京/);

  const unknownRegion: LocalePreview = {
    ...unaligned,
    target: null,
    canAlign: false,
  };
  assert.equal(isLocaleAlignDisabled(unknownRegion, false), true);
  assert.match(formatLocaleTargetSummary(unknownRegion, 'zh-CN'), /地区未知/);
});

test('home protected summary formats both standard and compact views', () => {
  const status = {
    pinned_node_id: 'us-la',
    pinned_node_name: '美国 · 洛杉矶',
    pinned_line_type: 'residential' as const,
    enabled_services: ['gemini', 'chat_gpt'] as ('gemini' | 'chat_gpt')[],
  };
  assert.equal(pinnedLineLabel(status, 'zh-CN'), '美国 · 洛杉矶');
  assert.equal(
    formatProtectedHomeLine(status, false, 'zh-CN'),
    ' · Gemini、ChatGPT → 美国 · 洛杉矶（家宽）· 仅 IPv4',
  );
  assert.equal(
    formatProtectedHomeLine(status, true, 'zh-CN'),
    '美国 · 洛杉矶 · 家宽 · 仅 IPv4',
  );
  assert.equal(
    formatProtectedHomeLine(status, false, 'en'),
    ' · Gemini, ChatGPT → 美国 · 洛杉矶 (Residential) · IPv4 only',
  );
});

test('AiGuard Home diagram has no optional-preview badge and Settings/Home/TrayCard mount cleanly', () => {
  const aiGuardSrc = fs.readFileSync(new URL('../src/screens/AiGuard.tsx', import.meta.url), 'utf8');
  assert.equal(aiGuardSrc.includes('可选附加展示'), false, 'Home diagram must not carry preview-only badge');
  assert.match(aiGuardSrc, /aiGuard\.home\.diagramTitle/);
  assert.match(aiGuardSrc, /aiGuard\.restoreAndDisable/);

  const settingsSrc = fs.readFileSync(new URL('../src/screens/Settings.tsx', import.meta.url), 'utf8');
  assert.match(settingsSrc, /settingsSection === 'network'[\s\S]*?<AiGuardSettings \/>/);

  const homeSrc = fs.readFileSync(new URL('../src/screens/Home.tsx', import.meta.url), 'utf8');
  assert.match(homeSrc, /<AiGuardHome \/>/);

  const traySrc = fs.readFileSync(new URL('../src/ui/TrayCardContent.tsx', import.meta.url), 'utf8');
  assert.match(traySrc, /variant === 'mini' && <AiGuardHome compact \/>/);
});

test('Finding 5: locale restore remains accessible when AI Guard is disabled', () => {
  const alignedPreview: LocalePreview = {
    aligned: true,
    alignedRegion: '美国 · 洛杉矶',
    currentTz: 'Pacific Standard Time',
    currentLocale: 'en-US',
    currentBrowserLang: 'en-US,en',
    target: null,
    canAlign: false,
    canRestore: true,
    warnings: [],
  };
  assert.equal(shouldShowLocaleRestoreWhenDisabled(false, alignedPreview), true);
  assert.equal(shouldShowLocaleRestoreWhenDisabled(true, alignedPreview), false);
  assert.equal(shouldShowLocaleRestoreWhenDisabled(false, { ...alignedPreview, canRestore: false }), false);
  assert.equal(shouldShowLocaleRestoreWhenDisabled(false, null), false);

  const aiGuardSrc = fs.readFileSync(new URL('../src/screens/AiGuard.tsx', import.meta.url), 'utf8');
  assert.match(aiGuardSrc, /data-testid="ai-guard-disabled-locale-restore"/);
});

test('Finding 7: locale align/restore toasts surface warnings with warn tone', () => {
  const okAlign = buildLocaleActionToast('align', { alignedRegion: '美国 · 洛杉矶', warnings: [] }, 'en');
  assert.equal(okAlign.tone, 'ok');
  assert.equal(okAlign.description, 'United States · Los Angeles');

  const warnAlign = buildLocaleActionToast(
    'align',
    {
      alignedRegion: '美国 · 洛杉矶',
      warnings: ['Edge 浏览器受公司策略管控（ForcedLanguages），已跳过网页首选语言修改'],
    },
    'en',
  );
  assert.equal(warnAlign.tone, 'warn');
  assert.match(warnAlign.description ?? '', /United States · Los Angeles/);
  assert.match(warnAlign.description ?? '', /Edge is managed by corporate policy \(ForcedLanguages\)/);

  const warnRestore = buildLocaleActionToast(
    'restore',
    {
      warnings: ['Chrome 浏览器受公司策略管控（ApplicationLocaleValue），已跳过语言还原'],
    },
    'zh-CN',
  );
  assert.equal(warnRestore.tone, 'warn');
  assert.match(warnRestore.description ?? '', /Chrome 浏览器受公司策略管控/);

  const okRestore = buildLocaleActionToast('restore', { warnings: [] }, 'zh-CN');
  assert.equal(okRestore.tone, 'ok');
  assert.equal(okRestore.description, undefined);
});

test('Finding 9: Home line picker resets when state leaves picker-eligible fault states', () => {
  assert.equal(shouldKeepHomeLinePickerOpen('line_dropped'), true);
  assert.equal(shouldKeepHomeLinePickerOpen('ip_changed'), true);
  assert.equal(shouldKeepHomeLinePickerOpen('protected'), false);
  assert.equal(shouldKeepHomeLinePickerOpen('checking'), false);
  assert.equal(shouldKeepHomeLinePickerOpen('disconnected_blocked'), false);
  assert.equal(shouldKeepHomeLinePickerOpen('conflict_blocked'), false);
  assert.equal(shouldKeepHomeLinePickerOpen('off'), false);

  const aiGuardSrc = fs.readFileSync(new URL('../src/screens/AiGuard.tsx', import.meta.url), 'utf8');
  assert.match(aiGuardSrc, /if \(!shouldKeepHomeLinePickerOpen\(aiGuardStatus\.state\)\) \{\s*setPicking\(false\);/);
});

test('Finding 10: Home deduplicates global conflict banner and translates backend AI Guard strings in en locale', () => {
  assert.equal(shouldDedupeHomeConflictBanner({ state: 'conflict_blocked', corp_vpn_conflict: null }, true), true);
  assert.equal(shouldDedupeHomeConflictBanner({ state: 'conflict_blocked', corp_vpn_conflict: null }, false), false);
  assert.equal(
    shouldDedupeHomeConflictBanner(
      { state: 'conflict_blocked', corp_vpn_conflict: 'AI 服务地址 198.51.200.88 落入公司 VPN 排除网段 198.51.200.0/24，可能导致 AI 流量经公司网络或直连发出' },
      true,
    ),
    false,
  );

  // Error codes & backend Chinese strings translate cleanly in en mode (no stray Chinese characters)
  for (const code of [
    'AI_GUARD_NO_LINE',
    'AI_GUARD_INVALID_LINE',
    'AI_GUARD_NOT_ENABLED',
    'AI_GUARD_NO_PENDING_IP',
    'AI_GUARD_NO_OBSERVED_IP',
    'AI_GUARD_UNKNOWN_REGION',
    'AI_GUARD_NO_LOCALE_SNAPSHOT',
  ]) {
    const en = trErrorCode(code, 'en');
    assert.ok(en && ERROR_CODE_EN[code], `missing en mapping for ${code}`);
    assert.doesNotMatch(en, /[\u4e00-\u9fff]/);
  }

  for (const raw of [
    '固定 ISP 出口',
    '未知地区不允许对齐',
    '当前没有可还原的时区和地区原始快照',
    '美国 · 洛杉矶',
    '英语（美国）',
    'Edge 浏览器语言受公司策略管控（ForcedLanguages），对齐时将跳过',
    '固定线路「固定 ISP 出口」不可达',
    '固定线路「固定 ISP 出口」无法验证 IPv4 出口地址',
    '固定线路出口 IP 203.0.113.5 落入公司 VPN 排除网段 203.0.113.0/24，AI 流量可能绕过固定线路',
    '已断开连接以保持 AI 防泄露阻断',
    '无管理员权限关闭 Windows 自动时区开关（tzautoupdate），请确认核心服务已运行或手动关闭系统「自动设置时区」',
    'Chrome 正在运行，请先完全关闭后再对齐或还原，否则浏览器退出时会覆盖网页语言修改',
    'Chrome 正在运行，已跳过网页首选语言修改（运行中修改会在退出时被覆盖）；请完全关闭 Chrome 后重新对齐',
    'Edge 正在运行，无法安全还原其网页首选语言，请完全关闭 Edge 后重试还原',
    'Clash Verge 正在接管网络，请先关闭',
    '公司 VPN（GlobalProtect）正在接管全部流量，请先断开它',
    'Clash（127.0.0.1:7890）正在接管系统代理，请先关闭',
    '外部代理（proxy.corp.com:8080）正在接管系统代理，请先关闭',
  ]) {
    const translated = trBackendText(raw, 'en');
    assert.notEqual(translated, raw, `expected English translation for: ${raw}`);
    assert.doesNotMatch(translated, /[\u4e00-\u9fff]/, `Chinese leaked in en translation: ${translated}`);
  }
  assert.equal(
    trBackendText('Clash Verge 正在接管网络，请先关闭', 'en'),
    'Clash Verge is taking over the network. Please close it first.',
  );
  assert.equal(
    trBackendText('公司 VPN（GlobalProtect）正在接管全部流量，请先断开它', 'en'),
    'Corporate VPN (GlobalProtect) is taking over all traffic. Please disconnect it first.',
  );
  assert.equal(
    trBackendText('其他程序正在接管系统代理，请先关闭', 'en'),
    'Another app is taking over the system proxy. Please close it first.',
  );
  assert.equal(
    trBackendText('Clash（127.0.0.1:7890）正在接管系统代理，请先关闭', 'en'),
    'Clash (127.0.0.1:7890) is taking over the system proxy. Please close it first.',
  );
  assert.equal(
    trBackendText('外部代理（proxy.corp.com:8080）正在接管系统代理，请先关闭', 'en'),
    'External proxy (proxy.corp.com:8080) is taking over the system proxy. Please close it first.',
  );
  assert.equal(
    trBackendText('Clash Verge 正在接管网络，请先关闭', 'zh-CN'),
    'Clash Verge 正在接管网络，请先关闭',
  );

  const enPreview: LocalePreview = {
    aligned: false,
    alignedRegion: null,
    currentTz: 'China Standard Time',
    currentLocale: 'zh-CN',
    currentBrowserLang: 'zh-CN,zh',
    target: {
      regionLabel: '美国 · 洛杉矶',
      windowsTzId: 'Pacific Standard Time',
      tzDisplay: 'UTC−08:00',
      localeTag: 'en-US',
      localeDisplay: '英语（美国）',
      browserLang: 'en-US,en',
      browserLangDisplay: 'English (US)',
    },
    canAlign: true,
    canRestore: false,
    warnings: [],
  };
  const enTargetSummary = formatLocaleTargetSummary(enPreview, 'en');
  assert.doesNotMatch(enTargetSummary, /[\u4e00-\u9fff]/, `expected en locale target summary without Chinese, got: ${enTargetSummary}`);
  assert.match(enTargetSummary, /United States · Los Angeles/);
  assert.match(enTargetSummary, /English \(US\)/);
  assert.equal(pinnedLineLabel({ pinned_node_id: 'isp-exit', pinned_node_name: '固定 ISP 出口' }, 'en'), 'Fixed ISP Exit');
});

test('TrafficPanels locks DNS hijack toggle while AI Guard is enabled and backendText translates the validation error', () => {
  const trafficPanels = fs.readFileSync(new URL('../src/screens/TrafficPanels.tsx', import.meta.url), 'utf8');
  assert.match(trafficPanels, /const hijackLockedByAiGuard = aiGuardConfig\.enabled;/);
  assert.match(trafficPanels, /disabled=\{hijackLockedByAiGuard\}/);
  assert.match(trafficPanels, /dns\.hijackAiGuardHint/);

  const zh = fs.readFileSync(new URL('../src/i18n/zh-CN.ts', import.meta.url), 'utf8');
  const en = fs.readFileSync(new URL('../src/i18n/en.ts', import.meta.url), 'utf8');
  assert.match(zh, /'dns\.hijackAiGuardHint':/);
  assert.match(en, /'dns\.hijackAiGuardHint':/);
  assert.equal(
    trBackendText('开启 AI 防泄露时需要启用 DNS 接管', 'en'),
    'DNS interception is required while AI Leak Guard is enabled.',
  );
});
