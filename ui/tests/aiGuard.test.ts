import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import type { AiGuardConfig, AiLineCandidate, LocalePreview } from '../src/backend/types.ts';
import {
  AI_SERVICES,
  aiServiceName,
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
  withServiceToggled,
} from '../src/screens/aiGuardModel.ts';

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
