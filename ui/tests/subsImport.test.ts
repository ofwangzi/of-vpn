import assert from 'node:assert/strict';
import test from 'node:test';
import {
  MAX_IMPORT_FILE_BYTES,
  createImportFileReader,
  decodeImportFileBytes,
  fileDragDepth,
  importPreviewKey,
  isMockRemoteUrl,
  isSingleHttpUrl,
  parseClashRulesPreview,
  reduceImportInput,
  resolveImportPreview,
  suggestedNameFromFile,
  trimImportInput,
  validateImportFileMeta,
} from '../src/ui/subsModel.ts';
import { MAX_RULES } from '../src/screens/rulesModel.ts';

function pendingFile() {
  const { promise, resolve, reject } = Promise.withResolvers<ArrayBuffer>();
  const file = { name: 'nodes.txt', size: 10, arrayBuffer: () => promise };
  return { file, finish: (text: string) => resolve(new TextEncoder().encode(text).buffer), reject };
}

test('a file drag stays active crossing children and ends on the last leave or a drop', () => {
  let depth = fileDragDepth(0, 'enter');
  depth = fileDragDepth(depth, 'enter');
  depth = fileDragDepth(depth, 'leave');
  assert.equal(depth, 1);
  assert.equal(fileDragDepth(depth, 'leave'), 0);
  assert.equal(fileDragDepth(depth, 'drop'), 0);
  assert.equal(fileDragDepth(0, 'leave'), 0);
});

test('the last file wins even when two files have the same name and size', async () => {
  const reader = createImportFileReader();
  const results: string[] = [];
  const publish = (r: ReturnType<typeof decodeImportFileBytes>) => results.push(r.ok ? r.text : r.code);
  const first = pendingFile(), second = pendingFile();
  const a = reader.read(first.file, publish);
  const b = reader.read(second.file, publish);
  assert.equal(reader.pending, true);
  second.finish('second');
  await b;
  assert.equal(reader.pending, false);
  first.finish('first');
  await a;
  assert.deepEqual(results, ['second']);
});

test('an older read failure cannot release the import guard or replace the current result', async () => {
  const reader = createImportFileReader();
  const first = pendingFile(), second = pendingFile();
  const a = reader.read(first.file, () => assert.fail('stale failure'));
  const b = reader.read(second.file, result => assert.deepEqual(result, { ok: true, text: 'latest' }));
  first.reject(new Error('read failed'));
  await a;
  assert.equal(reader.pending, true);
  second.finish('latest');
  await b;
  assert.equal(reader.pending, false);
});

test('edits, clearing the field and invalid selections supersede pending file reads', async () => {
  const reader = createImportFileReader();
  const previous = pendingFile();
  const read = reader.read(previous.file, () => assert.fail('overwrote edited input'));
  reader.cancel();
  assert.equal(reader.pending, false);
  previous.finish('too late');
  await read;

  const next = pendingFile();
  const another = reader.read(next.file, () => assert.fail('overwrote validation error'));
  const errors: string[] = [];
  await reader.read({ ...next.file, name: 'archive.zip' }, r => { if (!r.ok) errors.push(r.code); });
  next.finish('obsolete');
  await another;
  assert.deepEqual(errors, ['unsupported_ext']);
  assert.equal(reader.pending, false);
});

const url = 'https://example.com/list';
const emptyInput = { text: '', fileName: null, inlineOnly: false };

function loadLocalFile() {
  const decoded = decodeImportFileBytes(new TextEncoder().encode('# comment\n' + url));
  assert.equal(decoded.ok, true);
  return reduceImportInput(emptyInput, { type: 'file', fileName: 'plans.txt', text: decoded.text });
}

test('editing a file down to a URL keeps preview and import inline-only after the chip disappears', () => {
  const file = loadLocalFile();
  assert.equal(file.fileName, 'plans.txt');
  assert.equal(file.inlineOnly, true);
  const edited = reduceImportInput(file, { type: 'edit', text: url });
  assert.deepEqual(edited, { text: url, fileName: null, inlineOnly: true });
  const wrapped = reduceImportInput(edited, { type: 'edit', text: '\u0085' + url + '\uFEFF' });
  for (const { text, inlineOnly } of [edited, wrapped]) {
    assert.ok(inlineOnly && isSingleHttpUrl(text));
    assert.notEqual(importPreviewKey(text, false, inlineOnly), importPreviewKey(url, false));
    assert.equal(isMockRemoteUrl(text, inlineOnly), false);
  }
  const revised = reduceImportInput(wrapped, { type: 'edit', text: '# another comment\n' + url });
  assert.equal(revised.inlineOnly, true);
  assert.equal(isSingleHttpUrl(revised.text), false);
});

test('clearing the chip or emptying the textarea lets a fresh typed or pasted URL work', () => {
  const file = loadLocalFile();
  const edited = reduceImportInput(file, { type: 'edit', text: url });
  for (const cleared of [
    reduceImportInput(file, { type: 'replace', text: '' }),
    reduceImportInput(edited, { type: 'edit', text: '' }),
    reduceImportInput(edited, { type: 'edit', text: ' \uFEFF\u0085\n' }),
  ]) {
    assert.equal(cleared.inlineOnly, false);
    assert.equal(cleared.fileName, null);
    const typed = reduceImportInput(cleared, { type: 'edit', text: 'h' });
    for (const previous of [typed, cleared]) {
      const fresh = reduceImportInput(previous, { type: 'edit', text: url });
      assert.equal(isMockRemoteUrl(fresh.text, fresh.inlineOnly), true);
      assert.equal(importPreviewKey(fresh.text, false, fresh.inlineOnly), importPreviewKey(url, false));
    }
  }
});

test('choosing a sample replaces file content and resets inline-only mode', () => {
  const edited = reduceImportInput(loadLocalFile(), { type: 'edit', text: url });
  const sample = reduceImportInput(edited, { type: 'replace', text: url });
  assert.deepEqual(sample, { text: url, fileName: null, inlineOnly: false });
});

test('a URL-only local file cannot start a remote preview', () => {
  const cases = [
    '\uFEFF  https://example.com/sub\r\n',
    '\u0085https://example.com/sub',
    '\u0085http://example.com/sub',
    '\uFEFF\u0085https://example.com/sub',
    ' \uFEFF\u0085 https://example.com/sub\u0085',
    '\u0085\uFEFFhttps://example.com/sub',
    'https://example.com/sub\u0085',
  ];
  for (const sample of cases) {
    const bytes = new TextEncoder().encode(sample);
    assert.deepEqual(decodeImportFileBytes(bytes), { ok: false, code: 'url' }, `expected url error for ${JSON.stringify(sample)}`);
  }

  // Every character stripped by Rust str::trim() (Unicode White_Space) plus JS BOM (U+FEFF)
  // must be rejected when placed before a remote URL in a local file.
  const edgeChars: string[] = ['\uFEFF'];
  for (let cp = 0; cp <= 0x10FFFF; cp++) {
    if (cp >= 0xD800 && cp <= 0xDFFF) continue;
    const ch = String.fromCodePoint(cp);
    if (/^\p{White_Space}$/u.test(ch)) edgeChars.push(ch);
  }
  assert.ok(edgeChars.includes('\u0085'), 'Unicode White_Space must include U+0085');
  for (const ch of edgeChars) {
    const bytes = new TextEncoder().encode(`${ch}https://example.com/sub${ch}`);
    assert.deepEqual(
      decodeImportFileBytes(bytes),
      { ok: false, code: 'url' },
      `expected url error for U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`,
    );
  }

  // Whitespace-only files including U+0085 and U+FEFF are treated as empty.
  assert.deepEqual(decodeImportFileBytes(new TextEncoder().encode('\u0085')), { ok: false, code: 'empty' });
  assert.deepEqual(decodeImportFileBytes(new TextEncoder().encode('\uFEFF\u0085 \t')), { ok: false, code: 'empty' });

  // Valid local YAML prefixed with U+0085 or U+FEFF remains accepted as local content.
  const yamlWithNel = new TextEncoder().encode('\u0085proxies:\n  - { name: hk, type: trojan, server: example.com, port: 443 }');
  const decoded = decodeImportFileBytes(yamlWithNel);
  assert.equal(decoded.ok, true);
  assert.equal(trimImportInput('\u0085https://example.com/sub\u0085'), 'https://example.com/sub');
});

test('inlineOnly separates preview cache keys and blocks mock remote URL fetching', () => {
  const empty = { format: '无法识别', ok: 0, protos: [], skipped: [], insecure: 0, ignored: [], error: null, suggestedName: null };
  const remotePv = { ...empty, format: '订阅地址', ok: 1 };
  const remoteKey = importPreviewKey('https://example.com/sub', false, false);
  const inlineKey = importPreviewKey('https://example.com/sub', false, true);
  assert.notEqual(remoteKey, inlineKey);

  // Cached remote preview must not satisfy an inlineOnly preview lookup.
  const resolved = resolveImportPreview('\u0085https://example.com/sub', false, { key: remoteKey, pv: remotePv }, empty, true);
  assert.equal(resolved.checking, true);
  assert.equal(resolved.pv.ok, 0);

  // Mock URL detection treats normal pasted/typed URLs (even with U+0085) as remote,
  // but never treats inlineOnly content as a remote URL.
  assert.equal(isMockRemoteUrl('https://example.com/sub', false), true);
  assert.equal(isMockRemoteUrl('\u0085https://example.com/sub', false), true);
  assert.equal(isMockRemoteUrl('https://example.com/sub', true), false);
  assert.equal(isMockRemoteUrl('\u0085https://example.com/sub', true), false);
  assert.equal(isMockRemoteUrl('\uFEFF\u0085https://example.com/sub', true), false);
});

test('validateImportFileMeta accepts .yaml/.yml/.txt up to 5 MB and rejects others', () => {
  assert.equal(validateImportFileMeta('airport.yaml', 1024), null);
  assert.equal(validateImportFileMeta('config.YML', MAX_IMPORT_FILE_BYTES), null);
  assert.equal(validateImportFileMeta('links.txt', 16), null);

  assert.equal(validateImportFileMeta('archive.zip', 1024), 'unsupported_ext');
  assert.equal(validateImportFileMeta('photo.png', 1024), 'unsupported_ext');
  assert.equal(validateImportFileMeta('empty.yaml', 0), 'empty');
  assert.equal(validateImportFileMeta('huge.yaml', MAX_IMPORT_FILE_BYTES + 1), 'too_large');
});

test('decodeImportFileBytes accepts UTF-8 text and rejects binary/invalid UTF-8/whitespace', () => {
  const utf8 = new TextEncoder().encode('proxies:\n  - { name: hk, type: trojan, server: hk.test, port: 443 }');
  const ok = decodeImportFileBytes(utf8);
  assert.equal(ok.ok, true);
  if (ok.ok) assert.match(ok.text, /proxies:/);

  assert.deepEqual(decodeImportFileBytes(new Uint8Array([0x70, 0x00, 0x72])), { ok: false, code: 'not_text' });
  assert.deepEqual(decodeImportFileBytes(new Uint8Array([0xff, 0xfe, 0x01])), { ok: false, code: 'not_text' });
  assert.deepEqual(decodeImportFileBytes(new TextEncoder().encode('   \n\t  ')), { ok: false, code: 'empty' });
});

test('suggestedNameFromFile strips directory and extension', () => {
  assert.equal(suggestedNameFromFile('xinghe-config.yaml'), 'xinghe-config');
  assert.equal(suggestedNameFromFile('C:\\Downloads\\my-nodes.TXT'), 'my-nodes');
  assert.equal(suggestedNameFromFile('a'.repeat(60) + '.yml').length, 40);
  assert.equal(suggestedNameFromFile('a'.repeat(39) + '🌏.txt'), 'a'.repeat(39) + '🌏');
});

test('parseClashRulesPreview converts 6 rule types, counts skipped types, dedupes, and caps at MAX_RULES', () => {
  const yaml = [
    'proxies:',
    '  - { name: hk, type: trojan, server: hk.test, port: 443 }',
    'rules:',
    '  - DOMAIN,api.example.com,Streaming',
    '  - DOMAIN-SUFFIX,example.org,DIRECT',
    '  - DOMAIN-KEYWORD,ads-demo,REJECT',
    '  - IP-CIDR,203.0.113.0/24,Streaming,no-resolve',
    '  - IP-CIDR6,2001:db8::/32,DIRECT,no-resolve',
    '  - PROCESS-NAME,Telegram.exe,Streaming',
    '  - DOMAIN,api.example.com,DIRECT',
    '  - GEOSITE,cn,DIRECT',
    '  - GEOIP,CN,DIRECT',
    '  - RULE-SET,ads,REJECT',
    '  - MATCH,Streaming',
  ].join('\n');

  const res = parseClashRulesPreview(yaml);
  assert.equal(res.rules.length, 6);
  assert.equal(res.truncated, 0);
  assert.deepEqual(res.rules[0], { kind: 'domain', value: 'api.example.com', action: 'proxy', target: 'Streaming' });
  assert.deepEqual(res.rules[1], { kind: 'domainSuffix', value: 'example.org', action: 'direct', target: null });
  assert.deepEqual(res.rules[2], { kind: 'domainKeyword', value: 'ads-demo', action: 'reject', target: null });
  assert.deepEqual(res.rules[3], { kind: 'ipCidr', value: '203.0.113.0/24', action: 'proxy', target: 'Streaming' });
  assert.deepEqual(res.rules[4], { kind: 'ipCidr', value: '2001:db8::/32', action: 'direct', target: null });
  assert.deepEqual(res.rules[5], { kind: 'processName', value: 'Telegram.exe', action: 'proxy', target: 'Streaming' });

  const skipped = new Map(res.skippedTypes);
  assert.equal(skipped.get('GEOSITE'), undefined);
  assert.deepEqual(res.geosite, [{ id: 'cn', action: 'direct', target: null }]);
  assert.equal(skipped.get('GEOIP'), 1);
  assert.equal(skipped.get('RULE-SET'), 1);
  assert.equal(skipped.get('MATCH'), 1);

  const manyLines = ['proxies:', 'rules:'];
  for (let i = 0; i < MAX_RULES + 5; i++) {
    manyLines.push(`  - DOMAIN,h-${i}.example.test,Proxy`);
  }
  const capped = parseClashRulesPreview(manyLines.join('\n'));
  assert.equal(capped.rules.length, MAX_RULES);
  assert.equal(capped.truncated, 5);
});
