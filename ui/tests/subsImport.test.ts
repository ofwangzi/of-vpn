import assert from 'node:assert/strict';
import test from 'node:test';
import {
  MAX_IMPORT_FILE_BYTES,
  createImportFileReader,
  decodeImportFileBytes,
  fileDragDepth,
  parseClashRulesPreview,
  suggestedNameFromFile,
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

test('a URL-only local file cannot start a remote preview', () => {
  const bytes = new TextEncoder().encode('\uFEFF  https://example.invalid/subscription\r\n');
  assert.deepEqual(decodeImportFileBytes(bytes), { ok: false, code: 'url' });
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
