// Run with node --test scripts/regression.test.mjs. All generated files live in isolated fixtures.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, verify } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { configTarget, parsePins, pinnedCore, validateConfigs } from './check-configs.mjs';
import { extractChangelogNotes, parseArgs, validateManifest, validUrl } from './sign-update.mjs';

const scripts = dirname(fileURLToPath(import.meta.url));
const posix = process.platform === 'win32' ? test.skip : test;
const read = path => readFileSync(path, 'utf8');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'script test '));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}
function put(root, name, data) {
  const file = join(root, name);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, data, { mode: 0o755 });
  return file;
}
function run(root, program, args, status, env = {}) {
  const result = spawnSync(program, args, {
    encoding: 'utf8', cwd: root, timeout: 15000,
    env: { ...process.env, OFVPN_UPDATE_SIGNING_KEY: '', HOME: root, ...env },
  });
  assert.ifError(result.error);
  assert.equal(result.status, status, result.stderr + result.stdout);
  return result;
}

test('signing CLI rejects positional, duplicate, missing and unknown options', t => {
  const root = fixture(t);
  assert.equal(parseArgs(['--out', 'some path'], ['out']).out, 'some path');
  for (const args of [['extra'], ['--out'], ['--out', ' '], ['--out', '--out'], ['--out', 'a', '--out', 'b'], ['--other', 'b']]) {
    assert.throws(() => parseArgs(args, ['out']));
  }
  run(root, process.execPath, [join(scripts, 'sign-update.mjs'), 'genkey', 'extra'], 1);
  const installer = put(root, 'demo installer', 'demo');
  const options = ['sign', '--version', '1.2.3', '--installer', installer, '--url', 'https://example.invalid/demo', '--out', installer];
  const failure = run(root, process.execPath, [join(scripts, 'sign-update.mjs'), ...options], 1);
  assert.match(failure.stderr, /overwrite an input/);
  assert.equal(read(installer), 'demo');
});

test('signing validates HTTPS URLs and rejects unsafe or incorrectly typed manifest fields', () => {
  for (const url of ['https://', 'https:///demo', 'http://demo', 'https://demo name', 'https://demo\\path', 'https://demo@host', 'https://demo:bad']) {
    assert.equal(validUrl(url), false);
  }
  assert.equal(validUrl('https://example.invalid/demo%20file'), true);
  for (const version of [null, ['1.2.3'], '01.2.3', '1.2.3\nignored', '1x2x3']) {
    assert.throws(() => validateManifest({ version }), /version/);
  }
  for (const size of [0, -1, 1.2, '3', Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => validateManifest({ version: '1.2.3', size }), /size/);
  }
  assert.throws(() => validateManifest({ version: '1.2.3', size: 1, sha256: 'demo', signature: 'demo-sig' }), /SHA-256/);
});

test('signing retains the x64 v1 manifest and independently binds every ARM64 field to v2', t => {
  const root = fixture(t);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const seed = privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(-32).toString('hex');
  const pub = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  const cli = (args, status = 0) => run(root, process.execPath, [join(scripts, 'sign-update.mjs'), ...args], status,
    { OFVPN_UPDATE_SIGNING_KEY: seed });
  const x64File = put(root, 'demo x64.exe', 'x64');
  const armFile = put(root, 'demo arm64.exe', 'arm64');
  const url = 'https://example.invalid/x64';
  const armUrl = 'https://example.invalid/arm64';
  const out = join(root, 'latest.json');
  const sign = ['sign', '--version', '1.2.3', '--installer', x64File, '--url', url];
  const arm = ['--arm64-installer', armFile, '--arm64-url', armUrl];
  const check = ['verify', '--manifest', out, '--pubkey', pub];
  cli(sign);
  cli(check);
  const legacy = JSON.parse(read(out));
  assert.deepEqual(Object.keys(legacy), ['version', 'pubDate', 'notes', 'url', 'mirrors', 'sha256', 'size', 'signature']);
  const v1 = `ofvpn-update-v1\nversion=1.2.3\nsha256=${hash('x64')}\nsize=3\n`;
  assert.ok(verify(null, Buffer.from(v1), publicKey, Buffer.from(legacy.signature, 'hex')));

  cli([...sign, ...arm]);
  cli(check);
  const multi = JSON.parse(read(out));
  const { platforms, ...top } = multi;
  assert.deepEqual(top, { ...legacy, pubDate: multi.pubDate });
  const entry = platforms['windows-aarch64'];
  const v2 = `ofvpn-update-v2\nversion=1.2.3\nplatform=windows-aarch64\nsha256=${hash('arm64')}\nsize=5\nurl=${armUrl}\n`;
  assert.ok(verify(null, Buffer.from(v2), publicKey, Buffer.from(entry.signature, 'hex')));
  const reject = manifest => {
    writeFileSync(out, JSON.stringify(manifest));
    cli(check, 1);
  };
  for (const change of [
    { sha256: legacy.sha256 }, { size: entry.size + 1 }, { signature: legacy.signature },
    { url }, { mirrors: [url] }, { url: 'http://example.invalid' }, { mirrors: ['http://example.invalid'] },
    { size: 128 * 1024 * 1024 + 1 }, { mirrors: url },
  ]) {
    reject({ ...multi, platforms: { 'windows-aarch64': { ...entry, ...change } } });
  }
  reject({ ...multi, platforms: { 'windows-aarch64': legacy } });
  reject({ ...multi, ...entry });
  reject({ ...multi, platforms: { ...platforms, 'windows-other': entry } });
  for (const malformed of [null, [], {}, { 'windows-aarch64': null }]) reject({ ...multi, platforms: malformed });

  const previous = read(out);
  for (const extra of [
    arm.slice(0, 2), arm.slice(2), [...arm, ...arm], ['--arm64-installer', armFile, '--arm64-url', 'http://example.invalid'],
    ['--arm64-installer', root, '--arm64-url', armUrl], [...arm, '--out', armFile],
  ]) cli([...sign, ...extra], 1);
  assert.equal(read(armFile), 'arm64');
  assert.equal(read(out), previous);
});

posix('Windows fetch selects the requested pins and never replaces a verified core on failure', t => {
  const root = fixture(t);
  const script = put(root, 'scripts/fetch-assets.sh',
    read(join(scripts, 'fetch-assets.sh')).replace('done < scripts/assets.lock', 'done < fixture.txt'));
  const env = { PATH: `${root}:${process.env.PATH}` };
  put(root, 'curl', [
    '#!/bin/bash', 'set -eu', 'while [[ $1 != -o ]]; do shift; done',
    'cp -- "${4##*/}" "$2"', 'touch downloaded',
  ].join('\n'));
  const archive = (name, copies = 1) => {
    run(root, 'python3', ['-c', [
      'import sys, zipfile', 'name = sys.argv[1]',
      'with zipfile.ZipFile(name, "w") as z:',
      '    for i in range(int(sys.argv[2])): z.writestr(f"{i}/sing-box.exe", name)',
    ].join('\n'), name, String(copies)], 0);
    return `https://example.invalid/${name} ${hash(readFileSync(join(root, name)))}`;
  };
  const x64 = [`sing-box-windows-amd64 ${archive('x64')}`, `sing-box.exe - ${hash('x64')}`];
  const armZip = `sing-box-windows-arm64 ${archive('arm64')}`;
  const pin = name => `sing-box-windows-arm64-exe - ${hash(name)}`;
  const armPin = pin('arm64');
  const core = join(root, 'bin/sing-box.exe');
  const invoke = (target, pins, status) => {
    put(root, 'fixture.txt', [...x64, ...pins].join('\r\n'));
    rmSync(join(root, 'downloaded'), { force: true });
    run(root, 'bash', [script, target], status, env);
    assert.deepEqual(readdirSync(join(root, 'bin')), ['sing-box.exe']);
    return existsSync(join(root, 'downloaded'));
  };
  invoke('windows', [armPin, armZip], 0);
  assert.equal(read(core), 'x64');
  for (const pins of [[armZip], [armPin], [armPin, armPin, armZip], [armPin, armZip, armZip]]) {
    assert.equal(invoke('windows-arm64', pins, 1), false);
  }
  const badZip = `sing-box-windows-arm64 https://example.invalid/arm64 ${hash('wrong')}`;
  const duplicate = `sing-box-windows-arm64 ${archive('twice', 2)}`;
  for (const pins of [[armPin, badZip], [pin('wrong'), armZip], [pin('twice'), duplicate]]) {
    assert.equal(invoke('windows-arm64', pins, 1), true);
    assert.equal(read(core), 'x64');
  }
  invoke('windows-arm64', [armPin, armZip], 0);
  assert.equal(read(core), 'arm64');
});

test('changelog selects exact versions, stops at headings and does not split Unicode', t => {
  const root = fixture(t);
  const file = put(root, 'demo notes', '\uFEFF## [1.2.30]\r\nother\r\n## [1.2.3] - today\r\n### Changed\r\nsample-note\r\n## Next\r\nother');
  assert.equal(extractChangelogNotes(file, '1.2.3'), '### Changed\nsample-note');
  assert.equal(extractChangelogNotes(file, '1.2.4'), 'ofVPN 1.2.4');
  put(root, 'demo notes', '## [1.2.3]\n' + '🍎'.repeat(2001));
  assert.equal(extractChangelogNotes(file, '1.2.3'), '🍎'.repeat(1997) + '...');
  assert.throws(() => extractChangelogNotes(join(root, 'absent'), '1.2.3'));
});

function versionFixture(t) {
  const root = fixture(t);
  const script = read(join(scripts, 'version.sh'))
    .replaceAll('ui/package', 'demo/package')
    .replaceAll('src-tauri/tauri.conf.json', 'demo-config.json')
    .replaceAll('crates/ofvpn-core/src/lib.rs', 'demo-core.rs');
  put(root, 'scripts/version.sh', script);
  const source = '[package]\r\nversion = "8.0.0"\r\n [workspace.package] # app\r\n  version=\'1.2.3\' # keep\r\n[dependencies]\r\nversion="3.0.0"\r\n';
  put(root, 'Cargo.toml', source);
  put(root, 'demo-core.rs', '// PINNED_SING_BOX_VERSION\npub const PINNED_SING_BOX_VERSION: &str = "demo-ver";');
  const nested = '{"nested":[{"version":"demo-ver"}], "version" : "1.2.3"}\r\n';
  put(root, 'demo-config.json', nested);
  put(root, 'demo/package.json', nested);
  put(root, 'demo/package-lock.json', '{"packages":{"dep":{"version":"demo-ver"},"":{"version":"1.2.3"}},"version":"1.2.3"}');
  put(root, 'CHANGELOG.md', '## [1x2x4]\r\n\r\nsample-note\r\n');
  return { root, source, invoke: (args, status = 0) => run(root, 'bash', ['scripts/version.sh', ...args], status) };
}

posix('version set preserves unrelated fields, CRLF, comments and literal changelog headings', t => {
  const { root, source, invoke } = versionFixture(t);
  assert.match(invoke([]).stdout, /demo-ver/);
  invoke(['check']);
  invoke(['set', '1.2.4']);
  invoke(['set', '1.2.4']);
  invoke(['check']);
  assert.equal(read(join(root, 'Cargo.toml')), source.replace('1.2.3', '1.2.4'));
  assert.equal(read(join(root, 'demo-config.json')), '{"nested":[{"version":"demo-ver"}], "version" : "1.2.4"}\r\n');
  assert.equal(read(join(root, 'demo/package-lock.json')), '{"packages":{"dep":{"version":"demo-ver"},"":{"version":"1.2.4"}},"version":"1.2.4"}');
  const notes = read(join(root, 'CHANGELOG.md'));
  assert.ok(notes.startsWith('## [1.2.4]'));
  assert.equal(notes.split('## [1.2.4]').length, 2);
  assert.ok(notes.endsWith('## [1x2x4]\r\n\r\nsample-note\r\n'));
  invoke(['set', '1.2.5-rc.2']);
  invoke(['check']);
});

posix('version rejects invalid arguments, detects root lock drift and rolls back on failure', t => {
  const { root, source, invoke } = versionFixture(t);
  for (const args of [['show', 'extra'], ['check', 'extra'], ['set'], [''], ['set', '1.2.3', 'extra']]) invoke(args, 2);
  for (const version of ['01.2.3', '1.2.3-rc..1', '1.2.3-01', '1.2.3\nbad']) invoke(['set', version], 2);
  const lock = put(root, 'demo/package-lock.json', '{"packages":{"":{"version":"0.0.1"}},"version":"1.2.3"}');
  invoke(['check'], 1);
  put(root, 'demo/package-lock.json', '{');
  invoke(['set', '1.2.4'], 1);
  assert.equal(read(join(root, 'Cargo.toml')), source);
  rmSync(lock);
  symlinkSync(join(root, 'demo-config.json'), lock);
  invoke(['set', '1.2.4'], 1);
  assert.equal(read(join(root, 'Cargo.toml')), source);
  invoke(['check']);
});

const amd64Pins = [
  `sing-box.exe - ${hash('x64')}`,
  `sing-box-windows-amd64-exe - ${hash('x64')}`,
  `sing-box-linux-bin - ${hash('linux')}`,
  `sing-box-linux-amd64-exe - ${hash('linux')}`,
].join('\r\n');
const arm64Pin = `sing-box-windows-arm64-exe - ${hash('arm64')}`;

test('config checker ignores whitespace and rejects missing, malformed or duplicate pins', () => {
  assert.throws(() => parsePins('  # note\r\n \t\r\n  # note\r\n'), /lacks a valid/);
  assert.throws(() => parsePins('sing-box.exe - demo\r\nsing-box.exe - demo'), /duplicate/);
  assert.throws(() => parsePins('sing-box.exe - demo extra'), /Unexpected fields/);
  const pins = arm => parsePins(`${amd64Pins}\r\n${arm}`);
  const archive = `sing-box-windows-arm64 https://example.invalid/arm64 ${hash('archive')}`;
  assert.throws(() => pins(archive), /lacks a valid sha256 for sing-box-windows-arm64-exe/);
  assert.throws(() => pins('sing-box-windows-arm64-exe - demo'), /lacks a valid/);
  assert.throws(() => pins(`${arm64Pin}\n${arm64Pin}`), /duplicate/);
  assert.throws(() => parsePins(`${amd64Pins.replace(hash('x64'), hash('arm64'))}\n${arm64Pin}`), /hash mismatch/);
});

test('config checker verifies the selected Windows executable and keeps the x64 and Linux defaults', t => {
  const root = fixture(t);
  const pins = parsePins(`  ${arm64Pin}  # extracted\r\n${amd64Pins}\r\n`);
  const windows = configTarget([], 'win32');
  const arm64 = configTarget(['windows-arm64'], 'win32');
  assert.throws(() => pinnedCore(root, arm64, pins), /missing/);
  const exe = put(root, 'bin/sing-box.exe', 'x64');
  assert.equal(pinnedCore(root, windows, pins), exe);
  assert.equal(pinnedCore(root, configTarget(['windows']), pins), exe);
  assert.throws(() => pinnedCore(root, arm64, pins), /sing-box-windows-arm64-exe/);
  writeFileSync(exe, 'arm64');
  assert.equal(pinnedCore(root, arm64, pins), exe);
  assert.throws(() => pinnedCore(root, windows, pins), /sing-box-windows-amd64-exe/);

  const linux = put(root, 'bin/sing-box', 'linux');
  assert.equal(pinnedCore(root, configTarget([], 'linux'), pins), linux);
  assert.equal(pinnedCore(root, configTarget(['linux']), pins), linux);
});

test('config checker rejects invalid or extra targets before reading pins', t => {
  const root = fixture(t);
  const checker = put(root, 'scripts/check-configs.mjs', read(join(scripts, 'check-configs.mjs')));
  for (const args of [['all'], [''], ['unknown'], ['windows', 'windows-arm64']]) {
    assert.match(run(root, process.execPath, [checker, ...args], 2).stderr, /usage: .*windows-arm64/);
  }
});

const sample = JSON.stringify({
  note: 'keep/rules/geoip-cn.srs',
  route: { rule_set: [{ path: 'demo\\rules\\geoip-cn.srs' }, { path: 'demo/rules/geosite-cn.srs' }] },
});
function checkRewrites(root, file) {
  const config = JSON.parse(read(file));
  assert.equal(config.note, 'keep/rules/geoip-cn.srs');
  assert.deepEqual(config.route.rule_set.map(r => r.path), ['geoip-cn.srs', 'geosite-cn.srs'].map(n => join(root, 'assets/rules', n)));
}

posix('Node config validation detects stale filters, cleans up failures and retains clean output', t => {
  const root = fixture(t);
  const core = put(root, 'demo core', '#!/bin/sh\necho demo-ver\n');
  const cargo = put(root, 'demo cargo', '#!/bin/sh\necho "test result: ok. 0 passed;"\n');
  const validate = () => validateConfigs(root, cargo, core);
  assert.throws(validate, /No passing test/);
  const report = '#!/bin/sh\necho "test result: ok. 1 passed;"\n';
  put(root, 'demo cargo', report);
  assert.throws(validate, /at least 10/);
  const generate = data => put(root, 'demo cargo', report + "for i in 0 1 2 3 4 5 6 7 8 9; do printf '%s' '" + data + "' > \"$OFVPN_DUMP_DIR/$i.json\"; done\n");
  generate(sample.replaceAll('geoip-cn.srs', 'other.srs'));
  assert.throws(validate, /Unexpected rule-set/);
  generate(sample);
  put(root, 'demo core', '#!/bin/sh\nexit 1\n');
  assert.throws(validate, /failed/);
  const dir = join(root, 'target');
  assert.deepEqual(readdirSync(dir), []);
  put(root, 'demo core', '#!/bin/sh\necho demo-ver\n');
  validate();
  const out = join(dir, readdirSync(dir)[0]);
  assert.equal(readdirSync(out).length, 10);
  checkRewrites(root, join(out, '0.json'));
});

posix('Bash config validation handles spaces, both path separators and generator or core failures', t => {
  const root = fixture(t);
  put(root, 'scripts/check-config.sh', read(join(scripts, 'check-config.sh')).replace('crates/ofvpn-core/tests/fixtures', 'demo'));
  const cargo = put(root, 'demo cargo', [
    '#!/usr/bin/env bash',
    'if [[ $1 == run ]]; then while [[ $# -gt 1 ]]; do shift; done; printf "{}" > "$1"',
    'elif [[ -n $OFVPN_EXPORT_FIXTURES ]]; then exit 0',
    "elif [[ $SKIP != yes ]]; then printf '%s' '" + sample + "' > \"$OFVPN_DUMP_DIR/client-demo.json\"; fi",
  ].join('\n'));
  put(root, 'bin/sing-box', '#!/bin/sh\nif [ "$1" = version ]; then echo demo-ver; else exit "$FAIL"; fi\n');
  const invoke = (status, env = {}, args = []) => run(root, 'bash', ['scripts/check-config.sh', ...args], status, { CARGO: cargo, FAIL: '0', ...env });
  invoke(2, {}, ['extra']);
  invoke(0);
  const out = join(root, 'out/check');
  checkRewrites(root, join(out, 'client-demo.json'));
  put(root, 'out/check/saved', 'demo');
  invoke(1, { SKIP: 'yes' });
  invoke(1, { FAIL: '1' });
  assert.ok(existsSync(join(out, 'saved')));
  assert.deepEqual(readdirSync(join(root, 'out')), ['check']);
  invoke(0);
  assert.equal(readdirSync(out).length, 7);
});
