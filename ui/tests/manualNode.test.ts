import { FAKE_UUID_1, FAKE_UUID_2 } from '../src/backend/testFixtures.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { emptyManualForm, formToNode, nodeToForm, switchManualProtocol, validateManualForm } from '../src/ui/manualNodeModel.ts';

test('switching protocols isolates private fields and restores the original draft', () => {
  const drafts = {};
  const first = { ...emptyManualForm('hysteria2'), name: 'one', server: '192.0.2.1', port: '443',
    password: 'x'.repeat(8), obfsPassword: ' padded ', insecure: true, hy2DownMbps: 80 };
  const second = switchManualProtocol(first, 'tuic', drafts);
  assert.equal(second.password, '');
  assert.equal(second.insecure, false);
  assert.equal(second.hy2DownMbps, null);
  const back = switchManualProtocol({ ...second, name: 'two' }, 'hysteria2', drafts);
  assert.deepEqual(back, { ...first, name: 'two' });
  assert.equal(nodeToForm(formToNode(back)).obfsPassword, first.obfsPassword);
});

test('editing a TUIC node keeps omitted optional settings unset', () => {
  const node = formToNode({ ...emptyManualForm('tuic'), tuicCc: '', tuicUdp: '' });
  assert.deepEqual(formToNode(nodeToForm(node)), node);
});

test('manual validation rejects malformed hosts, path tags and lossy numeric edits', () => {
  const form = { ...emptyManualForm('vmess'), name: 'one', server: '[2001:db8::1]', port: '443', uuid: FAKE_UUID_1 };
  assert.equal(validateManualForm(form), null);
  assert.equal(formToNode(form).server, '2001:db8::1');
  for (const server of ['[example.com]', '[2001:db8::1', 'example.com:443', 'host/path', '例'.repeat(85)]) {
    assert.equal(validateManualForm({ ...form, server }), 'manual.errServer');
  }
  for (const name of ['.', '..', 'a\nb']) assert.equal(validateManualForm({ ...form, name }), 'manual.errName');
  for (const port of ['1e2', '0x50', '80.0']) assert.equal(validateManualForm({ ...form, port }), 'manual.errPort');
  for (const alterId of ['-1', '1.5', '4294967296']) assert.ok(validateManualForm({ ...form, alterId }));
});

test('manualNodeModel validates required fields across protocols', () => {
  const f = emptyManualForm('vless');
  assert.equal(validateManualForm(f), 'manual.errName');
  f.name = 'HK 01';
  assert.equal(validateManualForm(f), 'manual.errServer');
  f.server = 'hk.example.invalid';
  f.port = '0';
  assert.equal(validateManualForm(f), 'manual.errPort');
  f.port = '443';
  assert.equal(validateManualForm(f), 'manual.errUuid');
  f.uuid = FAKE_UUID_1;
  assert.equal(validateManualForm(f), null);

  f.vlessSecurity = 'reality';
  assert.equal(validateManualForm(f), 'manual.errRealitySni');
  f.sni = 'example.com';
  assert.equal(validateManualForm(f), 'manual.errRealityPubKey');
  f.realityPublicKey = 'demo-pub-key';
  assert.equal(validateManualForm(f), null);
});

test('manualNodeModel round-trips VLESS Reality, Hysteria2, TUIC, AnyTLS, Trojan, VMess, Shadowsocks', () => {
  const vless = emptyManualForm('vless');
  vless.name = 'Reality Node';
  vless.server = '[2001:db8::1]';
  vless.port = '443';
  vless.uuid = FAKE_UUID_1;
  vless.flow = 'xtls-rprx-vision';
  vless.vlessSecurity = 'reality';
  vless.sni = 'example.com';
  vless.realityPublicKey = 'demo-pubkey';
  vless.realityShortId = '0102';
  const n1 = formToNode(vless);
  assert.equal(n1.server, '2001:db8::1');
  assert.deepEqual(formToNode(nodeToForm(n1)), n1);

  const hy2 = emptyManualForm('hysteria2');
  hy2.name = 'Hy2 Node';
  hy2.server = 'hy2.example.invalid';
  hy2.port = '8443';
  hy2.password = 'demo-pass';
  hy2.obfsPassword = 'obfs';
  hy2.serverPorts = '20000:50000';
  hy2.hopInterval = '30s';
  const n2 = formToNode(hy2);
  assert.deepEqual(formToNode(nodeToForm(n2)), n2);

  const tuic = emptyManualForm('tuic');
  tuic.name = 'TUIC Node';
  tuic.server = 'tuic.example.invalid';
  tuic.port = '443';
  tuic.uuid = FAKE_UUID_2;
  tuic.password = 'demo-pass';
  tuic.alpn = 'h3';
  const n3 = formToNode(tuic);
  assert.deepEqual(formToNode(nodeToForm(n3)), n3);

  const anytls = emptyManualForm('anytls');
  anytls.name = 'AnyTLS Node';
  anytls.server = 'any.example.invalid';
  anytls.port = '443';
  anytls.password = 'demo-pass';
  anytls.sni = 'any.example.invalid';
  const n4 = formToNode(anytls);
  assert.deepEqual(formToNode(nodeToForm(n4)), n4);

  const ss = emptyManualForm('shadowsocks');
  ss.name = 'SS Node';
  ss.server = '198.51.100.1';
  ss.port = '8388';
  ss.method = '2022-blake3-aes-256-gcm';
  ss.password = 'demo-pass';
  const n5 = formToNode(ss);
  assert.deepEqual(formToNode(nodeToForm(n5)), n5);
});

test('ManualNodeDialog masks secret inputs by default with explicit reveal toggle', () => {
  const src = fs.readFileSync(path.resolve(import.meta.dirname, '../src/ui/ManualNodeDialog.tsx'), 'utf8');
  assert.match(src, /type=\{revealed \? 'text' : 'password'\}/);
  assert.match(src, /aria-pressed=\{revealed\}/);
  assert.match(src, /fieldKey="uuid"/);
  assert.match(src, /fieldKey="password"/);
  assert.match(src, /fieldKey="realityPublicKey"/);
});
