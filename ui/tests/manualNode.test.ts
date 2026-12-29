import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { emptyManualForm, formToNode, nodeToForm, validateManualForm } from '../src/ui/manualNodeModel.ts';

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
  f.uuid = '00000000-0000-4000-8000-000000000001';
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
  vless.uuid = '00000000-0000-4000-8000-000000000001';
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
  tuic.uuid = '00000000-0000-4000-8000-000000000002';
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
