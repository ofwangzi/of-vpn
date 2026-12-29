import { fakeBytes } from '../src/backend/testFixtures.ts';
import assert from 'node:assert/strict';
import test from 'node:test';
import { emptyManualForm, formToNode, nodeToForm, validateManualForm } from '../src/ui/manualNodeModel.ts';

// Obviously fake keys: repeated bytes, never real key material.
const PRIV = fakeBytes(0);
const PUB = fakeBytes(1);
const PSK = fakeBytes(2);

test('WireGuard manual validation matches address, key and keepalive rules', () => {
  const f = {
    ...emptyManualForm('wireguard'), name: 'entry', server: '[2001:db8::1]', port: '51820',
    wgPrivateKey: PRIV, wgPublicKey: PUB, wgLocalAddress: '[fd00::1]/64', wgKeepalive: '0',
  };
  assert.equal(validateManualForm(f), null);
  const n = formToNode(f);
  assert.equal(n.server, '2001:db8::1');
  if (n.kind.protocol !== 'wireguard') assert.fail('expected WireGuard');
  assert.deepEqual(n.kind.local_address, ['fd00::1/64']);
  assert.equal(n.kind.peers[0]!.persistent_keepalive, null);
  for (const server of ['[example.test]', '[2001:db8::1', '192.0.2.1]', 'host:80']) {
    assert.equal(validateManualForm({ ...f, server }), 'manual.errServer');
  }
  for (const wgLocalAddress of ['10.0.0.2,10.0.0.2/24', 'fd00::1,fd00:0::1/64', '255.255.255.255']) {
    assert.equal(validateManualForm({ ...f, wgLocalAddress }), 'manual.errWgAddress');
  }
  for (const wgAllowedIps of [',', '::/0,,10.0.0.1']) {
    assert.equal(validateManualForm({ ...f, wgAllowedIps }), 'manual.errWgAllowedIps');
  }
  assert.equal(validateManualForm({ ...f, wgReserved: '[1,2,3' }), 'manual.errWgReserved');
  assert.equal(validateManualForm({ ...f, wgMtu: '1e3' }), 'manual.errWgMtu');
  assert.equal(validateManualForm({ ...f, wgKeepalive: '65536' }), 'manual.errWgKeepalive');
  assert.equal(validateManualForm({ ...f, wgPublicKey: PUB + '==' }), 'manual.errWgPublicKey');
  assert.equal(validateManualForm({ ...f, wgPrivateKey: PRIV.slice(0, 42) + 'B' }), 'manual.errWgPrivateKey');
  const urlSafe = fakeBytes(251).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
  assert.equal(validateManualForm({ ...f, wgPrivateKey: urlSafe }), null);
});

test('wireguard manual form validates and round-trips', () => {
  const f = emptyManualForm('wireguard');
  f.name = 'WG 01';
  f.server = 'wg.example.invalid';
  f.port = '51820';
  assert.equal(validateManualForm(f), 'manual.errWgPrivateKey');
  f.wgPrivateKey = PRIV;
  assert.equal(validateManualForm(f), 'manual.errWgPublicKey');
  f.wgPublicKey = PUB;
  assert.equal(validateManualForm(f), 'manual.errWgAddress');
  f.wgLocalAddress = '10.0.0.2, fd00::2';
  assert.equal(validateManualForm(f), null);
  f.wgReserved = '1, 2';
  assert.equal(validateManualForm(f), 'manual.errWgReserved');
  f.wgReserved = '1, 2, 3';
  f.wgMtu = '100';
  assert.equal(validateManualForm(f), 'manual.errWgMtu');
  f.wgMtu = '1408';
  f.wgPreSharedKey = PSK;
  f.wgKeepalive = '25';
  f.wgAllowedIps = '0.0.0.0/0';
  assert.equal(validateManualForm(f), null);
  const n = formToNode(f);
  assert.equal(n.kind.protocol, 'wireguard');
  if (n.kind.protocol !== 'wireguard') return;
  assert.deepEqual(n.kind.local_address, ['10.0.0.2/32', 'fd00::2/128']);
  assert.deepEqual(n.kind.peers[0]!.reserved, [1, 2, 3]);
  assert.equal(n.kind.peers[0]!.persistent_keepalive, 25);
  assert.deepEqual(formToNode(nodeToForm(n)), n);
});

