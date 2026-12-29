import assert from 'node:assert/strict';
import test from 'node:test';
import { emptyManualForm, formToNode, nodeToForm, validateManualForm } from '../src/ui/manualNodeModel.ts';

// Obviously fake keys: repeated bytes, never real key material.
const PRIV = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const PUB = 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=';
const PSK = 'AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=';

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

