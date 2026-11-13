import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CN_DNS, DEFAULT_DNS, DEFAULT_TRAFFIC, FIRST_CONNECT_NOTE, PROXY_ONLY_SHORT, PROXY_ONLY_WARNING, REMOTE_DNS, dnsSummary, validateDns, validatePort, validateTraffic } from '../src/screens/trafficModel.ts';

test('P0-2 defaults: TUN, hijack and fake IP on', () => {
  assert.equal(DEFAULT_TRAFFIC.mode, 'tun');
  assert.ok(DEFAULT_DNS.hijack && DEFAULT_DNS.fakeip);
  assert.equal(validateTraffic(DEFAULT_TRAFFIC), null);
  assert.equal(validateDns(DEFAULT_DNS), null);
});

test('port and presets are validated like the backend', () => {
  assert.deepEqual(validatePort(' 20808 '), { port: 20808 });
  assert.ok('error' in validatePort('80'));
  assert.ok('error' in validatePort('70000'));
  assert.ok('error' in validatePort('12a'));
  assert.ok(validateTraffic({ mode: 'proxy', proxyPort: 1023 }));
  assert.ok(validateTraffic({ mode: 'wfp' as never, proxyPort: 17890 }));
  assert.ok(validateDns({ ...DEFAULT_DNS, remote: '8.8.4.4' }), 'ids only');
  assert.ok(validateDns({ ...DEFAULT_DNS, remote: 'alidns' }), 'a CN resolver is not a remote choice');
  assert.ok(validateDns({ ...DEFAULT_DNS, cn: 'cloudflare' }));
  for (const p of [...REMOTE_DNS, ...CN_DNS]) assert.match(p.server, /^\d+\.\d+\.\d+\.\d+$/, 'DoH by IP');
  assert.equal(dnsSummary(DEFAULT_DNS), 'Cloudflare（1.1.1.1） · 虚假 IP 开 · 劫持开');
});

test('review round 3 item 4: warnings and onboarding say what really happens', () => {
  for (const w of [PROXY_ONLY_WARNING, PROXY_ONLY_SHORT]) {
    assert.match(w, /WebRTC/);
    assert.match(w, /UDP/);
    assert.match(w, /真实 IP/);
    assert.match(w, /断网保护/);
  }
  const note = FIRST_CONNECT_NOTE.join('');
  assert.match(note, /用户账户控制/);
  assert.match(note, /虚拟网卡/);
});
