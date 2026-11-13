import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CN_DNS, DEFAULT_DNS, DEFAULT_TRAFFIC, REMOTE_DNS, dnsSummary, validateDns, validatePort, validateTraffic } from '../src/screens/trafficModel.ts';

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
