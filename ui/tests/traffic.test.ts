import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CN_DNS, DEFAULT_DNS, DEFAULT_NODE_TEST_FALLBACK, DEFAULT_TRAFFIC, FIRST_CONNECT_NOTE, PROXY_ONLY_SHORT, PROXY_ONLY_WARNING, REMOTE_DNS, dnsSummary, validateCustomDns, validateDns, validatePort, validateProbeUrl, validateTraffic, validateUploadBase } from '../src/screens/trafficModel.ts';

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
  assert.equal(dnsSummary(DEFAULT_DNS), 'Cloudflare（1.1.1.1） · 加速查询开 · 统一查询开');
});

test('custom DNS accepts HTTPS endpoints without changing the native preset contract', () => {
  assert.deepEqual(validateCustomDns('  https://1.1.1.1/dns-query  '), { address: 'https://1.1.1.1/dns-query' });
  assert.deepEqual(validateCustomDns('https://dns.example/query?profile=demo'), { address: 'https://dns.example/query?profile=demo' });
  assert.deepEqual(validateCustomDns('https://[2606:4700:4700::1111]/dns-query'), { address: 'https://[2606:4700:4700::1111]/dns-query' });
  assert.equal(validateDns({ ...DEFAULT_DNS, remote: 'https://1.1.1.1/dns-query', cn: 'https://223.5.5.5/dns-query' }), null);
  assert.ok(validateDns({ ...DEFAULT_DNS, remote: 'http://1.1.1.1/dns-query' }));
  assert.ok(validateDns({ ...DEFAULT_DNS, cn: 'https://u:p@223.5.5.5/dns-query' }));
});

test('custom DNS rejects incomplete, unencrypted and credential-bearing input', () => {  for (const value of ['', '1.1.1.1', 'http://dns.example/query', 'tls://dns.example', 'https://', 'https://dns.example:99999/query', 'https://user:password@dns.example/query', 'https://dns.example/query#fragment', 'https://dns.example/que ry']) {
    assert.ok('error' in validateCustomDns(value), value);
  }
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

test('probe fallback URL validates like the backend and empty means disabled', () => {
  assert.deepEqual(validateProbeUrl(''), { url: '' });
  assert.deepEqual(validateProbeUrl('  https://cp.cloudflare.com/generate_204  '), { url: 'https://cp.cloudflare.com/generate_204' });
  for (const bad of ['http://cp.cloudflare.com/x', 'https://u:p@cp.cloudflare.com/x', 'https://cp.cloudflare.com/x#f', 'not a url']) {
    assert.ok('error' in validateProbeUrl(bad), bad);
  }
  assert.match(DEFAULT_NODE_TEST_FALLBACK, /^https:\/\//);
});

test('validateUploadBase rejects whitespace/newlines and normalizes trailing slashes', () => {
  assert.deepEqual(validateUploadBase(''), { url: '' });
  assert.deepEqual(validateUploadBase('  https://sub.example.com///  '), { url: 'https://sub.example.com' });
  assert.deepEqual(validateUploadBase('https://sub.example.com/api/'), { url: 'https://sub.example.com/api' });
  for (const bad of [
    'http://sub.example.com',
    'https://sub.example.com/\nfoo',
    'https://sub.example.com/with space',
    'https://u:p@sub.example.com',
    'https://sub.example.com?a=1',
    'https://sub.example.com#hash',
  ]) {
    assert.ok('error' in validateUploadBase(bad), bad);
  }
});
