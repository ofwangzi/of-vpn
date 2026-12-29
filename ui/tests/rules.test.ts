// npm test -> node --experimental-strip-types --test (Node 22.6+; no extra deps)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkDirect, connectionRuleTargets, move, normalizePolicyGroup, normalizeValue, parseImportedPolicyGroups, remove, removePolicyGroupsForSource, routingForConnection, summary, upsert, validateRouting } from '../src/screens/rulesModel.ts';
import type { PolicyGroup, UserRule } from '../src/backend/types.ts';

const ok = (k: Parameters<typeof normalizeValue>[0], v: string, a: Parameters<typeof normalizeValue>[1] = 'proxy') => {
  const r = normalizeValue(k, a, v);
  assert.ok('value' in r, `${k} ${v}: ${'error' in r ? r.error : ''}`);
  return 'value' in r ? r.value : '';
};
const err = (k: Parameters<typeof normalizeValue>[0], v: string, a: Parameters<typeof normalizeValue>[1] = 'direct') => {
  const r = normalizeValue(k, a, v);
  assert.ok('error' in r, `${k} ${v} should fail`);
  return 'error' in r ? r.error : '';
};

test('connection rules use the exact host, domainSuffix or IP and prefer the full process path', () => {
  assert.deepEqual(connectionRuleTargets({ host: 'ChatGPT.com.', processPath: 'C:\\Apps\\ChatGPT.exe', process: 'ChatGPT.exe' }), [
    { kind: 'domain', value: 'chatgpt.com' },
    { kind: 'domainSuffix', value: 'chatgpt.com' },
    { kind: 'processPath', value: 'C:\\Apps\\ChatGPT.exe' },
  ]);
  assert.deepEqual(connectionRuleTargets({ host: 'api.github.com', processPath: '', process: '' }), [
    { kind: 'domain', value: 'api.github.com' },
    { kind: 'domainSuffix', value: 'github.com' },
  ]);
  assert.deepEqual(connectionRuleTargets({ host: '[2001:db8::1]', processPath: '', process: 'App.exe' }), [
    { kind: 'ipCidr', value: '2001:db8::1/128' },
    { kind: 'processName', value: 'App.exe' },
  ]);
  assert.deepEqual(connectionRuleTargets({ host: '198.18.0.3', processPath: '', process: '' }), []);
});

test('quick routing moves an existing exact rule to the top without duplicating it', () => {
  const general: UserRule = { id: '1', kind: 'domainSuffix', value: 'example.com', action: 'direct', enabled: true, note: '' };
  const exact: UserRule = { id: '2', kind: 'domain', value: 'api.example.com', action: 'direct', enabled: false, note: 'keep' };
  const from = { cnDirect: true, rules: [general, exact] };
  assert.deepEqual(routingForConnection(from, { kind: 'domain', value: 'API.Example.com.' }, 'proxy'), {
    routing: { cnDirect: true, rules: [{ ...exact, action: 'proxy', enabled: true }, general] },
  });
  assert.deepEqual(from.rules, [general, exact]);
  assert.ok('error' in routingForConnection(from, { kind: 'domain', value: 'dns.google' }, 'direct'));
  const result = routingForConnection(from, { kind: 'domain', value: 'web.example.com' }, 'reject');
  assert.ok('routing' in result);
  assert.equal(result.routing.rules[0].action, 'reject');
  assert.deepEqual(result.routing.rules.slice(1), [general, exact]);

  const withGroup = routingForConnection(
    { ...from, groups: [{ id: 'ai', name: 'AI 出口', type: 'fallback', members: ['n1'], manualMember: null }] },
    { kind: 'domainSuffix', value: 'openai.com' },
    'proxy',
    'ai',
  );
  assert.ok('routing' in withGroup);
  assert.equal(withGroup.routing.rules[0].group, 'ai');
  assert.equal(withGroup.routing.rules[0].action, 'proxy');
});

test('normalizes like the backend', () => {
  assert.equal(ok('domainSuffix', ' *.Corp.Example.COM. '), 'corp.example.com');
  assert.equal(ok('domain', 'WWW.example.com'), 'www.example.com');
  assert.equal(ok('ipCidr', '10.1.2.3/8'), '10.0.0.0/8');
  assert.equal(ok('ipCidr', '192.168.1.20'), '192.168.1.20/32');
  assert.equal(ok('ipCidr', '2001:db8::1/32'), '2001:db8::/32');
  assert.equal(ok('ipCidr', '2001:db8:0:0:1:0:0:1'), '2001:db8::1:0:0:1/128');
  assert.equal(ok('processName', ' WeChat.exe '), 'WeChat.exe');
  assert.equal(ok('processPath', 'C:\\Program Files\\Game\\game.exe'), 'C:\\Program Files\\Game\\game.exe');
});

test('rejects malformed values', () => {
  err('domain', 'https://example.com/x', 'proxy');
  err('domain', '例子.com', 'proxy');
  err('ipCidr', '10.0.0.0/33', 'proxy');
  err('ipCidr', '300.1.1.1', 'proxy');
  err('processName', 'C:\\x\\a.exe', 'proxy');
  err('processPath', 'a.exe', 'proxy');
  assert.match(err('processName', 'Sing-Box.exe', 'proxy'), /ofVPN 自己的进程/);
});

test('leak guards for 直连', () => {
  assert.match(err('ipCidr', '0.0.0.0/0'), /范围太大/);
  assert.match(err('ipCidr', '::/0'), /范围太大/);
  assert.match(err('ipCidr', '198.18.0.0/16'), /隧道内部/);
  assert.match(err('ipCidr', '1.1.1.0/24'), /公共 DNS/);
  assert.match(err('domainSuffix', 'google'), /dns\.google/);
  assert.match(err('domainSuffix', 'com'), /太宽/);
  assert.match(err('domainKeyword', 'go'), /至少 3/);
  // the same values are fine when they go through the proxy
  ok('ipCidr', '0.0.0.0/0', 'proxy');
  ok('domainSuffix', 'dns.google', 'proxy');
  assert.equal(checkDirect('ipCidr', '10.0.0.0/8'), null);
  assert.equal(checkDirect('domainSuffix', 'cn'), null);
});

const r = (id: string, value: string, extra: Partial<UserRule> = {}): UserRule =>
  ({ id, kind: 'domainSuffix', value, action: 'direct', enabled: true, note: '', ...extra });

test('review round 2: provider ranges, DNS processes, LAN names', () => {
  for (const v of ['104.16.0.0/12', '104.16.249.249', '9.9.9.10', '223.5.5.5', '1.12.12.12', '2606:4700::/32', '94.140.14.140']) {
    assert.match(err('ipCidr', v), /公共 DNS/, v);
  }
  assert.match(err('domainSuffix', 'alidns.com'), /加密 DNS/);
  assert.match(err('processName', 'svchost.exe'), /DNS/);
  assert.match(err('processName', 'SVCHOST.EXE'), /DNS/);
  assert.match(err('processPath', 'C:\\Windows\\System32\\svchost.exe'), /DNS/);
  assert.equal(ok('processName', 'svchost.exe', 'proxy'), 'svchost.exe');
  for (const v of ['nas.lan', 'printer.local', 'x.home.arpa']) {
    for (const a of ['direct', 'proxy', 'reject'] as const) assert.match(err('domainSuffix', v, a), /局域网/, v);
  }
  assert.equal(ok('domainSuffix', 'lan.example'), 'lan.example');
});

test('table validation names the rule', () => {
  assert.equal(validateRouting({ cnDirect: true, rules: [r('a', 'corp.example'), r('b', 'lan.example')] }), null);
  assert.match(validateRouting({ cnDirect: true, rules: [r('a', 'corp.example'), r('b', 'CORP.example')] })!, /^第 2 条规则：和前面的规则重复/);
  assert.match(validateRouting({ cnDirect: false, rules: [r('a', 'corp.example'), r('a', 'x.example')] })!, /id 重复/);
  assert.match(validateRouting({ cnDirect: true, rules: [r('a', 'dns.google')] })!, /^第 1 条规则：/);
});

test('add, edit, delete, reorder', () => {
  let l = upsert([], r('a', 'a.example'));
  l = upsert(l, r('b', 'b.example'));
  l = upsert(l, r('c', 'c.example'));
  l = upsert(l, r('b', 'b2.example', { action: 'proxy' }));
  assert.deepEqual(l.map(x => x.value), ['a.example', 'b2.example', 'c.example']);
  l = move(l, 2, -1);
  assert.deepEqual(l.map(x => x.id), ['a', 'c', 'b']);
  assert.deepEqual(move(l, 0, -1).map(x => x.id), ['a', 'c', 'b'], 'top cannot move up');
  assert.deepEqual(move(l, 2, 1).map(x => x.id), ['a', 'c', 'b'], 'bottom cannot move down');
  l = remove(l, 'c');
  assert.deepEqual(l.map(x => x.id), ['a', 'b']);
  assert.equal(summary({ cnDirect: false, rules: l }), '全局代理 · 2 条自定义规则');
  assert.equal(summary({ cnDirect: true, rules: [] }), '国内直连 · 没有自定义规则');
});

test('policy groups validate and rules may target them', () => {
  const groups = [{ id: 'ai', name: 'AI 出口', type: 'fallback' as const, members: ['RAKsmart REALITY', 'RAKsmart Hy2'], manualMember: null }];
  const routing = { cnDirect: true, groups, rules: [r('a', 'anthropic.com', { action: 'proxy', group: 'ai' })] };
  assert.equal(validateRouting(routing), null);
  assert.match(validateRouting({ ...routing, groups: [] })!, /策略组不存在/);
  assert.match(validateRouting({ ...routing, rules: [r('a', 'anthropic.com', { action: 'direct', group: 'ai' })] })!, /只有「走代理」/);
  assert.match(validateRouting({ ...routing, groups: [{ ...groups[0], members: [] }] })!, /需选择/);
  assert.match(validateRouting({ ...routing, groups: [{ ...groups[0], manualMember: 'missing' }] })!, /固定成员/);
});

test('failClosed defaults off and preserves a removed pin until explicitly released', () => {
  const legacy: PolicyGroup = { id: 'work', name: ' Work ', type: 'fallback', members: [' backup '], manualMember: 'old' };
  assert.deepEqual(normalizePolicyGroup(legacy), {
    ...legacy, name: 'Work', members: ['backup'], manualMember: null, failClosed: false,
  });
  const strict = normalizePolicyGroup({ ...legacy, failClosed: true });
  const imported = normalizePolicyGroup({ ...strict, sourceSubscription: 'sub-alpha' });
  assert.equal(normalizePolicyGroup({ ...imported, failClosed: false }).sourceSubscription, 'sub-alpha');
  assert.equal(strict.failClosed, true);
  assert.equal(strict.manualMember, 'old');
  assert.equal(validateRouting({ cnDirect: true, groups: [strict], rules: [] }), null);
  assert.equal(normalizePolicyGroup({ ...strict, failClosed: false }).manualMember, null);
  assert.deepEqual(normalizePolicyGroup({ ...strict, manualMember: null }), { ...strict, manualMember: null });
  assert.deepEqual(normalizePolicyGroup({ ...strict, type: 'auto' }), { ...strict, type: 'auto', manualMember: null });
  assert.match(validateRouting({ cnDirect: true, groups: [{ ...strict, type: 'auto' }], rules: [] })!, /固定成员/);
});

test('quick routing keeps failClosed and the pin for both app and domain rules', () => {
  const group: PolicyGroup = {
    id: 'work', name: 'Work', type: 'fallback', members: ['first', 'pinned'], manualMember: 'pinned', failClosed: true,
  };
  const app = routingForConnection({ cnDirect: true, groups: [group], rules: [] }, { kind: 'processName', value: 'work.exe' }, 'proxy', group.id);
  assert.ok('routing' in app);
  const site = routingForConnection(app.routing, { kind: 'domainSuffix', value: 'corp.example' }, 'proxy', group.id);
  assert.ok('routing' in site);
  assert.deepEqual(site.routing.groups, [group]);
  assert.deepEqual(site.routing.rules.map(rule => [rule.kind, rule.action, rule.group]), [
    ['domainSuffix', 'proxy', 'work'],
    ['processName', 'proxy', 'work'],
  ]);
});

test('Clash groups keep their source and map selectable members', () => {
  const groups = parseImportedPolicyGroups(`proxies:
  - name: sample-node
proxy-groups:
  - name: Demo Group
    type: fallback
    proxies:
      - sample-node
      - DIRECT
rules:
  - MATCH,DIRECT`, 'sub-alpha');
  assert.deepEqual(groups, [{
    id: 'g-sub-alpha-0', name: 'Demo Group', type: 'fallback', members: ['sample-node'],
    manualMember: null, failClosed: false, sourceSubscription: 'sub-alpha',
  }]);
});

test('deleting a subscription detaches its rules and keeps strict routes blocked', () => {
  const imported = { id: 'g-sub-alpha-0', name: 'Demo Group', type: 'fallback' as const, members: ['sample-node'], manualMember: null, sourceSubscription: 'sub-alpha' };
  const own = { id: 'own-group', name: 'Own Group', type: 'fallback' as const, members: ['sample-node'], manualMember: null };
  const userRule = r('a', 'demo.example', { action: 'proxy', group: imported.id });
  const ownRule = r('b', 'own.example', { action: 'proxy', group: own.id });
  const category = { id: 'ai', enabled: false, action: 'proxy', group: imported.id } as const;
  for (const failClosed of [false, true]) {
    const routing = {
      cnDirect: true,
      groups: [{ ...imported, failClosed }, own],
      rules: [userRule, ownRule],
      ruleSets: [category],
    };
    const action = failClosed ? 'reject' : 'proxy';
    assert.deepEqual(removePolicyGroupsForSource(routing, 'sub-alpha'), {
      cnDirect: true,
      groups: [own],
      rules: [{ ...userRule, group: null, action }, ownRule],
      ruleSets: [{ ...category, group: null, action }],
    });
    assert.deepEqual(removePolicyGroupsForSource(routing, 'missing'), routing);
  }
});
