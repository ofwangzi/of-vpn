// P0-2 settings: 流量接管 (takeover mode + loopback proxy port), DNS policy, 核心服务 (install / repair).
import { useState } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import { useApp } from '../store';
import type { TrafficMode } from '../backend';
import { Check } from './Nodes';
import { Tip } from '../ui/shared';
import { IWarn } from '../ui/icons';
import { Panel, Row } from '../ui/Win';
import { ALLOW_LAN_ASK, CN_DNS, HIJACK_OFF_ASK, IPV6_OFF_NOTE, MODES, PROXY_ONLY_WARNING, REMOTE_DNS, REPAIR_ASK, validatePort } from './trafficModel';

function Warn({ children, tone = 'warn', testid }: { children: React.ReactNode; tone?: 'warn' | 'bad'; testid?: string }) {
  const c = tone === 'bad' ? 'var(--bad)' : 'var(--warn)';
  return (
    <div data-testid={testid} role="note" className="mt-1 mb-1 flex items-start gap-2 rounded-[6px] border px-3 py-2 text-[12.5px] leading-relaxed"
      style={{ borderColor: `color-mix(in srgb, ${c} 40%, transparent)`, background: `color-mix(in srgb, ${c} 11%, transparent)` }}>
      <span className="mt-[2px] shrink-0" style={{ color: c }}><IWarn /></span>
      <span className="text-[var(--text)]">{children}</span>
    </div>
  );
}

export function TrafficPanel() {
  const { t, rCtrl, traffic, saveTraffic, conn, askConfirm } = useApp();
  // draft while typing; null = show the saved port
  const [draft, setDraft] = useState<string | null>(null);
  const port = draft ?? String(traffic.proxyPort);
  const setPort = (v: string) => setDraft(v);
  const [portErr, setPortErr] = useState<string | null>(null);
  const live = conn === 'on' || conn === 'down' || conn === 'connecting';
  const pick = async (v: string) => {
    const mode = v as TrafficMode;
    if (mode === traffic.mode) return;
    if (mode === 'proxy' && !(await askConfirm(PROXY_ONLY_WARNING, '仍然只用系统代理', { title: '「仅系统代理」保护不完整', danger: true }))) return;
    await saveTraffic({ ...traffic, mode });
  };
  const savePort = async () => {
    const r = validatePort(port);
    if ('error' in r) { setPortErr(r.error); return; }
    setPortErr(null);
    if (r.port === traffic.proxyPort || (await saveTraffic({ ...traffic, proxyPort: r.port }))) setDraft(null);
  };
  const usesProxy = traffic.mode !== 'tun';
  // 允许局域网连接 widens the listener to 0.0.0.0: ask first, and switch takeover mode when
  // there is no listener to widen yet (TUN-only has none).
  const setAllowLan = async (v: boolean) => {
    if (v && !usesProxy) {
      if (!(await askConfirm('局域网共享需要一个本机代理端口。会把接管方式改成「两者都开」，其他设备才能连上。', '改成两者都开'))) return;
      await saveTraffic({ ...traffic, mode: 'both', allowLan: true });
      return;
    }
    if (v && !(await askConfirm(ALLOW_LAN_ASK, '打开局域网共享', { title: '只在自己信任的网络里打开', danger: true }))) return;
    await saveTraffic({ ...traffic, allowLan: v });
  };
  return (
    <Panel title="流量接管" right={live ? <span className="text-[11.5px] text-[var(--muted)]">改动会自动重新连接</span> : undefined}>
      <Row label={<Tip content="ofVPN 用什么方式接管这台电脑的流量"><span>接管方式</span></Tip>} hint={MODES.find(m => m.value === traffic.mode)?.hint}>
        <span data-testid="traffic-mode" data-mode={traffic.mode}>
          <RubberSegment items={MODES.map(m => ({ value: m.value, label: m.value === 'tun' ? `${m.label}（推荐）` : m.label }))}
            value={traffic.mode} onChange={v => void pick(v)} equalSlots={false} size="sm" radius={rCtrl} inset={3}
            stretch={80} squash={3} glide={75} trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} aria-label="接管方式" />
        </span>
      </Row>
      {traffic.mode === 'proxy' && <Warn tone="bad" testid="proxy-only-warning">{PROXY_ONLY_WARNING}</Warn>}
      {usesProxy && (
        <Row label={<Tip content="其他程序可以手动填这个代理地址"><span>本机代理端口</span></Tip>}
          hint={portErr ? <span className="text-[var(--bad)]" data-testid="proxy-port-error">{portErr}</span> : <>只监听本机 <span className="mono">127.0.0.1:{traffic.proxyPort}</span>，局域网里的其他设备连不上</>}>
          <input data-testid="proxy-port" aria-label="本机代理端口" inputMode="numeric" value={port} onChange={e => { setPort(e.target.value); setPortErr(null); }}
            onKeyDown={e => { if (e.key === 'Enter') void savePort(); }}
            className="mono tnum h-8 w-[84px] rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-2 text-[13px] outline-none focus:border-[var(--accent)]" />
          <button type="button" data-testid="proxy-port-save" onClick={() => void savePort()} disabled={port.trim() === String(traffic.proxyPort)} className="btn h-8 text-[12px] disabled:opacity-50">保存</button>
        </Row>
      )}
      <Row label={<Tip content="让同一局域网里的手机、电视、游戏机通过这台电脑上网"><span data-testid="allow-lan"><Check label="允许局域网连接" checked={traffic.allowLan} onChange={v => void setAllowLan(v)} /></span></Tip>}
        hint={!usesProxy ? '需要「两者都开」或「仅系统代理」，打开时会自动切换'
          : traffic.allowLan ? <>其他设备把代理设为 <span className="mono">这台电脑的 IP:{traffic.proxyPort}</span></> : '只监听本机，局域网里的其他设备连不上'} />
      <Row label={<Tip content="关掉后网站只走 IPv4，适合 IPv6 有问题的网络"><span data-testid="ipv6"><Check label="使用 IPv6" checked={traffic.ipv6} onChange={v => void saveTraffic({ ...traffic, ipv6: v })} /></span></Tip>}
        hint={traffic.ipv6 ? '推荐保持开启' : IPV6_OFF_NOTE} />
    </Panel>
  );
}

export function DnsPanel() {
  const { t, rCtrl, dns, saveDns, traffic, askConfirm } = useApp();
  const setHijack = async (v: boolean) => {
    if (!v && !(await askConfirm(HIJACK_OFF_ASK, '关闭劫持', { title: '关闭 DNS 劫持' }))) return;
    await saveDns({ ...dns, hijack: v });
  };
  const sel = { size: 'sm' as const, radius: rCtrl, glideDuration: 200, popDuration: 180, rememberPosition: true, align: 'right' as const, menuWidth: 220,
    accentColor: t.ok, surfaceColor: t.elevated, highlightColor: t.track, textColor: t.text };
  return (
    <Panel title="DNS">
      <Row label={<Tip content="境外和没有分流的网站用它查地址，只经隧道加密查询"><span>远端 DNS</span></Tip>} hint="经隧道加密查询（DoH），用于所有境外和未分流的网站">
        <span data-testid="dns-remote" data-value={dns.remote}>
          <GlideSelect value={dns.remote} onChange={v => void saveDns({ ...dns, remote: v })} options={REMOTE_DNS.map(p => ({ value: p.id, label: p.label }))} ariaLabel="远端 DNS" {...sel} />
        </span>
      </Row>
      <Row label={<Tip content="只给国内直连的网站查地址"><span>国内 DNS</span></Tip>} hint="只用于国内直连和你设为直连的网站，其他域名不会发给它">
        <span data-testid="dns-cn" data-value={dns.cn}>
          <GlideSelect value={dns.cn} onChange={v => void saveDns({ ...dns, cn: v })} options={CN_DNS.map(p => ({ value: p.id, label: p.label }))} ariaLabel="国内 DNS" {...sel} />
        </span>
      </Row>
      <Row label={<Tip content="先给应用一个临时地址，真实解析在远端完成，更快也更不容易泄露"><span data-testid="dns-fakeip"><Check label="虚假 IP（Fake IP）" checked={dns.fakeip} onChange={v => void saveDns({ ...dns, fakeip: v })} /></span></Tip>}
        hint={dns.fakeip ? '推荐开启' : '关闭后由远端 DNS 经隧道解析，速度稍慢'} />
      <Row label={<Tip content="由 ofVPN 应答这台电脑上所有应用的 DNS 查询"><span data-testid="dns-hijack"><Check label="DNS 劫持" checked={dns.hijack} onChange={v => void setHijack(v)} /></span></Tip>}
        hint={dns.hijack ? '推荐开启，防止应用把 DNS 发给运营商' : '已关闭：DNS 查询作为普通流量走代理，不会直连'} />
      <div className="border-t border-[var(--line)] pt-2 text-[11.5px] leading-relaxed text-[var(--muted)]" data-testid="dns-note">
        这些选项怎么组合都不会让 DNS 绕过隧道：只能从列表里选，每次连接前还会再做一次安全检查。
        {traffic.mode === 'proxy' && <span className="text-[var(--warn)]"> 「仅系统代理」下，不走系统代理的应用会自己查 DNS，这里的设置管不到它们。</span>}
      </div>
    </Panel>
  );
}

export function ServicePanel() {
  const { service, serviceRepair, repairService, askConfirm } = useApp();
  const running = serviceRepair === 'running';
  const ok = service === 'ok';
  const go = async () => {
    if (!(await askConfirm(REPAIR_ASK, '继续', { title: '安装/修复核心服务' }))) return;
    await repairService();
  };
  return (
    <Panel title="核心服务">
      <Row label={<Tip content="在后台运行连接组件的 Windows 服务，需要管理员授权安装一次"><span>核心服务</span></Tip>}
        hint={<span data-testid="service-status" className={ok ? '' : 'text-[var(--bad)]'}>{running ? '等待 Windows 管理员授权…' : ok ? '运行正常' : '没有运行。连接前需要先安装或修复'}</span>}>
        <button type="button" data-testid="repair-service" onClick={() => void go()} disabled={running}
          className={`${ok ? 'btn' : 'btn-accent'} h-8 text-[12px] disabled:opacity-60`}>{running ? '等待授权…' : '安装/修复核心服务'}</button>
      </Row>
    </Panel>
  );
}
