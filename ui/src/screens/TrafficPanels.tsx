// P0-2 settings: 流量接管 (takeover mode + loopback proxy port), DNS policy, 核心服务 (install / repair).
import { useRef, useState } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import { useApp } from '../store';
import type { TrafficMode } from '../backend';
import { Check } from './Nodes';
import { ConnStatus, Tip } from '../ui/shared';
import { summary } from './rulesModel';
import { IWarn } from '../ui/icons';
import { Panel, Row } from '../ui/Win';
import { ALLOW_LAN_ASK, CN_DNS, HIJACK_OFF_ASK, IPV6_OFF_NOTE, MODES, PROXY_ONLY_WARNING, REMOTE_DNS, REPAIR_ASK, validateCustomDns, validatePort, type DnsPreset } from './trafficModel';
import GroupsPanel from './Groups';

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

export function NetworkPage() {
  const { routing, isp, setPage } = useApp();
  return (
    <div className="flex flex-col gap-[12px]" data-testid="network-page">
      <div className="flex h-[36px] items-center justify-between gap-[12px]">
        <h1 className="page-title">连接与分流</h1>
        <ConnStatus />
      </div>
      <TrafficPanel />
      <GroupsPanel />
      <Panel title="流量去向">
        <Row label="分流规则" hint={summary(routing)}>
          <button type="button" data-testid="open-rules" onClick={() => setPage('rules')} className="btn h-[32px] text-[12px]">管理规则</button>
        </Row>
        <Row label="固定出口" hint={isp ? '已启用 · 自建线路连接后经指定出口访问' : '未启用 · 可为自建线路配置 SOCKS5 或 HTTP 出口'}>
          <button type="button" data-testid="open-isp" onClick={() => setPage('isp')} className="btn h-[32px] text-[12px]">配置出口</button>
        </Row>
      </Panel>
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
      {traffic.mode === 'proxy' && <Warn tone="bad" testid="proxy-only-warning"><div>
        <p>只有支持系统代理的应用经过 ofVPN，其他应用可能直接联网。当前模式不提供断线保护。</p>
        <details className="mt-[8px]">
          <summary className="cursor-pointer">查看保护范围</summary>
          <p className="mt-[4px]">{PROXY_ONLY_WARNING}</p>
        </details>
      </div></Warn>}
      {usesProxy && (
        <Row label={<Tip content="其他程序可以手动填这个代理地址"><span>本机代理端口</span></Tip>}
          hint={portErr ? <span className="text-[var(--bad)]" data-testid="proxy-port-error">{portErr}</span> : traffic.allowLan ? <>局域网共享已开启，其他设备可使用 <span className="mono">这台电脑的 IP:{traffic.proxyPort}</span></> : <>只监听本机 <span className="mono">127.0.0.1:{traffic.proxyPort}</span>，局域网里的其他设备连不上</>}>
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

function DnsResolver({ kind, title, hint, presets }: { kind: 'remote' | 'cn'; title: string; hint: string; presets: DnsPreset[] }) {
  const { t, rCtrl, dns, saveDns, toast } = useApp();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState('');
  const [error, setError] = useState<string | null>(null);
  const custom = dns[kind].startsWith('https://') ? dns[kind] : null;
  const selector = useRef<HTMLSpanElement>(null);
  const focusSelect = () => selector.current?.querySelector('button')?.focus();
  const inputId = `dns-${kind}-address`;
  const pick = async (value: string) => {
    if (value === 'custom') {
      setDraft(custom ?? '');
      setError(null);
      setEditing(true);
      return;
    }
    if (await saveDns({ ...dns, [kind]: value })) {
      setEditing(false); focusSelect();
      setError(null);
    }
  };
  const save = async () => {
    const result = validateCustomDns(draft);
    if ('error' in result) { setError(result.error); return; }
    if (await saveDns({ ...dns, [kind]: result.address })) {
      setEditing(false); focusSelect();
      setError(null);
      toast({ title: 'DNS 已保存', description: '下次连接时生效', tone: 'ok' });
    }
  };
  return (
    <div className="border-t border-[var(--line)] first:border-t-0">
      <Row label={title} hint={<>{hint}{custom && <span className="mono mt-[4px] block max-w-[360px] truncate" data-testid={`dns-${kind}-saved`}>{custom}</span>}</>}>
        {custom && <button type="button" onClick={() => void pick('custom')} className="btn h-[28px] text-[12px]" aria-label={`编辑${title}`}>编辑</button>}
        <span ref={selector} data-testid={`dns-${kind}`} data-value={custom ? 'custom' : dns[kind]}>
          <GlideSelect value={custom ? 'custom' : dns[kind]} onChange={v => void pick(v)}
            options={[...presets.map(p => ({ value: p.id, label: p.label })), { value: 'custom', label: '自定义…' }]}
            size="sm" radius={rCtrl} glideDuration={200} popDuration={180} rememberPosition align="right" menuWidth={220}
            accentColor={t.ok} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} ariaLabel={title} />
        </span>
      </Row>
      {editing && <form onSubmit={e => { e.preventDefault(); save(); }} onKeyDown={e => { if (e.key === 'Escape') { e.preventDefault(); setEditing(false); focusSelect(); } }}
        className="mb-[12px] rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] p-[12px]" data-testid={`dns-${kind}-editor`}>
        <label htmlFor={inputId} className="mb-[8px] block text-[13px] font-medium">HTTPS 查询地址（DoH）</label>
        <div className="flex items-start gap-[8px]">
          <input id={inputId} autoFocus type="text" inputMode="url" autoComplete="off" spellCheck={false} value={draft}
            onChange={e => { setDraft(e.target.value); setError(null); }} aria-label={`${title}自定义地址`} aria-invalid={Boolean(error)}
            aria-describedby={error ? `${inputId}-error` : `${inputId}-help`}
            placeholder="https://1.1.1.1/dns-query"
            className="mono h-[32px] min-w-0 flex-1 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--surface)] px-[8px] text-[12px] outline-none focus:border-[var(--accent)]" />
          <button type="submit" className="btn-accent h-[32px] shrink-0 text-[12px]">保存</button>
          <button type="button" onClick={() => { setEditing(false); focusSelect(); }} className="btn h-[32px] shrink-0 text-[12px]">取消</button>
        </div>
        {error && <p id={`${inputId}-error`} role="alert" className="mt-[8px] text-[12px] text-[var(--bad)]">{error}</p>}
        <p id={`${inputId}-help`} className="mt-[8px] text-[12px] text-[var(--muted)]">填写 DNS 服务商提供的完整 HTTPS 地址。此处只检查地址格式。</p>
      </form>}
    </div>
  );
}

export function DnsPanel() {
  const { t, rCtrl, dns, saveDns, traffic, askConfirm, nodeDnsFallback, saveNodeDnsFallback } = useApp();
  const setHijack = async (v: boolean) => {
    if (!v && !(await askConfirm(HIJACK_OFF_ASK, '关闭统一查询', { title: '关闭统一 DNS 查询' }))) return;
    await saveDns({ ...dns, hijack: v });
  };
  const sel = { size: 'sm' as const, radius: rCtrl, glideDuration: 200, popDuration: 180, rememberPosition: true, align: 'right' as const, menuWidth: 220,
    accentColor: t.ok, surfaceColor: t.elevated, highlightColor: t.track, textColor: t.text };
  return (<>
    <Panel title="网站地址查询（DNS）">
      <DnsResolver kind="remote" title="代理网站 DNS" hint="为走代理的网站查询地址，查询经 VPN 发送。" presets={REMOTE_DNS} />
      <DnsResolver kind="cn" title="直连网站 DNS" hint="用于国内直连和指定直连的网站，查询经本地网络发送。" presets={CN_DNS} />
      {traffic.mode === 'proxy' && <Warn testid="dns-proxy-warning">仅系统代理模式下，未使用代理的应用会自行查询 DNS，这里的设置不控制它们。</Warn>}
      <details className="border-t border-[var(--line)] pt-[12px] text-[12px]" data-testid="dns-help">
        <summary className="cursor-pointer text-[var(--muted)] focus-visible:outline-2 focus-visible:outline-[var(--accent)]">DNS 是什么，应该怎么选？</summary>
        <div className="mt-[8px] space-y-[8px] leading-relaxed text-[var(--muted)]">
          <p>DNS 帮助应用把网址转换成网站地址。没有特殊需求时，保留默认即可。</p>
          <p>代理网站通过 VPN 线路访问；直连网站使用本地网络。两者可以使用不同的 DNS。</p>
          <p>修改 DNS 不会改变网站走代理还是直连。自定义时，填写服务商提供的加密查询地址（DoH），保存后下次连接生效。</p>
        </div>
      </details>
    </Panel>
    <Panel>
      <details data-testid="dns-advanced">
        <summary className="cursor-pointer text-[14px] font-medium focus-visible:outline-2 focus-visible:outline-[var(--accent)]">高级选项<span className="ml-[12px] text-[12px] font-normal text-[var(--muted)]">兼容性与连接备用方案</span></summary>
        <div className="mt-[12px]">
          <Row label={<span data-testid="dns-fakeip"><Check label="加速地址查询" checked={dns.fakeip} onChange={v => void saveDns({ ...dns, fakeip: v })} /></span>}
            hint="使用临时地址处理查询（Fake IP）。个别应用不兼容时可尝试关闭。" />
          <Row label={<span data-testid="dns-hijack"><Check label="统一处理应用的 DNS 查询" checked={dns.hijack} onChange={v => void setHijack(v)} /></span>}
            hint={dns.hijack ? '由 ofVPN 接收应用的普通 DNS 查询（DNS 劫持）。' : '已关闭。虚拟网卡模式下，普通 DNS 查询仍经代理发送。'} />
          <Row label="连接失败时的备用解析"
            hint={nodeDnsFallback === 'allow' ? '无法找到线路地址时，允许向国内 DNS 查询线路域名。' : nodeDnsFallback === 'never' ? '找不到线路地址时停止连接，不使用国内 DNS 备用查询。' : '无法找到线路地址时，先询问是否允许使用国内 DNS。'}>
            <span data-testid="dns-fallback-policy" data-value={nodeDnsFallback}>
              <GlideSelect value={nodeDnsFallback} onChange={v => void saveNodeDnsFallback(v as 'ask' | 'allow' | 'never')}
                options={[{ value: 'ask', label: '先询问我' }, { value: 'allow', label: '允许使用国内 DNS' }, { value: 'never', label: '不使用备用 DNS' }]}
                ariaLabel="连接失败时的备用解析" {...sel} />
            </span>
          </Row>
          <p className="border-t border-[var(--line)] pt-[8px] text-[12px] leading-relaxed text-[var(--muted)]" data-testid="dns-note">备用解析仅用于查找线路服务器，不查询你访问的网站，也不改变上面的网站 DNS 设置。</p>
        </div>
      </details>
    </Panel>
  </>);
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
