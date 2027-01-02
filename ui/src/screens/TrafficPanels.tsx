import { useRef, useState } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import { useApp } from '../store';
import type { SplitTunnelSettings, TrafficMode } from '../backend';
import { ConnStatus } from '../ui/shared';
import { Check, PageHeader, SegmentedControl, Tabs, Dialog, DetailRow, NavigationRow, HelpList } from '../ui/kit';
import { IWarn } from '../ui/icons';
import { Panel, Row } from '../ui/Win';
import { allowLanAsk, formatCorpVpnSummary, hijackOffAsk, ipv6OffNote, localizedCnDns, localizedModes, localizedRemoteDns, proxyOnlyWarning, repairAsk, validateCustomDns, validatePort, type DnsPreset } from './trafficModel';
import { DetailPage } from '../ui/DetailPage';
import { Entry } from './SettingsEntry';
import GroupsPanel from './Groups';
import Rules from './Rules';
import Connections from './Connections';

function Warn({ children, tone = 'warn', testid }: { children: React.ReactNode; tone?: 'warn' | 'bad'; testid?: string }) {
  const c = tone === 'bad' ? 'var(--bad)' : 'var(--warn)';
  return (
    <div data-testid={testid} role="note" className="mt-2 mb-1 flex items-start gap-2 rounded-[var(--r-ctrl)] border px-3 py-2 text-[length:var(--fs-caption)] leading-relaxed"
      style={{ borderColor: `color-mix(in srgb, ${c} 38%, transparent)`, background: `color-mix(in srgb, ${c} 10%, var(--surface))` }}>
      <span className="mt-[2px] shrink-0" style={{ color: c }}><IWarn /></span>
      <span className="text-[var(--text)]">{children}</span>
    </div>
  );
}

export function NetworkPage() {
  const { routing, tr } = useApp();
  const [tab, setTab] = useState<'apps' | 'rules' | 'groups'>('apps');
  const enabledRules = routing.rules.filter(r => r.enabled).length;
  return (
    <div className="page-grid" data-testid="network-page">
      <ConnStatus />
      <PageHeader title={tr('network.title')} subtitle={tr('network.subtitle')} />
      <Tabs label={tr('network.tabsLabel')} value={tab} onChange={setTab} items={[
        { value: 'apps', label: tr('network.tabApps') },
        { value: 'rules', label: tr('network.tabRules'), badge: enabledRules },
        { value: 'groups', label: tr('network.tabGroups'), badge: (routing.groups ?? []).length },
      ]} />
      {tab === 'apps' && <Connections embedded />}
      {tab === 'rules' && <Rules embedded />}
      {tab === 'groups' && <GroupsPanel />}
    </div>
  );
}

export function TrafficPanel() {
  const { traffic, saveTraffic, conn, askConfirm, locale, tr } = useApp();
  const [draft, setDraft] = useState<string | null>(null);
  const port = draft ?? String(traffic.proxyPort);
  const setPort = (v: string) => setDraft(v);
  const [portErr, setPortErr] = useState<string | null>(null);
  const live = conn === 'on' || conn === 'down' || conn === 'connecting';
  const modes = localizedModes(locale);
  const pick = async (mode: TrafficMode) => {
    if (mode === traffic.mode) return;
    if (mode === 'proxy' && !(await askConfirm(proxyOnlyWarning(locale), tr('traffic.proxyOnlyConfirmBtn'), { title: tr('traffic.proxyOnlyConfirmTitle'), danger: true }))) return;
    await saveTraffic({ mode });
  };
  const savePort = async () => {
    const r = validatePort(port);
    if ('error' in r) { setPortErr(r.error); return; }
    setPortErr(null);
    if (r.port === traffic.proxyPort || (await saveTraffic({ proxyPort: r.port }))) setDraft(null);
  };
  const usesProxy = traffic.mode !== 'tun';
  const setAllowLan = async (v: boolean) => {
    if (v && !usesProxy) {
      if (!(await askConfirm(tr('traffic.allowLanSwitchConfirm'), tr('traffic.allowLanSwitchBtn')))) return;
      await saveTraffic({ mode: 'both', allowLan: true });
      return;
    }
    if (v && !(await askConfirm(allowLanAsk(locale), tr('traffic.allowLanConfirmBtn'), { title: tr('traffic.allowLanConfirmTitle'), danger: true }))) return;
    await saveTraffic({ allowLan: v });
  };
  const modeHint = traffic.mode === 'tun'
    ? tr('traffic.modeTunHint')
    : traffic.mode === 'proxy'
      ? tr('traffic.modeProxyHint')
      : tr('traffic.modeBothHint');

  return (
    <Panel>
      <Row label={tr('traffic.modeLabel')} hint={live ? <>{modeHint} · {tr('traffic.reapplyHint')}</> : modeHint}>
        <span data-testid="traffic-mode" data-mode={traffic.mode}>
          <SegmentedControl<TrafficMode> label={tr('traffic.modeLabel')} value={traffic.mode} onChange={v => void pick(v)}
            items={modes.map(m => ({ value: m.value, label: m.label }))} />
        </span>
      </Row>
      {traffic.mode === 'proxy' && <Warn tone="bad" testid="proxy-only-warning"><div>
        <p>{tr('traffic.proxyOnlyBannerDesc')}</p>
        <DetailRow title={tr('traffic.proxyOnlyScopeSummary')} testid="proxy-only-scope">
          <p className="row-hint">{proxyOnlyWarning(locale)}</p>
        </DetailRow>
      </div></Warn>}
      <Entry panel="ports" title={tr('traffic.moreOptions')} testid="traffic-options">
        {usesProxy && (
          <Row label={tr('traffic.localPort')}
            hint={portErr ? <span className="text-[var(--bad)]" data-testid="proxy-port-error">{portErr}</span> : traffic.allowLan ? <>{tr('traffic.lanOnHintPrefix')}<span className="tnum">{tr('traffic.lanIpPlaceholder')}:{traffic.proxyPort}</span></> : <>{tr('traffic.lanOffHintPrefix')}<span className="tnum">127.0.0.1:{traffic.proxyPort}</span>{tr('traffic.lanOffHintSuffix')}</>}>
            <input data-testid="proxy-port" aria-label={tr('traffic.localPort')} inputMode="numeric" value={port} onChange={e => { setPort(e.target.value); setPortErr(null); }}
              onKeyDown={e => { if (e.key === 'Enter') void savePort(); }}
              className="fld tnum h-[32px] w-[84px] px-2 text-[length:var(--fs-caption)] outline-none" />
            <button type="button" data-testid="proxy-port-save" onClick={() => void savePort()} disabled={port.trim() === String(traffic.proxyPort)} className="btn disabled:opacity-50">{tr('common.save')}</button>
          </Row>
        )}
        <Row label={<span data-testid="allow-lan"><Check label={tr('traffic.allowLan')} checked={traffic.allowLan} onChange={v => void setAllowLan(v)} /></span>}
          hint={!usesProxy ? tr('traffic.allowLanNeedProxy')
            : traffic.allowLan ? <>{tr('traffic.allowLanSetPrefix')}<span className="tnum">{tr('traffic.lanIpPlaceholder')}:{traffic.proxyPort}</span></> : tr('traffic.allowLanOffHint')} />
        <Row label={<span data-testid="ipv6"><Check label={tr('traffic.useIpv6')} checked={traffic.ipv6} onChange={v => void saveTraffic({ ipv6: v })} /></span>}
          hint={traffic.ipv6 ? tr('traffic.ipv6OnHint') : ipv6OffNote(locale)} />
        <Row label={<Check label={tr('traffic.preserveConnections')} checked={traffic.preserveConnections ?? false}
          onChange={v => void saveTraffic({ preserveConnections: v })} />}
          hint={tr('traffic.preserveConnectionsHint')} />
      </Entry>
    </Panel>
  );
}

const splitLines = (text: string) => text.split(/\r?\n/).map(line => line.trim()).filter(Boolean);

function splitTunnelDraft(config: SplitTunnelSettings | null | undefined) {
  return {
    adapter: config?.interface ?? '',
    ranges: config?.cidrs.join('\n') ?? '',
    dnsServer: config?.dnsServer ?? '',
    suffixes: config?.dnsSuffixes.join('\n') ?? '',
  };
}

export function SplitTunnelPanel() {
  const { traffic, saveTraffic, corpVpns, locale, tr } = useApp();
  const [draft, setDraft] = useState<ReturnType<typeof splitTunnelDraft> | null>(null);
  const [saving, setSaving] = useState(false);
  const [advOpen, setAdvOpen] = useState(() =>
    typeof location !== 'undefined' && new URLSearchParams(location.search).get('advcorp') === '1',
  );
  const [extraCidrsDraft, setExtraCidrsDraft] = useState<string | null>(null);
  const [extraDomainsDraft, setExtraDomainsDraft] = useState<string | null>(null);
  const [savingManual, setSavingManual] = useState(false);
  const split = traffic.splitTunnel;
  const savedExtraCidrs = (traffic.corpVpnManual?.extraCidrs ?? []).join('\n');
  const savedExtraDomains = (traffic.corpVpnManual?.extraDomains ?? []).join('\n');
  const extraCidrsText = extraCidrsDraft ?? savedExtraCidrs;
  const extraDomainsText = extraDomainsDraft ?? savedExtraDomains;
  const save = async (splitTunnel: SplitTunnelSettings | null) => {
    setSaving(true);
    try {
      if (await saveTraffic({ splitTunnel })) setDraft(null);
    } finally {
      setSaving(false);
    }
  };
  const saveManual = async () => {
    if (savingManual) return;
    setSavingManual(true);
    try {
      const ok = await saveTraffic({
        corpVpnManual: {
          extraCidrs: splitLines(extraCidrsText),
          extraDomains: splitLines(extraDomainsText),
        },
      });
      if (ok) {
        setExtraCidrsDraft(null);
        setExtraDomainsDraft(null);
        setAdvOpen(false);
      }
    } finally {
      setSavingManual(false);
    }
  };
  return (
    <Panel>
      {corpVpns.length > 0 && (
        <div data-testid="settings-corp-vpn-detected" className="mb-2 flex flex-col gap-1.5">
          {corpVpns.map(vpn => (
            <div
              key={`${vpn.name}:${vpn.interface}`}
              className="flex items-start gap-2 rounded-[var(--r-ctrl)] border border-[color-mix(in_srgb,var(--info)_28%,transparent)] bg-[var(--info-bg)] px-3 py-2 text-[length:var(--fs-caption)] leading-snug text-[var(--text)]"
            >
              <span
                aria-hidden="true"
                className="mt-[5px] size-[6px] shrink-0 rounded-full"
                style={{ background: 'var(--info)' }}
              />
              <div className="min-w-0 flex-1 break-words" data-selectable>
                <div className="font-medium">{formatCorpVpnSummary(vpn, locale)}</div>
                {vpn.subnets.length > 0 && (
                  <div className="mt-0.5 break-all font-mono text-[length:var(--fs-micro)] text-[var(--muted)]">
                    {vpn.subnets.join(', ')}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
      <Row label={split?.interface || tr('traffic.splitEmpty')} hint={<>
        {tr('traffic.splitHint')}
        <span className="mt-1 block">{tr('traffic.splitScope')}</span>
        {traffic.mode === 'proxy' && <span className="mt-1 block">{tr('traffic.splitInactive')}</span>}
        {split && <span className="mt-1 block break-words font-mono">{split.cidrs.join(', ')}</span>}
      </>}>
        <button type="button" data-testid="split-tunnel-edit" onClick={() => setDraft(splitTunnelDraft(split))}
          disabled={saving} className="btn disabled:opacity-50">{tr(split ? 'common.edit' : 'traffic.splitAdd')}</button>
      </Row>
      {draft && (
        <DetailPage title={tr(split ? 'common.edit' : 'traffic.splitAdd')} onBack={() => { if (!saving) setDraft(null); }} testid="split-tunnel-page">
          <form data-testid="split-tunnel-form" className="mt-2 grid gap-3"
            onSubmit={event => {
              event.preventDefault();
              void save({
                interface: draft.adapter.trim(),
                cidrs: splitLines(draft.ranges),
                dnsServer: draft.dnsServer.trim() || null,
                dnsSuffixes: splitLines(draft.suffixes),
              });
            }}>
            <fieldset className="grid min-w-0 gap-3" disabled={saving}>
              <label className="grid gap-1 text-sm font-medium">
                {tr('traffic.splitInterface')}
                <input className="fld w-full px-2 py-2 font-mono text-sm" value={draft.adapter} required
                  onChange={e => setDraft({ ...draft, adapter: e.target.value })} autoComplete="off" spellCheck={false} />
                <span className="text-xs font-normal text-[var(--muted)]">{tr('traffic.splitInterfaceHint')}</span>
              </label>
              <label className="grid gap-1 text-sm font-medium">
                {tr('traffic.splitCidrs')}
                <textarea className="fld w-full px-2 py-2 font-mono text-sm" rows={2} value={draft.ranges} required
                  placeholder="10.20.0.0/16" onChange={e => setDraft({ ...draft, ranges: e.target.value })} spellCheck={false} />
                <span className="text-xs font-normal text-[var(--muted)]">{tr('traffic.splitCidrsHint')}</span>
              </label>
              <label className="grid gap-1 text-sm font-medium">
                {tr('traffic.splitDns')}
                <input className="fld w-full px-2 py-2 font-mono text-sm" value={draft.dnsServer}
                  onChange={e => setDraft({ ...draft, dnsServer: e.target.value })} autoComplete="off" spellCheck={false} />
                <span className="text-xs font-normal text-[var(--muted)]">{tr('traffic.splitDnsHint')}</span>
              </label>
              <label className="grid gap-1 text-sm font-medium">
                {tr('traffic.splitSuffixes')}
                <textarea className="fld w-full px-2 py-2 font-mono text-sm" rows={2} value={draft.suffixes}
                  required={Boolean(draft.dnsServer.trim())} onChange={e => setDraft({ ...draft, suffixes: e.target.value })} spellCheck={false} />
                <span className="text-xs font-normal text-[var(--muted)]">{tr('traffic.splitSuffixesHint')}</span>
              </label>
            </fieldset>
            <div className="flex flex-wrap gap-2">
              <button type="submit" disabled={saving} className="btn-accent disabled:opacity-50">{tr(saving ? 'common.saving' : 'common.save')}</button>
              <button type="button" disabled={saving} onClick={() => setDraft(null)} className="btn disabled:opacity-50">{tr('common.cancel')}</button>
              {split && <button type="button" disabled={saving} onClick={() => void save(null)}
                className="btn disabled:opacity-50">{tr('traffic.splitRemove')}</button>}
            </div>
          </form>
        </DetailPage>
      )}
      <NavigationRow testid="corp-vpn-advanced-toggle" title={tr('corpVpn.advancedToggle')} onOpen={() => setAdvOpen(true)} />
      {advOpen && (
        <DetailPage title={tr('corpVpn.advancedToggle')} testid="corp-vpn-advanced" onBack={() => {
          if (savingManual) return;
          setExtraCidrsDraft(null);
          setExtraDomainsDraft(null);
          setAdvOpen(false);
        }}>
          <form
            data-testid="corp-vpn-manual-form"
            className="mt-2 grid min-w-0 gap-3"
            onSubmit={e => {
              e.preventDefault();
              void saveManual();
            }}
          >
            <fieldset className="grid min-w-0 gap-3" disabled={savingManual}>
              <label className="grid min-w-0 gap-1 text-[length:var(--fs-body)] font-medium">
                {tr('corpVpn.extraCidrs')}
                <textarea
                  data-testid="corp-vpn-extra-cidrs"
                  className="fld w-full min-w-0 px-2 py-2 font-mono text-[length:var(--fs-caption)]"
                  rows={2}
                  value={extraCidrsText}
                  placeholder="10.88.0.0/16"
                  onChange={e => setExtraCidrsDraft(e.target.value)}
                  spellCheck={false}
                />
                <span className="text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">
                  {tr('corpVpn.extraCidrsHint')}
                </span>
              </label>
              <label className="grid min-w-0 gap-1 text-[length:var(--fs-body)] font-medium">
                {tr('corpVpn.extraDomains')}
                <textarea
                  data-testid="corp-vpn-extra-domains"
                  className="fld w-full min-w-0 px-2 py-2 font-mono text-[length:var(--fs-caption)]"
                  rows={2}
                  value={extraDomainsText}
                  placeholder={'oa.corp.com'}
                  onChange={e => setExtraDomainsDraft(e.target.value)}
                  spellCheck={false}
                />
                <span className="text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">
                  {tr('corpVpn.extraDomainsHint')}
                </span>
              </label>
            </fieldset>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="submit"
                data-testid="corp-vpn-manual-save"
                disabled={savingManual}
                className="btn-accent disabled:opacity-50"
              >
                {tr(savingManual ? 'common.saving' : 'common.save')}
              </button>
            </div>
          </form>
        </DetailPage>
      )}
    </Panel>
  );
}

function DnsResolver({ kind, title, hint, presets }: { kind: 'remote' | 'cn'; title: string; hint: string; presets: DnsPreset[] }) {
  const { t, rCtrl, dns, saveDns, toast, tr } = useApp();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const custom = dns[kind].startsWith('https://') ? dns[kind] : null;
  const selector = useRef<HTMLSpanElement>(null);
  const focusSelect = () => selector.current?.querySelector('button')?.focus();
  const addressRef = useRef<HTMLInputElement>(null);
  const inputId = `dns-${kind}-address`;
  const pick = async (value: string) => {
    if (value === 'custom') {
      setDraft(custom ?? '');
      setError(null);
      setEditing(true);
      return;
    }
    if (await saveDns({ [kind]: value })) {
      setEditing(false); focusSelect();
      setError(null);
    }
  };
  const save = async () => {
    if (saving) return;
    const result = validateCustomDns(draft);
    if ('error' in result) { setError(result.error); return; }
    setSaving(true);
    try {
      if (await saveDns({ [kind]: result.address })) {
        setEditing(false); focusSelect();
        setError(null);
        toast({ title: tr('dns.savedToast'), description: tr('dns.savedToastDesc'), tone: 'ok' });
      }
    } finally {
      setSaving(false);
    }
  };
  return (
    <div className="border-t border-[var(--line)] first:border-t-0">
      <Row label={title} hint={<>{hint}{custom && <span className="mono mt-[4px] block max-w-[360px] truncate" data-testid={`dns-${kind}-saved`}>{custom}</span>}</>}>
        {custom && <button type="button" onClick={() => void pick('custom')} className="btn btn-sm" aria-label={tr('dns.editAria', { title })}>{tr('common.edit')}</button>}
        <span ref={selector} data-testid={`dns-${kind}`} data-value={custom ? 'custom' : dns[kind]}>
          <GlideSelect value={custom ? 'custom' : dns[kind]} onChange={v => void pick(v)}
            options={[...presets.map(p => ({ value: p.id, label: p.label })), { value: 'custom', label: tr('dns.customOption') }]}
            size="sm" radius={rCtrl} glideDuration={180} popDuration={160} rememberPosition align="right" menuWidth={220}
            accentColor={t.accent} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} ariaLabel={title} />
        </span>
      </Row>
      {editing && (
        <Dialog title={tr('dns.editAria', { title })} onClose={() => { if (!saving) setEditing(false); }}
          initialFocus={addressRef} testid={`dns-${kind}-dialog`}>
          <form onSubmit={e => { e.preventDefault(); void save(); }}
            className="mb-[12px] rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] p-[12px]" data-testid={`dns-${kind}-editor`}>
            <label htmlFor={inputId} className="mb-[8px] block text-[length:var(--fs-caption)] font-medium">{tr('dns.httpsLabel')}</label>
            <div className="flex flex-wrap items-start gap-[8px]">
              <input id={inputId} ref={addressRef} type="text" inputMode="url" autoComplete="off" spellCheck={false} value={draft}
                onChange={e => { setDraft(e.target.value); setError(null); }} aria-label={tr('dns.customAria', { title })} aria-invalid={Boolean(error)}
                aria-describedby={error ? `${inputId}-error` : `${inputId}-help`}
                placeholder="https://1.1.1.1/dns-query"
                className="fld mono h-[32px] min-w-[120px] flex-1 bg-[var(--surface)] px-[8px] text-[length:var(--fs-caption)] outline-none" />
              <button type="submit" disabled={saving} className="btn-accent shrink-0 disabled:opacity-50">{saving ? tr('common.saving') : tr('common.save')}</button>
              <button type="button" disabled={saving} onClick={() => { setEditing(false); focusSelect(); }} className="btn shrink-0 disabled:opacity-50">{tr('common.cancel')}</button>
            </div>
            {error && <p id={`${inputId}-error`} role="alert" className="mt-[8px] text-[length:var(--fs-caption)] text-[var(--bad)]">{error}</p>}
            <p id={`${inputId}-help`} className="mt-[8px] text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('dns.httpsHelp')}</p>
          </form>
        </Dialog>
      )}
    </div>
  );
}

export function DnsPanel() {
  const { t, rCtrl, dns, saveDns, traffic, aiGuardConfig, askConfirm, nodeDnsFallback, saveNodeDnsFallback, locale, tr } = useApp();
  const hijackLockedByAiGuard = aiGuardConfig.enabled;
  const [domainsDraft, setDomainsDraft] = useState<string | null>(null);
  const [savingDomains, setSavingDomains] = useState(false);
  const savedDomains = (dns.realIpDomains ?? []).join('\n');
  const domains = domainsDraft ?? savedDomains;
  const saveDomains = async () => {
    setSavingDomains(true);
    try {
      if (await saveDns({ realIpDomains: splitLines(domains) })) setDomainsDraft(null);
    } finally {
      setSavingDomains(false);
    }
  };
  const setHijack = async (v: boolean) => {
    if (!v && hijackLockedByAiGuard) return;
    if (!v && !(await askConfirm(hijackOffAsk(locale), tr('dns.hijackOffBtn'), { title: tr('dns.hijackOffTitle') }))) return;
    await saveDns({ hijack: v });
  };
  return (
    <Panel>
      <DnsResolver kind="remote" title={tr('dns.remoteTitle')} hint={tr('dns.remoteHint')} presets={localizedRemoteDns(locale)} />
      <DnsResolver kind="cn" title={tr('dns.cnTitle')} hint={tr('dns.cnHint')} presets={localizedCnDns(locale)} />
      {traffic.mode === 'proxy' && <Warn testid="dns-proxy-warning">{tr('dns.proxyWarning')}</Warn>}

      <DetailRow title={tr('dns.advancedTitle')} hint={tr('dns.advancedSub')} testid="dns-advanced">
        <Row label={<span data-testid="dns-fakeip"><Check label={tr('dns.fakeipLabel')} checked={dns.fakeip} onChange={v => void saveDns({ fakeip: v })} /></span>}
          hint={tr('dns.fakeipHint')} />
        <form className="my-3 grid gap-2" onSubmit={e => { e.preventDefault(); void saveDomains(); }}>
          <label className="grid gap-1 text-sm font-medium">
            {tr('dns.realIpDomains')}
            <textarea data-testid="dns-real-ip-domains" value={domains} onChange={e => setDomainsDraft(e.target.value)}
              className="fld w-full px-2 py-2 font-mono text-sm" rows={3} maxLength={64 * 255}
              placeholder={'example.net\n*.example.org'} spellCheck={false} disabled={savingDomains} />
            <span className="text-xs font-normal text-[var(--muted)]">{tr('dns.realIpDomainsHint')}</span>
          </label>
          <div className="flex flex-wrap items-center gap-2">
            <button type="submit" data-testid="dns-real-ip-save" disabled={savingDomains || domains === savedDomains}
              className="btn disabled:opacity-50">{tr(savingDomains ? 'common.saving' : 'common.save')}</button>
            {!dns.fakeip && <span className="text-xs text-[var(--muted)]">{tr('dns.realIpDomainsInactive')}</span>}
          </div>
        </form>
        <Row label={<span data-testid="dns-hijack"><Check label={tr('dns.hijackLabel')} checked={hijackLockedByAiGuard ? true : dns.hijack} disabled={hijackLockedByAiGuard} onChange={v => void setHijack(v)} /></span>}
          hint={hijackLockedByAiGuard ? tr('dns.hijackAiGuardHint') : dns.hijack ? tr('dns.hijackOnHint') : tr('dns.hijackOffHint')} />
        <Row label={tr('dns.fallbackLabel')}
          hint={nodeDnsFallback === 'allow' ? tr('dns.fallbackAllowHint') : nodeDnsFallback === 'never' ? tr('dns.fallbackNeverHint') : tr('dns.fallbackAskHint')}>
          <span data-testid="dns-fallback-policy" data-value={nodeDnsFallback}>
            <GlideSelect value={nodeDnsFallback} onChange={v => void saveNodeDnsFallback(v as 'ask' | 'allow' | 'never')}
              options={[{ value: 'ask', label: tr('dns.fallbackAsk') }, { value: 'allow', label: tr('dns.fallbackAllow') }, { value: 'never', label: tr('dns.fallbackNever') }]}
              ariaLabel={tr('dns.fallbackLabel')} size="sm" radius={rCtrl} glideDuration={180} popDuration={160} rememberPosition align="right" menuWidth={220}
              accentColor={t.accent} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} />
          </span>
        </Row>
        <p className="border-t border-[var(--line)] pt-[8px] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]" data-testid="dns-note">{tr('dns.fallbackNote')}</p>
      </DetailRow>
      <DetailRow title={tr('dns.helpTitle')} testid="dns-help">
        <HelpList items={[
          [tr('dns.helpWhatQ'), tr('dns.helpWhatA')],
          [tr('dns.helpTwoQ'), tr('dns.helpTwoA')],
          [tr('dns.helpCustomQ'), tr('dns.helpCustomA')],
        ]} />
      </DetailRow>
    </Panel>
  );
}

export function ServicePanel() {
  const { service, serviceRepair, repairService, askConfirm, locale, tr } = useApp();
  const running = serviceRepair === 'running';
  const ok = service === 'ok';
  const go = async () => {
    if (!(await askConfirm(repairAsk(locale), tr('common.continue'), { title: tr('service.repairBtn') }))) return;
    await repairService();
  };
  return (
    <Panel>
      <Row label={tr('service.title')}
        hint={<span data-testid="service-status" className={ok ? '' : 'text-[var(--bad)]'}>{running ? tr('service.waitingUac') : ok ? tr('service.okHint') : tr('service.downHint')}</span>}>
        <button type="button" data-testid="repair-service" onClick={() => void go()} disabled={running}
          className={`${ok ? 'btn' : 'btn-accent'} disabled:opacity-60`}>{running ? tr('service.waitingBtn') : tr('service.repairBtn')}</button>
      </Row>
    </Panel>
  );
}
