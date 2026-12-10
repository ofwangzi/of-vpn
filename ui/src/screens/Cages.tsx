import { useMemo, useState } from 'react';
import { api, type Cage, type UiCage } from '../backend';
import type { DictKey } from '../i18n';
import { useApp } from '../store';
import { Copyable, StyleSwitch } from '../ui/fluent';
import { GlassBtn } from '../ui/gl/NativeGlass';
import { Panel, Row } from '../ui/Win';

const PRESETS = ['claude', 'openai', 'gemini', 'cursor', 'grok', 'custom'] as const;
const MAX_CAGES = 8;
/** 预设对应的首页：custom 不带地址，由用户自己导航。 */
const PRESET_URL: Record<string, string> = {
  claude: 'https://claude.ai',
  openai: 'https://chatgpt.com',
  gemini: 'https://gemini.google.com',
  cursor: 'https://www.cursor.com',
  grok: 'https://grok.com',
};

type Egress = Cage['egress'];

const egressLabel = (e: Egress) => (e === 'ispExit' ? 'ispExit' : e.node);

const STATE_KEYS: Record<string, DictKey> = {
  blocked: 'cages.state.blocked',
  open: 'cages.state.open',
  tripped: 'cages.state.tripped',
  unavailable: 'cages.state.unavailable',
};

const REASON_KEYS: Record<string, DictKey> = {
  noCoreCage: 'cages.reason.noCoreCage',
  noEgress: 'cages.reason.noEgress',
  probeUnavailable: 'cages.reason.probeUnavailable',
  openFailed: 'cages.reason.openFailed',
  unreachable: 'cages.reason.unreachable',
  drift: 'cages.reason.drift',
};

function stateTone(state: string): string {
  return state === 'open' ? 'var(--ok)' : state === 'tripped' ? 'var(--bad)' : 'var(--muted)';
}

export default function Cages() {
  const { raw, tr, toast } = useApp();
  const savedCages = raw?.settings.cages;
  const cages: Cage[] = useMemo(() => savedCages ?? [], [savedCages]);
  const runtime: UiCage[] = raw?.cages ?? [];
  const nodes = (raw?.nodes ?? []).filter(n => !n.optimizedIndex && !n.skipped);
  const ispOn = raw?.isp.enabled ?? false;
  const connected = raw?.conn === 'on' || raw?.conn === 'down';
  const canEgress = ispOn || nodes.length > 0;
  const [preset, setPreset] = useState<string>('claude');
  const [cli, setCli] = useState('claude');
  const [busy, setBusy] = useState<string | null>(null);

  const usedIds = useMemo(() => new Set(cages.map(c => c.id)), [cages]);
  const nextId = useMemo(() => {
    const base = preset === 'custom' ? 'cage' : preset;
    if (!usedIds.has(base)) return base;
    for (let i = 2; i <= MAX_CAGES; i++) {
      const id = `${base}-${i}`;
      if (!usedIds.has(id)) return id;
    }
    return '';
  }, [preset, usedIds]);

  const save = async (next: Cage[], why: string) => {
    try {
      await api.setSettings({ cages: next });
    } catch (e) {
      toast({ title: why, description: (e as { msg?: string })?.msg ?? String(e), tone: 'bad' });
    }
  };

  const launch = async (id: string, browser: 'chrome' | 'edge', url?: string) => {
    setBusy(id);
    try {
      const done = await api.launchCaged(id, { kind: 'browser', browser, ...(url ? { url } : {}) });
      toast({ title: tr('cages.launched'), description: `${done.program} · 127.0.0.1:${done.port}`, tone: 'ok' });
    } catch (e) {
      toast({ title: tr('cages.launchFailed'), description: (e as { msg?: string })?.msg ?? String(e), tone: 'bad' });
    } finally {
      setBusy(null);
    }
  };

  const reasonText = (rt: UiCage | undefined) => {
    const key = rt?.reasonCode ? REASON_KEYS[rt.reasonCode] : undefined;
    return key ? tr(key, { pinned: rt?.pinnedIp ?? '—', ip: rt?.exitIp ?? '—' }) : undefined;
  };

  /** 命令行应用由用户自己粘贴执行：这里只生成代理环境变量命令，不替用户启动任何程序。 */
  const cliCommands = (port: number | null | undefined) => {
    const proxy = `http://127.0.0.1:${port ?? '—'}`;
    const program = cli.trim() || 'claude';
    return {
      ps: `$env:HTTP_PROXY='${proxy}'; $env:HTTPS_PROXY='${proxy}'; $env:NO_PROXY='localhost,127.0.0.1,::1'; Remove-Item Env:ALL_PROXY -ErrorAction SilentlyContinue; ${program}`,
      cmd: `set HTTP_PROXY=${proxy}&& set HTTPS_PROXY=${proxy}&& set NO_PROXY=localhost,127.0.0.1,::1&& set ALL_PROXY=&& ${program}`,
    };
  };

  return (
    <div className="flex flex-col gap-4">
      <Panel title={tr('cages.title')}>
        <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('cages.intro')}</p>
        <ul className="mt-2 list-disc space-y-1 pl-4 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
          <li>{tr('cages.honestPort')}</li>
          <li>{tr('cages.honestWsl')}</li>
          <li>{tr('cages.honestNoLoopback')}</li>
        </ul>
      </Panel>

      <Panel title={tr('cages.addTitle')} right={
        <GlassBtn size="xs" disabled={!nextId || !canEgress || cages.length >= MAX_CAGES} onClick={() => save(
          [...cages, { id: nextId, preset, enabled: true, egress: ispOn ? 'ispExit' : { node: nodes[0]?.name ?? '' }, pinnedIp: null, processBound: true }],
          tr('cages.saveFailed'),
        )}>{tr('cages.add')}</GlassBtn>
      }>
        <div className="flex flex-wrap items-center gap-2">
          {PRESETS.map(p => (
            <GlassBtn key={p} size="xs" variant={preset === p ? 'accent' : 'clear'} onClick={() => setPreset(p)}>{p}</GlassBtn>
          ))}
        </div>
        <p className="mt-2 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('cages.idHint', { id: nextId || '—' })}</p>
        {!canEgress && <p className="mt-1 text-[length:var(--fs-caption)] text-[var(--bad)]">{tr('cages.noEgressHint')}</p>}
      </Panel>

      {cages.length === 0 && (
        <Panel title={tr('cages.emptyTitle')}>
          <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('cages.emptyHint')}</p>
        </Panel>
      )}

      {cages.map(cage => {
        const rt = runtime.find(r => r.id === cage.id);
        const state = rt?.state ?? 'blocked';
        const url = PRESET_URL[cage.preset ?? ''];
        const cmds = cliCommands(rt?.port);
        return (
          <Panel key={cage.id} title={`${cage.id}${cage.preset ? ` · ${cage.preset}` : ''}`} right={
            <div className="flex items-center gap-2">
              <GlassBtn size="xs" onClick={() => save(cages.map(c => c.id === cage.id ? { ...c, enabled: !c.enabled } : c), tr('cages.saveFailed'))}>
                {cage.enabled ? tr('cages.disable') : tr('cages.enable')}
              </GlassBtn>
              <GlassBtn size="xs" variant="danger" onClick={() => save(cages.filter(c => c.id !== cage.id), tr('cages.saveFailed'))}>
                {tr('cages.remove')}
              </GlassBtn>
            </div>
          }>
            <Row label={tr('cages.state')} hint={reasonText(rt)}>
              <span style={{ color: stateTone(state) }}>{tr(STATE_KEYS[state] ?? 'cages.state.blocked')}</span>
            </Row>
            <Row label={tr('cages.port')} hint={tr('cages.portHint')}>
              <span className="tnum">{rt?.port ?? '—'}</span>
            </Row>
            <Row label={tr('cages.pinned')} hint={tr('cages.pinnedHint')}>
              <span className="tnum">{rt?.pinnedIp ?? cage.pinnedIp ?? tr('cages.notPinned')}</span>
              {cage.pinnedIp && (
                <GlassBtn size="xs" onClick={() => save(cages.map(c => c.id === cage.id ? { ...c, pinnedIp: null } : c), tr('cages.saveFailed'))}>
                  {tr('cages.repin')}
                </GlassBtn>
              )}
            </Row>
            <Row label={tr('cages.egress')}>
              <select
                className="fld h-[34px] bg-[var(--surface)] px-2 text-[length:var(--fs-body)] text-[var(--text)]"
                value={egressLabel(cage.egress)}
                onChange={e => {
                  const v = e.target.value;
                  save(cages.map(c => c.id === cage.id ? { ...c, egress: v === 'ispExit' ? 'ispExit' : { node: v }, pinnedIp: null } : c), tr('cages.saveFailed'));
                }}
              >
                <option value="ispExit" disabled={!ispOn}>{tr('cages.egressIsp')}</option>
                {nodes.map(n => <option key={n.id} value={n.name}>{n.name}</option>)}
              </select>
            </Row>
            <Row label={tr('cages.bound')} hint={tr('cages.boundHint')}>
              <StyleSwitch
                checked={cage.processBound}
                onChange={v => save(cages.map(c => c.id === cage.id ? { ...c, processBound: v } : c), tr('cages.saveFailed'))}
                label={tr('cages.bound')}
              />
            </Row>
            <Row label={tr('cages.launch')} hint={connected ? tr('cages.launchHint') : tr('cages.notConnected')}>
              <div className="flex flex-wrap items-center gap-2">
                <GlassBtn size="xs" disabled={busy === cage.id || !cage.enabled || !connected} onClick={() => launch(cage.id, 'chrome', url)}>Chrome</GlassBtn>
                <GlassBtn size="xs" disabled={busy === cage.id || !cage.enabled || !connected} onClick={() => launch(cage.id, 'edge', url)}>Edge</GlassBtn>
              </div>
            </Row>
            <Row label={tr('cages.cli')} hint={tr('cages.cliHint')}>
              {cage.processBound ? (
                <p className="min-w-0 text-[length:var(--fs-caption)] leading-relaxed text-[var(--bad)]">{tr('cages.cliBound')}</p>
              ) : (
                <div className="flex min-w-0 flex-col gap-2">
                  <input
                    className="fld h-[34px] w-[140px] bg-[var(--surface)] px-2 text-[length:var(--fs-body)] text-[var(--text)]"
                    value={cli}
                    onChange={e => setCli(e.target.value)}
                    aria-label={tr('cages.cliLabel')}
                  />
                  <Copyable text={cmds.ps} label={tr('cages.cliPowerShell')} className="mono block min-w-0 break-all text-[length:var(--fs-caption)] text-[var(--muted)]">{cmds.ps}</Copyable>
                  <Copyable text={cmds.cmd} label={tr('cages.cliCmd')} className="mono block min-w-0 break-all text-[length:var(--fs-caption)] text-[var(--muted)]">{cmds.cmd}</Copyable>
                </div>
              )}
            </Row>
          </Panel>
        );
      })}
    </div>
  );
}
