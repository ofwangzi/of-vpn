import { useEffect, useState, type ReactNode } from 'react';
import DecryptedText from '../components/rb/DecryptedText/DecryptedText';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import HoldButton from '../components/rb/HoldButton/HoldButton';
import { SourceCard } from '../ui/Subs';
import { useApp } from '../store';
import { userMsg } from '../copy';
import { Check } from './Nodes';
import { SubPageHeader, Tip } from '../ui/shared';
import { Panel, Row, VersionStatus } from '../ui/Win';
import { IAppearance, IBackup, ICf, ILock, ILogs, INodes, ISliders, IWarn } from '../ui/icons';
import { DEFAULT_NODE_TEST_FALLBACK, REMOTE_DNS, validateProbeUrl } from './trafficModel';
import { ProfilesPanel } from './Profiles';
import { BackupPanel } from './Backup';
import { DnsPanel, ServicePanel } from './TrafficPanels';
import AdvancedPanel from './Advanced';

const MASK = '••••••••••••••••';

export function TokenField({ id }: { id: string }) {
  const { revealSource, copySource, toast } = useApp();
  const [token, setToken] = useState<string | null>(null);
  const shown = token !== null;
  const setShown = async (v: boolean) => {
    if (!v) { setToken(null); return; }
    try { setToken(await revealSource(id)); } catch (e) { toast({ title: userMsg(e, '无法读取订阅链接'), tone: 'bad' }); }
  };
  useEffect(() => {
    if (new URLSearchParams(location.search).get('reveal') !== '1') return;
    let dead = false;
    revealSource(id).then(v => { if (!dead) setToken(v); }, () => {});
    return () => { dead = true; };
  }, [id, revealSource]);
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  return (
    <div className="flex h-9 items-center gap-3 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-3" data-selectable>
      <span className="mono tnum min-w-0 flex-1 truncate text-[12.5px]">
        {!shown ? <span className="tracking-[0.12em] text-[var(--muted)]">{MASK}</span>
          : reduced ? token!
          : <DecryptedText text={token!} animateOn="view" sequential revealDirection="start" effect="scramble" speed={32} maxIterations={8}
              characters="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" encryptedClassName="text-[var(--warn)]" />}
      </span>
      <button onClick={() => setShown(!shown)} className="shrink-0 text-[12px] text-[var(--muted)] hover:text-[var(--text)]">{shown ? '隐藏' : '显示'}</button>
      <button onClick={async () => { if ((await copySource(id)) !== undefined) toast({ title: '订阅链接已复制', description: '30 秒后从剪贴板清除', tone: 'ok' }); }}
        className="shrink-0 text-[12px] text-[var(--muted)] hover:text-[var(--text)]">复制</button>
    </div>
  );
}

function DiagExportButton() {
  const { exportDiagnostics, toast } = useApp();
  const [busy, setBusy] = useState(false);
  const run = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const p = await exportDiagnostics();
      if (p) toast({ title: '诊断报告已导出（已脱敏）', description: p, tone: 'ok' });
    } finally {
      setBusy(false);
    }
  };
  return (
    <button type="button" data-testid="export-diagnostics" disabled={busy} onClick={() => void run()}
      className="btn h-[32px] text-[12px] disabled:opacity-50">
      {busy ? '导出中…' : '导出诊断报告'}
    </button>
  );
}

function SettingsEntry({ title, detail, value, icon, onClick, testid, danger = false }: {
  title: string; detail: string; value?: string; icon: ReactNode; onClick: () => void; testid: string; danger?: boolean;
}) {
  return (
    <button type="button" onClick={onClick} data-testid={testid}
      className="group flex min-h-[60px] w-full items-center gap-[12px] border-t border-[var(--line)] px-[16px] py-[10px] text-left transition-colors first:border-t-0 hover:bg-[var(--hover)] focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-[var(--accent)]">
      <span aria-hidden="true" className={`grid size-[32px] shrink-0 place-items-center rounded-[var(--r-ctrl)] bg-[var(--sel)] ${danger ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>{icon}</span>
      <span className="min-w-0 flex-1">
        <span className={`block text-[14px] font-medium ${danger ? 'text-[var(--bad)]' : 'text-[var(--text)]'}`}>{title}</span>
        <span className="mt-[2px] block truncate text-[12px] text-[var(--muted)]">{detail}</span>
      </span>
      {value && <span className="max-w-[220px] shrink-0 truncate text-right text-[12px] text-[var(--muted)]">{value}</span>}
      <svg aria-hidden="true" className="shrink-0 text-[var(--muted)]" width="12" height="12" viewBox="0 0 12 12" fill="none"><path d="m4.5 2.5 3.5 3.5-3.5 3.5" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" strokeLinejoin="round" /></svg>
    </button>
  );
}

function ProbeFallbackField() {
  const { nodeTestFallback, saveNodeTestFallback, toast } = useApp();
  const [draft, setDraft] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const value = draft ?? nodeTestFallback;
  const save = async () => {
    const v = validateProbeUrl(value);
    if ('error' in v) { setErr(v.error); return; }
    setErr(null);
    if (await saveNodeTestFallback(v.url)) {
      setDraft(null);
      toast({ title: '复核目标已保存', description: v.url ? '下次测速时生效' : '已关闭二次复核', tone: 'ok' });
    }
  };
  return (
    <div className="flex flex-col gap-[8px]">
      <div className="flex items-center gap-[8px]">
        <input data-testid="probe-fallback" aria-label="失败时的复核目标" inputMode="url" autoComplete="off" spellCheck={false}
          value={value} onChange={e => { setDraft(e.target.value); setErr(null); }}
          onKeyDown={e => { if (e.key === 'Enter') void save(); }}
          placeholder={DEFAULT_NODE_TEST_FALLBACK}
          className="mono h-8 min-w-0 flex-1 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-2 text-[12px] outline-none focus:border-[var(--accent)]" />
        <button type="button" data-testid="probe-fallback-save" onClick={() => void save()} disabled={value.trim() === nodeTestFallback.trim()} className="btn h-8 shrink-0 text-[12px] disabled:opacity-50">保存</button>
      </div>
      {err
        ? <p role="alert" className="text-[12px] text-[var(--bad)]">{err}</p>
        : <p className="text-[12px] leading-relaxed text-[var(--muted)]">测速先用 Google 的 204 目标；失败时再用这个地址测一次，以区分“该网站不可达”和“线路不通”。留空关闭复核。</p>}
    </div>
  );
}

export default function Settings() {
  const {
    t, themeMode, setThemeMode, uiStyle, setUiStyle, rCtrl, autostart, setAutostart, toast,
    sources, setAddOpen, resetConfig, clearLocalData, appVersion, coreVersion, service,
    setPage, dns, profiles, activeProfile, cfMode, schedule, raw,
    nodeDnsFallback, settingsSection, openSettings, ready,
  } = useApp();
  const titles = {
    subscriptions: '订阅管理', dns: 'DNS 与隐私',
    diagnostics: '诊断与修复', profiles: '配置与备份', general: '通用与外观', advanced: '高级设置', reset: '重置与清理',
  };
  const hb = { holdTime: 1500, releaseTime: 200, pressScale: 0.98, wave: true, waveAmplitude: 5, glow: false, size: 'sm' as const, radius: rCtrl,
    fillDirection: 'right' as const, resetAfter: 1200, backgroundColor: t.bg, className: 'shadow-[inset_0_0_0_1px_var(--line2)]!', fillColor: t.bad, textColor: t.text, fillTextColor: '#FFFCF6' };
  const badSources = sources.filter(s => s.lastError).length;
  const remoteLabel = dns.remote.startsWith('https://') ? '自定义 DNS' : REMOTE_DNS.find(p => p.id === dns.remote)?.label.split('（')[0] ?? dns.remote;
  const fallbackLabel = nodeDnsFallback === 'allow' ? '允许备用解析' : nodeDnsFallback === 'never' ? '不使用备用解析' : '备用解析前询问';
  const themeLabel = themeMode === 'system' ? '跟随系统' : themeMode === 'dark' ? '深色' : '浅色';
  const profile = profiles.find(p => p.id === activeProfile);
  const hy2Set = Object.values(raw?.settings.hy2Bandwidth ?? {}).filter(Boolean).length;

  if (settingsSection === 'overview') {
    return (
      <div className="flex flex-col gap-[16px]" data-testid="settings-overview">
        <div>
          <div className="flex h-[36px] items-center"><h1 className="page-title">设置</h1></div>
          <p className="text-[12px] text-[var(--muted)]">管理订阅、隐私和应用偏好</p>
        </div>

        {ready && service !== 'ok' && (
          <div role="status" className="flex items-center gap-[12px] rounded-[var(--r-card)] border border-[var(--line2)] bg-[var(--warn-bg)] px-[16px] py-[12px]" data-testid="settings-service-alert">
            <span className="text-[var(--warn)]" aria-hidden="true"><IWarn /></span>
            <div className="min-w-0 flex-1">
              <p className="text-[13px] font-medium">{service === 'missing' ? '核心服务未运行' : '暂时无法确认核心服务状态'}</p>
              <p className="mt-[2px] text-[12px] text-[var(--muted)]">前往诊断与修复，检查连接组件。</p>
            </div>
            <button type="button" onClick={() => openSettings('diagnostics')} className="btn h-[32px] shrink-0 text-[12px]">诊断与修复</button>
          </div>
        )}
        {badSources > 0 && (
          <div role="status" className="flex items-center justify-between gap-[12px] rounded-[var(--r-card)] border border-[var(--line2)] px-[16px] py-[12px]">
            <span className="text-[12px] text-[var(--warn)]">{badSources} 个订阅更新失败，请检查链接或重新更新。</span>
            <button type="button" onClick={() => openSettings('subscriptions')} className="btn h-[28px] shrink-0 text-[12px]">查看订阅</button>
          </div>
        )}

        <section aria-label="连接与安全">
          <h2 className="mb-[8px] text-[12px] font-medium text-[var(--muted)]">连接与安全</h2>
          <div className="overflow-hidden rounded-[var(--r-card)] border border-[var(--line)] bg-[var(--surface)]">
            <SettingsEntry title="订阅管理" detail="添加、更新与管理线路来源" value={`${sources.length} 个订阅 · ${sources.filter(s => s.enabled).length} 个启用`}
              icon={<INodes />} onClick={() => openSettings('subscriptions')} testid="settings-category-subscriptions" />
            <SettingsEntry title="DNS 与隐私" detail="网站地址查询与连接备用方案" value={`${remoteLabel} · ${fallbackLabel}`}
              icon={<ILock />} onClick={() => openSettings('dns')} testid="settings-category-dns" />
          </div>
        </section>

        <section aria-label="维护与偏好">
          <h2 className="mb-[8px] text-[12px] font-medium text-[var(--muted)]">维护与偏好</h2>
          <div className="overflow-hidden rounded-[var(--r-card)] border border-[var(--line)] bg-[var(--surface)]">
            <SettingsEntry title="诊断与修复" detail="核心服务、运行日志与版本信息" value={service === 'ok' ? '核心服务正常' : '核心服务待检查'}
              icon={<ILogs />} onClick={() => openSettings('diagnostics')} testid="settings-category-diagnostics" />
            <SettingsEntry title="配置与备份" detail="保存配置方案、导出与恢复备份" value={profile ? `当前：${profile.name}` : `${profiles.length} 个方案`}
              icon={<IBackup />} onClick={() => openSettings('profiles')} testid="settings-category-profiles" />
            <SettingsEntry title="IP 优选" detail="前往优选页，管理测速、定时任务与结果同步" value={cfMode === 'none' ? '优选已关闭' : schedule === 'daily' ? '每天自动优选' : schedule === 'weekly' ? '每周自动优选' : '手动优选'}
              icon={<ICf />} onClick={() => setPage('cf')} testid="settings-category-optimize" />
            <SettingsEntry title="通用与外观" detail="开机启动、主题与界面风格" value={`${themeLabel} · ${uiStyle === 'win11' ? 'Windows 11' : '经典'}`}
              icon={<IAppearance />} onClick={() => openSettings('general')} testid="settings-category-general" />
            <SettingsEntry title="高级设置" detail="Hysteria2 Brutal 带宽（进阶）" value={hy2Set ? `${hy2Set} 条已设置` : '未设置'}
              icon={<ISliders />} onClick={() => openSettings('advanced')} testid="settings-category-advanced" />
          </div>
        </section>

        <div className="overflow-hidden rounded-[var(--r-card)] border border-[var(--line)] bg-[var(--surface)]">
          <SettingsEntry title="重置与清理" detail="恢复默认设置或清除应用数据与凭据" value="操作前需确认" danger
            icon={<IWarn />} onClick={() => openSettings('reset')} testid="settings-category-reset" />
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-[12px]" data-testid="settings-detail" data-section={settingsSection}>
      <SubPageHeader title={titles[settingsSection]} onBack={() => openSettings()} />

      {settingsSection === 'subscriptions' && <>
        <Panel title="订阅来源" right={<button type="button" onClick={() => setAddOpen('')} className="btn-accent h-[28px] text-[12px]">＋ 添加订阅</button>}>
          {sources.length ? <div className="flex flex-col gap-[12px]">{sources.map(s => <SourceCard key={s.id} s={s} />)}</div>
            : <div className="py-[24px] text-center text-[13px] text-[var(--muted)]">还没有订阅。添加订阅链接或导入线路后即可连接。</div>}
          <p className="mt-[12px] text-[12px] leading-relaxed text-[var(--muted)]">自建 VPS 排在最前并始终参与自动选择；导入订阅只添加线路，不会覆盖你的分流规则。</p>
        </Panel>
        <Panel>
          <Row label="查看全部线路" hint="选择线路、筛选来源或手动测试代理延迟">
            <button type="button" onClick={() => setPage('nodes')} className="btn h-[32px] text-[12px]">前往线路</button>
          </Row>
        </Panel>
      </>}

      {settingsSection === 'dns' && <>
        <p className="text-[12px] leading-relaxed text-[var(--muted)]">通常保留默认即可。网站打不开时，可尝试更换对应的 DNS。</p>
        <DnsPanel />
      </>}

      {settingsSection === 'diagnostics' && <>
        <ServicePanel />
        <Panel title="线路测速">
          <div className="pb-[6px] text-[13px]">失败时的复核目标</div>
          <ProbeFallbackField />
        </Panel>
        <Panel title="运行记录">
          <Row label="运行日志" hint="查看后台服务（含内核）及客户端应用记录，定位连接与保护异常">
            <button type="button" data-testid="open-logs" onClick={() => setPage('logs')} className="btn h-[32px] text-[12px]">查看日志</button>
          </Row>
          <Row label="导出诊断报告" hint="收集状态摘要、服务日志和客户端日志并自动脱敏（隐藏订阅链接与密钥）">
            <DiagExportButton />
          </Row>
        </Panel>
        <Panel title="版本信息">
          <Row label="客户端与连接组件"><span className="text-[13px]"><VersionStatus appVersion={appVersion} coreVersion={coreVersion} service={service} /></span></Row>
        </Panel>
      </>}

      {settingsSection === 'profiles' && <>
        <ProfilesPanel />
        <BackupPanel />
      </>}

      {settingsSection === 'general' && <>
        <Panel title="启动">
          <Row label={<Check label="开机启动" checked={autostart} onChange={setAutostart} />} hint="登录 Windows 后在托盘里打开 ofVPN，不会自动建立新连接" />
        </Panel>
        <Panel title="外观">
          <Row label="主题">
            <RubberSegment items={[{ value: 'light', label: '浅色' }, { value: 'dark', label: '深色' }, { value: 'system', label: '跟随系统' }]}
              value={themeMode} onChange={v => setThemeMode(v as 'light' | 'dark' | 'system')} equalSlots={false} size="sm" radius={rCtrl} inset={3}
              stretch={80} squash={3} glide={75} draggable trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} aria-label="主题" />
          </Row>
          <Row label="界面风格" hint="切换窗口外观，连接设置保持原样">
            <RubberSegment items={[{ value: 'classic', label: '经典（v5）' }, { value: 'win11', label: 'Windows 11' }]}
              value={uiStyle} onChange={v => setUiStyle(v as 'classic' | 'win11')} equalSlots={false} size="sm" radius={rCtrl} inset={3}
              stretch={80} squash={3} glide={75} draggable trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} aria-label="界面风格" />
          </Row>
        </Panel>
      </>}

      {settingsSection === 'advanced' && <AdvancedPanel />}

      {settingsSection === 'reset' && <>
        <p className="text-[12px] leading-relaxed text-[var(--muted)]">这些操作会改变这台电脑上保存的内容。可以先在“配置与备份”中导出一份备份。</p>
        <Panel title="恢复默认设置">
          <Row label="重置连接与应用偏好" hint="订阅、已保存的配置方案和凭据会保留；连接中操作会重新应用配置。">
            <Tip content="按住约 1.5 秒，将设置恢复为默认值">
              <HoldButton {...hb} doneLabel="已恢复" onHold={async () => { if ((await resetConfig()) !== undefined) toast({ title: '已恢复默认设置', description: '订阅、配置方案和凭据已保留', tone: 'warn' }); }}>恢复默认设置</HoldButton>
            </Tip>
          </Row>
        </Panel>
        <Panel title="清除应用数据与凭据">
          <p className="text-[12px] leading-relaxed text-[var(--muted)]">先断开连接，再清除订阅、缓存、配置方案、使用统计和保存的凭据。已导出的备份文件与服务日志仍会保留。</p>
          <div className="mt-[12px] flex items-center justify-between gap-[16px] border-t border-[var(--line)] pt-[12px]">
            <span className="text-[12px] text-[var(--bad)]">清除后需要重新导入订阅</span>
            <Tip content="按住约 1.5 秒，断开连接并清除应用数据与凭据">
              <HoldButton {...hb} doneLabel="已清除" onHold={async () => { if ((await clearLocalData()) !== undefined) toast({ title: '应用数据与凭据已清除', description: '已导出的备份文件与服务日志保留', tone: 'warn' }); }}>清除应用数据与凭据</HoldButton>
            </Tip>
          </div>
        </Panel>
      </>}
    </div>
  );
}
