import { useState, type ReactNode } from 'react';
import HoldButton from '../components/rb/HoldButton/HoldButton';
import { relTime, useApp, type SettingsSection } from '../store';
import type { ThemeMode } from '../backend';
import { SUN_CITY_PRESETS } from '../themeSchedule';
import { StyleSwitch } from '../ui/fluent';
import { PageHeader, Section, Row, SegmentedControl, Tabs } from '../ui/kit';
import { VersionStatus } from '../ui/Win';
import { DEFAULT_NODE_TEST_FALLBACK, validateProbeUrl } from './trafficModel';
import { ProfilesPanel } from './Profiles';
import { BackupPanel } from './Backup';
import { DnsPanel, ServicePanel } from './TrafficPanels';
import AdvancedPanel from './Advanced';
import Logs from './Logs';

export function DiagExportButton() {
  const { exportDiagnostics, toast } = useApp();
  const [busy, setBusy] = useState(false);
  const run = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const p = await exportDiagnostics();
      if (p) toast({ title: '诊断报告已导出（已脱敏）', description: p, tone: 'ok' });
    } finally { setBusy(false); }
  };
  return (
    <button type="button" data-testid="export-diagnostics" disabled={busy} onClick={() => void run()} className="btn disabled:opacity-50">
      {busy ? '导出中…' : '导出诊断报告'}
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
    <div className="flex flex-col gap-[var(--sp-2)]">
      <div className="flex items-center gap-[var(--sp-2)]">
        <input data-testid="probe-fallback" aria-label="失败时的复核目标" inputMode="url" autoComplete="off" spellCheck={false}
          value={value} onChange={e => { setDraft(e.target.value); setErr(null); }}
          onKeyDown={e => { if (e.key === 'Enter') void save(); }}
          placeholder={DEFAULT_NODE_TEST_FALLBACK}
          className="fld mono h-[32px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-caption)] outline-none" />
        <button type="button" data-testid="probe-fallback-save" onClick={() => void save()} disabled={value.trim() === nodeTestFallback.trim()} className="btn shrink-0 disabled:opacity-50">保存</button>
      </div>
      {err
        ? <p role="alert" className="text-[length:var(--fs-caption)] text-[var(--bad)]">{err}</p>
        : <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">测速先用 Google 的 204 目标；失败时再用这个地址测一次，以区分「该网站不可达」和「线路不通」。留空关闭复核。</p>}
    </div>
  );
}

const CATEGORIES: { id: SettingsSection; label: string; hint: string }[] = [
  { id: 'general', label: '常规与外观', hint: '外观体系、主题、启动与版本信息' },
  { id: 'network', label: '网络与隐私', hint: 'DNS、备用解析、测速复核与隐私说明' },
  { id: 'profiles', label: '方案与备份', hint: '配置方案、配置导出与恢复' },
  { id: 'diagnostics', label: '诊断与日志', hint: '核心服务、实时运行日志与诊断报告' },
  { id: 'advanced', label: '高级与重置', hint: 'Hysteria2 Brutal 带宽、恢复默认与清理数据' },
];

function fmtMb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function UpdateSectionRows() {
  const {
    conn, update, autoCheckUpdate, setAutoCheckUpdate, skipUpdateVersion,
    checkUpdate, downloadUpdate, cancelUpdateDownload, installUpdate,
    openFeedbackIssue, openReleasePage, askConfirm, toast,
  } = useApp();
  const [checking, setChecking] = useState(false);
  const [installing, setInstalling] = useState(false);
  const status = update?.status ?? 'idle';
  const busyCheck = checking || status === 'checking';
  const pct = update && update.totalBytes > 0
    ? Math.min(100, Math.round((update.downloadedBytes / update.totalBytes) * 100))
    : 0;

  const onCheck = async () => {
    if (busyCheck) return;
    setChecking(true);
    try { await checkUpdate(); } finally { setChecking(false); }
  };

  const onInstall = async () => {
    if (installing) return;
    const msg = conn === 'on' || conn === 'down' || conn === 'connecting'
      ? `将安装 ofVPN v${update?.latestVersion ?? ''}。安装前会先断开当前连接，并在确认安全校验通过后自动重启应用。`
      : `将校验并安装 ofVPN v${update?.latestVersion ?? ''}，安装完成后可重新打开应用。`;
    if (!(await askConfirm(msg, '立即安装并重启', { title: '准备安装更新' }))) return;
    setInstalling(true);
    try { await installUpdate(); } finally { setInstalling(false); }
  };

  const updateHint = (() => {
    if (status === 'checking' || checking) return '正在检查签名更新清单…';
    if (status === 'downloading') {
      return update?.totalBytes
        ? `正在下载 v${update.latestVersion ?? ''} · ${fmtMb(update.downloadedBytes)} / ${fmtMb(update.totalBytes)}（${pct}%）`
        : `正在下载 v${update?.latestVersion ?? ''}…`;
    }
    if (status === 'ready') return `新版本 v${update?.latestVersion ?? ''} 已验证签名并准备就绪；安装前会先断开连接`;
    if (status === 'error') return update?.error || '检查或下载更新失败，请重试或前往发布页手动下载';
    if (update?.lastCheckedAt) return `上次检查：${relTime(update.lastCheckedAt)} · 当前已是最新版本`;
    return '启动后每 24 小时静默检查签名更新，发现新版本后自动后台下载';
  })();

  return (
    <>
      <Row label="自动检查更新" hint="静默检查并校验 Ed25519 签名后后台预下载，仅亮红点提醒而不强行打断连接">
        <StyleSwitch checked={autoCheckUpdate} onChange={setAutoCheckUpdate} label="自动检查更新" />
      </Row>
      <Row label="应用更新" hint={updateHint}>
        {status === 'downloading' ? (
          <div className="flex flex-wrap items-center justify-end gap-[var(--sp-2)]">
            <span className="pill pill-info tnum">{pct}%</span>
            <button type="button" data-testid="cancel-update" onClick={() => void cancelUpdateDownload()} className="btn">取消下载</button>
          </div>
        ) : status === 'ready' ? (
          <div className="flex flex-wrap items-center justify-end gap-[var(--sp-2)]">
            {update?.latestVersion && (
              <button type="button" data-testid="skip-update" onClick={() => {
                skipUpdateVersion(update.latestVersion);
                toast({ title: `已跳过 v${update.latestVersion} 提示`, description: '后续可在「应用更新」中随时安装', tone: 'ok' });
              }} className="btn">跳过此版本</button>
            )}
            <button type="button" data-testid="install-update" disabled={installing} onClick={() => void onInstall()} className="btn-accent disabled:opacity-50">
              {installing ? '准备安装…' : '立即安装并重启'}
            </button>
          </div>
        ) : status === 'error' ? (
          <div className="flex flex-wrap items-center justify-end gap-[var(--sp-2)]">
            <button type="button" onClick={() => void openReleasePage()} className="btn">前往发布页</button>
            <button type="button" data-testid="check-update" disabled={busyCheck} onClick={() => void (update?.latestVersion ? downloadUpdate() : onCheck())} className="btn-accent disabled:opacity-50">
              {busyCheck ? '检查中…' : '重试'}
            </button>
          </div>
        ) : (
          <button type="button" data-testid="check-update" disabled={busyCheck} onClick={() => void onCheck()} className="btn disabled:opacity-50">
            {busyCheck ? '检查中…' : '检查更新'}
          </button>
        )}
      </Row>
      {status === 'ready' && update?.notes && (
        <details className="group border-t border-[var(--line)] pt-[var(--sp-2)] text-[length:var(--fs-caption)]">
          <summary className="flex min-h-[28px] cursor-pointer items-center gap-1.5 text-[var(--muted)] hover:text-[var(--text)]">
            <svg aria-hidden="true" className="shrink-0 transition-transform duration-150 group-open:rotate-90" width="12" height="12" viewBox="0 0 16 16" fill="none">
              <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            查看 v{update.latestVersion} 更新说明
          </summary>
          <pre className="mt-2 whitespace-pre-wrap break-words rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] p-2.5 leading-relaxed text-[var(--text)]">{update.notes}</pre>
        </details>
      )}
      <Row label="帮助与反馈" hint="自动组装脱敏环境摘要（不含订阅地址、节点与密钥），直接打开 GitHub 反馈页">
        <div className="flex flex-wrap items-center justify-end gap-[var(--sp-2)]">
          <button type="button" data-testid="open-release" onClick={() => void openReleasePage()} className="btn">发行说明</button>
          <button type="button" data-testid="open-feedback" onClick={() => void openFeedbackIssue('bug', '')} className="btn">反馈问题</button>
        </div>
      </Row>
    </>
  );
}

export default function Settings() {
  const {
    t, themeMode, setThemeMode, themeSchedule, setThemeSchedule, autoSunTimes,
    uiStyle, setUiStyle, rCtrl, autostart, setAutostart, toast,
    resetConfig, clearLocalData, appVersion, coreVersion, service, settingsSection, openSettings,
  } = useApp();
  const hb = {
    holdTime: 1400, releaseTime: 180, pressScale: 0.98, wave: false, glow: false, size: 'sm' as const, radius: rCtrl,
    fillDirection: 'right' as const, resetAfter: 1200, backgroundColor: t.bg, className: 'shadow-[inset_0_0_0_1px_var(--line2)]!',
    fillColor: t.bad, textColor: t.text, fillTextColor: t.bg,
  };
  const current = CATEGORIES.find(c => c.id === settingsSection) ?? CATEGORIES[0];
  const themeHint = themeMode === 'auto'
    ? (themeSchedule.mode === 'sun'
      ? `离线按日出日落切换（今日约 ${autoSunTimes.sunrise} 浅色 · ${autoSunTimes.sunset} 深色）`
      : `每天 ${themeSchedule.darkStart} 至 ${themeSchedule.darkEnd} 自动切换为深色`)
    : '默认跟随系统明暗外观，也可按定时段或日出日落自动切换';

  return (
    <div className="flex flex-col gap-[var(--sp-4)]">
      {/* 页面主标题固定为「设置」，副标题随当前分类更新，避免标题漂移 */}
      <PageHeader title="设置" subtitle={current.hint} />
      <div className="max-w-[720px]">
        <Tabs label="设置分类" value={current.id} onChange={openSettings}
          items={CATEGORIES.map(c => ({ value: c.id, label: c.label }))} />
      </div>
      <div className="flex min-w-0 max-w-[720px] flex-col gap-[var(--sp-4)]">
        {settingsSection === 'general' && <>
          <Section title="外观">
            <Row label="外观体系" hint="Apple 风格默认通透温润；Windows 11 贴合 Fluent 2 系统原生观感，切换后立即生效">
              <SegmentedControl<'classic' | 'win11'> label="外观体系" value={uiStyle} onChange={setUiStyle}
                items={[{ value: 'classic', label: 'Apple 风格' }, { value: 'win11', label: 'Windows 11' }]} />
            </Row>
            <Row label="主题" hint={themeHint}>
              <SegmentedControl<ThemeMode> label="主题" value={themeMode} onChange={setThemeMode}
                items={[
                  { value: 'light', label: '浅色' },
                  { value: 'dark', label: '深色' },
                  { value: 'system', label: '跟随系统' },
                  { value: 'auto', label: '自动' },
                ]} />
            </Row>
            {themeMode === 'auto' && (
              <div className="mt-[var(--sp-1)] flex flex-col gap-[var(--sp-2)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-[var(--sp-3)] py-[var(--sp-2)]" data-testid="theme-auto-panel">
                <div className="flex flex-wrap items-center justify-between gap-[var(--sp-2)]">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--text)]">自动切换方式</span>
                  <SegmentedControl<'custom' | 'sun'> label="自动切换方式" value={themeSchedule.mode}
                    onChange={mode => setThemeSchedule({ ...themeSchedule, mode })}
                    items={[{ value: 'custom', label: '定时段' }, { value: 'sun', label: '日出日落' }]} />
                </div>
                {themeSchedule.mode === 'custom' ? (
                  <div className="flex flex-wrap items-center justify-between gap-[var(--sp-2)] border-t border-[var(--line)] pt-[var(--sp-2)] text-[length:var(--fs-caption)]">
                    <span className="text-[var(--muted)]">深色生效时段</span>
                    <div className="flex items-center gap-[var(--sp-2)]">
                      <input type="time" aria-label="深色开始时间" value={themeSchedule.darkStart}
                        onChange={e => { if (e.target.value) setThemeSchedule({ ...themeSchedule, darkStart: e.target.value }); }}
                        className="fld tnum h-[28px] px-2 text-[length:var(--fs-caption)]" />
                      <span className="text-[var(--muted)]">至</span>
                      <input type="time" aria-label="深色结束时间" value={themeSchedule.darkEnd}
                        onChange={e => { if (e.target.value) setThemeSchedule({ ...themeSchedule, darkEnd: e.target.value }); }}
                        className="fld tnum h-[28px] px-2 text-[length:var(--fs-caption)]" />
                    </div>
                  </div>
                ) : (
                  <div className="flex flex-wrap items-center justify-between gap-[var(--sp-2)] border-t border-[var(--line)] pt-[var(--sp-2)] text-[length:var(--fs-caption)]">
                    <span className="text-[var(--muted)]">
                      今日约 <b className="tnum font-medium text-[var(--text)]">{autoSunTimes.sunrise}</b> 日出 · <b className="tnum font-medium text-[var(--text)]">{autoSunTimes.sunset}</b> 日落（离线计算，不请求定位）
                    </span>
                    <select aria-label="日出日落参考城市" value={themeSchedule.city ?? 'auto'}
                      onChange={e => {
                        const preset = SUN_CITY_PRESETS.find(p => p.id === e.target.value) ?? SUN_CITY_PRESETS[0];
                        setThemeSchedule({ ...themeSchedule, city: preset.id === 'auto' ? null : preset.id, lat: preset.lat, lon: preset.lon });
                      }}
                      className="fld h-[28px] bg-[var(--surface)] px-2 text-[length:var(--fs-caption)] text-[var(--text)]">
                      {SUN_CITY_PRESETS.map(p => <option key={p.id} value={p.id}>{p.label}</option>)}
                    </select>
                  </div>
                )}
              </div>
            )}
          </Section>

          <Section title="启动">
            <Row label="开机启动" hint="登录 Windows 后在托盘静默启动 ofVPN，不会自动建立新连接">
              <StyleSwitch checked={autostart} onChange={setAutostart} label="开机启动" />
            </Row>
          </Section>

          <Section title="关于与帮助">
            <Row label="客户端与连接组件">
              <span className="text-[length:var(--fs-body)]"><VersionStatus appVersion={appVersion} coreVersion={coreVersion} service={service} /></span>
            </Row>
            <UpdateSectionRows />
            <details className="group border-t border-[var(--line)] pt-[var(--sp-2)] text-[length:var(--fs-caption)]">
              <summary className="flex min-h-[30px] cursor-pointer items-center gap-1.5 text-[length:var(--fs-body)] font-medium">
                <svg aria-hidden="true" className="shrink-0 text-[var(--muted)] transition-transform duration-150 group-open:rotate-90" width="12" height="12" viewBox="0 0 16 16" fill="none">
                  <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                常见问题
              </summary>
              <div className="mt-2 space-y-2.5 pl-4 leading-relaxed text-[var(--muted)]">
                <div><b className="font-medium text-[var(--text)]">连不上或显示「连接中断」？</b>先在首页横幅点「重试连接」；若仍异常，到「诊断与日志」修复核心服务并查看运行日志。</div>
                <div><b className="font-medium text-[var(--text)]">部分应用未经过 ofVPN？</b>在「分流」页将接管方式设为「虚拟网卡」或「两者都开」。</div>
                <div><b className="font-medium text-[var(--text)]">订阅链接会被上传吗？</b>不会。订阅链接与凭据只保存在本机，诊断报告导出前会自动脱敏。</div>
              </div>
            </details>
          </Section>
        </>}

        {settingsSection === 'network' && <>
          <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">通常保留默认即可。网站打不开时，可尝试更换对应的 DNS。</p>
          <DnsPanel />
          <Section title="线路测速">
            <div className="pb-[var(--sp-2)] text-[length:var(--fs-body)] font-medium">失败时的复核目标</div>
            <ProbeFallbackField />
          </Section>
          <Section title="隐私说明">
            <div className="flex flex-col gap-[var(--sp-2)] py-[var(--sp-1)] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
              <p><span className="font-medium text-[var(--text)]">本地存储：</span>订阅链接、凭据和用量统计只保存在这台电脑；诊断报告导出前自动隐藏敏感信息。</p>
              <p><span className="font-medium text-[var(--text)]">完全可控：</span>在「线路 → 来源」可逐条删除订阅，在「高级与重置」可随时清除全部本地数据。</p>
              <p><span className="font-medium text-[var(--text)]">明确告知：</span>点击「查询出口 IP 归属」时才会把当前出口 IP 发送给 api.ip.sb；含凭据的备份文件为明文，请妥善保管。</p>
            </div>
          </Section>
        </>}

        {settingsSection === 'profiles' && <>
          <ProfilesPanel />
          <BackupPanel />
        </>}

        {settingsSection === 'diagnostics' && <>
          <ServicePanel />
          <Section title="运行日志" hint="后台服务（含连接组件）与客户端记录；订阅链接与密钥已自动脱敏">
            <Logs embedded />
          </Section>
          <Section title="诊断报告">
            <Row label="导出诊断报告" hint="收集状态摘要、服务日志和客户端日志并自动脱敏">
              <DiagExportButton />
            </Row>
          </Section>
        </>}

        {settingsSection === 'advanced' && <>
          <AdvancedPanel />
          <Section title="恢复与清理" hint="这些操作会影响本机保存的数据，操作前建议先在「方案与备份」导出一份备份。">
            <Row label="恢复默认设置" hint="重置连接与应用偏好，保留订阅、配置方案与凭据。按住约 1.5 秒确认。">
              <HoldButton {...hb} doneLabel="已恢复" ariaLabel="恢复默认设置" holdHint="按住约 1.5 秒确认恢复默认设置"
                onHold={async () => { if ((await resetConfig()) !== undefined) toast({ title: '已恢复默认设置', description: '订阅、配置方案和凭据已保留', tone: 'warn' }); }}>恢复默认设置</HoldButton>
            </Row>
            <Row label="清除应用数据与凭据" hint={<span className="text-[var(--bad)]">先断开连接，再清除订阅、缓存、方案、统计与凭据，清除后需重新导入订阅。</span>}>
              <HoldButton {...hb} doneLabel="已清除" ariaLabel="清除应用数据与凭据" holdHint="按住约 1.5 秒确认清除应用数据与凭据"
                onHold={async () => { if ((await clearLocalData()) !== undefined) toast({ title: '应用数据与凭据已清除', description: '已导出的备份文件与服务日志保留', tone: 'warn' }); }}>清除全部数据</HoldButton>
            </Row>
          </Section>
        </>}
      </div>
    </div>
  );
}

export type { ReactNode };
