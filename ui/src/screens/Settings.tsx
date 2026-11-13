import { useEffect, useState } from 'react';
import DecryptedText from '../components/rb/DecryptedText/DecryptedText';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import HoldButton from '../components/rb/HoldButton/HoldButton';
import { SourceCard } from '../ui/Subs';
import { useApp } from '../store';
import { Check } from './Nodes';
import { Panel, Row, VersionStatus } from '../ui/Win';

const MASK = '••••••••••••••••';
/** Our own subscription URL: masked by default; "显示" fetches it from the secret store (DecryptedText). */
export function TokenField() {
  const { revealOwn, toast } = useApp();
  const [token, setToken] = useState<string | null>(null);
  const shown = token !== null;
  const setShown = async (v: boolean) => {
    if (!v) { setToken(null); return; }
    try { setToken(await revealOwn()); } catch (e) { toast({ title: '无法读取令牌', description: String(e), tone: 'bad' }); }
  };
  useEffect(() => { if (new URLSearchParams(location.search).get('reveal') === '1') setShown(true); }, []); // eslint-disable-line react-hooks/exhaustive-deps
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
    </div>
  );
}

export default function Settings() {
  const { t, themeMode, setThemeMode, uiStyle, setUiStyle, rCtrl, autostart, setAutostart, toast, sources, setAddOpen, schedule, setSchedule, clearSubscription, resetConfig, clearLocalData, appVersion, coreVersion, service } = useApp();
  const hb = { holdTime: 1500, releaseTime: 200, pressScale: 0.98, wave: true, waveAmplitude: 5, glow: false, size: 'sm' as const, radius: rCtrl,
    fillDirection: 'right' as const, resetAfter: 1200, backgroundColor: t.bg, className: 'shadow-[inset_0_0_0_1px_var(--line2)]!', fillColor: t.bad, textColor: t.text, fillTextColor: '#FFFCF6' };
  return (
    <div className="flex flex-col gap-3 pb-4">
      <div className="flex h-9 items-center"><h1 className="page-title">设置</h1></div>

      <Panel title="订阅" right={<button onClick={() => setAddOpen('')} className="btn-accent h-7 text-[12px]">＋ 添加订阅</button>}>
        <div className="flex flex-col gap-2">
          {sources.map(s => <SourceCard key={s.id} s={s} />)}
          <div className="px-0.5 pt-0.5 text-[11.5px] leading-relaxed text-[var(--muted)]">自己的订阅固定在第一位。导入别人的订阅只取节点，断网保护不变，不会回落直连。</div>
        </div>
      </Panel>

      <Panel title="行为">
        <Row label={<Check label="开机启动" checked={autostart} onChange={setAutostart} />} />
        <Row label="定时测速优选 IP" hint="只测自己订阅里的 Cloudflare 节点，只测官方 IP 段，保留前 5 个">
          <GlideSelect value={schedule} onChange={setSchedule} size="sm" radius={rCtrl} glideDuration={200} popDuration={180} rememberPosition align="right" menuWidth={140}
            options={[{ value: 'off', label: '关闭' }, { value: 'daily', label: '每天' }, { value: 'weekly', label: '每周' }]}
            accentColor={t.ok} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} ariaLabel="定时测速" />
        </Row>
      </Panel>

      <Panel title="外观">
        <Row label="主题">
          <RubberSegment items={[{ value: 'light', label: '浅色' }, { value: 'dark', label: '深色' }, { value: 'system', label: '跟随系统' }]}
            value={themeMode} onChange={v => setThemeMode(v as 'light' | 'dark' | 'system')} equalSlots={false} size="sm" radius={rCtrl} inset={3}
            stretch={80} squash={3} glide={75} draggable trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} aria-label="主题" />
        </Row>
        <Row label="界面风格" hint="切换后立即生效。若窗口背景材质看起来不对，关掉窗口再打开一次即可。">
          <RubberSegment items={[{ value: 'classic', label: '经典（v5）' }, { value: 'win11', label: 'Windows 11' }]}
            value={uiStyle} onChange={v => setUiStyle(v as 'classic' | 'win11')} equalSlots={false} size="sm" radius={rCtrl} inset={3}
            stretch={80} squash={3} glide={75} draggable trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} aria-label="界面风格" />
        </Row>
      </Panel>

      <Panel title="危险操作" right={<span className="text-[11.5px] text-[var(--muted)]">按住约 1.5 秒确认</span>}>
        <div className="flex flex-wrap gap-2 py-1">
          <HoldButton {...hb} doneLabel="已清除" onHold={async () => { if ((await clearSubscription()) !== undefined) toast({ title: '订阅令牌已清除', description: '需要重新导入订阅', tone: 'warn' }); }}>清除订阅令牌</HoldButton>
          <HoldButton {...hb} doneLabel="已重置" onHold={async () => { if ((await resetConfig()) !== undefined) toast({ title: '配置已重置', tone: 'warn' }); }}>重置配置</HoldButton>
          <HoldButton {...hb} doneLabel="已清除" onHold={async () => { if ((await clearLocalData()) !== undefined) toast({ title: '本地数据已清除', tone: 'warn' }); }}>清除本地数据</HoldButton>
        </div>
      </Panel>

      <Panel title="关于">
        <Row label="版本" hint={`内核：sing-box ${coreVersion}（官方发布，sha256 已固定）`}><span className="text-[13px]"><VersionStatus appVersion={appVersion} coreVersion={coreVersion} service={service} /></span></Row>
      </Panel>
    </div>
  );
}
