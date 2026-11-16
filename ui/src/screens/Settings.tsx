import { useEffect, useState } from 'react';
import DecryptedText from '../components/rb/DecryptedText/DecryptedText';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import HoldButton from '../components/rb/HoldButton/HoldButton';
import { SourceCard, UploadKeyField } from '../ui/Subs';
import { useApp } from '../store';
import { userMsg } from '../copy';
import { DOWN_COPY } from '../copy';
import { Check } from './Nodes';
import { Tip } from '../ui/shared';
import { Panel, Row, VersionStatus } from '../ui/Win';
import { summary } from './rulesModel';
import { ProfilesPanel } from './Profiles';
import { BackupPanel } from './Backup';
import { DnsPanel, ServicePanel, TrafficPanel } from './TrafficPanels';

const MASK = '••••••••••••••••';
/** Our own subscription URL: masked by default; "显示" fetches it from the secret store (DecryptedText). */
export function TokenField() {
  const { revealOwn, copySource, toast } = useApp();
  const [token, setToken] = useState<string | null>(null);
  const shown = token !== null;
  const setShown = async (v: boolean) => {
    if (!v) { setToken(null); return; }
    try { setToken(await revealOwn()); } catch (e) { toast({ title: userMsg(e, '无法读取订阅链接'), tone: 'bad' }); }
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
      {/* 自己的订阅原来只能看不能一键复制（第三方那条有「复制」）：从凭据管理器取出真链接，
          30 秒后自动从剪贴板清除，并让剪贴板提示忽略这次复制。 */}
      <button onClick={async () => { if ((await copySource('own')) !== undefined) toast({ title: '订阅链接已复制', description: '30 秒后从剪贴板清除', tone: 'ok' }); }}
        className="shrink-0 text-[12px] text-[var(--muted)] hover:text-[var(--text)]">复制</button>
    </div>
  );
}

export default function Settings() {
  const { t, themeMode, setThemeMode, uiStyle, setUiStyle, rCtrl, autostart, setAutostart, toast, sources, setAddOpen, schedule, setSchedule, clearSubscription, resetConfig, clearLocalData, appVersion, coreVersion, service, syncSub, setSyncSub, hasUploadKey, runTest, cancelTest, test, cfIps, setPage, routing } = useApp();
  const hb = { holdTime: 1500, releaseTime: 200, pressScale: 0.98, wave: true, waveAmplitude: 5, glow: false, size: 'sm' as const, radius: rCtrl,
    fillDirection: 'right' as const, resetAfter: 1200, backgroundColor: t.bg, className: 'shadow-[inset_0_0_0_1px_var(--line2)]!', fillColor: t.bad, textColor: t.text, fillTextColor: '#FFFCF6' };
  return (
    <div className="flex flex-col gap-3 pb-4">
      <div className="flex h-9 items-center"><h1 className="page-title">设置</h1></div>

      <Panel title="订阅" right={<Tip content="粘贴订阅链接，导入线路"><button onClick={() => setAddOpen('')} className="btn-accent h-7 text-[12px]">＋ 添加订阅</button></Tip>}>
        <div className="flex flex-col gap-2">
          {sources.map(s => <SourceCard key={s.id} s={s} />)}
          <div className="px-0.5 pt-0.5 text-[11.5px] leading-relaxed text-[var(--muted)]">自己的订阅固定在第一位。别人的订阅只导入线路。{DOWN_COPY}</div>
        </div>
      </Panel>

      <ProfilesPanel />

      <BackupPanel />

      <Panel title="行为">
        <Row label={<Tip content="开机后在托盘里打开 ofVPN"><span><Check label="开机启动" checked={autostart} onChange={setAutostart} /></span></Tip>} />
      </Panel>

      <Panel title="分流">
        <Row label={<Tip content="哪些网站、IP 或程序直连、走代理或拦截"><span>分流规则</span></Tip>} hint={summary(routing)}>
          <button type="button" data-testid="open-rules" onClick={() => setPage('rules')} className="btn h-8 text-[12px]">管理</button>
        </Row>
      </Panel>

      <TrafficPanel />
      <DnsPanel />

      <Panel title="外观">
        <Row label={<Tip content="浅色、深色，或跟着系统走"><span>主题</span></Tip>}>
          <RubberSegment items={[{ value: 'light', label: '浅色' }, { value: 'dark', label: '深色' }, { value: 'system', label: '跟随系统' }]}
            value={themeMode} onChange={v => setThemeMode(v as 'light' | 'dark' | 'system')} equalSlots={false} size="sm" radius={rCtrl} inset={3}
            stretch={80} squash={3} glide={75} draggable trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} aria-label="主题" />
        </Row>
        <Row label={<Tip content="换一种窗口样子。若背景看起来不对，关掉窗口再打开一次"><span>界面风格</span></Tip>}>
          <RubberSegment items={[{ value: 'classic', label: '经典（v5）' }, { value: 'win11', label: 'Windows 11' }]}
            value={uiStyle} onChange={v => setUiStyle(v as 'classic' | 'win11')} equalSlots={false} size="sm" radius={rCtrl} inset={3}
            stretch={80} squash={3} glide={75} draggable trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} aria-label="界面风格" />
        </Row>
      </Panel>

      <Panel title="危险操作" right={<span className="text-[11.5px] text-[var(--muted)]">按住约 1.5 秒确认</span>}>
        <div className="flex flex-wrap gap-2 py-1">
          <Tip content="删掉保存在这台电脑上的订阅链接"><HoldButton {...hb} doneLabel="已清除" onHold={async () => { if ((await clearSubscription()) !== undefined) toast({ title: '订阅链接已清除', description: '需要重新导入订阅', tone: 'warn' }); }}>清除订阅链接</HoldButton></Tip>
          <Tip content="设置改回一开始的样子，订阅还在"><HoldButton {...hb} doneLabel="已恢复" onHold={async () => { if ((await resetConfig()) !== undefined) toast({ title: '已恢复默认设置', tone: 'warn' }); }}>恢复默认设置</HoldButton></Tip>
          <Tip content="断开并清掉这台电脑上保存的内容"><HoldButton {...hb} doneLabel="已清除" onHold={async () => { if ((await clearLocalData()) !== undefined) toast({ title: '本地数据已清除', tone: 'warn' }); }}>清除本地数据</HoldButton></Tip>
        </div>
      </Panel>

      <ServicePanel />

      <Panel title="关于">
        <Row label={<Tip content="连接组件是否在运行"><span>版本</span></Tip>}><span className="text-[13px]"><VersionStatus appVersion={appVersion} coreVersion={coreVersion} service={service} /></span></Row>
      </Panel>

      <Panel title="高级">
        <Row label={<Tip content="把测速挑出的地址写回你的订阅"><span><Check label="同步到订阅" checked={syncSub} onChange={v => { if (v && !hasUploadKey) toast({ title: '还没有上传密钥', description: '先在下面保存上传密钥', tone: 'warn' }); setSyncSub(v); }} /></span></Tip>} />
        <div className="border-t border-[var(--line)] py-2">
          <Tip content="管理员给你的密钥，用来上传测速结果"><span className="mb-1.5 block text-[length:var(--fs-body)]">上传密钥</span></Tip>
          <UploadKeyField />
        </div>
        <Row label={<Tip content="在官方地址段里挑更快的。数字越小越快"><span>优选 IP</span></Tip>}>
          <div className="flex items-center gap-2">
            <GlideSelect value={schedule} onChange={setSchedule} size="sm" radius={rCtrl} glideDuration={200} popDuration={180} rememberPosition align="right" menuWidth={140}
              options={[{ value: 'off', label: '关闭' }, { value: 'daily', label: '每天' }, { value: 'weekly', label: '每周' }]}
              accentColor={t.ok} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} ariaLabel="定时测速" />
            <Tip content="现在测一次，结果留在这台电脑上">
              <button type="button" onClick={test === 'running' ? cancelTest : runTest} className="btn h-8 text-[12px]">{test === 'running' ? '取消测速' : '立即测速'}</button>
            </Tip>
          </div>
        </Row>
        {cfIps.length > 0 && (
          <div className="border-t border-[var(--line)] py-2 text-[12px] text-[var(--muted)]">
            {cfIps.slice(0, 5).map((x, i) => <div key={x.ip} className="flex h-6 items-center gap-2"><span className="tnum w-3">{i + 1}</span><span className="mono tnum">{x.ip}</span><span className="tnum ml-auto">{Math.round(x.ms)} ms</span></div>)}
          </div>
        )}
        <Row label={<Tip content="线路连上之后，再从你指定的地址出去"><span>固定出口（高级）</span></Tip>}>
          <button type="button" onClick={() => setPage('isp')} className="btn h-8 text-[12px]">打开</button>
        </Row>
      </Panel>
    </div>
  );
}
