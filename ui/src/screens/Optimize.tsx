import { useState } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import { validateUploadBase } from './trafficModel';
import { useApp } from '../store';
import type { UiCfLine } from '../backend';
import { MiniSwitch, UploadKeyField } from '../ui/Subs';
import { ConnStatus } from '../ui/shared';
import { PageHeader, SegmentedControl } from '../ui/kit';
import { Panel, Row as SettingRow } from '../ui/Win';

const fmtAgo = (secs: number | null): string => {
  if (!secs) return '还没测过';
  const s = Math.max(0, Math.floor(Date.now() / 1000) - secs);
  if (s < 60) return '刚刚';
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
  return `${Math.floor(s / 86400)} 天前`;
};
const ms = (v: number) => (v >= 100 ? Math.round(v) : Math.round(v * 10) / 10);

function IpList() {
  const { cfIps, prevCfIps, t } = useApp();
  const max = Math.max(50, ...cfIps.map(x => x.ms));
  return (
    <div className="flex flex-col gap-[8px]" data-testid="cf-ips">
      <div className="grid grid-cols-[18px_116px_1fr_60px_68px_48px] items-center gap-2 border-b border-[var(--line)] pb-1.5 text-[length:var(--fs-caption)] text-[var(--muted)]" aria-hidden="true">
        <span>#</span><span>地址</span><span>相对耗时</span><span className="text-right">延迟</span><span className="text-right">带宽</span><span className="text-right">较上次</span>
      </div>
      {cfIps.map((x, i) => {
        const prev = prevCfIps.find(p => p.ip === x.ip)?.ms;
        const d = prev === undefined ? 0 : x.ms - prev;
        return (
          <div key={x.ip} className="grid grid-cols-[18px_116px_1fr_60px_68px_48px] items-center gap-2 text-[length:var(--fs-caption)] leading-none">
            <span className={`tnum ${i === 0 ? 'font-semibold text-[var(--accent)]' : 'text-[var(--muted)]'}`}>{i + 1}</span>
            <span className="mono tnum font-medium">{x.ip}</span>
            <span className="h-[6px] overflow-hidden rounded-full bg-[var(--sel)]">
              <span className="block h-full rounded-full" style={{ width: `${Math.min(100, (x.ms / max) * 100)}%`, background: i === 0 ? t.ok : 'var(--muted)' }} />
            </span>
            <span className={`tnum text-right ${i === 0 ? 'font-semibold text-[var(--ok)]' : ''}`}>{ms(x.ms)} ms</span>
            <span className="tnum text-right text-[var(--muted)]">{x.mbps ? `${ms(x.mbps)} Mbps` : '—'}</span>
            <span className={`tnum text-right ${d < 0 ? 'text-[var(--ok)]' : d > 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>
              {prev === undefined ? '' : d === 0 ? '持平' : `${d > 0 ? '+' : ''}${ms(d)}`}
            </span>
          </div>
        );
      })}
    </div>
  );
}

/** 双向真实对比条：变快显示翡翠绿缩短段，变慢显示珊瑚红溢出段，绝不把变慢的线路画成全绿。 */
function Row({ r, max }: { r: UiCfLine; max: number }) {
  const gain = r.baseMs !== null && r.bestMs !== null ? r.baseMs - r.bestMs : null;
  const pct = gain !== null && r.baseMs ? Math.round((gain / r.baseMs) * 100) : null;
  const slower = gain !== null && gain < 0;
  const baseW = r.baseMs !== null ? Math.min(100, (r.baseMs / max) * 100) : 0;
  const bestW = r.bestMs !== null ? Math.min(100, (r.bestMs / max) * 100) : 0;

  return (
    <div className="grid grid-cols-[minmax(0,1.4fr)_104px_minmax(0,1fr)] items-center gap-3 border-t border-[var(--line)] py-2.5 first:border-t-0"
      data-testid="cf-line" data-node={r.node} data-active={r.active || undefined}>
      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          <span className={`truncate text-[length:var(--fs-body)] font-medium ${r.capable ? '' : 'text-[var(--muted)]'}`}>{r.node}</span>
          {r.sourceName && <span className="shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)]">{r.sourceName}</span>}
          {r.active && <span className="tag shrink-0 border-0 bg-[var(--ok-bg)] text-[var(--ok)]">已优选</span>}
        </div>
        <div className="mono mt-0.5 truncate text-[length:var(--fs-caption)] text-[var(--muted)]" title={r.server}>{r.reason || r.server}</div>
      </div>

      {r.active && r.baseMs !== null && r.bestMs !== null ? (
        <>
          <div className="tnum text-right text-[length:var(--fs-caption)] leading-tight">
            <div>{ms(r.baseMs)} → <span className="font-semibold text-[var(--text)]">{ms(r.bestMs)}</span> ms</div>
            <div className={`mt-0.5 font-medium ${gain! > 0 ? 'text-[var(--ok)]' : gain! < 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>
              {gain! === 0 ? '持平' : `${gain! > 0 ? '快' : '慢'} ${ms(Math.abs(gain!))} ms`}
              {pct !== null && gain !== 0 ? ` · ${Math.abs(pct)}%` : ''}
            </div>
          </div>
          <span className="relative block h-[6px] overflow-hidden rounded-full bg-[var(--sel)]" title={`${r.bestIp ?? ''}`}>
            {slower ? (
              <>
                <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--bad)]" style={{ width: `${bestW}%` }} />
                <span className="absolute inset-y-0 left-0 rounded-l-full bg-[var(--muted)] opacity-55" style={{ width: `${baseW}%` }} />
              </>
            ) : (
              <>
                <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--muted)] opacity-40" style={{ width: `${baseW}%` }} />
                <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--ok)]" style={{ width: `${bestW}%` }} />
              </>
            )}
          </span>
        </>
      ) : (
        <>
          <div className="tnum text-right text-[length:var(--fs-caption)] text-[var(--muted)]">{r.baseMs !== null ? `${ms(r.baseMs)} ms` : '—'}</div>
          <div className="text-[length:var(--fs-caption)] text-[var(--muted)]">
            {r.capable ? '还没测过这条线路的对比' : '不会生成「-优选」副本'}
          </div>
        </>
      )}
    </div>
  );
}

export default function Optimize() {
  const { cfLines, cfTestedAt, cfIps, cfMode, setCfMode, runTest, cancelTest, test, testProgress, nodeTest, conn, appliedMode, traffic, rCtrl, t, schedule, setSchedule, syncSub, setSyncSub, hasUploadKey, toast, uploadBase, saveUploadBase } = useApp();
  const usingTun = conn !== 'off' && (appliedMode ? appliedMode !== 'proxy' : traffic.mode !== 'proxy');
  const [upDraft, setUpDraft] = useState<string | null>(null);
  const [upErr, setUpErr] = useState<string | null>(null);
  const upValue = upDraft ?? uploadBase;
  const saveUpBase = async () => {
    const v = validateUploadBase(upValue);
    if ('error' in v) { setUpErr(v.error); return; }
    setUpErr(null);
    if (await saveUploadBase(v.url)) {
      setUpDraft(null);
      toast({ title: '写回地址已保存', description: v.url ? '测速后会向该地址上传前 5 个 IP' : '写回已关闭', tone: 'ok' });
    }
  };
  const active = cfLines.filter(l => l.active);
  const unsupportedGroups = (() => {
    const m = new Map<string, string[]>();
    for (const r of cfLines) {
      if (r.capable) continue;
      const k = r.reason || '这条线路不会多出「-优选」副本';
      const arr = m.get(k) ?? [];
      arr.push(r.node);
      m.set(k, arr);
    }
    return [...m.entries()];
  })();
  const max = Math.max(1, ...cfLines.map(l => Math.max(l.baseMs ?? 0, l.bestMs ?? 0)));
  const measured = active.filter(l => l.bestMs !== null && l.baseMs !== null && l.baseMs > 0);
  const faster = measured.filter(l => l.bestMs! < l.baseMs!).length;
  const slower = measured.filter(l => l.bestMs! > l.baseMs!).length;
  const avgPct = measured.length
    ? Math.round(measured.reduce((a, l) => a + (l.baseMs ? (1 - (l.bestMs ?? 0) / l.baseMs) : 0), 0) / measured.length * 100)
    : null;
  const schedLabel = schedule === 'daily' ? '每天测速' : schedule === 'weekly' ? '每周测速' : '不定时测速';

  return (
    <div className="flex flex-col gap-[var(--sp-4)] pb-4">
      <ConnStatus />
      <PageHeader
        title="优选 IP"
        subtitle={`测速并挑选 Cloudflare 官方优选地址 · 上次测速 ${fmtAgo(cfTestedAt)}`}
        actions={
          <>
            {test === 'running' && testProgress && (
              <span className="text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="cf-progress">
                {testProgress.stage === 'nodes' ? `线路延迟 ${testProgress.done}/${testProgress.total}`
                  : testProgress.stage === 'latency' ? `地址段握手 ${testProgress.done}/${testProgress.total}`
                  : `下载排名 ${testProgress.done}/${testProgress.total}`}
              </span>
            )}
            <button type="button" onClick={test === 'running' ? cancelTest : runTest} disabled={nodeTest !== null}
              className={`${test === 'running' ? 'btn' : 'btn-accent'} disabled:cursor-not-allowed disabled:opacity-50`} data-testid="cf-run">
              {nodeTest ? '线路测速中' : test === 'running' ? '取消测速' : '立即测速'}
            </button>
          </>
        }
      />

      <Panel title={`选中的地址 · 前 ${Math.max(cfIps.length, 5)}`} right={
        <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">
          {cfMode === 'none' ? '优选已关闭' : '按本次下载测试结果排序'}
        </span>
      }>
        {cfIps.length ? <IpList /> : (
          <div className="py-6 text-center text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="cf-empty">
            还没有测过。点「立即测速」，会在 Cloudflare 官方地址段里挑 5 个最快的地址。
          </div>
        )}
        <div className="mt-3 border-t border-[var(--line)] pt-2.5 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
          为符合条件的自建线路生成本地优选副本，原始线路始终保留。
          {usingTun && (
            <div className="mt-1 text-[var(--warn)]" data-testid="cf-tun-hint">
              当前已开启虚拟网卡，如正在大流量下载，建议先断开再测以获得更稳结果。
            </div>
          )}
        </div>
      </Panel>

      <Panel title="线路收益对比" right={
        <span className="text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="cf-summary">
          {active.length} 条生效
          {avgPct !== null ? avgPct === 0 ? ' · 平均耗时持平' : ` · 平均耗时${avgPct > 0 ? '减少' : '增加'} ${Math.abs(avgPct)}%` : ''}
        </span>
      }>
        {cfLines.length ? (
          <div>
            {cfLines.filter(r => r.capable).map(r => <Row key={r.node} r={r} max={max} />)}
            {unsupportedGroups.length > 0 && (
              <details className="group mt-1 border-t border-[var(--line)] pt-2" data-testid="cf-unsupported">
                <summary className="flex min-h-[28px] cursor-pointer items-center gap-1.5 text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)]">
                  <svg aria-hidden="true" className="shrink-0 transition-transform duration-150 group-open:rotate-90" width="12" height="12" viewBox="0 0 16 16" fill="none">
                    <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                  还有 {cfLines.filter(r => !r.capable).length} 条线路不支持优选
                </summary>
                <div className="mt-1.5 flex flex-col gap-2 pb-1">
                  {unsupportedGroups.map(([reason, names]) => (
                    <div key={reason} className="flex flex-col gap-0.5 text-[length:var(--fs-caption)] leading-snug">
                      <span className="text-[var(--muted)]">{reason}</span>
                      <span className="text-[var(--text)] opacity-85">{names.join('、')}</span>
                    </div>
                  ))}
                </div>
              </details>
            )}
          </div>
        ) : (
          <div className="py-6 text-center text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="cf-nolines">
            自建订阅里还没有线路。导入订阅之后，这里会列出每条线路的适用情况与收益。
          </div>
        )}
      </Panel>

      <Panel title="生效范围">
        <SettingRow label="对所有符合条件的线路生效" hint={measured.length > 0 ? `本次对比 ${measured.length} 条：${faster} 条变快，${slower} 条变慢。关闭后全部回退原始地址。` : '关掉之后，所有线路按原始地址连接，已测地址仍保留。'}>
          <SegmentedControl<'auto' | 'none'> label="优选生效范围" value={cfMode === 'none' ? 'none' : 'auto'} onChange={setCfMode}
            items={[{ value: 'auto', label: '自动' }, { value: 'none', label: '关闭' }]} />
        </SettingRow>
      </Panel>

      {/* 低频的定时测速与写回订阅收进可展开折叠卡，保持页面紧凑 */}
      <details className="card group">
        <summary className="flex cursor-pointer items-center justify-between gap-3 px-[var(--sp-4)] py-[var(--sp-3)]">
          <span className="flex items-center gap-2 text-[length:var(--fs-body)] font-medium">
            <svg aria-hidden="true" className="shrink-0 text-[var(--muted)] transition-transform duration-150 group-open:rotate-90" width="12" height="12" viewBox="0 0 16 16" fill="none">
              <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            自动化与订阅写回
          </span>
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{schedLabel} · {syncSub ? '已开启写回' : '未开启写回'}</span>
        </summary>
        <div className="border-t border-[var(--line)] px-[var(--sp-4)] pb-[var(--sp-4)]">
          <SettingRow label="定时测速" hint="定时在 Cloudflare 官方地址段中测速，更新本机优选结果。">
            <GlideSelect value={schedule} onChange={setSchedule} size="sm" radius={rCtrl} glideDuration={180} popDuration={160} rememberPosition align="right" menuWidth={140}
              options={[{ value: 'off', label: '关闭' }, { value: 'daily', label: '每天' }, { value: 'weekly', label: '每周' }]}
              accentColor={t.accent} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} ariaLabel="定时测速" />
          </SettingRow>
          <SettingRow label="上传优选结果" hint="开启后，测速成功会将前 5 个 IP 上传并写入自建订阅。">
            <MiniSwitch checked={syncSub} label="上传优选结果" onChange={v => {
              if (v && !uploadBase.trim()) { toast({ title: '还没有写回地址', description: '先在下面填写写回地址', tone: 'warn' }); return; }
              if (v && !hasUploadKey) { toast({ title: '还没有上传密钥', description: '先在下面保存上传密钥', tone: 'warn' }); return; }
              setSyncSub(v);
            }} />
          </SettingRow>
          <div className="border-t border-[var(--line)] py-2.5">
            <span className="mb-1.5 block text-[length:var(--fs-body)] font-medium">写回地址</span>
            <div className="flex items-center gap-2">
              <input data-testid="upload-base" value={upValue} onChange={e => { setUpDraft(e.target.value); setUpErr(null); }}
                onKeyDown={e => { if (e.key === 'Enter') void saveUpBase(); }}
                placeholder="https://sub.example.com"
                className="fld mono h-[32px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-caption)] outline-none" />
              <button type="button" data-testid="upload-base-save" onClick={() => void saveUpBase()}
                disabled={upValue.trim() === uploadBase.trim()} className="btn shrink-0 disabled:opacity-50">保存</button>
            </div>
            {upErr
              ? <p role="alert" className="mt-1 text-[length:var(--fs-caption)] text-[var(--bad)]">{upErr}</p>
              : <p className="mt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">测速成功后只把前 5 个 IP 发送到 <span className="mono">{upValue ? `${upValue.replace(/\/$/, '')}/upload` : '{写回地址}/upload'}</span>；不会改本机订阅。</p>}
          </div>
          <div className="border-t border-[var(--line)] pt-2.5">
            <span className="mb-1.5 block text-[length:var(--fs-body)] font-medium">上传密钥</span>
            <UploadKeyField />
          </div>
        </div>
      </details>

      <details className="group px-0.5 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]" data-testid="cf-method">
        <summary className="flex cursor-pointer items-center gap-1.5 hover:text-[var(--text)]">
          <svg aria-hidden="true" className="shrink-0 transition-transform duration-150 group-open:rotate-90" width="12" height="12" viewBox="0 0 16 16" fill="none">
            <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          测试方法与适用线路说明
        </summary>
        <div className="mt-[8px] space-y-[6px] pl-4">
          <p>本机直接测量 Cloudflare 官方地址的 TLS 握手耗时，再用小文件下载结果排序。测试结果会随当前网络变化。</p>
          <p>仅支持以域名连接的 VLESS + TLS + WS/gRPC 线路；固定 IP、REALITY 和 Hysteria2 线路不适用。</p>
          <p>线路对比使用原始地址和第 1 个优选地址的直连 443 端口 TLS 握手耗时；非 443 端口不参与对比。</p>
        </div>
      </details>
    </div>
  );
}
