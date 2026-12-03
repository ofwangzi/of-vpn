// 优选 IP page: what the test picked, which lines it actually changes, and what it bought them.
//
// The three questions the numbers have to answer:
//   * which address — the ranked list (rank 1 is what every `-优选1` line uses);
//   * which lines — any source whose shape is VLESS + TLS + WS/gRPC over a domain; copies stay
//     local, so a third-party line only joins auto when that source opted in. Others list a reason;
//   * how much — the address the line uses today vs rank 1, both a direct TCP connect to :443, so
//     the two numbers are the same leg 优选 IP replaces and the difference is real.
import { useState } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import { validateUploadBase } from './trafficModel';
import { useApp } from '../store';
import type { UiCfLine } from '../backend';
import { MiniSwitch, UploadKeyField } from '../ui/Subs';
import { Tip } from '../ui/shared';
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

/** The address list: rank, IP, a bar relative to the slowest one, latency and throughput. */
function IpList() {
  const { cfIps, prevCfIps, t } = useApp();
  const max = Math.max(50, ...cfIps.map(x => x.ms));
  return (
    <div className="flex flex-col gap-[5px]" data-testid="cf-ips">
      {cfIps.map((x, i) => {
        const prev = prevCfIps.find(p => p.ip === x.ip)?.ms;
        const d = prev === undefined ? 0 : x.ms - prev;
        return (
          <div key={x.ip} className="grid grid-cols-[16px_112px_1fr_56px_64px_44px] items-center gap-2 text-[12px] leading-none">
            <span className={`tnum ${i === 0 ? 'font-semibold text-[var(--text)]' : 'text-[var(--muted)]'}`}>{i + 1}</span>
            <span className="mono tnum">{x.ip}</span>
            <span className="h-1.5 rounded-full bg-[var(--sel)]">
              <span className="block h-1.5 rounded-full" style={{ width: `${Math.min(100, (x.ms / max) * 100)}%`, background: i === 0 ? t.ok : 'var(--muted)' }} />
            </span>
            <span className={`tnum text-right ${i === 0 ? 'font-medium text-[var(--ok)]' : ''}`}>{ms(x.ms)} ms</span>
            <span className="tnum text-right text-[11px] text-[var(--muted)]">{x.mbps ? `${ms(x.mbps)} Mbps` : '—'}</span>
            <span className={`tnum text-right text-[11px] ${d < 0 ? 'text-[var(--ok)]' : d > 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>
              {prev === undefined ? '' : d === 0 ? '持平' : `${d > 0 ? '+' : ''}${ms(d)}`}
            </span>
          </div>
        );
      })}
    </div>
  );
}

function Row({ r, max }: { r: UiCfLine; max: number }) {
  const gain = r.baseMs !== null && r.bestMs !== null ? r.baseMs - r.bestMs : null;
  const pct = gain !== null && r.baseMs ? Math.round((gain / r.baseMs) * 100) : null;
  return (
    <div className="grid grid-cols-[minmax(0,1.4fr)_92px_minmax(0,1fr)] items-center gap-3 border-t border-[var(--line)] py-2 first:border-t-0"
      data-testid="cf-line" data-node={r.node} data-active={r.active || undefined}>
      <div className="min-w-0">
        <div className="flex items-baseline gap-1.5">
          <span className={`truncate text-[length:var(--fs-body)] ${r.capable ? '' : 'text-[var(--muted)]'}`}>{r.node}</span>
          {r.sourceName && <span className="shrink-0 text-[11px] text-[var(--muted)]">{r.sourceName}</span>}
          {r.active && <span className="shrink-0 rounded-[3px] border border-[var(--line2)] px-1 text-[10.5px] text-[var(--muted)]">已优选</span>}
        </div>
        <div className="mono mt-0.5 truncate text-[11.5px] text-[var(--muted)]" title={r.server}>{r.reason || r.server}</div>
      </div>

      {r.active && r.baseMs !== null && r.bestMs !== null ? (
        <>
          <div className="tnum text-right text-[12px] leading-tight">
            <div>{ms(r.baseMs)} → <span className="font-medium text-[var(--text)]">{ms(r.bestMs)}</span> ms</div>
            <div className={`text-[11px] ${gain! > 0 ? 'text-[var(--ok)]' : gain! < 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>
              {gain! === 0 ? '持平' : `${gain! > 0 ? '快' : '慢'} ${ms(Math.abs(gain!))} ms`}
              {pct !== null && gain !== 0 ? ` · ${Math.abs(pct)}%` : ''}
            </div>
          </div>
          {/* full width = slowest line here; grey = what DNS hands us, green = what 优选 gives */}
          <span className="relative block h-1.5 rounded-full bg-[var(--sel)]" title={`${r.bestIp ?? ''}`}>
            <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--muted)] opacity-50" style={{ width: `${Math.min(100, (r.baseMs / max) * 100)}%` }} />
            <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--ok)]" style={{ width: `${Math.min(100, (r.bestMs / max) * 100)}%` }} />
          </span>
        </>
      ) : (
        <>
          <div className="tnum text-right text-[12px] text-[var(--muted)]">{r.baseMs !== null ? `${ms(r.baseMs)} ms` : '—'}</div>
          <div className="text-[11.5px] text-[var(--muted)]">
            {r.capable ? '还没测过这条线路的对比' : '这条线路不会多出「-优选」副本'}
          </div>
        </>
      )}
    </div>
  );
}

export default function Optimize() {
  const { cfLines, cfTestedAt, cfIps, cfMode, setCfMode, runTest, cancelTest, test, testProgress, nodeTest, conn, appliedMode, traffic, rCtrl, t, schedule, setSchedule, syncSub, setSyncSub, hasUploadKey, toast, uploadBase, saveUploadBase } = useApp();
  const usingTun = conn !== 'off' && (appliedMode ? appliedMode !== 'proxy' : traffic.mode !== 'proxy');
  // write-back target: typed by the user, never derived from a subscription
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
  const max = Math.max(1, ...cfLines.map(l => l.baseMs ?? 0));
  const measured = active.filter(l => l.bestMs !== null && l.baseMs !== null && l.baseMs > 0);
  const faster = measured.filter(l => l.bestMs! < l.baseMs!).length;
  const slower = measured.filter(l => l.bestMs! > l.baseMs!).length;
  const avgPct = measured.length
    ? Math.round(measured.reduce((a, l) => a + (l.baseMs ? (1 - (l.bestMs ?? 0) / l.baseMs) : 0), 0) / measured.length * 100)
    : null;

  return (
    <div className="flex flex-col gap-3 pb-4">
      <div className="flex h-9 items-center justify-between gap-3">
        <h1 className="page-title">优选 IP</h1>
        <div className="flex items-center gap-3">
          <span className="text-[11.5px] text-[var(--muted)]" data-testid="cf-progress">
            {test === 'running' && testProgress
              ? testProgress.stage === 'nodes'
                ? `线路延迟 ${testProgress.done}/${testProgress.total}`
                : testProgress.stage === 'latency'
                  ? `地址段握手 ${testProgress.done}/${testProgress.total}`
                  : `下载排名 ${testProgress.done}/${testProgress.total}`
              : `上次测速 ${fmtAgo(cfTestedAt)}`}
          </span>
          <Tip content={test === 'running' ? '停下来，已经测到的结果不会保存' : '测一遍 Cloudflare 官方地址段，挑最快的 5 个'}>
            <button type="button" onClick={test === 'running' ? cancelTest : runTest} disabled={nodeTest !== null}
              className={`${test === 'running' ? 'btn' : 'btn-accent'} h-7 text-[12px] disabled:cursor-not-allowed disabled:opacity-50`} data-testid="cf-run">
              {nodeTest ? '线路测速中' : test === 'running' ? '取消测速' : '立即测速'}
            </button>
          </Tip>
        </div>
      </div>

      <Panel title={`选中的地址 · 前 ${Math.max(cfIps.length, 5)}`} right={
        <span className="text-[11.5px] text-[var(--muted)]">
          {cfMode === 'none' ? '优选已关闭' : '按本次下载测试结果排序'}
        </span>
      }>
        {cfIps.length ? <IpList /> : (
          <div className="py-6 text-center text-[13px] text-[var(--muted)]" data-testid="cf-empty">
            还没有测过。点「立即测速」，会在 Cloudflare 官方地址段里挑 5 个最快的地址。
          </div>
        )}
        <div className="mt-2 border-t border-[var(--line)] pt-2 text-[11.5px] leading-relaxed text-[var(--muted)]">
          为支持的自建线路寻找表现更好的连接地址，原始线路仍会保留。测试结果不代表完整线路的下载速度。
          {usingTun && (
            <div className="mt-1 text-[var(--warn)]" data-testid="cf-tun-hint">
              当前已开启虚拟网卡，测速将使用 TLS 握手穿透本地代答；如正在大流量下载，建议先断开再测以获得更稳结果。
            </div>
          )}
        </div>
      </Panel>

      <Panel title="哪些线路会用到" right={
        <span className="text-[11.5px] text-[var(--muted)]" data-testid="cf-summary">
          {active.length} 条生效
          {avgPct !== null ? avgPct === 0 ? ' · 本次平均耗时基本持平' : ` · 本次平均耗时${avgPct > 0 ? '减少' : '增加'} ${Math.abs(avgPct)}%` : ''}
        </span>
      }>
        {cfLines.length ? (
          <div>{cfLines.map(r => <Row key={r.node} r={r} max={max} />)}</div>
        ) : (
          <div className="py-6 text-center text-[13px] text-[var(--muted)]" data-testid="cf-nolines">
            自有订阅里还没有线路。导入订阅之后，这里会列出每条线路会不会被优选、以及优选的收益。
          </div>
        )}
      </Panel>

      <Panel title="生效范围">
        <div className="flex items-center justify-between gap-3 py-1">
          <div className="min-w-0">
            <div className="text-[length:var(--fs-body)]">对所有符合条件的线路生效</div>
            <div className="mt-0.5 text-[12px] leading-snug text-[var(--muted)]">
              关掉之后，所有线路都按订阅里的原始地址连接，已测出的地址仍然保留。
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1 rounded-[var(--r-ctrl)] border border-[var(--line2)] p-0.5">
            {(['auto', 'none'] as const).map(m => (
              <button key={m} type="button" onClick={() => setCfMode(m)}
                className={`h-7 rounded-[calc(var(--r-ctrl)-2px)] px-2.5 text-[12px] transition-colors ${cfMode === m ? 'bg-[var(--sel)] font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}
                style={{ borderRadius: rCtrl - 2 }} data-testid={`cf-mode-${m}`}>
                {m === 'auto' ? '自动' : '关闭'}
              </button>
            ))}
          </div>
        </div>
        <div className="border-t border-[var(--line)] pt-2 text-[12px] leading-relaxed text-[var(--muted)]">
          {measured.length > 0 ? <>本次对比 {measured.length} 条线路：{faster} 条连接耗时减少，{slower} 条增加，其余基本持平。</> : '开始优选后，可在上方查看每条线路的适用情况和本次测试结果。'}
        </div>
      </Panel>

      <Panel title="自动优选">
        <SettingRow label="定时测速" hint="定时在 Cloudflare 官方地址段中测速，更新本机的优选结果。">
          <GlideSelect value={schedule} onChange={setSchedule} size="sm" radius={rCtrl} glideDuration={200} popDuration={180} rememberPosition align="right" menuWidth={140}
            options={[{ value: 'off', label: '关闭' }, { value: 'daily', label: '每天' }, { value: 'weekly', label: '每周' }]}
            accentColor={t.ok} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} ariaLabel="定时测速" />
        </SettingRow>
      </Panel>

      <Panel title="更新自建订阅">
        <SettingRow label="上传优选结果" hint="开启后，会上传结果并写入自建订阅，仅更新其中符合条件的线路。">
          <MiniSwitch checked={syncSub} label="上传优选结果" onChange={v => {
            if (v && !uploadBase.trim()) {
              toast({ title: '还没有写回地址', description: '先在下面填写写回地址', tone: 'warn' });
              return;
            }
            if (v && !hasUploadKey) {
              toast({ title: '还没有上传密钥', description: '先在下面保存上传密钥', tone: 'warn' });
              return;
            }
            setSyncSub(v);
          }} />
        </SettingRow>
        <div className="border-t border-[var(--line)] py-2">
          <span className="mb-1.5 block text-[length:var(--fs-body)]">写回地址</span>
          <div className="flex items-center gap-2">
            <input data-testid="upload-base" value={upValue} onChange={e => { setUpDraft(e.target.value); setUpErr(null); }}
              onKeyDown={e => { if (e.key === 'Enter') void saveUpBase(); }}
              placeholder="https://sub.example.com"
              className="mono h-8 min-w-0 flex-1 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-2 text-[12px] outline-none focus:border-[var(--accent)]" />
            <button type="button" data-testid="upload-base-save" onClick={() => void saveUpBase()}
              disabled={upValue.trim() === uploadBase.trim()} className="btn h-8 shrink-0 text-[12px] disabled:opacity-50">保存</button>
          </div>
          {upErr
            ? <p role="alert" className="mt-1 text-[12px] text-[var(--bad)]">{upErr}</p>
            : <p className="mt-1 text-[12px] leading-relaxed text-[var(--muted)]">测速成功后只把前 5 个 IP 发送到 <span className="mono">{upValue ? `${upValue.replace(/\/$/, '')}/upload` : '{写回地址}/upload'}</span>；不会改本机订阅。</p>}
        </div>
        <div className="border-t border-[var(--line)] py-2">
          <span className="mb-1.5 block text-[length:var(--fs-body)]">上传密钥</span>
          <UploadKeyField />
        </div>
      </Panel>

      <details className="px-0.5 text-[12px] leading-relaxed text-[var(--muted)]" data-testid="cf-method">
        <summary className="cursor-pointer focus-visible:outline-2 focus-visible:outline-[var(--accent)]">测试方法与适用线路</summary>
        <div className="mt-[8px] space-y-[8px]">
          <p>本机直接测量 Cloudflare 官方地址的 TLS 握手耗时（穿透虚拟网卡代答），再用小文件下载结果排序。测试结果会随当前网络变化，不代表完整线路的访问表现。</p>
          <p>仅支持以域名连接的 VLESS + TLS + WS/gRPC 线路。固定 IP、REALITY 和 Hysteria2 线路不适用。符合条件的线路会生成名称带“优选1…5”的副本，原始线路保留。</p>
          <p>线路对比使用原始地址和第 1 个优选地址的直连 443 端口 TLS 握手耗时；非 443 端口不参与对比。此对比不测完整代理路径，也不能证明实际网页或下载一定更快。</p>
        </div>
      </details>
    </div>
  );
}
