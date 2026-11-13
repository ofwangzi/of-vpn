import { useEffect, useRef, useState, type ReactNode } from 'react';
import SquishSwitch from '../components/rb/SquishSwitch/SquishSwitch';
import HoldButton from '../components/rb/HoldButton/HoldButton';
import type { Source } from '../data';
import { demo, type Preview } from '../backend';
import { useApp } from '../store';
import { Check } from '../screens/Nodes';
import { TokenField } from '../screens/Settings';
import { Glass } from './Glass';
import { MsPill } from './Win';
import { ILock, IWarn } from './icons';

/** 小标签：自己的 / 第三方 / 格式 / 不校验证书 */
export function Tag({ tone = 'muted', children }: { tone?: 'ok' | 'bad' | 'muted' | 'text'; children: ReactNode }) {
  const c = tone === 'ok' ? 'bg-[var(--ok-bg)] text-[var(--ok)]' : tone === 'bad' ? 'bg-[var(--bad-bg)] text-[var(--bad)]' : tone === 'text' ? 'bg-[var(--text)] text-[var(--bg)]' : 'bg-[var(--sel)] text-[var(--muted)]';
  return <span className={`inline-flex h-[18px] shrink-0 items-center rounded-[6px] px-1.5 text-[10.5px] font-medium whitespace-nowrap ${c}`}>{children}</span>;
}

export function MiniSwitch({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  const { t } = useApp();
  return <SquishSwitch checked={checked} onChange={onChange} width={38} height={22} radius={11} speed={60} stretch={24} hoverScale={1.03} colorDuration={240}
    trackColor={t.track} trackOnColor={t.trackOn} thumbColor={t.elevated} thumbOnColor={t.bg} ariaLabel={label} />;
}

const Btn = ({ children, onClick, primary, disabled }: { children: ReactNode; onClick?: () => void; primary?: boolean; disabled?: boolean }) => (
  <button onClick={onClick} disabled={disabled}
    className={`h-8 shrink-0 rounded-[10px] px-3 text-[12.5px] font-medium transition-[filter,background] duration-150 disabled:opacity-40 ${primary
      ? 'bg-[var(--text)] text-[var(--bg)] hover:brightness-110' : 'border border-[var(--line2)] bg-[var(--surface)] text-[var(--text)] hover:bg-[var(--elevated)]'}`}>{children}</button>
);

/** 第三方令牌：存在 Windows 凭据管理器，只能复制，不能在界面上显示明文。 */
function CredToken({ id, name }: { id: string; name: string }) {
  const { toast, copySource } = useApp();
  return (
    <div className="flex h-9 items-center gap-2.5 rounded-lg border border-[var(--line2)] bg-[var(--surface)] px-3">
      <span className="text-[var(--muted)]"><ILock /></span>
      <span className="mono tracking-[0.12em] text-[12.5px] text-[var(--muted)]">••••••••••••••••</span>
      <span className="truncate text-[11.5px] text-[var(--muted)]">Windows 凭据管理器 · ofVPN/{name}</span>
      <button onClick={async () => { if ((await copySource(id)) !== undefined) toast({ title: '订阅地址已复制', description: '30 秒后从剪贴板清除', tone: 'ok' }); }}
        className="ml-auto shrink-0 text-[12px] text-[var(--muted)] hover:text-[var(--text)]">复制</button>
    </div>
  );
}

function Traffic({ s }: { s: Source }) {
  if (!s.traffic) return null;
  const pct = Math.min(100, (s.traffic.used / s.traffic.total) * 100);
  return (
    <div className="flex items-center gap-2.5">
      <div className="h-[4px] w-[120px] overflow-hidden rounded-full bg-[var(--track)]"><div className="h-full rounded-full bg-[var(--text)] opacity-70" style={{ width: `${pct}%` }} /></div>
      <span className="tnum text-[11.5px] text-[var(--muted)]">已用 {s.traffic.used} / {s.traffic.total} GB</span>
    </div>
  );
}

/** 上传密钥（同步到订阅用）：只写不读，存凭据管理器。 */
function UploadKeyField() {
  const { hasUploadKey, saveUploadKey, toast } = useApp();
  const [v, setV] = useState('');
  return (
    <div className="flex w-full items-center gap-2">
      <input type="password" value={v} onChange={e => setV(e.target.value)} placeholder={hasUploadKey ? '上传密钥已保存（重新输入可替换）' : '上传密钥（hex，至少 32 位）'} autoComplete="off" spellCheck={false}
        className="mono h-8 min-w-0 flex-1 rounded-[9px] border border-[var(--line2)] bg-[var(--bg)] px-2.5 text-[12px] text-[var(--text)] outline-none placeholder:text-[var(--muted)]" />
      <Btn disabled={!v} onClick={async () => { if (await saveUploadKey(v.trim())) { setV(''); toast({ title: '上传密钥已保存', description: '存在 Windows 凭据管理器', tone: 'ok' }); } }}>保存</Btn>
      {hasUploadKey && <Btn onClick={async () => { if (await saveUploadKey(null)) toast({ title: '上传密钥已删除', tone: 'warn' }); }}>删除</Btn>}
    </div>
  );
}

/** 设置 → 订阅：每个订阅源一张实底卡片。自己的永远第一。 */
export function SourceCard({ s }: { s: Source }) {
  const { t, patchSource, removeSource, refreshSource, toast, syncSub, setSyncSub, hasUploadKey } = useApp();
  const insecureN = s.insecureCount;
  const [busy, setBusy] = useState(false);
  const hb = { holdTime: 1500, releaseTime: 200, pressScale: 0.98, wave: true, waveAmplitude: 5, glow: false, size: 'sm' as const, radius: 10,
    fillDirection: 'right' as const, resetAfter: 1200, backgroundColor: t.surface, className: 'shadow-[inset_0_0_0_1px_var(--line2)]!', fillColor: t.bad, textColor: t.text, fillTextColor: '#FFFCF6' };
  return (
    <div className={`rounded-[10px] border border-[var(--line)] bg-[var(--bg)] px-3.5 py-3 transition-opacity duration-200 ${s.enabled ? '' : 'opacity-60'}`}>
      <div className="flex items-center gap-2">
        <span className="text-[14px] font-semibold">{s.name}</span>
        {s.own ? <Tag tone="ok">自己的</Tag> : <Tag>第三方</Tag>}
        <Tag>{s.format}</Tag>
        <div className="ml-auto flex items-center gap-2">
          {s.origin === 'url' && <Btn disabled={busy} onClick={async () => { setBusy(true); const r = await refreshSource(s.id); setBusy(false); if (r !== undefined) toast({ title: `${s.name} 已更新`, tone: 'ok' }); }}>{busy ? '更新中…' : '立即更新'}</Btn>}
          <MiniSwitch checked={s.enabled} onChange={v => patchSource(s.id, { enabled: v })} label={`启用 ${s.name}`} />
        </div>
      </div>
      <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-[var(--muted)]">
        <span className="tnum">{s.count} 个节点</span><span>·</span><span>{s.updated}更新</span>
        {s.expire && <><span>·</span><span className="tnum">{s.expire} 到期</span></>}
        {s.skipped && <><span>·</span><span>{s.skipped}</span></>}
        {s.lastError && <><span>·</span><span className="text-[var(--bad)]">上次更新失败：{s.lastError}</span></>}
        {s.traffic && <span className="ml-auto"><Traffic s={s} /></span>}
      </div>
      <div className="mt-2.5 flex flex-col gap-2">
        {s.url ? (
          <div className="flex h-9 items-center gap-3 rounded-lg border border-[var(--line2)] bg-[var(--surface)] px-3">
            <span className="mono min-w-0 flex-1 truncate text-[12.5px]">{s.url.replace(/•+$/, '')}<span className="text-[var(--muted)]">••••••••</span></span>
          </div>
        ) : <div className="text-[11.5px] text-[var(--muted)]">粘贴导入的节点（无订阅地址，不能自动更新）</div>}
        {s.url && (s.own ? <TokenField /> : <CredToken id={s.id} name={s.id} />)}
      </div>
      {s.own ? (
        <div className="mt-2.5 flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-[var(--line)] pt-2.5">
          <Check label="同步到订阅" checked={syncSub} onChange={v => { if (v && !hasUploadKey) toast({ title: '还没有上传密钥', description: '先在下面填写上传密钥，否则不会上传', tone: 'warn' }); setSyncSub(v); }} />
          <span className="text-[11.5px] text-[var(--muted)]">默认关闭。优选 IP、ISP 出口、同步到订阅只作用于自己的订阅。</span>
          {syncSub && <UploadKeyField />}
        </div>
      ) : (
        <div className="mt-2.5 flex flex-col gap-2 border-t border-[var(--line)] pt-2.5">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5">
            <Check label="参与自动选择" checked={s.auto} onChange={v => patchSource(s.id, { auto: v })} />
            <Check label="允许不校验证书的节点" checked={s.allowInsecure} onChange={v => patchSource(s.id, { allowInsecure: v })} />
            <span className="ml-auto"><HoldButton {...hb} doneLabel="已删除" onHold={async () => { if ((await removeSource(s.id)) !== undefined) toast({ title: `已删除 ${s.name}`, description: '凭据管理器里的令牌一并删除', tone: 'warn' }); }}>按住删除</HoldButton></span>
          </div>
          {s.allowInsecure && (
            <div className="flex items-start gap-2 rounded-[10px] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] px-3 py-2 text-[12px] text-[var(--bad)]" role="alert">
              <span className="mt-[1px] shrink-0"><IWarn /></span>
              <span className="text-[var(--text)] opacity-85"><b className="text-[var(--bad)]">有风险：</b>这个订阅里有 {insecureN} 个节点不校验证书，流量可能被中间人截获或篡改。开启后只能手动选用，仍不参与自动选择。</span>
            </div>
          )}
          <div className="text-[11.5px] text-[var(--muted)]">只导入节点，对方的规则、DNS 和脚本不用。第三方订阅没有 ISP 出口、优选 IP 和同步到订阅。</div>
        </div>
      )}
    </div>
  );
}

/** 添加订阅：粘贴地址 / 分享链接 / Clash YAML → 识别格式 → 预览 → 导入。实底弹窗（里面有大量文字和输入框，不用玻璃）。 */
const EMPTY_PV: Preview = { format: '无法识别', ok: 0, protos: [], skipped: [], insecure: 0, ignored: [], error: null, suggestedName: null };

export function AddSubDialog() {
  const { addOpen, setAddOpen, toast, previewImport, importSource, sources } = useApp();
  const [text, setText] = useState(addOpen ?? '');
  const [name, setName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [pv, setPv] = useState<Preview>(EMPTY_PV);
  const [checking, setChecking] = useState(false);
  const [importing, setImporting] = useState(false);
  // our own subscription can only be added when none exists yet; the first-run page adds it
  const hasOwn = sources.some(s => s.own);
  const [ownFlag, setOwnFlag] = useState(false);
  const isUrl = /^https:\/\/\S+$/.test(text.trim());
  const asOwn = ownFlag && isUrl && !hasOwn;
  useEffect(() => { if (addOpen !== null) { setText(addOpen); setNameTouched(false); } }, [addOpen]);
  // real parser (Rust), debounced; URLs are fetched once by the backend for the preview
  const seq = useRef(0);
  useEffect(() => {
    if (addOpen === null) return;
    const my = ++seq.current;
    const v = text.trim();
    if (!v) { setPv(EMPTY_PV); setChecking(false); return; }
    setChecking(true);
    const h = window.setTimeout(() => {
      previewImport(v, asOwn).then(p => { if (seq.current === my) { setPv(p); setChecking(false); } },
        e => { if (seq.current === my) { setPv({ ...EMPTY_PV, error: String(e) }); setChecking(false); } });
    }, /^https?:\/\//.test(v) ? 700 : 250);
    return () => clearTimeout(h);
  }, [text, addOpen, previewImport, asOwn]);
  useEffect(() => { if (!nameTouched) setName(pv.suggestedName ?? (pv.format === '分享链接' ? '分享的节点' : '')); }, [pv.suggestedName, pv.format, nameTouched]);
  if (addOpen === null) return null;
  const close = () => setAddOpen(null);
  const doImport = async () => {
    setImporting(true);
    try {
      const r = await importSource(text.trim(), asOwn, name.trim() || undefined);
      close();
      toast({ title: `已导入 ${name || '新订阅'} · ${r.ok} 个节点`, description: asOwn ? '自己的订阅：自动选择、优选 IP、ISP 出口可用' : '默认不参与自动选择，可在设置里打开', tone: 'ok' });
      if (r.skipped.length) setTimeout(() => toast({ title: `已跳过 ${r.skipped.length} 个节点`, description: `不支持：${[...new Set(r.skipped)].join('、')}`, tone: 'warn' }), 350);
      if (r.insecure) setTimeout(() => toast({ title: `${r.insecure} 个节点不校验证书，默认跳过`, description: '可在该订阅里单独允许，开启时会提示风险', tone: 'warn' }), 700);
    } catch (e) {
      toast({ title: '导入失败', description: String(e), tone: 'bad' });
    } finally { setImporting(false); }
  };
  const recognised = pv.format !== '无法识别' && !pv.error;
  return (
    <div className="absolute inset-0 z-50 flex items-center justify-center bg-[rgba(8,9,12,0.42)]" onClick={close}>
      <div role="dialog" aria-modal="true" aria-label="添加订阅" onClick={e => e.stopPropagation()}
        className="w-[560px] rounded-[14px] border border-[var(--line2)] bg-[var(--elevated)] p-5 shadow-[0_30px_80px_-24px_rgba(0,0,0,0.6)]">
        <div className="flex items-center justify-between">
          <div className="text-[16px] font-semibold">添加订阅</div>
          <button onClick={close} aria-label="关闭" className="grid h-7 w-7 place-items-center rounded-[8px] text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]">✕</button>
        </div>
        <div className="mt-1 text-[12.5px] text-[var(--muted)]">粘贴订阅地址、分享链接（vmess / vless / trojan / ss / hy2 / tuic，支持 base64）或 Clash / mihomo YAML。</div>
        <div className="mt-3 flex gap-1.5 text-[11.5px]">
          {demo && ([['url', '示例：订阅地址'], ['yaml', '示例：Clash YAML'], ['links', '示例：分享链接']] as const).map(([k, l]) => (
            <button key={k} onClick={() => setText(demo!.samples[k])} className="h-6 rounded-[7px] bg-[var(--sel)] px-2 text-[var(--muted)] hover:text-[var(--text)]">{l}</button>
          ))}
        </div>
        <textarea value={text} onChange={e => setText(e.target.value)} spellCheck={false} placeholder="https://… 或 vmess://… 或 proxies:"
          className="mono scroll-thin mt-2 h-[132px] w-full resize-none rounded-[10px] border border-[var(--line2)] bg-[var(--bg)] px-3 py-2 text-[11.5px] leading-[1.55] text-[var(--text)] outline-none focus:border-[var(--muted)]" />

        <div className="mt-3 rounded-[10px] border border-[var(--line)] bg-[var(--surface)] px-3.5 py-3">
          <div className="flex items-center gap-2 text-[12.5px]">
            <span className="text-[var(--muted)]">识别为</span>
            <Tag tone={recognised ? 'text' : 'muted'}>{checking ? '识别中…' : pv.error ? '无法导入' : pv.format}</Tag>
            {pv.format === '订阅地址' && !checking && !pv.error && <span className="text-[11.5px] text-[var(--muted)]">已试拉取一次</span>}
            {pv.error && !checking && <span className="truncate text-[11.5px] text-[var(--bad)]">{pv.error}</span>}
            {recognised && <span className="ml-auto text-[13px] font-semibold tnum">将导入 {pv.ok} 个节点</span>}
          </div>
          {recognised && (
            <>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {pv.protos.map(([p, n]) => <Tag key={p}>{p} {n}</Tag>)}
                {pv.insecure > 0 && <Tag tone="bad">不校验证书 {pv.insecure} · 默认跳过</Tag>}
              </div>
              {(pv.skipped.length > 0 || pv.ignored.length > 0) && (
                <div className="mt-2 flex flex-col gap-0.5 text-[11.5px] text-[var(--muted)]">
                  {pv.skipped.length > 0 && <span><span className="text-[var(--warn)]">跳过 {pv.skipped.length} 个</span>：{[...new Set(pv.skipped)].join('、')}（不支持）</span>}
                  {pv.ignored.length > 0 && <span>忽略：对方订阅里的{pv.ignored.join('、')}</span>}
                </div>
              )}
            </>
          )}
        </div>

        {!hasOwn && isUrl && <div className="mt-3"><Check label="这是我自己的 ofVPN 订阅（固定第一位，可用优选 IP / ISP 出口 / 同步）" checked={ownFlag} onChange={setOwnFlag} /></div>}
        <div className="mt-3 flex items-center gap-3">
          <span className="shrink-0 text-[12.5px] text-[var(--muted)]">名称</span>
          <input value={name} maxLength={40} onChange={e => { setName(e.target.value); setNameTouched(true); }} className="h-8 flex-1 rounded-[9px] border border-[var(--line2)] bg-[var(--bg)] px-2.5 text-[12.5px] text-[var(--text)] outline-none" />
        </div>

        <div className="mt-3 flex items-start gap-2 rounded-[10px] bg-[var(--sel)] px-3 py-2 text-[11.5px] leading-relaxed text-[var(--muted)]">
          <span className="mt-[2px] shrink-0"><ILock /></span>
          <span>只导入节点：对方的分流规则、DNS 和脚本一律忽略，继续使用 ofVPN 自己的防泄漏配置，任何时候都不会回落直连。新订阅默认不参与自动选择，令牌单独存在 Windows 凭据管理器。</span>
        </div>

        <div className="mt-4 flex justify-end gap-2">
          <Btn onClick={close}>取消</Btn>
          <Btn primary disabled={!recognised || pv.ok === 0 || checking || importing} onClick={doImport}>{importing ? '导入中…' : '导入'}</Btn>
        </div>
      </div>
    </div>
  );
}

/** 剪贴板提示：只在窗口获得焦点时读一次；液态玻璃小提示（浮层，不叠在其他玻璃上）。不自动导入。 */
export function ClipPrompt() {
  const { clip, dismissClip, takeClip } = useApp();
  if (!clip) return null;
  return (
    <div className="pointer-events-auto mt-2" role="status" aria-live="polite">
      <Glass w={356} h="auto" r={12} tint="card">
        <div className="flex w-full items-center gap-3 px-1.5 py-0.5">
          <div className="min-w-0 flex-1">
            <div className="text-[13px] font-semibold">{clip.kind === 'url' ? '检测到订阅链接，要导入吗？' : clip.kind === 'clash' ? '检测到 Clash 配置，要导入节点吗？' : '检测到分享链接，要导入吗？'}</div>
            <div className="mono mt-0.5 truncate text-[11px] text-[var(--muted)]">{clip.hint}</div>
          </div>
          <Btn onClick={dismissClip}>忽略</Btn>
          <Btn primary onClick={takeClip}>导入</Btn>
        </div>
      </Glass>
    </div>
  );
}

/** 节点列表按来源分组（实底列表）。第三方默认不参与自动选择；不校验证书的节点默认跳过。 */
export function SourceGroupedList({ compact = false }: { compact?: boolean }) {
  const { sources, patchSource, nodes, extNodes, nodeId, setNodeId, conn, toast } = useApp();
  return (
    <div className="flex flex-col gap-3">
      {sources.filter(s => s.enabled).map(s => {
        const list = s.own ? nodes.map(n => ({ id: n.id, city: n.city, proto: n.group, ms: n.ms, insecure: false, skipped: n.skipped, skipReason: n.skipReason })) : extNodes.filter(n => n.src === s.id);
        const shown = compact && s.own ? list.slice(0, 4) : list;
        return (
          <div key={s.id}>
            <div className="mb-1 flex h-8 items-center gap-2 px-1">
              <span className="text-[13px] font-semibold">{s.name}</span>
              {s.own ? <Tag tone="ok">自己的</Tag> : <Tag>第三方</Tag>}
              <span className="tnum text-[11.5px] text-[var(--muted)]">{list.length} 个</span>
              <span className="ml-auto flex items-center gap-2 text-[11.5px] text-[var(--muted)]">
                {s.own ? '自动选择 · 故障切换' : (<>参与自动选择<MiniSwitch checked={s.auto} onChange={v => patchSource(s.id, { auto: v })} label={`${s.name} 参与自动选择`} /></>)}
              </span>
            </div>
            <div className="flex flex-col gap-0.5 rounded-[12px] border border-[var(--line)] bg-[var(--surface)] p-1">
              {shown.map(n => {
                const skip = !!n.skipped;
                const on = n.id === nodeId;
                return (
                  <button key={n.id} disabled={skip} title={skip ? (n.skipReason ?? '已跳过') : undefined}
                    onClick={() => { if (skip) return; setNodeId(n.id); if (!s.own) toast({ title: `已手动切换到 ${s.name} · ${n.city}`, description: '第三方节点，断网保护照常生效', tone: 'ok' }); }}
                    className={`flex h-9 items-center gap-2 rounded-[9px] px-2.5 text-left transition-colors duration-150 ${on ? 'bg-[var(--sel)]' : 'hover:bg-[var(--hover)]'} ${skip ? 'cursor-not-allowed' : ''}`}>
                    <span className={`text-[13.5px] font-medium ${skip ? 'text-[var(--muted)]' : ''}`}>{n.city}</span>
                    <span className="text-[11px] text-[var(--muted)]">{n.proto}</span>
                    {n.insecure && <Tag tone="bad">不校验证书</Tag>}
                    {skip && !n.insecure && n.skipReason && <span className="truncate text-[11px] text-[var(--muted)]">{n.skipReason}</span>}
                    {on && conn === 'on' && <span className="text-[11px] text-[var(--ok)]">· 使用中</span>}
                    <span className="ml-auto flex items-center gap-2">
                      {!s.own && !skip && !s.auto && <span className="text-[11px] text-[var(--muted)]">仅手动</span>}
                      {skip ? <span className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--sel)] px-2 text-[11.5px] text-[var(--muted)]">已跳过</span>
                        : <MsPill ms={conn === 'down' ? null : n.ms} dim={!s.own && !s.auto} />}
                    </span>
                  </button>
                );
              })}
              {compact && s.own && list.length > shown.length && <div className="px-2.5 py-1.5 text-[11.5px] text-[var(--muted)]">还有 {list.length - shown.length} 个 · 切到「全部」查看</div>}
            </div>
          </div>
        );
      })}
    </div>
  );
}
