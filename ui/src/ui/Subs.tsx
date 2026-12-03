import { useEffect, useRef, useState, type ReactNode } from 'react';
import { StyleSwitch } from './fluent';
import HoldButton from '../components/rb/HoldButton/HoldButton';
import type { Source } from '../data';
import { demo, type Preview } from '../backend';
import { AUTO_ID, DOWN_COPY, userMsg } from '../copy';
import { useApp } from '../store';
import type { Tok } from '../theme';
import { Check } from '../screens/Nodes';
import { TokenField } from '../screens/Settings';
import { Glass } from './Glass';
import { MsPill } from './Win';
import { Tip } from './shared';
import { ILock } from './icons';

/** 小标签：自己的 / 第三方 / 格式 / 不校验证书 */
export function Tag({ tone = 'muted', children }: { tone?: 'ok' | 'bad' | 'muted' | 'text'; children: ReactNode }) {
  const c = tone === 'ok' ? 'bg-[var(--ok-bg)] text-[var(--ok)]' : tone === 'bad' ? 'bg-[var(--bad-bg)] text-[var(--bad)]' : tone === 'text' ? 'bg-[var(--text)] text-[var(--bg)]' : 'bg-[var(--sel)] text-[var(--muted)]';
  return <span className={`inline-flex h-[18px] shrink-0 items-center rounded-[var(--r-ctrl)] px-1.5 text-[12px] font-medium whitespace-nowrap ${c}`}>{children}</span>;
}

export function MiniSwitch({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return <StyleSwitch checked={checked} onChange={onChange} label={label} />;
}

const Btn = ({ children, onClick, primary, disabled }: { children: ReactNode; onClick?: () => void; primary?: boolean; disabled?: boolean }) => (
  <button onClick={onClick} disabled={disabled}
    className={`shrink-0 disabled:opacity-50 ${primary ? 'btn-accent h-8 text-[12px]' : 'btn h-8 text-[12px]'}`}>{children}</button>
);

/** 第三方令牌：存在 Windows 凭据管理器，只能复制，不能在界面上显示明文。 */
function CredToken({ id, name }: { id: string; name: string }) {
  const { toast, copySource } = useApp();
  return (
    <div className="flex h-9 items-center gap-2.5 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--surface)] px-3">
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

/** 上传密钥：只写不读，在优选 IP 页的「结果同步」中管理。 */
export function UploadKeyField() {
  const { hasUploadKey, saveUploadKey, toast, askConfirm } = useApp();
  const [v, setV] = useState('');
  return (
    <div className="flex w-full items-center gap-2">
      <input type="password" value={v} onChange={e => setV(e.target.value)} placeholder={hasUploadKey ? '上传密钥已保存（重新输入可替换）' : '粘贴管理员给你的上传密钥'} autoComplete="off" spellCheck={false}
        className="fld mono h-8 min-w-0 flex-1 px-2.5 text-[12px] text-[var(--text)] outline-none placeholder:text-[var(--muted)]" />
      <Tip content="把密钥安全保存在这台电脑上"><Btn disabled={!v} onClick={async () => { if (await saveUploadKey(v.trim())) { setV(''); toast({ title: '上传密钥已保存', tone: 'ok' }); } }}>保存</Btn></Tip>
      {hasUploadKey && <Tip content="删掉已保存的上传密钥"><Btn onClick={async () => {
        if (!(await askConfirm('删除已保存的上传密钥？删除后「同步到订阅」会停摆，直到重新保存密钥。', '删除'))) return;
        if (await saveUploadKey(null)) toast({ title: '上传密钥已删除', tone: 'warn' });
      }}>删除</Btn></Tip>}
    </div>
  );
}

/** 编辑订阅：换链接或换正文，id 与开关都不变（配置方案里的引用因此仍然有效）。
 *  为了安全，这里不显示当前内容——只能整段替换。 */
function EditSourceDialog({ s, onClose }: { s: Source; onClose: () => void }) {
  const { editSource, toast } = useApp();
  const isUrl = s.origin === 'url';
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const save = async () => {
    if (!text.trim()) return;
    setBusy(true);
    const ok = await editSource(s.id, isUrl ? { url: text.trim() } : { body: text });
    setBusy(false);
    if (ok) {
      toast({ title: `${s.name} 已更新`, description: '线路已按新的内容重建', tone: 'ok' });
      onClose();
    }
  };
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-6" role="dialog" aria-modal="true" aria-label={`编辑 ${s.name}`}
      onKeyDown={e => { if (e.key === 'Escape') onClose(); }}>
      <div className="w-full max-w-[540px] rounded-[var(--r-card)] border border-[var(--line2)] bg-[var(--surface)] p-4 shadow-[0_24px_64px_-24px_rgba(0,0,0,0.55)]">
        <div className="text-[14px] font-semibold">编辑「{s.name}」</div>
        <div className="mt-1 text-[12px] leading-relaxed text-[var(--muted)]">
          {isUrl
            ? '粘贴新的订阅链接。保存后会立刻重新拉取，线路按新内容重建；开关和配置方案里的引用保持不变。'
            : '粘贴新的线路列表（分享链接或 Clash YAML）。保存后按新内容重建线路；开关和配置方案里的引用保持不变。'}
          <br />为了安全，这里不显示当前内容，只能整段替换。
        </div>
        {isUrl ? (
          <input autoFocus value={text} onChange={e => setText(e.target.value)} placeholder="https://…"
            aria-label="新的订阅链接" spellCheck={false}
            onKeyDown={e => { if (e.key === 'Enter') void save(); }}
            className="fld mono mt-3 h-9 w-full px-2.5 text-[12.5px] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
        ) : (
          <textarea autoFocus value={text} onChange={e => setText(e.target.value)} rows={9}
            placeholder="vless://… 或 Clash YAML" aria-label="新的线路内容" spellCheck={false}
            className="fld mono mt-3 w-full resize-y px-2.5 py-2 text-[12.5px] leading-relaxed text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
        )}
        <div className="mt-3 flex items-center justify-end gap-2">
          <Btn onClick={onClose}>取消</Btn>
          <Btn primary disabled={!text.trim() || busy} onClick={() => void save()}>{busy ? '保存中…' : '保存并更新'}</Btn>
        </div>
      </div>
    </div>
  );
}

export function SourceCard({ s }: { s: Source }) {
  const { t, patchSource, removeSource, refreshSource, toast, askConfirm } = useApp();
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const detailsId = `source-details-${s.id}`;
  const hb = { holdTime: 1500, releaseTime: 200, pressScale: 0.98, wave: true, waveAmplitude: 5, glow: false, size: 'sm' as const, radius: 4,
    fillDirection: 'right' as const, resetAfter: 1200, backgroundColor: t.surface, className: 'shadow-[inset_0_0_0_1px_var(--line2)]!', fillColor: t.bad, textColor: t.text, fillTextColor: '#FFFCF6' };
  return (
    <div className="rounded-[var(--r-card)] border border-[var(--line)] bg-[var(--bg)]" data-testid="source-card" data-source-id={s.id}>
      <div className="flex items-center gap-3 px-4">
        <button type="button" aria-expanded={expanded} aria-controls={detailsId} data-testid="source-toggle" data-source-id={s.id}
          onClick={() => { setExpanded(!expanded); setEditing(false); }}
          className="flex min-h-[64px] min-w-0 flex-1 items-center gap-[12px] rounded-[var(--r-ctrl)] py-[12px] text-left focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[var(--accent)]">
          <svg aria-hidden="true" className="shrink-0 text-[var(--muted)]" width="16" height="16" viewBox="0 0 16 16" fill="none">
            <path d={expanded ? 'm4 6 4 4 4-4' : 'm6 4 4 4-4 4'} stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span className="flex min-w-0 flex-1 flex-col gap-1">
            <span className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="min-w-0 truncate text-[14px] font-semibold leading-5">{s.name}</span>
              {s.kind === 'self' ? <Tag tone="ok">自建 VPS</Tag> : <Tag>第三方</Tag>}
              <Tag>{s.origin === 'url' ? '订阅链接' : s.format}</Tag>
              {!s.enabled && <Tag>已停用</Tag>}
            </span>
            <span className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] leading-4 text-[var(--muted)]">
              <span className="tnum">{s.count} 条线路</span><span>·</span><span>{s.updated}更新</span>
            </span>
            {s.lastError && <span className="break-all text-[12px] leading-4 text-[var(--bad)]">上次更新失败：{s.lastError}</span>}
          </span>
        </button>
        <div className="shrink-0">
          <MiniSwitch checked={s.enabled} onChange={v => patchSource(s.id, { enabled: v })} label={`启用 ${s.name}`} />
        </div>
      </div>
      {expanded && (
        <div id={detailsId} data-testid="source-details" className="flex flex-col gap-3 border-t border-[var(--line)] p-4">
          <div className="flex flex-wrap items-center justify-end gap-2">
            {s.origin === 'url' && <Btn disabled={busy} onClick={async () => { setBusy(true); const r = await refreshSource(s.id); setBusy(false); if (r !== undefined) toast({ title: `${s.name} 已更新`, tone: 'ok' }); }}>{busy ? '更新中…' : '立即更新'}</Btn>}
            <Btn onClick={() => setEditing(true)}>编辑</Btn>
          </div>
          {(s.expire || s.skipped || s.traffic) && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-[var(--muted)]">
              {s.expire && <span className="tnum">{s.expire} 到期</span>}
              {s.skipped && <span>{s.skipped}</span>}
              {s.traffic && <span className="ml-auto"><Traffic s={s} /></span>}
            </div>
          )}
          <div className="flex flex-col gap-2">
            {s.url ? (
              <div className="flex h-9 items-center gap-3 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--surface)] px-3" data-copy={s.url ?? undefined} data-copy-label="复制地址">
                <span className="mono min-w-0 flex-1 truncate text-[12.5px]">{s.url.replace(/•+$/, '')}<span className="text-[var(--muted)]">••••••••</span></span>
              </div>
            ) : <div className="text-[11.5px] text-[var(--muted)]">粘贴导入的线路（没有订阅链接，不能自动更新）</div>}
            {s.url && (s.own ? <TokenField id={s.id} /> : <CredToken id={s.id} name={s.id} />)}
          </div>
          {editing && <EditSourceDialog s={s} onClose={() => setEditing(false)} />}
          <div className="flex flex-col gap-3 border-t border-[var(--line)] pt-3">
            {s.own ? (
              <p className="text-[11.5px] leading-relaxed text-[var(--muted)]">自建 VPS（支持添加多个）：始终参与自动选择，且所有符合条件的 WS/gRPC 线路均可开启本地 CF IP 优选。</p>
            ) : (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
                <Check label="参与自动选择" checked={s.auto} onChange={v => patchSource(s.id, { auto: v })} />
                <Check label="允许不安全的线路" checked={s.allowInsecure} onChange={async v => {
                  if (!v) { patchSource(s.id, { allowInsecure: false }); return; }
                  const ok = await askConfirm(`将打开 ${s.insecureCount} 条不安全的线路（无法确认对方服务器身份）。这些线路只能手动选，不会自动选用。确定打开吗？`, '仍然打开');
                  if (ok) patchSource(s.id, { allowInsecure: true });
                }} />
              </div>
            )}
            <div className="flex items-center justify-between gap-3">
              <div className="text-[11.5px] leading-relaxed text-[var(--muted)]">
                仅删除「{s.name}」及该来源的线路和本地订阅链接，不影响其他订阅。按住约 1.5 秒确认。
              </div>
              <span className="shrink-0">
                <HoldButton {...hb} doneLabel="已删除" onHold={async () => {
                  if ((await removeSource(s.id)) !== undefined) toast({ title: `已删除 ${s.name}`, description: '该来源的线路和本地订阅链接已删除，其他订阅不受影响', tone: 'warn' });
                }}>删除订阅</HoldButton>
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/** 添加订阅：粘贴地址 / 分享链接 / Clash YAML → 识别格式 → 预览 → 导入。实底弹窗（里面有大量文字和输入框，不用玻璃）。 */
const EMPTY_PV: Preview = { format: '无法识别', ok: 0, protos: [], skipped: [], insecure: 0, ignored: [], error: null, suggestedName: null };

export function AddSubDialog() {
  const { addOpen } = useApp();
  if (addOpen === null) return null;
  return <AddSubDialogInner key={addOpen} initial={addOpen} />;
}

function AddSubDialogInner({ initial }: { initial: string }) {
  const { setAddOpen, toast, previewImport, importSource } = useApp();
  const [text, setText] = useState(initial);
  const [name, setName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [pv, setPv] = useState<Preview>(EMPTY_PV);
  const [checking, setChecking] = useState(false);
  const [importing, setImporting] = useState(false);
  // Import type is an explicit choice every time; the last one is only a preselection.
  const [kind, setKind] = useState<'self' | 'third'>(() => (localStorage.getItem('ofvpn.addKind') === 'self' ? 'self' : 'third'));
  const asOwn = kind === 'self';
  // Escape 关闭 + 焦点管理
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const textRef = useRef<HTMLTextAreaElement | null>(null);
  useEffect(() => {
    textRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setAddOpen(null);
        return;
      }
      if (e.key !== 'Tab') return;
      const root = dialogRef.current;
      if (!root) return;
      const items = Array.from(
        root.querySelectorAll<HTMLElement>('button:not([disabled]), input:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'),
      );
      if (items.length === 0) return;
      const first = items[0], last = items[items.length - 1];
      const active = document.activeElement;
      const inside = active instanceof HTMLElement && root.contains(active);
      if (e.shiftKey && (!inside || active === first)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && (!inside || active === last)) {
        e.preventDefault();
        first.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [setAddOpen]);
  // real parser (Rust), debounced; URLs are fetched once by the backend for the preview
  const seq = useRef(0);
  useEffect(() => {
    const my = ++seq.current;
    const v = text.trim();
    if (!v) return;
    const f = requestAnimationFrame(() => { if (seq.current === my) setChecking(true); });
    const h = window.setTimeout(() => {
      previewImport(v, asOwn).then(p => { if (seq.current === my) { setPv(p); setChecking(false); } },
        e => { if (seq.current === my) { setPv({ ...EMPTY_PV, error: userMsg(e) }); setChecking(false); } });
    }, /^https?:\/\//.test(v) ? 700 : 250);
    return () => { cancelAnimationFrame(f); clearTimeout(h); };
  }, [text, previewImport, asOwn]);
  const effectivePv = text.trim() ? pv : EMPTY_PV;
  const effectiveChecking = text.trim() ? checking : false;
  const effectiveName = nameTouched ? name : (effectivePv.suggestedName ?? (effectivePv.format === '分享链接' ? '分享的线路' : ''));
  const close = () => setAddOpen(null);
  const doImport = async () => {
    setImporting(true);
    try {
      const n = effectiveName.trim();
      const r = await importSource(text.trim(), asOwn, n || undefined);
      close();
      toast({ title: `已导入 ${n || '新订阅'} · ${r.ok} 条线路`, description: asOwn ? '自建 VPS：默认参与自动选择' : '默认不参与自动选择，可在订阅管理中打开', tone: 'ok' });
      if (r.skipped.length) setTimeout(() => toast({ title: `有 ${r.skipped.length} 条线路这次用不了，已略过`, tone: 'warn' }), 350);
      if (r.insecure) setTimeout(() => toast({ title: `${r.insecure} 条不安全的线路已略过`, description: '无法确认对方服务器身份。可以在该订阅里单独打开，打开前会先问你', tone: 'warn' }), 700);
    } catch (e) {
      toast({ title: userMsg(e, '导入失败'), tone: 'bad' });
    } finally { setImporting(false); }
  };
  const recognised = effectivePv.format !== '无法识别' && !effectivePv.error;
  return (
    <div className="absolute inset-0 z-50 flex items-center justify-center bg-[rgba(8,9,12,0.42)]" onClick={close}>
      <div ref={dialogRef} role="dialog" aria-modal="true" aria-label="添加订阅" onClick={e => e.stopPropagation()}
        className="w-[560px] rounded-[var(--r-card)] border border-[var(--line2)] bg-[var(--elevated)] p-5" style={{ boxShadow: "var(--shadow)" }}>
        <div className="flex items-center justify-between">
          <div className="text-[20px] font-semibold">添加订阅</div>
          <button onClick={close} aria-label="关闭" className="grid h-7 w-7 place-items-center rounded-[var(--r-ctrl)] text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]">✕</button>
        </div>
        <div className="mt-1 text-[12.5px] text-[var(--muted)]">粘贴订阅地址、分享链接（vmess / vless / trojan / ss / hy2 / tuic，支持 base64）或 Clash / mihomo YAML。</div>
        <div className="mt-3 flex gap-1.5 text-[11.5px]">
          {demo && ([['url', '示例：订阅地址'], ['yaml', '示例：Clash YAML'], ['links', '示例：分享链接']] as const).map(([k, l]) => (
            <button key={k} onClick={() => setText(demo!.samples[k])} className="h-6 rounded-[var(--r-ctrl)] bg-[var(--sel)] px-2 text-[var(--muted)] hover:text-[var(--text)]">{l}</button>
          ))}
        </div>
        <textarea ref={textRef} value={text} onChange={e => setText(e.target.value)} spellCheck={false} placeholder="https://… 或 vmess://… 或 proxies:"
          className="fld mono scroll-thin mt-2 h-[132px] w-full resize-none px-3 py-2 text-[12px] leading-[1.55] text-[var(--text)] outline-none" />

        <div className="mt-3 rounded-[var(--r-card)] border border-[var(--line)] bg-[var(--surface)] px-3.5 py-3">
          <div className="flex items-center gap-2 text-[12.5px]">
            <span className="text-[var(--muted)]">识别为</span>
            <Tag tone={recognised ? 'text' : 'muted'}>{effectiveChecking ? '识别中…' : effectivePv.error ? '无法导入' : effectivePv.format}</Tag>
            {effectivePv.format === '订阅地址' && !effectiveChecking && !effectivePv.error && <span className="text-[11.5px] text-[var(--muted)]">已试拉取一次</span>}
            {effectivePv.error && !effectiveChecking && <span className="truncate text-[11.5px] text-[var(--bad)]">{effectivePv.error}</span>}
            {recognised && <span className="ml-auto text-[13px] font-semibold tnum">将导入 {effectivePv.ok} 条线路</span>}
          </div>
          {recognised && (
            <>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {effectivePv.protos.map(([p, n]) => <Tag key={p}>{p} {n}</Tag>)}
                {effectivePv.insecure > 0 && <Tag tone="bad">不安全的线路 {effectivePv.insecure} · 默认略过</Tag>}
              </div>
              {(effectivePv.skipped.length > 0 || effectivePv.ignored.length > 0) && (
                <div className="mt-2 flex flex-col gap-0.5 text-[11.5px] text-[var(--muted)]">
                  {effectivePv.skipped.length > 0 && <span><span className="text-[var(--warn)]">有 {effectivePv.skipped.length} 条线路这次用不了，已略过</span></span>}
                  {effectivePv.ignored.length > 0 && <span>忽略：对方订阅里的{effectivePv.ignored.join('、')}</span>}
                </div>
              )}
            </>
          )}
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2 text-[12px]">
          <span className="text-[var(--muted)]">类型</span>
          {(['self', 'third'] as const).map(k => (
            <button key={k} type="button" aria-pressed={kind === k} data-testid={`add-kind-${k}`}
              onClick={() => { setKind(k); localStorage.setItem('ofvpn.addKind', k); }}
              className={`h-7 rounded-[var(--r-ctrl)] px-2.5 ${kind === k ? 'bg-[var(--sel)] font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}>
              {k === 'self' ? '自建 VPS' : '第三方'}
            </button>
          ))}
          <span className="min-w-0 flex-1 truncate text-[11.5px] text-[var(--muted)]">
            {kind === 'self' ? '你自己的 VPS：默认参与自动选择，可查看/复制链接' : '别人的订阅：默认不参与自动选择，链接仅脱敏显示'}
          </span>
        </div>
        <div className="mt-3 flex items-center gap-3">
          <span className="shrink-0 text-[12.5px] text-[var(--muted)]">名称</span>
          <input value={effectiveName} maxLength={40} onChange={e => { setName(e.target.value); setNameTouched(true); }} className="fld h-8 flex-1 px-2.5 text-[14px] text-[var(--text)] outline-none" />
        </div>

        <div className="mt-3 flex items-start gap-2 rounded-[var(--r-card)] bg-[var(--sel)] px-3 py-2 text-[12px] leading-relaxed text-[var(--muted)]">
          <span className="mt-[2px] shrink-0"><ILock /></span>
          <span>只导入线路，对方的规则不用。{DOWN_COPY}新订阅默认不参与自动换线，订阅链接只存在这台电脑上。</span>
        </div>

        <div className="mt-4 flex justify-end gap-2">
          <Btn onClick={close}>取消</Btn>
          <Btn primary disabled={!recognised || effectivePv.ok === 0 || effectiveChecking || importing} onClick={doImport}>{importing ? '导入中…' : '导入'}</Btn>
        </div>
      </div>
    </div>
  );
}

/**
 * 浮层提示上的按钮：颜色直接来自主题对象，不用 `.btn` 的 CSS 变量。
 *
 * 玻璃卡片里的 `backdrop-filter` 子树在换主题时不会重新解析 `var(--surface)`（Chromium 的老
 * 问题：首帧是浅色、之后切到深色，按钮会一直停在浅色上，白字看不清）。内联颜色是绘制时求值的，
 * 不走那条缓存路径。
 */
function PromptBtn({ children, onClick, primary, disabled, t }: {
  children: ReactNode; onClick?: () => void; primary?: boolean; disabled?: boolean; t: Tok;
}) {
  return (
    <button onClick={onClick} disabled={disabled}
      className="h-8 shrink-0 rounded-[var(--r-ctrl)] px-3 text-[12px] font-medium disabled:opacity-50"
      style={primary
        ? { background: t.text, color: t.bg }
        : { background: t.elevated, color: t.text, boxShadow: `inset 0 0 0 1px ${t.line}` }}>
      {children}
    </button>
  );
}

/** 剪贴板提示：只在窗口获得焦点时读一次；液态玻璃小提示（浮层，不叠在其他玻璃上）。不自动导入。 */
export function ClipPrompt() {
  const { clip, dismissClip, takeClip, t } = useApp();
  if (!clip) return null;
  return (
    <div className="pointer-events-auto mt-2" role="status" aria-live="polite">
      <Glass w={356} h="auto" r={12} tint="card">
        <div className="flex w-full items-center gap-3 px-1.5 py-0.5">
          <div className="min-w-0 flex-1">
            <div className="text-[13px] font-semibold">{clip.kind === 'url' ? '检测到订阅链接，要导入吗？' : clip.kind === 'clash' ? '检测到配置，要导入线路吗？' : '检测到分享链接，要导入吗？'}</div>
            <div className="mono mt-0.5 truncate text-[11px] text-[var(--muted)]">{clip.hint}</div>
          </div>
          <PromptBtn t={t} onClick={dismissClip}>忽略</PromptBtn>
          <PromptBtn t={t} primary onClick={takeClip}>导入</PromptBtn>
        </div>
      </Glass>
    </div>
  );
}

/** 深链提示：浏览器里点了 clash:// / ofvpn:// 链接。链接来自网页，所以先问一句再导入。 */
export function LinkPrompt() {
  const { linkOffer, acceptLink, dismissLink, toast, t } = useApp();
  const [busy, setBusy] = useState(false);
  if (!linkOffer) return null;
  const go = async () => {
    setBusy(true);
    const pv = await acceptLink();
    setBusy(false);
    if (pv) {
      toast({
        title: `已添加订阅${linkOffer.name ? `「${linkOffer.name}」` : ''}`,
        description: pv.ok ? `${pv.ok} 条线路` : undefined,
        tone: 'ok',
      });
    }
  };
  return (
    <div className="pointer-events-auto mt-2" role="status" aria-live="polite" data-testid="link-prompt">
      <Glass w={380} h="auto" r={12} tint="card">
        <div className="flex w-full items-center gap-3 px-1.5 py-0.5">
          <div className="min-w-0 flex-1">
            <div className="text-[13px] font-semibold">
              {linkOffer.own ? '要添加为自建 VPS 订阅吗？' : '要添加这个订阅吗？'}
            </div>
            <div className="mono mt-0.5 truncate text-[11px] text-[var(--muted)]" title={linkOffer.masked}>{linkOffer.masked}</div>
            <div className="mt-0.5 truncate text-[11px] text-[var(--muted)]">
              {linkOffer.host}{linkOffer.name ? ` · ${linkOffer.name}` : ''}{linkOffer.own ? ' · 自建' : ''}
            </div>
          </div>
          <PromptBtn t={t} onClick={() => void dismissLink()}>忽略</PromptBtn>
          <PromptBtn t={t} primary disabled={busy} onClick={() => void go()}>{busy ? '添加中…' : '添加'}</PromptBtn>
        </div>
      </Glass>
    </div>
  );
}

/** 节点解析兜底确认：境外加密 DNS 全不可达、又没有缓存钉扎时，问一次是否允许用国内加密 DNS
 *  解析节点域名。只影响节点地址；通用 DNS 策略（境外域名走隧道解析）不变。 */
export function DnsFallbackPrompt() {
  const { dnsFallbackOffer, answerDnsFallback, t } = useApp();
  if (!dnsFallbackOffer) return null;
  return (
    <div className="pointer-events-auto mt-2" role="alertdialog" aria-live="assertive" data-testid="dns-fallback-prompt">
      <Glass w={356} h="auto" r={12} tint="card">
        <div className="w-full px-1.5 py-1">
          <div className="text-[13px] font-semibold">境外加密 DNS 不可达，要用国内加密 DNS 解析节点地址吗？</div>
          <div className="mt-1 text-[11px] leading-relaxed text-[var(--muted)]">
            {dnsFallbackOffer.hosts} 个节点域名无法通过 1.1.1.1 / 8.8.8.8 等境外加密 DNS 解析。
            允许后本次改由阿里 DNS（223.5.5.5）解析——国内 DNS 服务商将可见这些节点域名。
            只影响节点地址；其它域名仍走隧道内解析。连接建立后会自动经隧道重新解析替换。
          </div>
          <div className="mt-2 flex items-center justify-end gap-2">
            <PromptBtn t={t} onClick={() => void answerDnsFallback(false, false)}>拒绝</PromptBtn>
            <PromptBtn t={t} onClick={() => void answerDnsFallback(true, false)}>本次允许</PromptBtn>
            <PromptBtn t={t} primary onClick={() => void answerDnsFallback(true, true)}>始终允许</PromptBtn>
          </div>
        </div>
      </Glass>
    </div>
  );
}

/** 线路列表按来源分组。第一行是自动选择。 */
export function SourceGroupedList({ compact = false }: { compact?: boolean }) {
  const { sources, patchSource, nodes, extNodes, nodeId, selectedId, autoMode, setNodeId, conn, toast } = useApp();
  return (
    <div className="flex flex-col gap-3">
      <Tip content="自己挑一条能用的，坏了会自动换">
        <button type="button" onClick={() => setNodeId(AUTO_ID)}
          className={`flex h-9 w-full items-center gap-2 rounded-[var(--r-ctrl)] px-2.5 text-left ${autoMode ? 'bg-[var(--sel)]' : 'hover:bg-[var(--hover)]'}`}>
          <span className="text-[13.5px] font-medium">自动选择（推荐）</span>
          {autoMode && <span className="text-[11px] text-[var(--ok)]">· 当前</span>}
        </button>
      </Tip>
      {sources.filter(s => s.enabled).map(s => {
        const list = s.own ? nodes.map(n => ({ id: n.id, city: n.city, proto: n.group, ms: n.ms, insecure: false, skipped: n.skipped, skipReason: n.skipReason })) : extNodes.filter(n => n.src === s.id);
        const shown = compact && s.own ? list.slice(0, 4) : list;
        return (
          <div key={s.id}>
            <div className="mb-1 flex h-8 items-center gap-2 px-1">
              <span className="text-[13px] font-semibold">{s.name}</span>
              {s.own ? <Tag tone="ok">自己的</Tag> : <Tag>第三方</Tag>}
              <span className="tnum text-[11.5px] text-[var(--muted)]">{list.length} 条</span>
              <span className="ml-auto flex items-center gap-2 text-[11.5px] text-[var(--muted)]">
                {s.own ? '自动选择，坏了会自动换' : (<><Tip content="这条订阅的线路可以自动换线"><span>参与自动选择</span></Tip><MiniSwitch checked={s.auto} onChange={v => patchSource(s.id, { auto: v })} label={`${s.name} 参与自动选择`} /></>)}
              </span>
            </div>
            <div className="flex flex-col gap-0.5 rounded-[var(--r-card)] border border-[var(--line)] bg-[var(--surface)] p-1">
              {shown.map(n => {
                const skip = !!n.skipped;
                const on = n.id === nodeId;
                const picked = n.id === selectedId;
                return (
                  <Tip key={n.id} content={skip ? (n.skipReason ?? '这条线路这次用不了') : `详情：${n.proto}。延迟数字越小越快`}>
                  <button disabled={skip}
                    onClick={() => { if (skip) return; setNodeId(n.id); if (!s.own) toast({ title: `已手动切换到 ${s.name} · ${n.city}`, description: '自动换线已暂停，要恢复请改回自动', tone: 'ok' }); }}
                    className={`flex h-9 w-full items-center gap-2 rounded-[var(--r-ctrl)] px-2.5 text-left transition-colors duration-150 ${picked || on ? 'bg-[var(--sel)]' : 'hover:bg-[var(--hover)]'} ${skip ? 'cursor-not-allowed' : ''}`}>
                    <span className={`text-[13.5px] font-medium ${skip ? 'text-[var(--muted)]' : ''}`}>{n.city}</span>
                    {n.insecure && <Tag tone="bad">不安全</Tag>}
                    {skip && !n.insecure && n.skipReason && <span className="truncate text-[11px] text-[var(--muted)]">{n.skipReason}</span>}
                    {on && conn === 'on' && <span className="text-[11px] text-[var(--ok)]">· 使用中</span>}
                    <span className="ml-auto flex items-center gap-2">
                      {!s.own && !skip && !s.auto && <span className="text-[11px] text-[var(--muted)]">仅手动</span>}
                      {skip ? <span className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--sel)] px-2 text-[11.5px] text-[var(--muted)]">已略过</span>
                        : <MsPill ms={conn === 'down' ? null : n.ms} dim={!s.own && !s.auto} />}
                    </span>
                  </button>
                  </Tip>
                );
              })}
              {compact && s.own && list.length > shown.length && <div className="px-2.5 py-1.5 text-[11.5px] text-[var(--muted)]">还有 {list.length - shown.length} 条 · 切到「全部」查看</div>}
            </div>
          </div>
        );
      })}
    </div>
  );
}
