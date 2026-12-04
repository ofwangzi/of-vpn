import { useEffect, useRef, useState, type ReactNode } from 'react';
import { StyleSwitch } from './fluent';
import HoldButton from '../components/rb/HoldButton/HoldButton';
import type { Source } from '../data';
import { demo, type Preview } from '../backend';
import { DOWN_COPY, userMsg } from '../copy';
import { useApp } from '../store';
import type { Tok } from '../theme';
import { Check } from '../screens/Nodes';
import { Glass } from './Glass';
import { Dialog } from './kit';
import { ILock } from './icons';

/** 小标签：自建 VPS / 第三方 / 格式 / 风险提示 */
export function Tag({ tone = 'muted', children }: { tone?: 'ok' | 'bad' | 'muted' | 'text'; children: ReactNode }) {
  const c = tone === 'ok' ? 'bg-[var(--ok-bg)] text-[var(--ok)]' : tone === 'bad' ? 'bg-[var(--bad-bg)] text-[var(--bad)]' : tone === 'text' ? 'bg-[var(--text)] text-[var(--bg)]' : 'bg-[var(--sel)] text-[var(--muted)]';
  return <span className={`inline-flex h-[20px] shrink-0 items-center rounded-[var(--r-ctrl-inner)] px-1.5 text-[length:var(--fs-caption)] font-medium whitespace-nowrap ${c}`}>{children}</span>;
}

export function MiniSwitch({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return <StyleSwitch checked={checked} onChange={onChange} label={label} />;
}

const Btn = ({ children, onClick, primary, disabled }: { children: ReactNode; onClick?: () => void; primary?: boolean; disabled?: boolean }) => (
  <button type="button" onClick={onClick} disabled={disabled}
    className={`shrink-0 disabled:opacity-50 ${primary ? 'btn-accent' : 'btn'}`}>{children}</button>
);

/** 合并后的单行订阅地址/凭据栏：避免自建/第三方卡片里出现双份掩码框与重复复制按钮。 */
function SourceCredentialRow({ s }: { s: Source }) {
  const { revealSource, copySource, toast } = useApp();
  const [plain, setPlain] = useState<string | null>(null);
  const shown = plain !== null;
  const toggleReveal = async () => {
    if (shown) { setPlain(null); return; }
    try { setPlain(await revealSource(s.id)); }
    catch (e) { toast({ title: userMsg(e, '无法读取订阅链接'), tone: 'bad' }); }
  };
  useEffect(() => {
    if (!s.own || new URLSearchParams(location.search).get('reveal') !== '1') return;
    let dead = false;
    revealSource(s.id).then(v => { if (!dead) setPlain(v); }, () => {});
    return () => { dead = true; };
  }, [s.id, s.own, revealSource]);

  if (!s.url) {
    return <div className="text-[length:var(--fs-caption)] text-[var(--muted)]">粘贴导入的线路（没有订阅链接，不能自动更新）</div>;
  }

  return (
    <div className="flex h-[36px] items-center gap-2.5 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-3"
      data-copy={s.url} data-copy-label="复制订阅链接" data-selectable>
      <span className="shrink-0 text-[var(--muted)]"><ILock /></span>
      <span className="mono min-w-0 flex-1 truncate text-[length:var(--fs-caption)]">
        {shown ? plain : <>{s.url.replace(/•+$/, '')}<span className="text-[var(--muted)]">••••••••</span></>}
      </span>
      {!s.own && <span className="hidden shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)] sm:inline">凭据管理器已托管</span>}
      {s.own && (
        <button type="button" onClick={() => void toggleReveal()}
          className="tbtn shrink-0 text-[length:var(--fs-caption)] font-medium text-[var(--muted)] hover:text-[var(--text)]">
          {shown ? '隐藏' : '显示'}
        </button>
      )}
      <button type="button" onClick={async () => {
        if ((await copySource(s.id)) !== undefined) {
          toast({ title: '订阅链接已复制', description: '30 秒后从剪贴板清除', tone: 'ok' });
        }
      }} className="tbtn shrink-0 text-[length:var(--fs-caption)] font-medium text-[var(--accent)] hover:underline underline-offset-2">
        复制
      </button>
    </div>
  );
}

function Traffic({ s }: { s: Source }) {
  if (!s.traffic) return null;
  const pct = Math.min(100, (s.traffic.used / s.traffic.total) * 100);
  return (
    <div className="flex items-center gap-2.5">
      <div className="h-[5px] w-[120px] overflow-hidden rounded-full bg-[var(--track)]">
        <div className="h-full rounded-full bg-[var(--accent)]" style={{ width: `${pct}%` }} />
      </div>
      <span className="tnum text-[length:var(--fs-caption)] text-[var(--muted)]">已用 {s.traffic.used} / {s.traffic.total} GB</span>
    </div>
  );
}

/** 上传密钥：只写不读，在优选 IP 页的「自动化与订阅写回」中管理。 */
export function UploadKeyField() {
  const { hasUploadKey, saveUploadKey, toast, askConfirm } = useApp();
  const [v, setV] = useState('');
  return (
    <div className="flex w-full items-center gap-2">
      <input type="password" value={v} onChange={e => setV(e.target.value)} placeholder={hasUploadKey ? '上传密钥已保存（重新输入可替换）' : '粘贴管理员给你的上传密钥'} autoComplete="off" spellCheck={false}
        className="fld mono h-[32px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]" />
      <Btn disabled={!v} onClick={async () => { if (await saveUploadKey(v.trim())) { setV(''); toast({ title: '上传密钥已保存', tone: 'ok' }); } }}>保存</Btn>
      {hasUploadKey && (
        <Btn onClick={async () => {
          if (!(await askConfirm('删除已保存的上传密钥？删除后「上传优选结果」将暂停，直到重新保存密钥。', '删除', { danger: true }))) return;
          if (await saveUploadKey(null)) toast({ title: '上传密钥已删除', tone: 'warn' });
        }}>删除</Btn>
      )}
    </div>
  );
}

function EditSourceDialog({ s, onClose }: { s: Source; onClose: () => void }) {
  const { editSource, toast } = useApp();
  const isUrl = s.origin === 'url';
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const field = useRef<HTMLInputElement & HTMLTextAreaElement>(null);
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
    <Dialog title={`编辑「${s.name}」`} onClose={onClose} width={540} initialFocus={field}
      description={isUrl
        ? '粘贴新的订阅链接。保存后会立刻重新拉取，线路按新内容重建；开关和配置方案里的引用保持不变。'
        : '粘贴新的线路列表（分享链接或 Clash YAML）。保存后按新内容重建线路；开关和配置方案里的引用保持不变。'}
      footer={<>
        <Btn onClick={onClose}>取消</Btn>
        <Btn primary disabled={!text.trim() || busy} onClick={() => void save()}>{busy ? '保存中…' : '保存并更新'}</Btn>
      </>}>
      {isUrl ? (
        <input ref={field} value={text} onChange={e => setText(e.target.value)} placeholder="https://…"
          aria-label="新的订阅链接" spellCheck={false}
          onKeyDown={e => { if (e.key === 'Enter') void save(); }}
          className="fld mono h-[34px] w-full px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
      ) : (
        <textarea ref={field} value={text} onChange={e => setText(e.target.value)} rows={9}
          placeholder="vless://… 或 Clash YAML" aria-label="新的线路内容" spellCheck={false}
          className="fld mono w-full resize-y px-2.5 py-2 text-[length:var(--fs-caption)] leading-relaxed text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
      )}
      <p className="mt-[var(--sp-2)] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">为了安全，这里不显示当前内容，只能整段替换。</p>
    </Dialog>
  );
}

export function SourceCard({ s }: { s: Source }) {
  const { t, rCtrl, patchSource, removeSource, refreshSource, toast, askConfirm } = useApp();
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const detailsId = `source-details-${s.id}`;
  const hb = {
    holdTime: 1400, releaseTime: 180, pressScale: 0.98, wave: false, glow: false,
    size: 'sm' as const, radius: rCtrl, fillDirection: 'right' as const, resetAfter: 1200,
    backgroundColor: t.bg, className: 'shadow-[inset_0_0_0_1px_var(--line2)]!',
    fillColor: t.bad, textColor: t.text, fillTextColor: t.bg,
  };
  return (
    <div className="card" data-testid="source-card" data-source-id={s.id}>
      <div className="flex items-center gap-3 px-4">
        <button type="button" aria-expanded={expanded} aria-controls={detailsId} data-testid="source-toggle" data-source-id={s.id}
          onClick={() => { setExpanded(!expanded); setEditing(false); }}
          className="flex min-h-[64px] min-w-0 flex-1 cursor-pointer items-center gap-[12px] rounded-[var(--r-ctrl)] py-[12px] text-left focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[var(--accent)]">
          <svg aria-hidden="true" className={`shrink-0 text-[var(--muted)] transition-transform duration-150 ${expanded ? 'rotate-90' : ''}`} width="16" height="16" viewBox="0 0 16 16" fill="none">
            <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span className="flex min-w-0 flex-1 flex-col gap-1">
            <span className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="min-w-0 truncate text-[length:var(--fs-body)] font-semibold leading-5">{s.name}</span>
              {s.kind === 'self' ? <Tag tone="ok">自建 VPS</Tag> : <Tag>第三方</Tag>}
              <Tag>{s.origin === 'url' ? '订阅链接' : s.format}</Tag>
              {!s.enabled && <Tag>已停用</Tag>}
            </span>
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[length:var(--fs-caption)] leading-4 text-[var(--muted)]">
              <span className="tnum">{s.count} 条线路</span><span>·</span><span>{s.updated}更新</span>
            </span>
            {s.lastError && <span className="break-all text-[length:var(--fs-caption)] leading-4 text-[var(--bad)]">上次更新失败：{s.lastError}</span>}
          </span>
        </button>
        <div className="shrink-0">
          <MiniSwitch checked={s.enabled} onChange={v => patchSource(s.id, { enabled: v })} label={`启用 ${s.name}`} />
        </div>
      </div>
      {expanded && (
        <div id={detailsId} data-testid="source-details" className="flex flex-col gap-3 border-t border-[var(--line)] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[length:var(--fs-caption)] text-[var(--muted)]">
              {s.expire && <span className="tnum">{s.expire} 到期</span>}
              {s.skipped && <span>{s.skipped}</span>}
              {s.traffic && <Traffic s={s} />}
            </div>
            <div className="ml-auto flex items-center gap-2">
              {s.origin === 'url' && (
                <button type="button" disabled={busy} className="btn btn-sm"
                  onClick={async () => { setBusy(true); const r = await refreshSource(s.id); setBusy(false); if (r !== undefined) toast({ title: `${s.name} 已更新`, tone: 'ok' }); }}>
                  {busy ? '更新中…' : '立即更新'}
                </button>
              )}
              <button type="button" className="btn btn-sm" onClick={() => setEditing(true)}>编辑</button>
            </div>
          </div>

          <SourceCredentialRow s={s} />

          {editing && <EditSourceDialog s={s} onClose={() => setEditing(false)} />}
          <div className="flex flex-col gap-3 border-t border-[var(--line)] pt-3">
            {s.own ? (
              <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">自建 VPS（支持添加多个）：始终参与自动选择，且符合条件的 WS/gRPC 线路可开启本地 CF IP 优选。</p>
            ) : (
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
                <Check label="参与自动选择" checked={s.auto} onChange={v => patchSource(s.id, { auto: v })} />
                <Check label="允许未校验证书的线路" checked={s.allowInsecure} onChange={async v => {
                  if (!v) { patchSource(s.id, { allowInsecure: false }); return; }
                  const ok = await askConfirm(`将打开 ${s.insecureCount} 条无法确认对方服务器身份（证书未校验）的线路。这些线路只能手动选，不会自动选用。确定打开吗？`, '仍然打开', { danger: true });
                  if (ok) patchSource(s.id, { allowInsecure: true });
                }} />
              </div>
            )}
            <div className="flex items-center justify-between gap-3 border-t border-[var(--line)] pt-3">
              <div className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
                仅删除「{s.name}」的线路与本地链接，不影响其他订阅。按住约 1.5 秒确认。
              </div>
              <span className="shrink-0">
                <HoldButton {...hb} doneLabel="已删除" ariaLabel={`删除订阅 ${s.name}`} holdHint="按住约 1.5 秒确认删除" onHold={async () => {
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
  const [kind, setKind] = useState<'self' | 'third'>(() => (localStorage.getItem('ofvpn.addKind') === 'self' ? 'self' : 'third'));
  const asOwn = kind === 'self';
  const textRef = useRef<HTMLTextAreaElement>(null);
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
      toast({ title: `已导入 ${n || '新订阅'} · ${r.ok} 条线路`, description: asOwn ? '自建 VPS：默认参与自动选择' : '默认不参与自动选择，可在「线路 → 来源」中打开', tone: 'ok' });
      if (r.skipped.length) setTimeout(() => toast({ title: `有 ${r.skipped.length} 条线路这次用不了，已略过`, tone: 'warn' }), 350);
      if (r.insecure) setTimeout(() => toast({ title: `${r.insecure} 条未校验证书的线路已略过`, description: '无法确认对方服务器身份。可以在「线路 → 来源」中单独打开', tone: 'warn' }), 700);
    } catch (e) {
      toast({ title: userMsg(e, '导入失败'), tone: 'bad' });
    } finally { setImporting(false); }
  };
  const recognised = effectivePv.format !== '无法识别' && !effectivePv.error;
  return (
    <Dialog title="添加订阅" onClose={close} width={560} initialFocus={textRef}
      description="粘贴订阅地址、分享链接（vmess / vless / trojan / ss / hy2 / tuic，支持 base64）或 Clash / mihomo YAML。"
      footer={<>
        <Btn onClick={close}>取消</Btn>
        <Btn primary disabled={!recognised || effectivePv.ok === 0 || effectiveChecking || importing} onClick={doImport}>{importing ? '导入中…' : '导入'}</Btn>
      </>}>
      {demo && (
        <div className="mb-[var(--sp-2)] flex gap-1.5 text-[length:var(--fs-caption)]">
          {([['url', '示例：订阅地址'], ['yaml', '示例：Clash YAML'], ['links', '示例：分享链接']] as const).map(([k, l]) => (
            <button key={k} type="button" onClick={() => setText(demo!.samples[k])} className="h-[26px] cursor-pointer rounded-[var(--r-ctrl-inner)] bg-[var(--sel)] px-2.5 text-[var(--muted)] hover:text-[var(--text)]">{l}</button>
          ))}
        </div>
      )}
      <textarea ref={textRef} value={text} onChange={e => setText(e.target.value)} spellCheck={false} placeholder="https://… 或 vmess://… 或 proxies:"
        className="fld mono scroll-thin h-[132px] w-full resize-none px-3 py-2 text-[length:var(--fs-caption)] leading-[1.55] text-[var(--text)] outline-none" />

      <div className="mt-[var(--sp-3)] rounded-[var(--r-card)] border border-[var(--line)] bg-[var(--bg)] px-3.5 py-3">
        <div className="flex items-center gap-2 text-[length:var(--fs-caption)]">
          <span className="text-[var(--muted)]">识别为</span>
          <Tag tone={recognised ? 'text' : 'muted'}>{effectiveChecking ? '识别中…' : effectivePv.error ? '无法导入' : effectivePv.format}</Tag>
          {effectivePv.format === '订阅地址' && !effectiveChecking && !effectivePv.error && <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">已试拉取一次</span>}
          {effectivePv.error && !effectiveChecking && <span className="truncate text-[length:var(--fs-caption)] text-[var(--bad)]">{effectivePv.error}</span>}
          {recognised && <span className="tnum ml-auto text-[length:var(--fs-caption)] font-semibold">将导入 {effectivePv.ok} 条线路</span>}
        </div>
        {recognised && (
          <>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {effectivePv.protos.map(([p, n]) => <Tag key={p}>{p} {n}</Tag>)}
              {effectivePv.insecure > 0 && <Tag tone="bad">未校验证书 {effectivePv.insecure} · 默认略过</Tag>}
            </div>
            {(effectivePv.skipped.length > 0 || effectivePv.ignored.length > 0) && (
              <div className="mt-2 flex flex-col gap-0.5 text-[length:var(--fs-caption)] text-[var(--muted)]">
                {effectivePv.skipped.length > 0 && <span className="text-[var(--warn)]">有 {effectivePv.skipped.length} 条线路这次用不了，已略过</span>}
                {effectivePv.ignored.length > 0 && <span>忽略：对方订阅里的{effectivePv.ignored.join('、')}</span>}
              </div>
            )}
          </>
        )}
      </div>

      <div className="mt-[var(--sp-3)] flex flex-wrap items-center gap-2 text-[length:var(--fs-caption)]">
        <span className="text-[var(--muted)]">类型</span>
        {(['self', 'third'] as const).map(k => (
          <button key={k} type="button" aria-pressed={kind === k} data-testid={`add-kind-${k}`}
            onClick={() => { setKind(k); localStorage.setItem('ofvpn.addKind', k); }}
            className={`h-[28px] cursor-pointer rounded-[var(--r-ctrl-inner)] px-2.5 ${kind === k ? 'bg-[var(--sel)] font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}>
            {k === 'self' ? '自建 VPS' : '第三方'}
          </button>
        ))}
        <span className="min-w-0 flex-1 truncate text-[length:var(--fs-caption)] text-[var(--muted)]">
          {kind === 'self' ? '你自己的 VPS：默认参与自动选择，可查看/复制链接' : '别人的订阅：默认不参与自动选择，链接仅脱敏显示'}
        </span>
      </div>
      <div className="mt-[var(--sp-3)] flex items-center gap-3">
        <span className="shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)]">名称</span>
        <input value={effectiveName} maxLength={40} onChange={e => { setName(e.target.value); setNameTouched(true); }} className="fld h-[32px] flex-1 px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none" />
      </div>

      <div className="mt-[var(--sp-3)] flex items-start gap-2 rounded-[var(--r-card)] bg-[var(--sel)] px-3 py-2 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        <span className="mt-[2px] shrink-0"><ILock /></span>
        <span>只导入线路，对方的规则不用。{DOWN_COPY}新订阅默认不参与自动换线，订阅链接只存在这台电脑上。</span>
      </div>
    </Dialog>
  );
}

function PromptBtn({ children, onClick, primary, disabled, t }: {
  children: ReactNode; onClick?: () => void; primary?: boolean; disabled?: boolean; t: Tok;
}) {
  return (
    <button type="button" onClick={onClick} disabled={disabled}
      className="h-[30px] shrink-0 cursor-pointer rounded-[var(--r-ctrl)] px-3 text-[length:var(--fs-caption)] font-medium disabled:opacity-50"
      style={primary
        ? { background: t.accent, color: t.accentInk }
        : { background: t.elevated, color: t.text, boxShadow: `inset 0 0 0 1px ${t.line}` }}>
      {children}
    </button>
  );
}

export function ClipPrompt() {
  const { clip, dismissClip, takeClip, t } = useApp();
  if (!clip) return null;
  return (
    <div className="pointer-events-auto mt-2" role="status" aria-live="polite">
      <Glass w={356} h="auto" r={12} tint="card">
        <div className="flex w-full items-center gap-3 px-1 py-0.5">
          <div className="min-w-0 flex-1">
            <div className="text-[length:var(--fs-caption)] font-semibold">{clip.kind === 'url' ? '检测到订阅链接，要导入吗？' : clip.kind === 'clash' ? '检测到配置，要导入线路吗？' : '检测到分享链接，要导入吗？'}</div>
            <div className="mono mt-0.5 truncate text-[length:var(--fs-caption)] text-[var(--muted)]">{clip.hint}</div>
          </div>
          <PromptBtn t={t} onClick={dismissClip}>忽略</PromptBtn>
          <PromptBtn t={t} primary onClick={takeClip}>导入</PromptBtn>
        </div>
      </Glass>
    </div>
  );
}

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
        <div className="flex w-full items-center gap-3 px-1 py-0.5">
          <div className="min-w-0 flex-1">
            <div className="text-[length:var(--fs-caption)] font-semibold">
              {linkOffer.own ? '要添加为自建 VPS 订阅吗？' : '要添加这个订阅吗？'}
            </div>
            <div className="mono mt-0.5 truncate text-[length:var(--fs-caption)] text-[var(--muted)]" title={linkOffer.masked}>{linkOffer.masked}</div>
            <div className="mt-0.5 truncate text-[length:var(--fs-caption)] text-[var(--muted)]">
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

export function DnsFallbackPrompt() {
  const { dnsFallbackOffer, answerDnsFallback, t } = useApp();
  if (!dnsFallbackOffer) return null;
  return (
    <div className="pointer-events-auto mt-2" role="alertdialog" aria-live="assertive" data-testid="dns-fallback-prompt">
      <Glass w={356} h="auto" r={12} tint="card">
        <div className="w-full px-1 py-1">
          <div className="text-[length:var(--fs-caption)] font-semibold">境外加密 DNS 不可达，要用国内加密 DNS 解析节点地址吗？</div>
          <div className="mt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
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
