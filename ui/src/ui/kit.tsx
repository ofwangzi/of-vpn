import { useId, useCallback, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode, type RefObject } from 'react';
import { createPortal } from 'react-dom';
import { useApp } from '../store';
import SpringCheck from '../components/rb/SpringCheck/SpringCheck';
import { LiquidSegmented } from './gl/LiquidSegmented';
import { SolidSurface, useLiquidGlassEnabled } from './gl/runtime';
import { DetailPage } from './DetailPage';

export function Check({ label, checked, onChange, ariaLabel, disabled = false }: { label: string; checked: boolean; onChange: (v: boolean) => void; ariaLabel?: string; disabled?: boolean }) {
  const { t, rCtrl } = useApp();
  return (
    <SpringCheck label={label} ariaLabel={ariaLabel ?? (label || undefined)} checked={checked} onChange={onChange} disabled={disabled} strike="none" doneOpacity={1}
      boxSize={18} boxRadius={Math.min(5, Math.max(4, rCtrl - 2))} fontSize={14} bounce={0.12} color={t.text} fillColor="var(--accent)" checkColor={t.accentInk} />
  );
}

interface NavigationRowProps {
  title: string;
  hint?: ReactNode;
  value?: ReactNode;
  testid?: string;
}

/** 整行作为入口，右侧只放简短状态。 */
export function NavigationRow({ title, hint, value, testid, onOpen, dialog, ref }: NavigationRowProps & {
  dialog?: boolean; onOpen: () => void; ref?: RefObject<HTMLButtonElement | null>;
}) {
  return (
    <button ref={ref} type="button" aria-haspopup={dialog ? 'dialog' : undefined} data-testid={testid} className="navigation-row" onClick={onOpen}>
      <span className="min-w-0 flex-1">
        <span className="row-label block">{title}</span>
        {hint && <span className="row-hint block">{hint}</span>}
      </span>
      {value && <span title={typeof value === 'string' ? value : undefined}
        className={`max-w-[42%] text-right text-[length:var(--fs-caption)] text-[var(--muted)] ${typeof value === 'string' ? 'truncate' : ''}`}>{value}</span>}
      <svg aria-hidden="true" className="shrink-0 text-[var(--muted)]" width="15" height="15" viewBox="0 0 16 16" fill="none">
        {dialog
          ? <path d="M3 8h.1M8 8h.1M13 8h.1" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" />
          : <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />}
      </svg>
    </button>
  );
}

/** 用于不需要外部跳转的局部详情。 */
export function DetailRow({ children, ...row }: NavigationRowProps & { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <NavigationRow {...row} onOpen={() => setOpen(true)} />
      {open && (
        <DetailPage title={row.title} testid={row.testid && `${row.testid}-page`} onBack={() => setOpen(false)}>
          {children}
        </DetailPage>
      )}
    </>
  );
}

export function HelpList({ items }: { items: [string, string][] }) {
  return (
    <dl className="space-y-4">
      {items.map(([question, answer]) => (
        <div key={question}>
          <dt className="row-label">{question}</dt>
          <dd className="row-hint mt-1">{answer}</dd>
        </div>
      ))}
    </dl>
  );
}

/** 页面标题区：无衬线清晰标题 + 一句说明 + 右侧主操作。 */
export function PageHeader({ title, subtitle, actions, crumb, onCrumb }: {
  title: string; subtitle?: ReactNode; actions?: ReactNode; crumb?: string; onCrumb?: () => void;
}) {
  return (
    <header className="flex min-h-[44px] flex-wrap items-start justify-between gap-x-[var(--sp-4)] gap-y-[var(--sp-2)]">
      <div className="min-w-[180px] flex-1">
        {crumb && (
          <button type="button" onClick={onCrumb} className="tbtn mb-[2px] text-[length:var(--fs-footnote)] text-[var(--muted)] hover:text-[var(--text)]">
            {crumb}
          </button>
        )}
        <h1 className="page-title">{title}</h1>
        {subtitle && <p className="mt-[2px] text-[length:var(--fs-footnote)] text-[var(--muted)]">{subtitle}</p>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-[var(--sp-2)]">{actions}</div>}
    </header>
  );
}

/** 指标格：标签在上、数字在下，严格落位 16px/12px 栅格，数字与单位保持 4px 呼吸间距。 */
export function Metric({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-[6px] px-[var(--card-pad-x)] py-[var(--card-pad-y)]">
      <span className="text-[length:var(--fs-caption)] leading-none text-[var(--muted)]">{label}</span>
      <span className="num-lg flex min-w-0 items-baseline gap-[4px]">{children}</span>
    </div>
  );
}

/** 分组容器：统一 44px 标题基线与 16px 左右内边距，保证同行卡片标题与内容严丝合缝对齐。 */
export function Section({ title, hint, actions, children, className = '', bodyClassName = '', pad = true }: {
  title?: ReactNode; hint?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClassName?: string; pad?: boolean;
}) {
  const hasHead = Boolean(title || hint || actions);
  return (
    <section className={`card ${className}`}>
      {hasHead && (
        <div className={`flex min-h-[44px] shrink-0 flex-wrap items-center justify-between gap-[var(--sp-3)] ${pad ? 'px-[var(--card-pad-x)] pt-[var(--sp-3)] pb-[var(--sp-2)]' : ''}`}>
          <div className="min-w-0">
            {title && <h2 className="section-title">{title}</h2>}
            {hint && <p className="mt-[2px] text-[length:var(--fs-footnote)] leading-relaxed text-[var(--muted)]">{hint}</p>}
          </div>
          {actions && <div className="flex max-w-full shrink-0 items-center gap-[var(--sp-2)]">{actions}</div>}
        </div>
      )}
      <div className={`${pad ? `px-[var(--card-pad-x)] pb-[var(--sp-4)] ${hasHead ? '' : 'pt-[var(--sp-3)]'}` : ''} ${bodyClassName}`}>{children}</div>
    </section>
  );
}

/** 表单行：标签在左、控件在右（Apple Grouped Inset & Fluent 2 通用）。 */
export function Row({ label, hint, children, align = 'center' }: {
  label: ReactNode; hint?: ReactNode; children?: ReactNode; align?: 'center' | 'start';
}) {
  return (
    <div className={`row ${align === 'start' ? 'items-start' : ''}`}>
      <div className="min-w-0">
        <div className="row-label">{label}</div>
        {hint && <div className="row-hint">{hint}</div>}
      </div>
      {children && <div className="flex shrink-0 items-center gap-[var(--sp-2)]">{children}</div>}
    </div>
  );
}

/**
 * 统一分段控件：严格同心圆角（外 --r-ctrl / 内 --r-ctrl-inner）。
 * Apple 风格下还原真实 Liquid Glass 交互：
 * - 静止态：实底柔和滑块在文字下方（高对比度、零模糊）；
 * - 按下瞬间：滑块上浮到文字上方，化作清透放大液态玻璃透镜（文字清晰可见并带 Snell 折射）；
 * - 按住拖动：1:1 跟手在选项间自由滑动并带轻微速度形变，实时高亮目标项；
 * - 松手完成：弹簧吸附至目标槽位，液态玻璃自动还原并隐藏，绝不遮挡文字或卡死。
 */
export function SegmentedControl<T extends string>(props: {
  items: { value: T; label: ReactNode }[];
  value: T;
  onChange: (v: T) => void;
  label: string;
  size?: 'sm' | 'md';
}) {
  const { win11, reducedTransparency } = useApp();
  const [glFallback, setGlFallback] = useState(false);
  const glass = useLiquidGlassEnabled(!win11, reducedTransparency);
  const onFallback = useCallback(() => setGlFallback(true), []);

  // 仅纯文本选项在 Apple 风格且非降透明/高对比模式下启用 WebGL2 透镜，含复杂节点/Win11 自动回退经典实现
  const textOnly = props.items.every(i => typeof i.label === 'string' || typeof i.label === 'number');
  if (glass && !glFallback && textOnly) {
    return <LiquidSegmented {...props} onFallback={onFallback} />;
  }
  return <SegmentedControlFallback {...props} />;
}

function SegmentedControlFallback<T extends string>({ items, value, onChange, label, size = 'sm' }: {
  items: { value: T; label: ReactNode }[];
  value: T;
  onChange: (v: T) => void;
  label: string;
  size?: 'sm' | 'md';
}) {
  const { win11 } = useApp();
  const apple = !win11;
  const trackRef = useRef<HTMLDivElement>(null);
  const btnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [ind, setInd] = useState<{ x: number; w: number } | null>(null);
  const [ready, setReady] = useState(false);
  const sig = items.map(i => `${i.value}:${typeof i.label === 'string' ? i.label : ''}`).join('|');

  useEffect(() => {
    const id = requestAnimationFrame(() => setReady(true));
    return () => cancelAnimationFrame(id);
  }, []);

  useLayoutEffect(() => {
    const track = trackRef.current;
    if (!track) return;
    const measure = () => {
      const el = btnRefs.current[value];
      if (!el) return;
      const tr = track.getBoundingClientRect();
      const r = el.getBoundingClientRect();
      setInd({ x: r.left - tr.left, w: r.width });
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(track);
    return () => ro.disconnect();
  }, [value, sig]);

  const onKey = (e: KeyboardEvent<HTMLButtonElement>, i: number) => {
    let next: number | null = null;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (i + 1) % items.length;
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (i - 1 + items.length) % items.length;
    if (next === null) return;
    e.preventDefault();
    const target = items[next];
    onChange(target.value);
    btnRefs.current[target.value]?.focus();
  };

  const hCls = size === 'md' ? 'h-[34px]' : 'h-[32px]';
  const itemHCls = size === 'md' ? 'h-[28px] px-3 text-[13.5px]' : 'h-[26px] px-2.5 text-[13px]';

  return (
    <div
      ref={trackRef}
      role="radiogroup"
      aria-label={label}
      className={`relative inline-flex shrink-0 items-center rounded-[var(--r-ctrl)] p-[3px] select-none ${hCls} ${apple ? '' : 'bg-[var(--track)]'}`}
      style={apple ? { background: 'var(--seg-track-bg)', boxShadow: 'var(--seg-track-shadow)' } : undefined}
    >
      {ind && (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute top-[3px] bottom-[3px] left-0 rounded-[var(--r-ctrl-inner)]"
          style={{
            width: ind.w,
            zIndex: 1,
            background: apple ? 'var(--seg-thumb-bg)' : 'var(--elevated)',
            boxShadow: apple ? 'var(--seg-thumb-shadow)' : '0 1px 3px rgba(0,0,0,0.12)',
            transform: `translate3d(${ind.x}px, 0, 0)`,
            transition: ready ? 'transform 260ms cubic-bezier(0.22, 1, 0.36, 1), width 240ms cubic-bezier(0.22, 1, 0.36, 1)' : 'none',
          }}
        />
      )}
      {items.map((it, i) => (
        <button
          key={it.value}
          type="button"
          role="radio"
          aria-checked={it.value === value}
          tabIndex={it.value === value ? 0 : -1}
          ref={el => { btnRefs.current[it.value] = el; }}
          onClick={() => { if (it.value !== value) onChange(it.value); }}
          onKeyDown={e => onKey(e, i)}
          className={`relative z-[2] inline-flex cursor-pointer items-center justify-center rounded-[var(--r-ctrl-inner)] whitespace-nowrap font-medium transition-colors duration-150 ${itemHCls} ${
            it.value === value ? 'font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'
          }`}
        >
          {it.label}
        </button>
      ))}
    </div>
  );
}

/** 页签：同一对象的多个侧面。下划线采用「前端先伸长、后端延迟收回」非线性毛毛虫弹动。 */
export function Tabs<T extends string>({ items, value, onChange, label }: {
  items: { value: T; label: string; badge?: ReactNode }[]; value: T; onChange: (v: T) => void; label: string;
}) {
  const listRef = useRef<HTMLDivElement>(null);
  const btnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const prevLeftRef = useRef<number | null>(null);
  const [ind, setInd] = useState<{ left: number; right: number; dir: 'left' | 'right' } | null>(null);
  const [animated, setAnimated] = useState(false);
  const sig = items.map(i => `${i.value}:${i.label}`).join('|');
  useEffect(() => {
    const id = requestAnimationFrame(() => setAnimated(true));
    return () => cancelAnimationFrame(id);
  }, []);
  useLayoutEffect(() => {
    const list = listRef.current;
    if (!list) return;
    const measure = () => {
      const el = btnRefs.current[value];
      if (!el) return;
      const a = el.getBoundingClientRect(), b = list.getBoundingClientRect();
      const left = a.left - b.left;
      const right = Math.max(0, b.right - a.right);
      const prev = prevLeftRef.current;
      const dir: 'left' | 'right' = prev === null || left >= prev ? 'right' : 'left';
      prevLeftRef.current = left;
      setInd({ left, right, dir });
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(list);
    return () => ro.disconnect();
  }, [value, sig]);
  const onKey = (e: KeyboardEvent<HTMLButtonElement>, i: number) => {
    let next: number | null = null;
    if (e.key === 'ArrowRight') next = (i + 1) % items.length;
    else if (e.key === 'ArrowLeft') next = (i - 1 + items.length) % items.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = items.length - 1;
    if (next === null) return;
    e.preventDefault();
    const target = items[next];
    onChange(target.value);
    btnRefs.current[target.value]?.focus();
  };
  const wormTransition = !animated || !ind
    ? 'none'
    : ind.dir === 'right'
      // 向右切：右端先极速伸长，左端延迟 75ms 再弹性收回
      ? 'right 165ms cubic-bezier(0.2, 0.9, 0.3, 1) 0ms, left 265ms cubic-bezier(0.22, 1.08, 0.36, 1) 75ms'
      // 向左切：左端先极速伸长，右端延迟 75ms 再弹性收回
      : 'left 165ms cubic-bezier(0.2, 0.9, 0.3, 1) 0ms, right 265ms cubic-bezier(0.22, 1.08, 0.36, 1) 75ms';
  return (
    <div ref={listRef} role="tablist" aria-label={label} className="relative flex items-center gap-[var(--sp-1)] border-b border-[var(--line)]">
      {items.map((it, i) => {
        const on = it.value === value;
        return (
          <button key={it.value} type="button" role="tab" aria-selected={on} tabIndex={on ? 0 : -1}
            onClick={() => onChange(it.value)} onKeyDown={e => onKey(e, i)}
            ref={el => { btnRefs.current[it.value] = el; }}
            className={`-mb-px flex h-[36px] cursor-pointer items-center gap-[var(--sp-2)] px-[var(--sp-3)] text-[length:var(--fs-body)] font-semibold transition-colors ${
              on ? 'text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}>
            {it.label}
            {it.badge != null && <span className="pill pill-mute tab-badge"><span data-cap-label>{it.badge}</span></span>}
          </button>
        );
      })}
      {ind && (
        <span aria-hidden="true" data-testid="tab-indicator"
          className="pointer-events-none absolute bottom-0 h-[2px] rounded-full bg-[var(--accent)]"
          style={{ left: ind.left, right: ind.right, transition: wormTransition }} />
      )}
    </div>
  );
}

/** 空态：必须给出下一步动作。 */
export function Empty({ title, text, action }: { title: string; text?: string; action?: ReactNode }) {
  return (
    <div className="empty">
      <div className="empty-title">{title}</div>
      {text && <div className="empty-text">{text}</div>}
      {action}
    </div>
  );
}

export function Tag({ children }: { children: ReactNode }) {
  return <span className="tag">{children}</span>;
}

/** 行内链接按钮（保持 24px 点击区）。 */
export function LinkButton({ children, onClick, tone = 'accent' }: { children: ReactNode; onClick: () => void; tone?: 'accent' | 'muted' }) {
  return (
    <button type="button" onClick={onClick}
      className={`tbtn shrink-0 whitespace-nowrap text-[length:var(--fs-footnote)] font-medium ${tone === 'accent' ? 'text-[var(--accent)]' : 'text-[var(--muted)]'} hover:underline underline-offset-2`}>
      {children}
    </button>
  );
}

const dialogStack: HTMLElement[] = [];

interface DialogProps {
  title: ReactNode; description?: ReactNode; onClose: () => void; children?: ReactNode; footer?: ReactNode;
  width?: number; initialFocus?: RefObject<HTMLElement | null>; testid?: string;
  role?: 'dialog' | 'alertdialog'; scrimClose?: boolean;
  fallbackFocus?: () => HTMLElement | null;
  /** false when the body is short: an overflow container would clip absolutely positioned menus. */
  scroll?: boolean;
  layout?: 'default' | 'split';
}

// Tray requests and file reads can finish while a form is already open. Defer
// their presentation instead of stacking another dialog or dropping the request.
const presentations: { split: boolean; show: () => void }[] = [];

function presentDialogs() {
  const [first, next] = presentations;
  first?.show();
  if (first?.split && next && !next.split) next.show();
}

export function Dialog(props: DialogProps) {
  const [host, setHost] = useState<Element | null>();
  useLayoutEffect(() => {
    const request = {
      split: props.layout === 'split',
      show: () => setHost(document.querySelector('[data-win-frame]')),
    };
    presentations.push(request);
    presentDialogs();
    return () => {
      presentations.splice(presentations.indexOf(request), 1);
      presentDialogs();
    };
  }, [props.layout]);
  if (host === undefined) return null;
  const surface = <SolidSurface value={true}><DialogSurface {...props} /></SolidSurface>;
  return host ? createPortal(surface, host) : surface;
}

function DialogSurface({ title, description, onClose, children, footer, width = 480, initialFocus, fallbackFocus, testid, role = 'dialog', scrimClose = true, scroll = true, layout = 'default' }: DialogProps) {
  const { win11, mode, tr } = useApp();
  const layer = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const descId = useId();
  const box = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  useLayoutEffect(() => { onCloseRef.current = onClose; }, [onClose]);
  const focusables = () => [...(box.current?.querySelectorAll<HTMLElement>(
    'a[href], button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])') ?? [])].filter(el => el.tabIndex >= 0 && el.getClientRects().length);
  useLayoutEffect(() => {
    const current = layer.current!;
    const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const previous = dialogStack.at(-1);
    const background = current.closest('[data-win-frame]')?.querySelectorAll<HTMLElement>(':scope > :not(.dialog-layer)');
    if (previous) previous.inert = true;
    else background?.forEach(el => { el.inert = true; });
    dialogStack.push(current);
    (initialFocus?.current ?? focusables()[0] ?? box.current)?.focus({ preventScroll: true });
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (dialogStack.at(-1) !== current || e.defaultPrevented || e.isComposing) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        if (!e.repeat) onCloseRef.current();
        return;
      }
      if (e.key !== 'Tab') return;
      const list = focusables();
      if (!list.length) return;
      const first = list[0], last = list[list.length - 1];
      const activeEl = document.activeElement;
      if (!activeEl || activeEl === box.current || !box.current?.contains(activeEl)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
        return;
      }
      if (e.shiftKey && activeEl === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && activeEl === last) { e.preventDefault(); first.focus(); }
    };
    // Bubble after page navigation and focused controls, including when a
    // disabled or removed input has left keyboard focus on the document.
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      const top = dialogStack.at(-1) === current;
      dialogStack.splice(dialogStack.indexOf(current), 1);
      current.inert = false;
      if (!top) return;
      const parent = dialogStack.at(-1);
      if (parent) parent.inert = false;
      else background?.forEach(el => { el.inert = false; });
      const target = prevFocus?.isConnected && prevFocus !== document.body ? prevFocus : fallbackFocus?.();
      if (target && (!parent || parent.contains(target))) target.focus({ preventScroll: true });
      if (parent && !parent.contains(document.activeElement)) {
        parent.querySelector<HTMLElement>('.dialog-panel')?.focus({ preventScroll: true });
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const scrimBg = win11
    ? 'bg-[rgba(8,9,12,0.42)]'
    : mode === 'dark'
      ? 'bg-[rgba(4,6,10,0.56)]'
      : 'bg-[rgba(15,23,42,0.28)]';
  return (
    <div ref={layer} className="dialog-layer absolute inset-0 z-50 flex items-center justify-center">
      <div aria-hidden="true" className={`dialog-scrim absolute inset-0 ${scrimBg}`} onClick={e => {
        e.stopPropagation();
        if (scrimClose && dialogStack.at(-1) === layer.current) onClose();
      }} />
      <div ref={box} tabIndex={-1} role={role} aria-modal="true" aria-labelledby={titleId} aria-describedby={description ? descId : undefined} data-testid={testid} data-layout={layout}
        onClick={e => e.stopPropagation()}
        className="dialog-panel relative z-[1] flex max-h-full w-full min-w-0 flex-col rounded-[var(--r-modal)] border border-[var(--line2)] bg-[var(--elevated)] outline-none"
        style={{ maxWidth: width, boxShadow: 'var(--shadow)' }}>
        <div className="dialog-header relative z-[1] flex shrink-0 items-start justify-between gap-[var(--sp-3)] px-[var(--sp-5)] pt-[var(--sp-4)]">
          <div className="min-w-0">
            <h2 id={titleId} className="text-[length:var(--fs-callout)] font-semibold">{title}</h2>
            {description && <p id={descId} className="mt-[2px] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{description}</p>}
          </div>
          <button type="button" onClick={onClose} aria-label={tr('common.close')}
            className={`grid h-7 w-7 shrink-0 cursor-pointer place-items-center text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)] ${win11 ? 'rounded-[var(--r-ctrl-inner)]' : 'rounded-full'}`}>✕</button>
        </div>
        {children && <div className={`dialog-body scroll-thin overscroll-contain relative z-[1] min-h-0 flex-1 px-[var(--sp-5)] py-[var(--sp-3)] ${layout === 'split' ? 'overflow-hidden' : scroll ? 'overflow-y-auto' : 'overflow-visible'}`}>{children}</div>}
        {footer && <div className="dialog-footer relative z-[1] flex shrink-0 items-center justify-end gap-[var(--sp-2)] px-[var(--sp-5)] pb-[var(--sp-4)]">{footer}</div>}
      </div>
    </div>
  );
}
