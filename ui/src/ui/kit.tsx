import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode, type RefObject } from 'react';

/** 页面标题区：无衬线清晰标题 + 一句说明 + 右侧主操作。 */
export function PageHeader({ title, subtitle, actions, crumb, onCrumb }: {
  title: string; subtitle?: ReactNode; actions?: ReactNode; crumb?: string; onCrumb?: () => void;
}) {
  return (
    <header className="flex min-h-[44px] items-start justify-between gap-[var(--sp-4)]">
      <div className="min-w-0">
        {crumb && (
          <button type="button" onClick={onCrumb} className="tbtn mb-[2px] text-[length:var(--fs-footnote)] text-[var(--muted)] hover:text-[var(--text)]">
            {crumb}
          </button>
        )}
        <h1 className="page-title">{title}</h1>
        {subtitle && <p className="mt-[2px] text-[length:var(--fs-footnote)] text-[var(--muted)]">{subtitle}</p>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-[var(--sp-2)]">{actions}</div>}
    </header>
  );
}

/** 指标格：标签在上、数字在下，数字与单位自带 4px 呼吸间距。 */
export function Metric({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-[4px] px-[var(--sp-4)] py-[var(--sp-3)]">
      <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{label}</span>
      <span className="num-lg flex min-w-0 items-baseline gap-[4px]">{children}</span>
    </div>
  );
}

/** 分组容器：可选标题 + 右侧动作，内容用 .row / .list-row 排。 */
export function Section({ title, hint, actions, children, className = '', pad = true }: {
  title?: ReactNode; hint?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean;
}) {
  const hasHead = Boolean(title || hint || actions);
  return (
    <section className={`card ${className}`}>
      {hasHead && (
        <div className={`flex items-center justify-between gap-[var(--sp-3)] ${pad ? 'px-[var(--sp-4)] pt-[var(--sp-3)] pb-[var(--sp-2)]' : ''}`}>
          <div className="min-w-0">
            {title && <h2 className="section-title">{title}</h2>}
            {hint && <p className="mt-[2px] text-[length:var(--fs-footnote)] leading-relaxed text-[var(--muted)]">{hint}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-[var(--sp-2)]">{actions}</div>}
        </div>
      )}
      <div className={pad ? `px-[var(--sp-4)] pb-[var(--sp-3)] ${hasHead ? '' : 'pt-[var(--sp-3)]'}` : ''}>{children}</div>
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

/** 统一分段控件：严格同心圆角（外 --r-ctrl / 内 --r-ctrl-inner），滑块遵循当前体系动效曲线，无橡皮筋拉伸。 */
export function SegmentedControl<T extends string>({ items, value, onChange, label, size = 'sm' }: {
  items: { value: T; label: ReactNode }[];
  value: T;
  onChange: (v: T) => void;
  label: string;
  size?: 'sm' | 'md';
}) {
  const trackRef = useRef<HTMLDivElement>(null);
  const btnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [ind, setInd] = useState<{ x: number; w: number } | null>(null);
  const [ready, setReady] = useState(false);
  const sig = items.map(i => i.value).join('|');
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
      const a = el.getBoundingClientRect(), b = track.getBoundingClientRect();
      setInd({ x: a.left - b.left, w: a.width });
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

  const hCls = size === 'md' ? 'h-[34px]' : 'h-[30px]';
  const itemHCls = size === 'md' ? 'h-[28px] px-3 text-[length:var(--fs-body)]' : 'h-[24px] px-2.5 text-[length:var(--fs-caption)]';
  return (
    <div ref={trackRef} role="radiogroup" aria-label={label}
      className={`relative inline-flex shrink-0 items-center rounded-[var(--r-ctrl)] bg-[var(--track)] p-[3px] ${hCls}`}>
      {ind && (
        <span aria-hidden="true"
          className="pointer-events-none absolute top-[3px] bottom-[3px] left-0 rounded-[var(--r-ctrl-inner)] bg-[var(--elevated)] shadow-[0_1px_3px_rgba(0,0,0,0.12)]"
          style={{
            width: ind.w,
            transform: `translateX(${ind.x}px)`,
            transition: ready ? 'transform var(--dur-move) var(--ease-move), width var(--dur-move) var(--ease-move)' : 'none',
          }} />
      )}
      {items.map((it, i) => {
        const on = it.value === value;
        return (
          <button key={it.value} type="button" role="radio" aria-checked={on} tabIndex={on ? 0 : -1}
            ref={el => { btnRefs.current[it.value] = el; }}
            onClick={() => onChange(it.value)} onKeyDown={e => onKey(e, i)}
            className={`relative z-[1] inline-flex cursor-pointer items-center justify-center rounded-[var(--r-ctrl-inner)] whitespace-nowrap font-medium transition-colors duration-150 ${itemHCls} ${
              on ? 'text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}>
            {it.label}
          </button>
        );
      })}
    </div>
  );
}

/** 页签：同一对象的多个侧面。下划线按测量宽度丝滑平移。 */
export function Tabs<T extends string>({ items, value, onChange, label }: {
  items: { value: T; label: string; badge?: ReactNode }[]; value: T; onChange: (v: T) => void; label: string;
}) {
  const listRef = useRef<HTMLDivElement>(null);
  const btnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [ind, setInd] = useState<{ x: number; w: number } | null>(null);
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
      setInd({ x: a.left - b.left, w: a.width });
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(list);
    return () => ro.disconnect();
  }, [value, sig]);
  return (
    <div ref={listRef} role="tablist" aria-label={label} className="relative flex items-center gap-[var(--sp-1)] border-b border-[var(--line)]">
      {items.map(it => {
        const on = it.value === value;
        return (
          <button key={it.value} type="button" role="tab" aria-selected={on} onClick={() => onChange(it.value)}
            ref={el => { btnRefs.current[it.value] = el; }}
            className={`-mb-px flex h-[36px] cursor-pointer items-center gap-[var(--sp-2)] px-[var(--sp-3)] text-[length:var(--fs-body)] font-semibold transition-colors ${
              on ? 'text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}>
            {it.label}
            {it.badge != null && <span className="pill pill-mute h-[18px] min-w-[20px] px-[6px]">{it.badge}</span>}
          </button>
        );
      })}
      {ind && (
        <span aria-hidden="true" className="pointer-events-none absolute bottom-0 left-0 h-[2px] rounded-full bg-[var(--accent)]"
          style={{ width: ind.w, transform: `translateX(${ind.x}px)`, transition: animated ? 'transform var(--dur-move) var(--ease-move), width var(--dur-move) var(--ease-move)' : 'none' }} />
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

export function Pill({ tone = 'mute', children }: { tone?: 'ok' | 'bad' | 'warn' | 'mute'; children: ReactNode }) {
  return <span className={`pill pill-${tone}`}>{children}</span>;
}

export function Tag({ children }: { children: ReactNode }) {
  return <span className="tag">{children}</span>;
}

/** 状态横幅：只在「此刻需要你处理」时出现。 */
export function Banner({ tone = 'warn', title, text, actions }: {
  tone?: 'warn' | 'bad' | 'info'; title: string; text?: ReactNode; actions?: ReactNode;
}) {
  const toneCls = tone === 'bad'
    ? 'border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)]'
    : tone === 'warn' ? 'border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[var(--warn-bg)]' : 'border-[var(--line2)] bg-[var(--surface)]';
  const titleCls = tone === 'bad' ? 'text-[var(--bad)]' : tone === 'warn' ? 'text-[var(--warn)]' : 'text-[var(--text)]';
  return (
    <div role="alert" className={`flex items-start gap-[var(--sp-3)] rounded-[var(--r-card)] border px-[var(--sp-4)] py-[var(--sp-3)] ${toneCls}`}>
      <div className="min-w-0 flex-1">
        <div className={`text-[length:var(--fs-body)] font-semibold ${titleCls}`}>{title}</div>
        {text && <div className="mt-[2px] text-[length:var(--fs-footnote)] leading-relaxed text-[var(--text)]">{text}</div>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-[var(--sp-2)]">{actions}</div>}
    </div>
  );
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

/** 统一模态弹窗：圆角、阴影、进场动效、Esc 与焦点陷阱全应用一致。 */
export function Dialog({ title, description, onClose, children, footer, width = 480, initialFocus, testid, role = 'dialog', scrimClose = true }: {
  title: ReactNode; description?: ReactNode; onClose: () => void; children?: ReactNode; footer?: ReactNode;
  width?: number; initialFocus?: RefObject<HTMLElement | null>; testid?: string;
  role?: 'dialog' | 'alertdialog'; scrimClose?: boolean;
}) {
  const box = useRef<HTMLDivElement>(null);
  const focusables = () => [...(box.current?.querySelectorAll<HTMLElement>(
    'button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])') ?? [])];
  useEffect(() => {
    (initialFocus?.current ?? focusables()[0])?.focus();
    const onKey = (e: KeyboardEvent | globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') { e.preventDefault(); onClose(); return; }
      if (e.key !== 'Tab') return;
      const list = focusables();
      if (!list.length) return;
      const first = list[0], last = list[list.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div className="dialog-scrim absolute inset-0 z-50 flex items-center justify-center bg-[rgba(8,9,12,0.42)] p-6" onClick={scrimClose ? onClose : undefined}>
      <div ref={box} role={role} aria-modal="true" aria-label={typeof title === 'string' ? title : '对话框'} data-testid={testid}
        onClick={e => e.stopPropagation()}
        className="dialog-panel flex max-h-full w-full min-w-0 flex-col rounded-[var(--r-card)] border border-[var(--line2)] bg-[var(--elevated)]"
        style={{ maxWidth: width, boxShadow: 'var(--shadow)' }}>
        <div className="flex shrink-0 items-start justify-between gap-[var(--sp-3)] px-[var(--sp-5)] pt-[var(--sp-4)]">
          <div className="min-w-0">
            <h2 className="text-[length:var(--fs-callout)] font-semibold">{title}</h2>
            {description && <p className="mt-[2px] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{description}</p>}
          </div>
          <button type="button" onClick={onClose} aria-label="关闭"
            className="grid h-7 w-7 shrink-0 cursor-pointer place-items-center rounded-[var(--r-ctrl-inner)] text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]">✕</button>
        </div>
        {children && <div className="scroll-thin min-h-0 flex-1 overflow-y-auto px-[var(--sp-5)] py-[var(--sp-3)]">{children}</div>}
        {footer && <div className="flex shrink-0 items-center justify-end gap-[var(--sp-2)] px-[var(--sp-5)] pb-[var(--sp-4)]">{footer}</div>}
      </div>
    </div>
  );
}
