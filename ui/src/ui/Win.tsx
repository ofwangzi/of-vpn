import type { ReactNode } from 'react';

/** Windows 11 风格窗口外壳（最小化 / 最大化 / 关闭为示意）。 */
export function WinFrame({ children, width = 1100, height = 720 }: { children: ReactNode; width?: number; height?: number }) {
  return (
    <div className="relative overflow-hidden rounded-[12px] border border-[var(--line2)] bg-[var(--bg)] shadow-[0_30px_80px_-30px_rgba(0,0,0,0.55),0_8px_24px_-12px_rgba(0,0,0,0.35)]"
      style={{ width, height }}>
      <div className="absolute top-0 right-0 z-30 flex h-8 text-[var(--muted)]" aria-hidden="true">
        {['min', 'max', 'close'].map(k => (
          <span key={k} className="grid w-11 place-items-center hover:bg-[var(--hover)]">
            <svg viewBox="0 0 12 12" width="11" height="11" fill="none" stroke="currentColor" strokeWidth="1.1" strokeLinecap="round">
              {k === 'min' && <path d="M2.5 6h7" />}
              {k === 'max' && <rect x="2.6" y="2.6" width="6.8" height="6.8" rx="0.6" />}
              {k === 'close' && <path d="M3 3l6 6M9 3L3 9" />}
            </svg>
          </span>
        ))}
      </div>
      {children}
    </div>
  );
}

export function Panel({ title, right, children, className = '' }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`rounded-xl border border-[var(--line)] bg-[var(--surface)] px-4 py-3 ${className}`}>
      {(title || right) && (
        <div className="mb-2 flex items-center justify-between gap-3">
          <span className="text-[12px] text-[var(--muted)]">{title}</span>
          {right}
        </div>
      )}
      {children}
    </section>
  );
}

export function Row({ label, hint, children }: { label: ReactNode; hint?: ReactNode; children?: ReactNode }) {
  return (
    <div className="flex min-h-10 items-center justify-between gap-4 border-t border-[var(--line)] py-2 first:border-t-0">
      <div className="min-w-0">
        <div className="text-[13.5px]">{label}</div>
        {hint && <div className="mt-0.5 text-[12px] leading-snug text-[var(--muted)]">{hint}</div>}
      </div>
      <div className="flex shrink-0 items-center gap-2">{children}</div>
    </div>
  );
}

export function MsPill({ ms, dim = false }: { ms: number | null; dim?: boolean }) {
  return (
    <span className={`tnum inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full px-2 text-[11.5px] font-medium ${
      ms === null ? 'bg-[var(--sel)] text-[var(--muted)]' : dim ? 'bg-[var(--sel)] text-[var(--muted)]' : 'bg-[var(--ok-bg)] text-[var(--ok)]'}`}>
      {ms === null ? '—' : `${ms} ms`}
    </span>
  );
}
