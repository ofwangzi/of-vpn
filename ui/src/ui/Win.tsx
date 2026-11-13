import type { ReactNode } from 'react';
import { api, IS_MOCK } from '../backend';

/** In the real app the webview IS the (undecorated) window; the mock build keeps the prototype's
 *  framed-window-on-a-desk look so screenshots compare 1:1 with the prototype. */
export const APP_MODE = !IS_MOCK;

/** Windows 11 风格窗口外壳。App 模式下：铺满窗口、顶部 32px 可拖动、最小化/最大化/关闭可用（关闭 = 隐藏到托盘）。 */
export function WinFrame({ children, width = 1100, height = 720 }: { children: ReactNode; width?: number; height?: number }) {
  const act = (k: string) => (k === 'min' ? api.minimize() : k === 'max' ? api.toggleMaximize() : api.hideWindow()).catch(() => {});
  return (
    <div className={APP_MODE ? 'relative h-screen w-screen overflow-hidden bg-[var(--bg)]'
      : 'relative overflow-hidden rounded-[12px] border border-[var(--line2)] bg-[var(--bg)] shadow-[0_30px_80px_-30px_rgba(0,0,0,0.55),0_8px_24px_-12px_rgba(0,0,0,0.35)]'}
      style={APP_MODE ? undefined : { width, height }}>
      {APP_MODE && <div data-tauri-drag-region className="absolute top-0 right-[132px] left-[200px] z-20 h-8" />}
      <div className="absolute top-0 right-0 z-30 flex h-8 text-[var(--muted)]" aria-hidden={APP_MODE ? undefined : true}>
        {['min', 'max', 'close'].map(k => (
          <span key={k} role={APP_MODE ? 'button' : undefined} aria-label={APP_MODE ? ({ min: '最小化', max: '最大化', close: '关闭到托盘' } as Record<string, string>)[k] : undefined}
            onClick={APP_MODE ? () => act(k) : undefined}
            className={`grid w-11 place-items-center ${k === 'close' && APP_MODE ? 'hover:bg-[#c42b1c] hover:text-white' : 'hover:bg-[var(--hover)]'}`}>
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

/** `0.1.0 · 内核 1.14.4 ● 服务正常` — dot/text from the real service status (ok → green, else red). */
export function VersionStatus({ appVersion, coreVersion, service, stacked = false }: { appVersion: string; coreVersion: string; service: string; stacked?: boolean }) {
  const ok = service === 'ok';
  const status = (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span aria-hidden="true" className="inline-block size-[6px] shrink-0 rounded-full" style={{ background: ok ? 'var(--ok)' : 'var(--bad)' }} />
      <span className={ok ? '' : 'text-[var(--bad)]'}>{ok ? '服务正常' : '服务未运行'}</span>
    </span>
  );
  return (
    <span className={`tnum ${stacked ? 'flex flex-col gap-0.5' : 'inline-flex items-center gap-2'}`}>
      <span className="whitespace-nowrap">{appVersion} · 内核 {coreVersion}</span>
      {status}
    </span>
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
