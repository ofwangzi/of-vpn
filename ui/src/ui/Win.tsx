import { useEffect, useState, type ReactNode } from 'react';
import { api, IS_MOCK } from '../backend';

/** In the real app the webview IS the (undecorated) window; the mock build keeps the prototype's
 *  framed-window-on-a-desk look so screenshots compare 1:1 with the prototype. */
export const APP_MODE = !IS_MOCK;

const CAP_W = 46;
const CAP_H = 32;

/** Windows 11 caption buttons: 46×32, close hover #C42B1C, no macOS traffic lights.
 *  The maximize button is covered on real Windows by a native HWND that returns HTMAXBUTTON
 *  so the Snap Layouts flyout can appear; hover/click arrive as `snap-hover` / maximize. */
function CaptionButtons() {
  const [maxed, setMaxed] = useState(false);
  const [snapHover, setSnapHover] = useState(false);
  useEffect(() => {
    const offs = [
      api.on('maximized', setMaxed),
      api.on('snap-hover', setSnapHover),
    ];
    return () => offs.forEach(f => f());
  }, []);
  const act = (k: string) => (k === 'min' ? api.minimize() : k === 'max' ? api.toggleMaximize() : api.hideWindow()).catch(() => {});
  const labels: Record<string, string> = { min: '最小化', max: maxed ? '还原' : '最大化', close: '关闭到托盘' };
  return (
    <div className="caption-buttons absolute top-0 right-0 z-30 flex text-[var(--muted)]" style={{ height: CAP_H }} aria-hidden={APP_MODE ? undefined : true}>
      {(['min', 'max', 'close'] as const).map(k => {
        const hover = k === 'close'
          ? 'hover:bg-[#C42B1C] hover:text-white'
          : 'hover:bg-[var(--hover)]';
        const on = k === 'max' && snapHover;
        return (
          <span key={k} role={APP_MODE ? 'button' : undefined} aria-label={APP_MODE ? labels[k] : undefined}
            onClick={APP_MODE ? () => act(k) : undefined}
            className={`grid place-items-center ${hover} ${on ? 'bg-[var(--hover)]' : ''}`}
            style={{ width: CAP_W, height: CAP_H }}>
            <svg viewBox="0 0 10 10" width="10" height="10" fill="none" stroke="currentColor" strokeWidth="1" strokeLinecap="round" aria-hidden="true">
              {k === 'min' && <path d="M1.5 5h7" />}
              {k === 'max' && !maxed && <rect x="1.75" y="1.75" width="6.5" height="6.5" rx="0.4" />}
              {k === 'max' && maxed && (
                <>
                  <rect x="2.6" y="1.5" width="5.4" height="5.4" rx="0.3" />
                  <path d="M1.7 3.4v4.4h4.4" />
                </>
              )}
              {k === 'close' && <path d="M2.2 2.2l5.6 5.6M7.8 2.2L2.2 7.8" />}
            </svg>
          </span>
        );
      })}
    </div>
  );
}

/** Windows 11 风格窗口外壳。App 模式下：铺满窗口、顶部 32px 可拖动、最小化/最大化/关闭可用（关闭 = 隐藏到托盘）。 */
export function WinFrame({ children, width = 1100, height = 720 }: { children: ReactNode; width?: number; height?: number }) {
  return (
    <div className={APP_MODE
      ? 'relative h-screen w-screen overflow-hidden bg-[var(--bg)]'
      : 'relative overflow-hidden rounded-[8px] border border-[var(--line2)] bg-[var(--bg)] shadow-[0_8px_24px_-8px_rgba(0,0,0,0.28),0_2px_6px_rgba(0,0,0,0.12)]'}
      style={APP_MODE ? undefined : { width, height }}>
      {APP_MODE && <div data-tauri-drag-region className="absolute top-0 right-[138px] left-[200px] z-20" style={{ height: CAP_H }} />}
      <CaptionButtons />
      {children}
    </div>
  );
}

export function Panel({ title, right, children, className = '' }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`rounded-[8px] border border-[var(--line)] bg-[var(--surface)] px-4 py-3 ${className}`}>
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
        <div className="text-[14px]">{label}</div>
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
    <span className={`tnum inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full px-2 text-[12px] font-medium ${
      ms === null ? 'bg-[var(--sel)] text-[var(--muted)]' : dim ? 'bg-[var(--sel)] text-[var(--muted)]' : 'bg-[var(--ok-bg)] text-[var(--ok)]'}`}>
      {ms === null ? '—' : `${ms} ms`}
    </span>
  );
}
