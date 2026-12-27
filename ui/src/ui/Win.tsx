import { useEffect, useState, type ReactNode } from 'react';
import { api, IS_MOCK } from '../backend';
import { useApp } from '../store';
import { Row as KitRow, Section } from './kit';

/** In the real app the webview IS the (undecorated) window; the mock build keeps the prototype's
 *  framed-window-on-a-desk look so screenshots compare 1:1 with the prototype. */
export const APP_MODE = !IS_MOCK;

const CAP_W = 46;
const CAP_H = 32;

/** Windows 11 caption buttons: 46×32, close hover #C42B1C, no macOS traffic lights.
 *  The maximize button is covered on real Windows by a native HWND that returns HTMAXBUTTON
 *  so the Snap Layouts flyout can appear; hover/click arrive as `snap-hover` / maximize. */
function CaptionButtons() {
  const { uiStyle, win11, tr } = useApp();
  const apple = !win11;
  const classic = uiStyle === 'classic';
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
  const labels: Record<string, string> = { min: tr('common.minimize'), max: maxed ? tr('common.restore') : tr('common.maximize'), close: tr('common.closeToTray') };
  const bw = apple ? 32 : classic ? 44 : CAP_W;
  const bh = apple ? 24 : classic ? 32 : CAP_H;

  return (
    <div
      data-testid="caption-buttons"
      className={apple
        ? 'caption-buttons apple-caption-glass apple-glass-rim absolute top-[8px] right-[8px] z-30 flex h-[30px] items-center rounded-[15px] px-[3px] text-[var(--muted)]'
        : 'caption-buttons absolute top-0 right-0 z-30 flex text-[var(--muted)]'}
      style={apple ? undefined : { height: bh }}
      aria-hidden={APP_MODE ? undefined : true}
    >
      {(['min', 'max', 'close'] as const).map(k => {
        const hover = k === 'close'
          ? 'hover:bg-[#C42B1C] hover:text-white'
          : 'hover:bg-[var(--hover)] hover:text-[var(--text)]';
        const on = !classic && k === 'max' && snapHover;
        const icon = (apple || classic) ? (
          <svg viewBox="0 0 12 12" width="11" height="11" fill="none" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" aria-hidden="true">
            {k === 'min' && <path d="M2.5 6h7" />}
            {k === 'max' && <rect x="2.6" y="2.6" width="6.8" height="6.8" rx="1" />}
            {k === 'close' && <path d="M3 3l6 6M9 3L3 9" />}
          </svg>
        ) : (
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
        );
        const btnRadius = apple ? 'rounded-[12px] transition-colors duration-150' : '';
        return APP_MODE ? (
          <button key={k} type="button" aria-label={labels[k]} onClick={() => act(k)}
            className={`grid cursor-pointer place-items-center border-0 bg-transparent p-0 text-inherit ${btnRadius} ${hover} ${on ? 'bg-[var(--hover)]' : ''}`}
            style={{ width: bw, height: bh }}>
            {icon}
          </button>
        ) : (
          <span key={k} className={`grid place-items-center ${btnRadius} ${hover} ${on ? 'bg-[var(--hover)]' : ''}`}
            style={{ width: bw, height: bh }}>
            {icon}
          </span>
        );
      })}
    </div>
  );
}

/** 窗口外壳：Apple 风格采用 24px 连续圆角与 3A 同心窗控玻璃胶囊；Windows 11 保持原生贴边窗控。 */
export function WinFrame({ children, width = 1100, height = 720, dragLeft = 212 }: { children: ReactNode; width?: number; height?: number; dragLeft?: number }) {
  const { uiStyle, win11 } = useApp();
  const apple = !win11;
  const classic = uiStyle === 'classic';
  return (
    <div data-win-frame="" className={APP_MODE
      ? 'relative h-screen w-screen overflow-hidden bg-[var(--bg)]'
      : 'relative overflow-hidden border border-[var(--line2)] bg-[var(--bg)]'}
      style={APP_MODE ? undefined : {
        width, height,
        // 预览窗口按设计尺寸（1100×720）摆，但浏览器比它小时要跟着缩，否则底部和右侧会被裁掉，看起来像「没有余量」
        maxWidth: '100%',
        maxHeight: 'calc(100vh - 28px)',
        borderRadius: 'var(--r-window)',
        boxShadow: classic
          ? '0 30px 80px -30px rgba(0,0,0,0.55), 0 8px 24px -12px rgba(0,0,0,0.35)'
          : '0 8px 24px -8px rgba(0,0,0,0.28), 0 2px 6px rgba(0,0,0,0.12)',
      }}>
      {APP_MODE && <div data-tauri-drag-region className="absolute top-0 z-20"
        style={{ left: dragLeft, height: apple ? 40 : CAP_H, right: apple ? 120 : 138 }} />}
      <CaptionButtons />
      {children}
    </div>
  );
}

/** Panel / Row 现在只是 kit.Section / kit.Row 的旧名字。
 *  v7 引入 kit 之后没有迁移旧页面，导致同一个「卡片 + 行」在不同页面有两种内边距、标题字重和行高。 */
export function Panel({ title, right, children, className = '' }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return <Section title={title} actions={right} className={className}>{children}</Section>;
}

export function Row({ label, hint, children }: { label: ReactNode; hint?: ReactNode; children?: ReactNode }) {
  return <KitRow label={label} hint={hint}>{children}</KitRow>;
}

/** `0.1.0 · 内核 1.14.4 ● 服务正常` — dot/text from the real service status (ok → green, else red). */
export function VersionStatus({ appVersion, coreVersion, service, stacked = false }: { appVersion: string; coreVersion: string; service: string; stacked?: boolean }) {
  const { tr } = useApp();
  const ok = service === 'ok';
  const status = (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span aria-hidden="true" className="inline-block size-[6px] shrink-0 rounded-full" style={{ background: ok ? 'var(--ok)' : 'var(--bad)' }} />
      <span className={ok ? '' : 'text-[var(--bad)]'}>{ok ? tr('common.serviceOk') : tr('common.serviceDown')}</span>
    </span>
  );
  return (
    <span className={`tnum ${stacked ? 'flex flex-col gap-0.5' : 'inline-flex items-center gap-2'}`}>
      <span className="whitespace-nowrap">{appVersion} · {tr('common.coreComponent')} {coreVersion}</span>
      {status}
    </span>
  );
}

export type MsTier = 'ok' | 'warn' | 'bad';

export function MsPill({ ms, dim = false, tier = 'ok' }: { ms: number | null; dim?: boolean; tier?: MsTier }) {
  const tone = ms === null || dim ? 'pill-mute'
    : tier === 'bad' ? 'pill-bad'
    : tier === 'warn' ? 'pill-warn'
    : 'pill-ok';
  return (
    <span className={`ms-pill tnum ${tone}`}>
      <span data-cap-label>{ms === null ? '—' : `${ms} ms`}</span>
    </span>
  );
}
