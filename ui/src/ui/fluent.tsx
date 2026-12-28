import { useEffect, useRef, useState, type ReactNode } from 'react';
import { api, IS_MOCK, type Chrome } from '../backend';
import { tr } from '../i18n';
import { useApp } from '../store';
import { LiquidSwitch } from './gl/LiquidSwitch';
import { LiquidGlassSurface } from './gl/LiquidGlassSurface';
import { isForcedColorsActive } from './gl/runtime';
import { clampContextMenuPos } from './menuPos';

const DEFAULT_CHROME: Chrome = {
  backdrop: IS_MOCK ? 'mica' : 'solid',
  accentLight: '#0067C0',
  accentDark: '#4CC2FF',
};

function applyChrome(c: Chrome) {
  const r = document.documentElement;
  r.style.setProperty('--accent-light', c.accentLight);
  r.style.setProperty('--accent-dark', c.accentDark);
  r.dataset.backdrop = r.dataset.style === 'win11' ? c.backdrop : 'solid';
}

/** Loads system accent + backdrop, disables the browser context menu on chrome, hosts custom copy menu. */
export function ChromeHost() {
  const { win11, reducedTransparency } = useApp();
  const [menu, setMenu] = useState<{ x: number; y: number; items: { label: string; action: () => void }[]; trigger: HTMLElement | null } | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const restoreFocus = (target: HTMLElement | null) => {
    if (target && target.isConnected) target.focus({ preventScroll: true });
  };
  useEffect(() => {
    applyChrome(DEFAULT_CHROME);
    api.getChrome().then(applyChrome, () => {});
    const off = api.on('chrome', applyChrome);
    const onCtx = (e: MouseEvent) => {
      const t = e.target as HTMLElement | null;
      if (!t) return;
      if (t.closest('input, textarea')) return;
      const copy = t.closest('[data-copy]') as HTMLElement | null;
      const hasSelection = Boolean(window.getSelection?.()?.toString().trim());
      // 若命中带 data-copy 的元素且用户未划词选中，弹出自定义复制菜单；否则对可选择文本放行原生菜单
      if (copy?.dataset.copy && !hasSelection) {
        e.preventDefault();
        const text = copy.dataset.copy;
        const label = copy.dataset.copyLabel || tr('common.copy');
        const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : copy;
        setMenu({ x: e.clientX, y: e.clientY, trigger, items: [{ label, action: () => { void navigator.clipboard?.writeText(text); } }] });
        return;
      }
      if (t.closest('[data-selectable]')) return;
      e.preventDefault();
      setMenu(null);
    };
    const close = () => setMenu(null);
    document.addEventListener('contextmenu', onCtx);
    document.addEventListener('click', close);
    window.addEventListener('blur', close);
    return () => {
      off();
      document.removeEventListener('contextmenu', onCtx);
      document.removeEventListener('click', close);
      window.removeEventListener('blur', close);
    };
  }, []);
  useEffect(() => {
    if (!menu) return;
    menuRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]')?.focus();
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        ev.stopPropagation();
        const target = menu.trigger;
        setMenu(null);
        restoreFocus(target);
        return;
      }
      const items = [...(menuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? [])];
      if (!items.length) return;
      const idx = items.indexOf(document.activeElement as HTMLButtonElement);
      if (ev.key === 'ArrowDown') { ev.preventDefault(); items[(idx + 1) % items.length].focus(); }
      else if (ev.key === 'ArrowUp') { ev.preventDefault(); items[(idx - 1 + items.length) % items.length].focus(); }
      else if (ev.key === 'Home') { ev.preventDefault(); items[0].focus(); }
      else if (ev.key === 'End') { ev.preventDefault(); items[items.length - 1].focus(); }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [menu]);
  if (!menu) return null;
  const pos = clampContextMenuPos(menu.x, menu.y, window.innerWidth, window.innerHeight);
  const style = {
    left: pos.left,
    top: pos.top,
    transformOrigin: `${pos.flipY ? 'bottom' : 'top'} ${pos.flipX ? 'right' : 'left'}`,
  };
  const useGlMenu = !win11 && !reducedTransparency;
  return (
    <div ref={menuRef} className={`ctx-menu ctx-menu-in ${useGlMenu ? 'gl-popup-panel' : ''}`} role="menu" aria-label={tr('common.copy')} style={style} onClick={e => e.stopPropagation()}>
      {useGlMenu && <LiquidGlassSurface enabled={useGlMenu} variant="popup" radius={12} engaged />}
      <div className="relative z-[1]">
        {menu.items.map((it, idx) => (
          <button key={it.label} role="menuitem" type="button" className={useGlMenu ? 'gl-menu-item' : ''}
            style={useGlMenu ? { ['--gl-i' as string]: idx } : undefined}
            onClick={() => { const target = menu.trigger; it.action(); setMenu(null); restoreFocus(target); }}>{it.label}</button>
        ))}
      </div>
    </div>
  );
}

function FluentSwitch({
  checked, onChange, disabled, label, size = 'sm',
}: {
  checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; label: string; size?: 'sm' | 'lg';
}) {
  return (
    <button type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled}
      data-on={checked || undefined} data-size={size === 'lg' ? 'lg' : undefined}
      className="app-switch" onClick={() => onChange(!checked)}>
      <span className="app-switch-thumb" />
    </button>
  );
}

export function Copyable({ text, label, children, className }: { text: string; label?: string; children: ReactNode; className?: string }) {
  return <span data-copy={text} data-copy-label={label} data-selectable className={className}>{children}</span>;
}

/** 统一开关控件：Apple 风格采用 WebGL2 液态透镜开关，Win11 / 降透明 / 高对比度无缝回退原生开关。 */
export function StyleSwitch({
  checked, onChange, disabled, label, size = 'sm',
}: {
  checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; label: string; size?: 'sm' | 'lg';
}) {
  const { win11, reducedTransparency } = useApp();
  const [forced, setForced] = useState(isForcedColorsActive);
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(forced-colors: active)');
    const sync = () => setForced(mq.matches);
    sync();
    mq.addEventListener?.('change', sync);
    return () => mq.removeEventListener?.('change', sync);
  }, []);

  if (!win11 && !reducedTransparency && !forced) {
    return <LiquidSwitch checked={checked} onChange={onChange} disabled={disabled} label={label} size={size} />;
  }
  return <FluentSwitch checked={checked} onChange={onChange} disabled={disabled} label={label} size={size} />;
}
