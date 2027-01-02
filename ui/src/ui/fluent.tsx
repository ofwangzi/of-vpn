import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { api, IS_MOCK, type Chrome } from '../backend';
import { tr } from '../i18n';
import { useApp } from '../store';
import { LiquidSwitch } from './gl/LiquidSwitch';
import { useDismissOnDialog } from './dialogPresentation';
import { useLiquidGlassEnabled } from './gl/runtime';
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
  const { settings } = useApp();
  useEffect(() => {
    applyChrome(DEFAULT_CHROME);
    api.getChrome().then(applyChrome, () => {});
    return api.on('chrome', applyChrome);
  }, []);
  // Drop the menu and its keyboard handler even when navigation happens without a click.
  return <CopyMenu key={settings?.panel ?? settings?.section} />;
}

function CopyMenu() {
  const [menu, setMenu] = useState<{ x: number; y: number; items: { label: string; action: () => void }[]; trigger: HTMLElement | null } | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const restoreFocus = (target: HTMLElement | null) => {
    if (target && target.isConnected) target.focus({ preventScroll: true });
  };
  useDismissOnDialog(menu && (() => {
    if (menuRef.current?.contains(document.activeElement)) restoreFocus(menu.trigger);
    setMenu(null);
  }));
  useEffect(() => {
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
    window.addEventListener('blur', close);
    return () => {
      document.removeEventListener('contextmenu', onCtx);
      window.removeEventListener('blur', close);
    };
  }, []);
  useLayoutEffect(() => {
    const panel = menuRef.current;
    if (!menu || !panel) return;
    panel.querySelector<HTMLButtonElement>('[role="menuitem"]')?.focus();
    const closeOutside = (ev: Event) => {
      if (!panel.contains(ev.target as Node)) setMenu(null);
    };
    const onKey = (ev: KeyboardEvent) => {
      if (ev.isComposing || ev.defaultPrevented) return;
      if (ev.key === 'Escape') {
        ev.preventDefault();
        ev.stopPropagation();
        const target = menu.trigger;
        setMenu(null);
        restoreFocus(target);
        return;
      }
      const items = [...panel.querySelectorAll<HTMLButtonElement>('[role="menuitem"]')];
      if (!items.length) return;
      const idx = items.indexOf(document.activeElement as HTMLButtonElement);
      if (ev.key === 'ArrowDown') { ev.preventDefault(); items[(idx + 1) % items.length].focus(); }
      else if (ev.key === 'ArrowUp') { ev.preventDefault(); items[(idx - 1 + items.length) % items.length].focus(); }
      else if (ev.key === 'Home') { ev.preventDefault(); items[0].focus(); }
      else if (ev.key === 'End') { ev.preventDefault(); items[items.length - 1].focus(); }
    };
    // Dialogs stop bubbling clicks. Capture outside interactions before they do.
    document.addEventListener('click', closeOutside, true);
    document.addEventListener('focusin', closeOutside, true);
    panel.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('click', closeOutside, true);
      document.removeEventListener('focusin', closeOutside, true);
      panel.removeEventListener('keydown', onKey);
      // Opening Settings can unmount a focused menu before the dialog records its trigger.
      if (panel.contains(document.activeElement)) restoreFocus(menu.trigger);
    };
  }, [menu]);
  if (!menu) return null;
  const pos = clampContextMenuPos(menu.x, menu.y, window.innerWidth, window.innerHeight);
  const style = {
    left: pos.left,
    top: pos.top,
    transformOrigin: `${pos.flipY ? 'bottom' : 'top'} ${pos.flipX ? 'right' : 'left'}`,
  };
  return (
    <div ref={menuRef} className="ctx-menu ctx-menu-in" role="menu" aria-label={tr('common.copy')} style={style} onClick={e => e.stopPropagation()}>
      <div className="relative z-[1]">
        {menu.items.map(it => (
          <button key={it.label} role="menuitem" type="button"
            onClick={() => { const target = menu.trigger; it.action(); setMenu(null); restoreFocus(target); }}>{it.label}</button>
        ))}
      </div>
    </div>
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
  const glass = useLiquidGlassEnabled(!win11, reducedTransparency);
  // Keep the same button focused when changing the switch itself changes the material.
  return <LiquidSwitch glass={glass} checked={checked} onChange={onChange} disabled={disabled} label={label} size={size} />;
}
