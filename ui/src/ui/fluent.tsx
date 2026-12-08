import { useEffect, useState, type ReactNode } from 'react';
import { api, IS_MOCK, type Chrome } from '../backend';
import { tr } from '../i18n';
import { useApp } from '../store';
import { LiquidSwitch } from './gl/LiquidSwitch';
import { LiquidGlassSurface } from './gl/LiquidGlassSurface';
import { isForcedColorsActive } from './gl/runtime';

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
  const [menu, setMenu] = useState<{ x: number; y: number; items: { label: string; action: () => void }[] } | null>(null);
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
        setMenu({ x: e.clientX, y: e.clientY, items: [{ label, action: () => { void navigator.clipboard?.writeText(text); } }] });
        return;
      }
      if (t.closest('[data-selectable]')) return;
      e.preventDefault();
      setMenu(null);
    };
    const close = () => setMenu(null);
    const onKey = (ev: KeyboardEvent) => { if (ev.key === 'Escape') close(); };
    document.addEventListener('contextmenu', onCtx);
    document.addEventListener('click', close);
    window.addEventListener('blur', close);
    window.addEventListener('keydown', onKey);
    return () => {
      off();
      document.removeEventListener('contextmenu', onCtx);
      document.removeEventListener('click', close);
      window.removeEventListener('blur', close);
      window.removeEventListener('keydown', onKey);
    };
  }, []);
  if (!menu) return null;
  const flipX = menu.x > window.innerWidth - 180;
  const flipY = menu.y > window.innerHeight - 48;
  const style = {
    left: Math.min(menu.x, window.innerWidth - 180),
    top: Math.min(menu.y, window.innerHeight - 48),
    transformOrigin: `${flipY ? 'bottom' : 'top'} ${flipX ? 'right' : 'left'}`,
  };
  const useGlMenu = typeof document !== 'undefined'
    && document.documentElement.dataset.style !== 'win11'
    && document.documentElement.dataset.reducedTransparency !== 'true';
  return (
    <div className={`ctx-menu ctx-menu-in ${useGlMenu ? 'gl-popup-panel' : ''}`} role="menu" style={style} onClick={e => e.stopPropagation()}>
      {useGlMenu && <LiquidGlassSurface enabled={useGlMenu} variant="popup" radius={12} engaged />}
      <div className="relative z-[1]">
        {menu.items.map((it, idx) => (
          <button key={it.label} role="menuitem" type="button" className={useGlMenu ? 'gl-menu-item' : ''}
            style={useGlMenu ? { ['--gl-i' as string]: idx } : undefined}
            onClick={() => { it.action(); setMenu(null); }}>{it.label}</button>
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
