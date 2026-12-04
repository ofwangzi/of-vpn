import { useEffect, useState, type ReactNode } from 'react';
import { api, IS_MOCK, type Chrome } from '../backend';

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
      if (t.closest('input, textarea, [data-selectable]')) return;
      e.preventDefault();
      const copy = t.closest('[data-copy]') as HTMLElement | null;
      if (copy?.dataset.copy) {
        const text = copy.dataset.copy;
        const label = copy.dataset.copyLabel || '复制';
        setMenu({ x: e.clientX, y: e.clientY, items: [{ label, action: () => { void navigator.clipboard?.writeText(text); } }] });
      } else {
        setMenu(null);
      }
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
  const style = { left: Math.min(menu.x, window.innerWidth - 180), top: Math.min(menu.y, window.innerHeight - 48) };
  return (
    <div className="ctx-menu" role="menu" style={style} onClick={e => e.stopPropagation()}>
      {menu.items.map(it => (
        <button key={it.label} role="menuitem" type="button" onClick={() => { it.action(); setMenu(null); }}>{it.label}</button>
      ))}
    </div>
  );
}

export function FluentSwitch({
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

/** 统一开关控件：样式和动效曲线由当前设计体系（Apple / Fluent 2）的 CSS Token 驱动。 */
export function StyleSwitch({
  checked, onChange, disabled, label, size = 'sm',
}: {
  checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; label: string; size?: 'sm' | 'lg';
}) {
  return <FluentSwitch checked={checked} onChange={onChange} disabled={disabled} label={label} size={size} />;
}
