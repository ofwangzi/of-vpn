/**
 * 原厂 bilalgursen/liquid-glass (MIT) 双设计系统统一适配层：
 * - Apple 风格且未开启降低透明度/高对比度时，使用原厂 WebGL2 真折射控件；
 * - Windows 11 风格或开启降低透明度时，自动退化为原生标准控件。
 */
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode } from 'react';
import { GlassButton, type GlassButtonSize } from '../../components/liquid-glass/glass-button';
import { GlassLayer, type GlassOptics } from '../../components/liquid-glass/glass-layer';
import { useApp } from '../../store';
import { useLiquidGlassEnabled } from './runtime';

const SEARCH_OPTICS_FLOAT: GlassOptics = {
  outlineColor: '#0f172a',
  outlineAlpha: 0.11,
  outlineWidth: 0.85,
  inner: 0.22,
  reflection: 0.22,
  caustic: 0.2,
  rim: 0.72,
  mirror: 0.2,
  saturation: 1.85,
  shadow: 0.48,
  shadowSoftness: 2.2,
  shadowOffset: 0.85,
  shadowFlush: true,
  dark: { tintColor: '#242428', tint: 0.74, borderColor: '#ffffff', borderAlpha: 0.24, outlineColor: '#000000', outlineAlpha: 0.42 },
};

interface GlassBtnProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'children'> {
  children?: ReactNode;
  variant?: 'accent' | 'clear' | 'danger';
  size?: GlassButtonSize;
  elevation?: 'float' | 'inset';
  optics?: GlassOptics;
  pull?: boolean;
  icon?: ReactNode;
  iconPosition?: 'start' | 'end';
  pulse?: number;
  'data-testid'?: string;
}

export function GlassBtn({
  children,
  variant = 'clear',
  size = 'md',
  elevation = 'float',
  optics,
  pull = true,
  icon,
  iconPosition = 'end',
  pulse = 0,
  className = '',
  type = 'button',
  ...rest
}: GlassBtnProps) {
  const { win11, mode, reducedTransparency } = useApp();
  const useNativeGlass = useLiquidGlassEnabled(!win11 && !reducedTransparency, false);

  if (!useNativeGlass || (elevation === 'inset' && variant === 'clear')) {
    const baseCls = variant === 'accent' ? 'btn-accent' : variant === 'danger' ? 'btn-danger' : 'btn';
    const szCls = size === 'xs' ? 'btn-sm' : size === 'md' ? 'btn-md' : size === 'lg' || size === 'xl' ? 'btn-lg' : '';
    return (
      <button type={type} className={`${baseCls} ${szCls} disabled:cursor-not-allowed disabled:opacity-50 ${className}`.trim()} {...rest}>
        {children}
      </button>
    );
  }

  const dark = mode === 'dark';
  const colorCls = variant === 'accent'
    ? (dark ? 'bg-[#5FAEF8] text-[#041222]' : 'bg-[#007AFF] text-white')
    : variant === 'danger'
      ? (dark ? 'bg-[#FF5B55] text-white' : 'bg-[#FF3B30] text-white')
      : '';

  return (
    <GlassButton
      type={type}
      material={variant === 'clear' ? 'clear' : 'tinted'}
      size={size}
      optics={optics}
      pull={pull}
      icon={icon}
      iconPosition={iconPosition}
      pulse={pulse}
      className={`${colorCls} ${className}`.trim()}
      {...rest}
    >
      {children}
    </GlassButton>
  );
}

interface GlassSearchPillProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  clearLabel: string;
  elevation?: 'float' | 'inset';
  className?: string;
  inputTestId?: string;
  inputProps?: Omit<InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange' | 'placeholder' | 'aria-label' | 'type'>;
}

export function GlassSearchPill({
  value,
  onChange,
  placeholder,
  ariaLabel,
  clearLabel,
  elevation = 'float',
  className = '',
  inputTestId,
  inputProps,
}: GlassSearchPillProps) {
  const { win11, reducedTransparency } = useApp();
  const useNativeGlass = useLiquidGlassEnabled(!win11 && !reducedTransparency, false);
  const floatGlass = useNativeGlass && elevation !== 'inset';

  const boxCls = !useNativeGlass
    ? `search-pill ${className}`
    : floatGlass
      ? `relative inline-flex h-[32px] items-center gap-[7px] rounded-full border border-black/10 bg-white/80 px-3 text-neutral-900 shadow-xs backdrop-blur-md dark:border-white/15 dark:bg-neutral-900/75 dark:text-white data-[glass-tone=dark]:text-white data-[glass-tone=light]:text-neutral-900 ${className}`
      : `inline-flex h-[32px] items-center gap-[7px] rounded-full border border-[rgba(15,23,42,0.115)] bg-gradient-to-b from-white to-[#F8F9FB] px-3 text-[var(--text)] shadow-[inset_0_1px_0_rgba(255,255,255,0.96),0_1px_2px_rgba(15,23,42,0.05)] transition-colors focus-within:border-[color-mix(in_srgb,var(--accent)_65%,transparent)] focus-within:bg-white dark:border-white/14 dark:from-[#383840]/85 dark:to-[#2c2c32]/85 dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.14),0_1px_2px_rgba(0,0,0,0.24)] ${className}`;

  return (
    <div data-glass-host={floatGlass ? '' : undefined} className={boxCls.trim()}>
      {floatGlass && <GlassLayer material="clear" tint={0.76} blur={3.5} swell={false} optics={SEARCH_OPTICS_FLOAT} />}
      <svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={useNativeGlass ? 1.7 : 1.6} strokeLinecap="round"
        className={`shrink-0 ${floatGlass ? 'relative z-[1] opacity-60' : 'text-[var(--muted)]'}`} aria-hidden="true">
        <circle cx="7" cy="7" r="4.8" />
        <path d="m10.8 10.8 3 3" />
      </svg>
      <input
        type="search"
        value={value}
        onChange={e => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel}
        autoComplete="off"
        spellCheck={false}
        data-testid={inputTestId}
        className={`min-w-0 flex-1 border-0 bg-transparent text-[length:var(--fs-body)] shadow-none outline-none ${floatGlass ? 'relative z-[1] text-current placeholder:text-current placeholder:opacity-55' : 'text-[var(--text)] placeholder:text-[var(--muted)]'}`}
        {...inputProps}
      />
      {value && (
        <button
          type="button"
          aria-label={clearLabel}
          onClick={() => onChange('')}
          className={`grid size-[16px] shrink-0 cursor-pointer place-items-center rounded-full text-[10px] ${floatGlass ? 'relative z-[1] bg-current/12 opacity-75 hover:opacity-100' : 'bg-[var(--sel)] text-[var(--muted)] hover:text-[var(--text)]'}`}
        >
          ×
        </button>
      )}
    </div>
  );
}
