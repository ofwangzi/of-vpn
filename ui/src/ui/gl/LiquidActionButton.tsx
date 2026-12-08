/**
 * 异步主操作玻璃按钮（基于原厂 bilalgursen/liquid-glass <GlassButton> + <GlassLayer>）：
 * - 一体化胶囊不分离、静止态默认无箭头（严格贴合桌面端简洁规范）；
 * - 执行中在胶囊内平滑显示旋转 Spinner，完成后切为糖果绿对勾并触发原厂 WebGL2 果冻微胀（pulse）；
 * - Win11 / 降低透明度模式自动退化为原生标准按钮，保持零回归。
 */
import { useEffect, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from 'react';
import { GlassButton } from '../../components/liquid-glass/glass-button';
import { useApp } from '../../store';
import { useLiquidGlassEnabled } from './runtime';

export type ActionButtonState = 'idle' | 'pending' | 'success';

export interface LiquidActionButtonProps
  extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'children' | 'onClick'> {
  children: ReactNode;
  pendingLabel?: ReactNode;
  successLabel?: ReactNode;
  state?: ActionButtonState;
  onAction: () => unknown;
  resetAfter?: number;
  icon?: ReactNode;
  tone?: 'accent' | 'clear';
  size?: 'sm' | 'md' | 'lg';
  'data-testid'?: string;
}

const ICON_SIZE = { sm: 13, md: 14, lg: 15 } as const;

function SpinnerIcon({ size }: { size: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.4"
      strokeLinecap="round"
      aria-hidden="true"
      className="gl-action-spin"
    >
      <path d="M21 12a9 9 0 1 1-6.22-8.56" />
    </svg>
  );
}

function CheckIcon({ size }: { size: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M4.5 12.75l6 6 9-13.5" className="gl-action-check" />
    </svg>
  );
}

export function LiquidActionButton({
  children,
  pendingLabel,
  successLabel,
  state: controlledState,
  onAction,
  resetAfter = 1400,
  icon,
  tone = 'accent',
  size = 'md',
  disabled = false,
  className = '',
  type = 'button',
  ...rest
}: LiquidActionButtonProps) {
  const { win11, mode, reducedTransparency } = useApp();
  const useNativeGlass = useLiquidGlassEnabled(!win11 && !reducedTransparency, false);
  const [innerState, setInnerState] = useState<ActionButtonState>('idle');
  const [pulseCount, setPulseCount] = useState(0);
  const aliveRef = useRef(true);
  const resetTimerRef = useRef<number | null>(null);
  const prevStateRef = useRef<ActionButtonState>(controlledState ?? 'idle');

  const state: ActionButtonState = controlledState ?? innerState;
  const label = state === 'pending'
    ? (pendingLabel ?? children)
    : state === 'success'
      ? (successLabel ?? children)
      : children;

  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
      if (resetTimerRef.current !== null) window.clearTimeout(resetTimerRef.current);
    };
  }, []);

  useEffect(() => {
    const prev = prevStateRef.current;
    prevStateRef.current = state;
    if (prev !== 'success' && state === 'success') {
      const id = window.setTimeout(() => setPulseCount(c => c + 1), 0);
      return () => window.clearTimeout(id);
    }
    return undefined;
  }, [state]);

  const handleClick = () => {
    if (disabled) return;
    if (controlledState !== undefined) {
      void onAction();
      return;
    }
    if (innerState !== 'idle') return;
    if (resetTimerRef.current !== null) window.clearTimeout(resetTimerRef.current);
    setInnerState('pending');
    Promise.resolve()
      .then(() => onAction())
      .then(
        res => {
          if (!aliveRef.current) return;
          if (res === false) {
            setInnerState('idle');
            return;
          }
          setInnerState('success');
          if (resetAfter > 0) {
            resetTimerRef.current = window.setTimeout(() => {
              if (aliveRef.current) setInnerState('idle');
            }, resetAfter);
          }
        },
        () => {
          if (aliveRef.current) setInnerState('idle');
        },
      );
  };

  if (!useNativeGlass) {
    const baseCls = tone === 'accent'
      ? (state === 'pending' && controlledState !== undefined ? 'btn' : 'btn-accent')
      : 'btn';
    const szCls = size === 'md' ? 'btn-md' : size === 'lg' ? 'btn-lg' : '';
    return (
      <button
        type={type}
        disabled={disabled}
        onClick={handleClick}
        aria-busy={state === 'pending' || undefined}
        className={`${baseCls} ${szCls} disabled:cursor-not-allowed disabled:opacity-50 ${className}`.trim()}
        {...rest}
      >
        {label}
      </button>
    );
  }

  const dark = mode === 'dark';
  const iconPx = ICON_SIZE[size];
  const trailingIcon = state === 'pending'
    ? <SpinnerIcon size={iconPx} />
    : state === 'success'
      ? <CheckIcon size={iconPx} />
      : (icon ?? undefined);

  const colorCls = tone === 'accent'
    ? state === 'success'
      ? (dark ? 'bg-[#34C77B] text-[#041D10]' : 'bg-[#1EAA58] text-white')
      : (dark ? 'bg-[#5FAEF8] text-[#041222]' : 'bg-[#007AFF] text-white')
    : '';

  return (
    <GlassButton
      type={type}
      material={tone === 'accent' ? 'tinted' : 'clear'}
      size={size}
      icon={trailingIcon}
      iconPosition="end"
      pulse={pulseCount}
      disabled={disabled}
      onClick={handleClick}
      data-gl-action={state}
      aria-busy={state === 'pending' || undefined}
      className={`${colorCls} ${className}`.trim()}
      {...rest}
    >
      {label}
    </GlassButton>
  );
}
