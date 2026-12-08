/**
 * GlassButton — 移植自 bilalgursen/liquid-glass/src/components/liquid-glass/glass-button.tsx (MIT)。
 * 为实现零新增依赖（移除 @ui-sdk/react/button），按钮元素改用原生 <button>，
 * 内部 100% 保留原厂 <GlassLayer>（真实 WebGL2 液态折射、有色透光、指针追光、按住拉扯回弹 pull）与 <GlassSwap>。
 */
import { Children, cloneElement, useState, type ButtonHTMLAttributes, type MouseEvent, type ReactElement, type ReactNode } from 'react';
import type { GlassTempo } from './engine';
import { GlassLayer, GlassSwap, type GlassMaterial, type GlassOptics } from './glass-layer';

export type GlassButtonSize = 'xs' | 'sm' | 'md' | 'lg' | 'xl';

export type GlassButtonProps = {
  children?: ReactNode;
  /** 玻璃材质：clear（清透折射背后画面）或 tinted（取按钮自身背景色的有色玻璃）。 */
  material?: GlassMaterial;
  size?: GlassButtonSize;
  icon?: ReactNode;
  iconPosition?: 'start' | 'end';
  /** clear 玻璃的底色覆盖率 (0-1)。 */
  tint?: number;
  /** 精细光学参数覆盖。 */
  optics?: GlassOptics;
  /** 成功态微胀脉冲计数（递增一次触发一次原厂果冻微胀）。 */
  pulse?: number;
  /** 按住拖拽时玻璃跟随指针弹性拉扯回弹，默认 true。 */
  pull?: boolean;
  /** 将玻璃直接挂载到唯一子元素上。 */
  asChild?: boolean;
  tempo?: GlassTempo;
  className?: string;
} & Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'children' | 'className'>;

const sizes: Record<GlassButtonSize, string> = {
  xs: 'h-[28px] gap-1.5 px-3 text-[12px] [&_svg]:size-3.5',
  sm: 'h-[32px] gap-1.5 px-3.5 text-[13px] [&_svg]:size-3.5',
  md: 'h-[34px] gap-2 px-4 text-[13.5px] [&_svg]:size-4',
  lg: 'h-[36px] gap-2 px-5 text-[14px] [&_svg]:size-[16px]',
  xl: 'h-[48px] gap-2.5 px-7 text-[16px] [&_svg]:size-5',
};

const fallback: Record<GlassMaterial, string> = {
  clear:
    'border border-black/10 bg-white/65 text-neutral-900 shadow-sm backdrop-blur-md dark:border-white/15 dark:bg-white/10 dark:text-white data-[glass-tone=dark]:text-white data-[glass-tone=light]:text-neutral-900',
  tinted: 'border border-transparent',
};

export function GlassButton({
  children,
  material = 'clear',
  size = 'md',
  icon,
  iconPosition = 'end',
  tint,
  optics,
  pulse = 0,
  pull = true,
  asChild = false,
  tempo = 'quick',
  className = '',
  type = 'button',
  onClick,
  disabled,
  ...rest
}: GlassButtonProps) {
  const [pending, setPending] = useState(false);

  const own = asChild
    ? `${(Children.only(children) as ReactElement<{ className?: string }>).props.className ?? ''} ${className}`
    : className;
  const corners = /(^|\s)!?rounded-/.test(own) ? '' : 'rounded-full';
  const classes = `relative inline-flex shrink-0 cursor-pointer items-center justify-center ${corners} font-semibold whitespace-nowrap select-none outline-none focus-visible:ring-2 focus-visible:ring-[#3291FF] focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-40 aria-disabled:opacity-40 [&_svg]:shrink-0 ${sizes[size]} ${fallback[material]}`;

  const handleClick = (e: MouseEvent<HTMLButtonElement>) => {
    if (disabled || pending) return;
    const res = onClick?.(e) as unknown;
    if (res && typeof (res as PromiseLike<unknown>).then === 'function') {
      setPending(true);
      Promise.resolve(res).finally(() => setPending(false));
    }
  };

  const content = (label: ReactNode) => (
    <>
      <GlassLayer material={material} tint={tint} optics={optics} pull={pull} pulse={pulse} />
      {icon && iconPosition === 'start' && <GlassSwap>{icon}</GlassSwap>}
      <GlassSwap>{label}</GlassSwap>
      {icon && iconPosition === 'end' && <GlassSwap>{icon}</GlassSwap>}
    </>
  );

  if (asChild) {
    const child = Children.only(children) as ReactElement<{ className?: string; children?: ReactNode }>;
    return cloneElement(
      child,
      {
        ...rest,
        'data-glass-host': '',
        'data-glass-tempo': tempo,
        className: `${classes} ${child.props.className ?? ''} ${className}`,
      } as Record<string, unknown>,
      content(child.props.children),
    );
  }

  return (
    <button
      data-glass-host=""
      data-glass-tempo={tempo}
      data-pending={pending ? '' : undefined}
      type={type}
      disabled={disabled || pending}
      onClick={handleClick}
      className={`${classes} ${className}`}
      {...rest}
    >
      {content(children)}
    </button>
  );
}

export default GlassButton;
