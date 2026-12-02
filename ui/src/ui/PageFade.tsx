import { useEffect, useState, type ReactNode } from 'react';

/** 换页内容淡入（motion-spec「Fade Content」：mount 触发、0.22s、blur 4px、减弱动效时跳过）。
 *  之前是 React Bits 的 FadeContent，为这一个 mount 淡入引入了整个 gsap + ScrollTrigger；
 *  CSS transition 行为一致且零依赖。用 `key` 控制换页重挂（与原先一致）。 */
export default function PageFade({ children }: { children: ReactNode }) {
  // reduced motion: never hidden, no transition — the initial state is already "on"
  const [on, setOn] = useState(() => matchMedia('(prefers-reduced-motion: reduce)').matches);
  useEffect(() => {
    if (on) return;
    const id = requestAnimationFrame(() => setOn(true));
    return () => cancelAnimationFrame(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div style={{
      opacity: on ? 1 : 0,
      filter: on ? 'blur(0px)' : 'blur(4px)',
      transition: 'opacity 220ms cubic-bezier(0.33, 1, 0.68, 1), filter 220ms cubic-bezier(0.33, 1, 0.68, 1)',
    }}>
      {children}
    </div>
  );
}
