import { useEffect, useState, type ReactNode } from 'react';

/** 换页内容入场：按当前设计体系的 enter 时长与缓动做轻量淡入 + 4px 位移；减弱动效时直接呈现。 */
export default function PageFade({ children }: { children: ReactNode }) {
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
      transform: on ? 'none' : 'translateY(4px)',
      transition: 'opacity var(--dur-enter) var(--ease-enter), transform var(--dur-enter) var(--ease-enter)',
    }}>
      {children}
    </div>
  );
}
