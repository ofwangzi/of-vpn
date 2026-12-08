import { useEffect, useState, type ReactNode } from 'react';

/** 换页内容入场：桌面高频切页采用 120ms 轻量透明度过渡（去除反复位移以提升响应手感）；减弱动效时直接呈现。 */
export default function PageFade({ children }: { children: ReactNode }) {
  const [on, setOn] = useState(() => matchMedia('(prefers-reduced-motion: reduce)').matches);
  useEffect(() => {
    if (on) return;
    const id = requestAnimationFrame(() => setOn(true));
    return () => cancelAnimationFrame(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div className="h-full" style={{
      opacity: on ? 1 : 0,
      transition: 'opacity 120ms var(--ease-out)',
    }}>
      {children}
    </div>
  );
}
