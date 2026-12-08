import { useCallback, useEffect, useRef, useState, type ReactNode, type RefObject } from 'react';

interface OverlayScrollAreaProps {
  /** 是否启用 macOS 风格悬浮自动隐现滚动条（Apple 风格开启，Win11 保持原生轨）。 */
  enabled: boolean;
  /** 可选外部滚动容器引用，便于父级在切页时重置 scrollTop。 */
  scrollRef?: RefObject<HTMLDivElement | null>;
  /** 滚动区内容变化重置键（如当前页面 ID）。 */
  resetKey?: string;
  className?: string;
  children: ReactNode;
  onScrolledChange?: (scrolled: boolean) => void;
}

/**
 * macOS 风格悬浮自动隐现细胶囊滚动条（2A 方案）：
 * - 绝对零布局占位（原生轨彻底隐藏，保持左右卡片边距对称）；
 * - 平时完全隐身，滚动或鼠标靠近右侧 28px 热区时 140ms 淡入 4px 细胶囊；
 * - 悬停或抓拖时丝滑扩至 6px 并支持 1:1 指针拖拽；
 * - 停滚 750ms 后以 420ms 非线性缓淡优雅离场，全程仅用 transform + opacity 合成层。
 */
export default function OverlayScrollArea({
  enabled,
  scrollRef,
  resetKey,
  className = '',
  children,
  onScrolledChange,
}: OverlayScrollAreaProps) {
  const internalRef = useRef<HTMLDivElement | null>(null);
  const hostRef = useRef<HTMLDivElement | null>(null);
  const trackRef = useRef<HTMLDivElement | null>(null);
  const thumbRef = useRef<HTMLDivElement | null>(null);

  const hideTimerRef = useRef<number | null>(null);
  const hoveringRef = useRef(false);
  const draggingRef = useRef(false);
  const dragOriginRef = useRef({ clientY: 0, scrollTop: 0 });
  const scrolledRef = useRef(false);

  const [visible, setVisible] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [scrolled, setScrolled] = useState(false);

  const getScroller = useCallback(() => scrollRef?.current ?? internalRef.current, [scrollRef]);

  const setScrollerRef = useCallback((el: HTMLDivElement | null) => {
    internalRef.current = el;
    if (scrollRef) scrollRef.current = el;
  }, [scrollRef]);

  const scheduleHide = useCallback((delay = 750) => {
    if (hideTimerRef.current !== null) window.clearTimeout(hideTimerRef.current);
    hideTimerRef.current = window.setTimeout(() => {
      if (!hoveringRef.current && !draggingRef.current) setVisible(false);
    }, delay);
  }, []);

  const syncThumb = useCallback(() => {
    const scroller = getScroller();
    if (!scroller) return;

    const nextScrolled = scroller.scrollTop > 6;
    if (nextScrolled !== scrolledRef.current) {
      scrolledRef.current = nextScrolled;
      setScrolled(nextScrolled);
      onScrolledChange?.(nextScrolled);
    }

    if (!enabled) return;
    const track = trackRef.current;
    const thumb = thumbRef.current;
    if (!track || !thumb) return;

    const sh = scroller.scrollHeight;
    const ch = scroller.clientHeight;
    const th = track.clientHeight;
    if (sh <= ch + 2 || th <= 0) {
      thumb.style.height = '0px';
      setVisible(false);
      return;
    }

    const thumbH = Math.max(36, Math.round((ch / sh) * th));
    const maxScroll = Math.max(1, sh - ch);
    const maxY = Math.max(0, th - thumbH);
    const y = (scroller.scrollTop / maxScroll) * maxY;
    thumb.style.height = `${thumbH}px`;
    thumb.style.transform = `translate3d(0, ${y}px, 0)`;
  }, [enabled, getScroller, onScrolledChange]);

  const reveal = useCallback(() => {
    if (!enabled) return;
    const scroller = getScroller();
    if (!scroller || scroller.scrollHeight <= scroller.clientHeight + 2) {
      setVisible(false);
      return;
    }
    setVisible(true);
    if (hideTimerRef.current !== null) window.clearTimeout(hideTimerRef.current);
    if (!hoveringRef.current && !draggingRef.current) scheduleHide(750);
  }, [enabled, getScroller, scheduleHide]);

  // 监听尺寸与内容高度变化，及时刷新滑块比例
  useEffect(() => {
    const scroller = getScroller();
    if (!scroller) return;
    const raf = requestAnimationFrame(syncThumb);
    const ro = new ResizeObserver(() => syncThumb());
    ro.observe(scroller);
    if (scroller.firstElementChild) ro.observe(scroller.firstElementChild);
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, [getScroller, syncThumb, resetKey, enabled]);

  // 清理定时器与拖拽全局监听
  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      if (!draggingRef.current) return;
      const scroller = getScroller();
      const track = trackRef.current;
      const thumb = thumbRef.current;
      if (!scroller || !track || !thumb) return;
      const maxScroll = Math.max(0, scroller.scrollHeight - scroller.clientHeight);
      const maxTrack = Math.max(1, track.clientHeight - thumb.offsetHeight);
      const ratio = maxScroll / maxTrack;
      scroller.scrollTop = dragOriginRef.current.scrollTop + (e.clientY - dragOriginRef.current.clientY) * ratio;
    };
    const onUp = () => {
      if (!draggingRef.current) return;
      draggingRef.current = false;
      setDragging(false);
      if (!hoveringRef.current) scheduleHide(750);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onUp);
    window.addEventListener('blur', onUp);
    return () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onUp);
      window.removeEventListener('blur', onUp);
      if (hideTimerRef.current !== null) window.clearTimeout(hideTimerRef.current);
    };
  }, [getScroller, scheduleHide]);

  const handleHostPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!enabled || draggingRef.current) return;
    const host = hostRef.current;
    if (!host) return;
    const distRight = host.getBoundingClientRect().right - e.clientX;
    if (distRight >= 0 && distRight <= 28) {
      syncThumb();
      reveal();
    }
  };

  const handleTrackPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.target === thumbRef.current) return;
    const scroller = getScroller();
    const track = trackRef.current;
    const thumb = thumbRef.current;
    if (!scroller || !track || !thumb) return;
    const rect = track.getBoundingClientRect();
    const clickRatio = Math.max(0, Math.min(1, (e.clientY - rect.top - thumb.offsetHeight / 2) / Math.max(1, rect.height - thumb.offsetHeight)));
    scroller.scrollTo({ top: clickRatio * (scroller.scrollHeight - scroller.clientHeight), behavior: 'smooth' });
  };

  const handleThumbPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    const scroller = getScroller();
    if (!scroller) return;
    draggingRef.current = true;
    setDragging(true);
    setVisible(true);
    if (hideTimerRef.current !== null) window.clearTimeout(hideTimerRef.current);
    dragOriginRef.current = { clientY: e.clientY, scrollTop: scroller.scrollTop };
    e.currentTarget.setPointerCapture?.(e.pointerId);
  };

  return (
    <div ref={hostRef} className="relative h-full w-full" onPointerMove={handleHostPointerMove}>
      <div
        ref={setScrollerRef}
        data-scrolled={enabled && scrolled ? 'true' : 'false'}
        onScroll={() => {
          syncThumb();
          reveal();
        }}
        className={`${enabled ? 'apple-scroll-viewport' : 'scroll-thin scroll-stable'} h-full overflow-y-auto ${className}`}
      >
        {children}
      </div>

      {enabled && (
        <div
          ref={trackRef}
          aria-hidden="true"
          data-testid="overlay-scrollbar"
          data-visible={visible ? 'true' : 'false'}
          data-dragging={dragging ? 'true' : 'false'}
          className="apple-overlay-track"
          onPointerEnter={() => {
            hoveringRef.current = true;
            if (hideTimerRef.current !== null) window.clearTimeout(hideTimerRef.current);
            syncThumb();
            reveal();
          }}
          onPointerLeave={() => {
            hoveringRef.current = false;
            if (!draggingRef.current) scheduleHide(650);
          }}
          onPointerDown={handleTrackPointerDown}
        >
          <div
            ref={thumbRef}
            className="apple-overlay-thumb"
            onPointerDown={handleThumbPointerDown}
          />
        </div>
      )}
    </div>
  );
}
