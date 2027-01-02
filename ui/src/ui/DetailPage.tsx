import { createContext, use, useId, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react';
import { createPortal } from 'react-dom';
import { useApp } from '../store';
import { SolidSurface } from './gl/runtime';

interface DetailLocation {
  parent: HTMLElement | null;
  setHidden: (hidden: boolean) => void;
  path: string[];
  settings: boolean;
}

const Location = createContext<DetailLocation | null>(null);

/** 下钻只替换当前分区。上一级保持挂载，保留表单草稿、列表位置和焦点入口。 */
export function DetailHost({ title, settings = false, children }: {
  title: string; settings?: boolean; children: ReactNode;
}) {
  const [hidden, setHidden] = useState(false);
  const [parent, setParent] = useState<HTMLElement | null>(null);
  return (
    <Location value={{ parent, setHidden, path: [title], settings }}>
      <div className={settings ? 'detail-host settings-detail' : 'detail-host h-full w-full'}>
        {settings ? (
          <section ref={setParent} hidden={hidden} className="settings-page" aria-labelledby="settings-heading">
            <h3 id="settings-heading" className="section-title">{title}</h3>
            <div className="settings-scroll scroll-thin" data-testid={hidden ? undefined : 'settings-content'}>{children}</div>
          </section>
        ) : <div ref={setParent} hidden={hidden} className="h-full">{children}</div>}
      </div>
    </Location>
  );
}

interface DetailProps {
  title: string;
  testid?: string;
  onBack: () => void;
  description?: ReactNode;
  footer?: ReactNode;
  returnFocus?: RefObject<HTMLElement | null>;
  initialFocus?: RefObject<HTMLElement | null>;
  children: ReactNode;
}

/** Portal keeps the page next to its parent, outside the triggering card's scroll and layout. */
export function DetailPage(props: DetailProps) {
  const location = use(Location);
  if (!location) throw new Error('DetailPage requires a DetailHost');
  // A legacy URL can request several levels at once. Mount each after its
  // parent commits so the innermost page gets focus and consumes Escape first.
  const host = location.parent?.parentElement;
  return host ? createPortal(<Page {...props} location={location} />, host) : null;
}

function Page({ location, title, testid, onBack, description, footer, initialFocus, returnFocus, children }: DetailProps & { location: DetailLocation }) {
  const { tr } = useApp();
  const { path, settings, parent, setHidden: hideParent } = location;
  const [hidden, setHidden] = useState(false);
  const id = useId();
  const [page, setPage] = useState<HTMLElement | null>(null);
  const back = useRef<HTMLButtonElement>(null);
  const Heading = settings ? 'h3' : 'h1';
  const backLabel = tr('common.backTo', { label: path.at(-1)! });

  useLayoutEffect(() => {
    if (!page || !parent) return;
    const trigger = document.activeElement instanceof HTMLElement && parent.contains(document.activeElement)
      ? document.activeElement : returnFocus?.current;
    const scroll = settings ? null : page.closest<HTMLElement>('[data-scrolled], [data-detail-scroll]');
    const position = scroll?.scrollTop ?? 0;
    hideParent(true);
    if (scroll) scroll.scrollTop = 0;

    // Handle Escape after the focused control, before the surrounding settings dialog.
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.isComposing || event.defaultPrevented) return;
      if (page.closest('[hidden], [inert]')) return;
      event.preventDefault();
      if (!event.repeat) back.current?.click();
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      hideParent(false);
      // Restore only after React reveals the previous level. A category switch
      // or closing Settings removes that level and keeps its own focus target.
      queueMicrotask(() => {
        if (!parent.isConnected || parent.closest('[hidden], [inert]')) return;
        if (scroll) scroll.scrollTop = position;
        if (document.activeElement !== document.body) return;
        const fallback = parent.querySelector<HTMLElement>('[data-back]:not([hidden] *), button:not(:disabled, [hidden] *)');
        (trigger?.isConnected && !trigger.matches(':disabled') ? trigger : fallback)?.focus({ preventScroll: true });
      });
    };
  }, [page, parent, settings, returnFocus, hideParent]);

  useLayoutEffect(() => {
    if (page && !page.closest('[hidden], [inert]')) (initialFocus?.current ?? back.current)?.focus({ preventScroll: true });
  }, [page, initialFocus]);

  return (
    <Location value={{ settings, parent: page, setHidden, path: [...path, title] }}>
      <SolidSurface value={true}>
        <section ref={setPage} hidden={hidden} aria-labelledby={id} data-testid={testid} className={settings ? 'settings-page' : 'page-detail'}>
          <div className="detail-header">
            <button ref={back} type="button" data-back="" data-testid={hidden ? undefined : settings ? 'settings-back' : 'page-back'}
              title={backLabel} aria-label={backLabel} onClick={onBack}>
              <svg aria-hidden="true" width="18" height="18" viewBox="0 0 20 20" fill="none">
                <path d="m12.5 4-6 6 6 6" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
            <Heading className="detail-breadcrumb section-title" id={id} data-testid={hidden ? undefined : settings ? 'settings-breadcrumb' : 'page-breadcrumb'}>
              {path.map((part, i) => (
                <span className="detail-ancestor" key={i}>
                  <span className="truncate" title={part}>{part}</span><span aria-hidden="true"> › </span>
                </span>
              ))}
              <span aria-current="page">{title}</span>
            </Heading>
          </div>
          <div className={settings ? 'settings-scroll scroll-thin' : 'card card-pad'}
            data-testid={settings && !hidden ? 'settings-content' : undefined}>
            {description && <p className="row-hint mb-3">{description}</p>}
            {children}
            {footer && <div className="mt-4 flex flex-wrap items-center justify-end gap-2">{footer}</div>}
          </div>
        </section>
      </SolidSurface>
    </Location>
  );
}
