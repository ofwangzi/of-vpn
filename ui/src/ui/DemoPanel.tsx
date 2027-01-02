import { useState } from 'react';
import { useApp, type Conn, type Page, type View } from '../store';

function DemoBtn({ on, children, onClick }: { on?: boolean; children: React.ReactNode; onClick: () => void }) {
  return (
    <button onClick={onClick} className={`h-7 rounded-[var(--r-ctrl-inner)] px-2 text-[length:var(--fs-caption)] ${on ? 'bg-[var(--text)] text-[var(--bg)]' : 'bg-[var(--sel)] hover:bg-[var(--line2)]'}`}>{children}</button>
  );
}

/** 仅原型使用的演示面板：跳状态 / 切主题。正式客户端里不存在。 */
export function DemoPanel() {
  const s = useApp();
  const { tr } = s;
  const [open, setOpen] = useState(new URLSearchParams(location.search).get('demo') === 'open');
  if (new URLSearchParams(location.search).get('demo') === '0') return null;
  const views: [View, string][] = [['main', tr('demo.viewMain')], ['tray', tr('demo.viewTray')], ['onboard', tr('demo.viewOnboard')]];
  const pages: [Page, string][] = [['home', tr('nav.home')], ['nodes', tr('nav.nodes')], ['network', tr('nav.network')], ['cf', tr('nav.cf')], ['analysis', tr('nav.analysis')]];
  const settings = [['general', tr('nav.settings')], ['isp', tr('isp.title')], ['cages', tr('nav.cages')]] as const;
  const conns: [Conn, string][] = [['off', tr('conn.disconnected')], ['connecting', tr('conn.connecting')], ['on', tr('conn.connected')], ['down', tr('conn.down')]];
  return (
    <div className="fixed bottom-3 left-3 z-[1000] text-[var(--text)]">
      {open ? (
        <div className="w-[320px] rounded-[var(--r-card)] border border-[var(--line2)] bg-[var(--elevated)] p-3 shadow-[0_12px_40px_-12px_rgba(0,0,0,0.45)]">
          <div className="mb-2 flex items-center justify-between text-[length:var(--fs-caption)] font-semibold">
            <span>{tr('demo.title')}</span>
            <button onClick={() => setOpen(false)} className="text-[var(--muted)] hover:text-[var(--text)]">{tr('common.collapse')}</button>
          </div>
          {[
            [tr('demo.view'), views.map(([v, l]) => <DemoBtn key={v} on={s.view === v} onClick={() => s.setView(v)}>{l}</DemoBtn>)],
            [tr('demo.page'), pages.map(([p, l]) => <DemoBtn key={p} on={s.page === p && s.view === 'main'} onClick={() => { s.setView('main'); s.setPage(p); }}>{l}</DemoBtn>)],
            [tr('nav.settings'), settings.map(([target, label]) => <DemoBtn key={target} on={s.settings?.panel === target || s.settings?.section === target} onClick={() => { s.setView('main'); s.openSettings(target); }}>{label}</DemoBtn>)],
            [tr('demo.conn'), conns.map(([c, l]) => <DemoBtn key={c} on={s.conn === c} onClick={() => (c === 'connecting' ? s.connect() : c === 'down' ? s.allDown() : s.setConn(c))}>{l}</DemoBtn>)],
            [tr('demo.theme'), (['system', 'light', 'dark'] as const).map(m => <DemoBtn key={m} on={s.themeMode === m} onClick={() => s.setThemeMode(m)}>{m === 'system' ? tr('settings.themeSystem') : m === 'light' ? tr('settings.themeLight') : tr('settings.themeDark')}</DemoBtn>)],
            [tr('demo.style'), (['classic', 'win11'] as const).map(m => <DemoBtn key={m} on={s.uiStyle === m} onClick={() => s.setUiStyle(m)}>{m === 'classic' ? tr('settings.styleApple') : tr('settings.styleWin11')}</DemoBtn>)],
            [tr('demo.lang'), (['system', 'zh-CN', 'en'] as const).map(m => <DemoBtn key={m} on={s.langMode === m} onClick={() => s.setLanguage(m)}>{m === 'system' ? tr('settings.langSystem') : m === 'zh-CN' ? '中文' : 'EN'}</DemoBtn>)],
            [tr('demo.events'), [
              <DemoBtn key="t" onClick={() => { s.setView('main'); s.setPage('nodes'); s.runTest(); }}>{tr('demo.evTest')}</DemoBtn>,
              <DemoBtn key="k" onClick={() => s.toast({ title: tr('demo.evSkipTitle'), description: tr('demo.evSkipDesc'), tone: 'warn' })}>{tr('demo.evSkip')}</DemoBtn>,
              <DemoBtn key="i" onClick={s.ispFail}>{tr('demo.evIspFail')}</DemoBtn>,
              <DemoBtn key="c" onClick={() => { s.setView('main'); s.showClip({ kind: 'url', hint: 'sub.xinghe.example.invalid' }); }}>{tr('demo.evClip')}</DemoBtn>,
              <DemoBtn key="a" onClick={() => { s.setView('main'); s.setAddOpen(''); }}>{tr('demo.evAdd')}</DemoBtn>,
            ]],
          ].map(([k, v]) => (
            <div key={k as string} className="mb-1.5 flex items-start gap-2">
              <span className="w-11 shrink-0 pt-1.5 text-[length:var(--fs-caption)] text-[var(--muted)]">{k}</span>
              <div className="flex flex-wrap gap-1">{v}</div>
            </div>
          ))}
        </div>
      ) : (
        <button onClick={() => setOpen(true)} className="capsule border border-[var(--line2)] bg-[var(--elevated)] text-[length:var(--fs-caption)] text-[var(--muted)] shadow-sm hover:text-[var(--text)]"><span data-cap-label>{tr('demo.title')}</span></button>
      )}
    </div>
  );
}
