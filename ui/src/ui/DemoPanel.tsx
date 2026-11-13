import { useState } from 'react';
import { useApp, type Conn, type Page, type View } from '../store';

/** 仅原型使用的演示面板：跳状态 / 切主题。正式客户端里不存在。 */
export function DemoPanel() {
  const s = useApp();
  const [open, setOpen] = useState(new URLSearchParams(location.search).get('demo') === 'open');
  if (new URLSearchParams(location.search).get('demo') === '0') return null;
  const B = ({ on, children, onClick }: { on?: boolean; children: React.ReactNode; onClick: () => void }) => (
    <button onClick={onClick} className={`h-7 rounded-md px-2 text-[12px] ${on ? 'bg-[var(--text)] text-[var(--bg)]' : 'bg-[var(--sel)] hover:bg-[var(--line2)]'}`}>{children}</button>
  );
  const views: [View, string][] = [['main', '主窗口'], ['tray', '托盘'], ['onboard', '首次导入']];
  const pages: [Page, string][] = [['home', '首页'], ['nodes', '节点'], ['analysis', '分析'], ['isp', 'ISP'], ['settings', '设置']];
  const conns: [Conn, string][] = [['off', '未连接'], ['connecting', '连接中'], ['on', '已连接'], ['down', '全部不可用']];
  return (
    <div className="fixed bottom-3 left-3 z-[1000] text-[var(--text)]">
      {open ? (
        <div className="w-[300px] rounded-xl border border-[var(--line2)] bg-[var(--elevated)] p-3 shadow-[0_12px_40px_-12px_rgba(0,0,0,0.45)]">
          <div className="mb-2 flex items-center justify-between text-[12px] font-semibold">
            <span>演示面板 <span className="font-normal text-[var(--muted)]">· 仅原型</span></span>
            <button onClick={() => setOpen(false)} className="text-[var(--muted)] hover:text-[var(--text)]">收起</button>
          </div>
          {[
            ['视图', views.map(([v, l]) => <B key={v} on={s.view === v} onClick={() => s.setView(v)}>{l}</B>)],
            ['页面', pages.map(([p, l]) => <B key={p} on={s.page === p && s.view === 'main'} onClick={() => { s.setView('main'); s.setPage(p); }}>{l}</B>)],
            ['连接', conns.map(([c, l]) => <B key={c} on={s.conn === c} onClick={() => (c === 'connecting' ? s.connect() : c === 'down' ? s.allDown() : s.setConn(c))}>{l}</B>)],
            ['主题', (['system', 'light', 'dark'] as const).map(m => <B key={m} on={s.themeMode === m} onClick={() => s.setThemeMode(m)}>{m === 'system' ? '跟随系统' : m === 'light' ? '浅色' : '深色'}</B>)],
            ['界面风格', (['win11', 'classic'] as const).map(m => <B key={m} on={s.uiStyle === m} onClick={() => s.setUiStyle(m)}>{m === 'win11' ? 'Windows 11' : '经典（v5）'}</B>)],
            ['事件', [
              <B key="t" onClick={() => { s.setView('main'); s.setPage('nodes'); s.runTest(); }}>测速</B>,
              <B key="k" onClick={() => s.toast({ title: '已跳过 1 个 Hysteria2 节点', description: '只有整张证书指纹（pinSHA256），内核 1.14 不支持', tone: 'warn' })}>节点跳过</B>,
              <B key="i" onClick={s.ispFail}>ISP 失败</B>,
              <B key="c" onClick={() => { s.setView('main'); s.showClip({ kind: 'url', hint: 'sub.xinghe.example.invalid' }); }}>剪贴板</B>,
              <B key="a" onClick={() => { s.setView('main'); s.setAddOpen(''); }}>添加订阅</B>,
            ]],
          ].map(([k, v]) => (
            <div key={k as string} className="mb-1.5 flex items-start gap-2">
              <span className="w-8 shrink-0 pt-1.5 text-[11.5px] text-[var(--muted)]">{k}</span>
              <div className="flex flex-wrap gap-1">{v}</div>
            </div>
          ))}
        </div>
      ) : (
        <button onClick={() => setOpen(true)} className="h-8 rounded-full border border-[var(--line2)] bg-[var(--elevated)] px-3 text-[12px] text-[var(--muted)] shadow-sm hover:text-[var(--text)]">演示面板</button>
      )}
    </div>
  );
}
