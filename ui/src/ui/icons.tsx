const P = { fill: 'none', stroke: 'currentColor', strokeWidth: 1.7, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const };
export const IHome = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><path d="M4 10.5 12 4l8 6.5V20a1 1 0 0 1-1 1h-5v-6H10v6H5a1 1 0 0 1-1-1z" /></svg>;
export const INodes = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><path d="M8 7h13M8 12h13M8 17h13" /><circle cx="4" cy="7" r="1.2" fill="currentColor" stroke="none" /><circle cx="4" cy="12" r="1.2" fill="currentColor" stroke="none" /><circle cx="4" cy="17" r="1.2" fill="currentColor" stroke="none" /></svg>;
export const IStats = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><path d="M4 20V10M10 20V4M16 20v-7M22 20H2" /></svg>;
export const IConns = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><path d="M9.5 14.5 5.8 18.2a3 3 0 0 1-4.2-4.2l3.7-3.7M14.5 9.5l3.7-3.7a3 3 0 0 1 4.2 4.2l-3.7 3.7" /><path d="M9 15l6-6" /></svg>;
export const IGlobe = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3c2.4 3.2 3.6 6.2 3.6 9s-1.2 5.8-3.6 9c-2.4-3.2-3.6-6.2-3.6-9s1.2-5.8 3.6-9z" /></svg>;
// 优选 IP：闪电（挑最快的地址）
export const ICf = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><path d="M13 2.5 5 13.5h6l-1 8 8-11h-6z" /></svg>;
// 日志：一页带行号的纸（上缘折角），不是终端图标——它读的是文件
export const ILogs = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" /><path d="M14 3v5h5M8.5 12h7M8.5 16h4.5" /></svg>;
export const IGear = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><circle cx="12" cy="12" r="3" /><path d="M12 3.5v1.7M12 18.8v1.7M4.9 6.5l1.2 1.2M17.9 16.3l1.2 1.2M3.5 12h1.7M18.8 12h1.7M4.9 17.5l1.2-1.2M17.9 7.7l1.2-1.2" /></svg>;
export const IWarn = () => <svg viewBox="0 0 24 24" width="16" height="16" {...P}><path d="M12 4 2.8 19.5h18.4z" /><path d="M12 10v4.5M12 17.2v.1" /></svg>;
export const ILock = () => <svg viewBox="0 0 24 24" width="14" height="14" {...P}><rect x="5" y="10.5" width="14" height="9.5" rx="2" /><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5" /></svg>;
export const IBackup = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><path d="M4 8h16v12H4zM3 4h18v4H3zM9 12h6M12 15v3M9.5 16.5 12 19l2.5-2.5" /></svg>;
export const IAppearance = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><rect x="3" y="4" width="18" height="13" rx="2" /><path d="M8 21h8M12 17v4M12 4v13" /></svg>;
// 高级设置：两条滑杆
export const ISliders = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><path d="M4 8h16M4 16h16" /><circle cx="9" cy="8" r="2.2" fill="var(--surface)" /><circle cx="15" cy="16" r="2.2" fill="var(--surface)" /></svg>;
export const IUp = () => <svg viewBox="0 0 24 24" width="13" height="13" {...P}><path d="M12 19V5M6 11l6-6 6 6" /></svg>;
export const IDown = () => <svg viewBox="0 0 24 24" width="13" height="13" {...P}><path d="M12 5v14M6 13l6 6 6-6" /></svg>;
// 关于：圆圈里的 i
export const IInfo = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><circle cx="12" cy="12" r="9" /><path d="M12 11v5.5M12 7.6v.1" /></svg>;
// 重置：逆时针回到起点
export const IReset = () => <svg viewBox="0 0 24 24" width="17" height="17" {...P}><path d="M4 12a8 8 0 1 0 2.6-5.9" /><path d="M4 4.5V9h4.5" /></svg>;
