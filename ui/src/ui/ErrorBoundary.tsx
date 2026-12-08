import { Component, type ErrorInfo, type ReactNode } from 'react';
import { tr } from '../i18n';

type Props = {
  children: ReactNode;
  /** wrapper div class in the normal case; the fallback card renders inside the same box */
  className?: string;
};
type State = { err: Error | null };

/** 页面渲染抛错时的兜底：显示一张可恢复的卡片，而不是整个 webview 白屏（此前用户只能杀进程）。
 *  主窗口内容区与托盘卡片各包一层；侧栏 / 托盘顶栏在包裹层之外，出错时仍然可以操作。 */
export default class ErrorBoundary extends Component<Props, State> {
  state: State = { err: null };
  static getDerivedStateFromError(err: Error): State {
    return { err };
  }
  componentDidCatch(err: Error, info: ErrorInfo) {
    // The stack goes to the webview devtools console; the user keeps a working UI either way.
    console.error('render error:', err, info.componentStack);
  }
  render() {
    const wrap = this.props.className ?? '';
    if (!this.state.err) return <div className={wrap}>{this.props.children}</div>;
    return (
      <div className={`grid place-items-center p-6 ${wrap}`} role="alert">
        <div className="flex flex-col items-center gap-2.5 rounded-[var(--r-card)] border border-[var(--line2)] bg-[var(--surface)] px-6 py-5 text-center">
          <div className="text-[length:var(--fs-body)] font-semibold">{tr('err.renderTitle')}</div>
          <div className="max-w-[320px] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('err.renderDesc')}</div>
          <button type="button" className="btn mt-1 h-8 px-4 text-[length:var(--fs-caption)]" onClick={() => location.reload()}>{tr('err.reload')}</button>
        </div>
      </div>
    );
  }
}
