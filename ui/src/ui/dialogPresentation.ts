import { useLayoutEffect, useMemo, useSyncExternalStore } from 'react';

// Portal 菜单在底页之外。先关闭菜单并归还焦点，弹窗才能记住真正的入口。
const dismissMenus = new Set<() => void>();
export function useDismissOnDialog(dismiss: (() => void) | null) {
  useLayoutEffect(() => {
    if (!dismiss) return;
    dismissMenus.add(dismiss);
    return () => { dismissMenus.delete(dismiss); };
  }, [dismiss]);
}

export function dismissOpenMenus() {
  dismissMenus.forEach(dismiss => dismiss());
}

// 以当前队列计算可见性。多个请求同批挂载或被 StrictMode 重新挂载时，
// 前一个请求的清理不能永久放行原本需要继续等待的对话框。
const presentations: { split: boolean }[] = [];
const dialogListeners = new Set<() => void>();
function subscribeDialogs(notify: () => void) {
  dialogListeners.add(notify);
  return () => { dialogListeners.delete(notify); };
}
function notifyDialogs() {
  dialogListeners.forEach(notify => notify());
}

// Only mounted layers participate in focus handling and receive feedback.
// The presentation queue can also contain requests waiting for their turn.
const layers: HTMLElement[] = [];
export const activeDialog = () => layers.at(-1);

export function mountDialog(layer: HTMLElement) {
  layers.push(layer);
  notifyDialogs();
  return () => {
    layers.splice(layers.indexOf(layer), 1);
    notifyDialogs();
  };
}

export function useActiveDialog() {
  return useSyncExternalStore(subscribeDialogs, activeDialog);
}

export function useDialogOpen() {
  return useSyncExternalStore(subscribeDialogs, () => presentations.length > 0);
}

export function useDialogHost(split: boolean) {
  const request = useMemo(() => ({ split }), [split]);
  useLayoutEffect(() => {
    presentations.push(request);
    notifyDialogs();
    return () => {
      presentations.splice(presentations.indexOf(request), 1);
      notifyDialogs();
    };
  }, [request]);

  const visible = useSyncExternalStore(subscribeDialogs, () => {
    const [first, next] = presentations;
    return first === request || (first?.split === true && !split && next === request);
  });
  return visible ? document.querySelector('[data-dialog-host]') : undefined;
}
