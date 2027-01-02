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

interface ReturnFocus {
  trigger: HTMLElement | null;
  fallback?: () => HTMLElement | null;
}

// Only mounted layers participate in focus handling and receive feedback.
// The presentation queue can also contain requests waiting for their turn.
const layers: { layer: HTMLElement; returnFocus: ReturnFocus }[] = [];
export const activeDialog = () => layers.at(-1)?.layer;

export function mountDialog(layer: HTMLElement, returnFocus: ReturnFocus) {
  const entry = { layer, returnFocus };
  layers.push(entry);
  notifyDialogs();
  return () => {
    const index = layers.indexOf(entry);
    layers.splice(index, 1);
    // Add Line can remove Settings before its picker. The last layer to
    // release the background must restore the outer trigger, even if another
    // confirmation is about to open and capture that focus.
    const child = layers[index];
    if (child) child.returnFocus = entry.returnFocus;
    notifyDialogs();
    return child ? null : entry.returnFocus;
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
