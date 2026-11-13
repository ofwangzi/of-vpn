// Production backend: Tauri IPC only (no HTTP, no remote content).
import { invoke } from '@tauri-apps/api/core';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';
import type { Api, Demo } from './types';

const win = () => getCurrentWebviewWindow();

export const api: Api = {
  kind: 'tauri',
  getState: () => invoke('get_state'),
  getStats: () => invoke('get_stats'),
  previewImport: (input, own) => invoke('preview_import', { input, own }),
  importSource: (input, own, name) => invoke('import_source', { input, own, name: name ?? null }),
  refreshSources: id => invoke('refresh_sources', { id: id ?? null }),
  removeSource: id => invoke('remove_source', { id }),
  setSource: (id, patch) => invoke('set_source', { id, patch }),
  revealOwn: () => invoke('reveal_own'),
  copySourceUrl: id => invoke('copy_source_url', { id }),
  clearSubscription: () => invoke('clear_subscription'),
  selectNode: id => invoke('select_node', { id }),
  connect: () => invoke('connect'),
  disconnect: () => invoke('disconnect'),
  runTest: () => invoke('run_test'),
  setSettings: patch => invoke('set_settings', { patch }),
  saveIsp: (isp, password) => invoke('save_isp', { isp, password: password ?? null }),
  saveUploadKey: key => invoke('save_upload_key', { key }),
  resetConfig: () => invoke('reset_config'),
  clearLocalData: () => invoke('clear_local_data'),
  clipboardCheck: () => invoke('clipboard_check'),
  clipboardTake: () => invoke('clipboard_take'),
  clipboardDismiss: () => invoke('clipboard_dismiss'),
  openMain: () => invoke('open_main'),
  hideWindow: () => invoke('hide_window'),
  quitApp: () => invoke('quit_app'),
  minimize: () => win().minimize(),
  toggleMaximize: () => win().toggleMaximize(),
  startDrag: () => win().startDragging(),
  getChrome: () => invoke('get_chrome'),
  repairService: () => invoke('repair_service'),
  restoreSystemProxy: () => invoke('restore_system_proxy'),
  on(ev: string, cb: (x: never) => void) {
    // window-scoped listener: `visibility` is emitted to this window only; state/toast/traffic are broadcast
    let un: (() => void) | undefined;
    let dead = false;
    win().listen(ev, e => cb(e.payload as never)).then(f => { if (dead) f(); else un = f; });
    return () => { dead = true; un?.(); };
  },
} as Api;

export const demo: Demo | null = null;
