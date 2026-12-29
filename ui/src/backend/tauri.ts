// Production backend: Tauri IPC only (no HTTP, no remote content).
import { invoke } from '@tauri-apps/api/core';
import { LogicalSize } from '@tauri-apps/api/dpi';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';
import { getLocale } from '../i18n';
import type { Api, Demo } from './types';

const win = () => getCurrentWebviewWindow();

export const api: Api = {
  kind: 'tauri',
  getState: () => invoke('get_state'),
  getStats: () => invoke('get_stats'),
  getConnections: () => invoke('get_connections'),
  closeConnection: id => invoke('close_connection', { id }),
  closeAllConnections: () => invoke('close_all_connections'),
  getLogs: lines => invoke('get_logs', { lines: lines ?? null }),
  getAppLogs: lines => invoke('get_app_logs', { lines: lines ?? null }),
  exportDiagnostics: () => invoke('export_diagnostics'),
  previewImport: (input, own) => invoke('preview_import', { input, own }),
  importSource: (input, own, name, migrateRules) => invoke('import_source', { input, own, name: name ?? null, migrateRules: migrateRules ?? false, locale: getLocale() }),
  refreshSources: id => invoke('refresh_sources', { id: id ?? null }),
  removeSource: id => invoke('remove_source', { id }),
  setSource: (id, patch) => invoke('set_source', { id, patch }),
  addManualNode: (link, node) => invoke('add_manual_node', { link, node }),
  getManualNode: name => invoke('get_manual_node', { name }),
  updateManualNode: (name, node) => invoke('update_manual_node', { name, node }),
  deleteManualNode: name => invoke('delete_manual_node', { name }),
  duplicateManualNode: name => invoke('duplicate_manual_node', { name }),
  revealOwn: () => invoke('reveal_own'),
  revealSource: id => invoke('reveal_source', { id }),
  probeHealth: () => invoke('probe_health'),
  lookupIpInfo: ip => invoke('lookup_ip_info', { ip }),
  selectGroupMember: (id, member) => invoke('select_group_member', { id, member }),
  resumeGroupAuto: id => invoke('resume_group_auto', { id }),
  confirmGroupSwitch: (id, accept) => invoke('confirm_group_switch', { id, accept }),
  copySourceUrl: id => invoke('copy_source_url', { id }),
  clearSubscription: () => invoke('clear_subscription'),
  selectNode: id => invoke('select_node', { id }),
  connect: () => invoke('connect'),
  disconnect: () => invoke('disconnect'),
  applyPendingReload: () => invoke('apply_pending_reload'),
  runTest: () => invoke('run_test'),
  testNodes: id => invoke('test_nodes', { id: id ?? null }),
  cancelTest: () => invoke('cancel_test'),
  setSettings: patch => invoke('set_settings', { patch }),
  getHotkeyStatus: (retry = false) => invoke('get_hotkey_status', { retry }),
  setHotkeyRecording: recording => invoke('set_hotkey_recording', { recording }),
  launchCaged: (id, spec) => invoke('launch_caged', { id, spec }),
  getCageTelemetry: id => invoke('get_cage_telemetry', { id }),
  ackCageHost: (id, host) => invoke('ack_cage_host', { id, host }),
  clearCageTelemetry: id => invoke('clear_cage_telemetry', { id }),
  saveProfile: (name, id) => invoke('save_profile', { name, id: id ?? null }),
  applyProfile: id => invoke('apply_profile', { id }),
  renameProfile: (id, name) => invoke('rename_profile', { id, name }),
  deleteProfile: id => invoke('delete_profile', { id }),
  exportBackup: (withSecrets, passphrase = null) => invoke('export_backup', { withSecrets, passphrase: passphrase ?? null }),
  importBackup: (json, passphrase = null) => invoke('import_backup', { json, passphrase: passphrase ?? null }),
  saveIsp: (isp, password) => invoke('save_isp', { isp, password: password ?? null }),
  saveUploadKey: key => invoke('save_upload_key', { key }),
  resetConfig: () => invoke('reset_config'),
  clearLocalData: () => invoke('clear_local_data'),
  clipboardCheck: () => invoke('clipboard_check'),
  clipboardTake: () => invoke('clipboard_take'),
  clipboardDismiss: () => invoke('clipboard_dismiss'),
  acceptLink: () => invoke('accept_link'),
  dismissLink: () => invoke('dismiss_link'),
  answerDnsFallback: (allow, remember) => invoke('answer_dns_fallback', { allow, remember }),
  openMain: () => invoke('open_main'),
  hideWindow: () => invoke('hide_window'),
  quitApp: () => invoke('quit_app'),
  minimize: () => win().minimize(),
  toggleMaximize: () => win().toggleMaximize(),
  resizeWindow: async (width, height) => { const w = win(); await w.setSize(new LogicalSize(width, height)); await w.center().catch(() => {}); },
  startDrag: () => win().startDragging(),
  getChrome: () => invoke('get_chrome'),
  repairService: () => invoke('repair_service'),
  restoreSystemProxy: () => invoke('restore_system_proxy'),
  checkUpdate: () => invoke('check_update'),
  downloadUpdate: () => invoke('download_update'),
  cancelUpdateDownload: () => invoke('cancel_update_download'),
  installUpdate: () => invoke('install_update'),
  openFeedbackIssue: (category, summary) => invoke('open_feedback_issue', { category: category ?? null, summary: summary ?? null }),
  openReleasePage: () => invoke('open_release_page'),
  syncWindowTheme: mode => invoke('sync_window_theme', { mode }),
  on(ev: string, cb: (x: never) => void) {
    // window-scoped listener: `visibility` is emitted to this window only; state/toast/traffic are broadcast
    let un: (() => void) | undefined;
    let dead = false;
    win().listen(ev, e => { if (!dead) cb(e.payload as never); }).then(
      f => { if (dead) f(); else un = f; },
      () => {},
    );
    return () => { dead = true; un?.(); };
  },
} as Api;

export const demo: Demo | null = null;
