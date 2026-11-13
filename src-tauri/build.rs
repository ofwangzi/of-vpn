const COMMANDS: &[&str] = &[
    "get_state",
    "get_stats",
    "preview_import",
    "import_source",
    "refresh_sources",
    "remove_source",
    "set_source",
    "reveal_own",
    "copy_source_url",
    "clear_subscription",
    "select_node",
    "connect",
    "disconnect",
    "run_test",
    "set_settings",
    "save_isp",
    "save_upload_key",
    "reset_config",
    "clear_local_data",
    "clipboard_check",
    "clipboard_take",
    "clipboard_dismiss",
    "open_main",
    "hide_window",
    "quit_app",
    "get_chrome",
    "repair_service",
    "restore_system_proxy",
];

fn main() {
    // Every app command must be granted explicitly in capabilities/ (no implicit allow-all).
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri-build");
}
