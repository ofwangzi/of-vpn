const COMMANDS: &[&str] = &[
    "get_state",
    "import_subscription",
    "refresh_subscription",
    "reveal_token",
    "clear_subscription",
    "select_node",
    "connect",
    "disconnect",
    "run_test",
    "set_settings",
    "save_isp",
    "save_upload_key",
    "get_stats",
    "reset_config",
    "clear_local_data",
    "open_main",
    "quit_app",
];

fn main() {
    // Every app command must be granted explicitly in capabilities/ (no implicit allow-all).
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri-build");
}
