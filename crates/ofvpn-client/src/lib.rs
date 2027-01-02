pub mod appcontainer;
pub mod applog;
pub mod backup;
pub mod ctl;
pub mod deeplink;
pub mod exit_lifecycle;
pub mod hotkeys;
pub mod locale_align;
pub mod manual;
pub mod nodepin;
pub mod platform;
pub mod settings;
pub mod stability;
pub mod stats;
pub mod sync;
pub mod sysproxy;
pub mod updater;

// The shell's pure tray model imports AppState through the client crate name.
#[cfg(test)]
extern crate self as ofvpn_client;
