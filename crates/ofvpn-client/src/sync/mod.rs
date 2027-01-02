//! Transport-independent sync. Only the explicitly portable model may cross
//! the device boundary. No sync operation changes the running connection.

mod ids;
pub(crate) use ids::assign_sync_ids;
pub use ids::{ensure_sync_ids, new_sync_id};

/// Deliberately contains no parser, filesystem, URL or secret-store diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct SyncError {
    pub code: &'static str,
    pub en: &'static str,
    pub zh: &'static str,
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.en, self.code)
    }
}

impl std::error::Error for SyncError {}

pub type SyncResult<T> = Result<T, SyncError>;

pub const RANDOM_FAILED: SyncError =
    SyncError { code: "SYNC_RANDOM_FAILED", en: "System randomness unavailable", zh: "无法获取系统随机数" };

pub mod model;
mod publication;
pub use model::*;
pub(crate) mod project;
pub use project::project_payload;

pub const INVALID_PAYLOAD: SyncError =
    SyncError { code: "SYNC_INVALID_PAYLOAD", en: "Invalid sync data", zh: "同步数据无效" };
pub mod crypto;
pub mod merge;
mod reconcile;
pub use merge::{
    merge, preview_merge, Resolution, SyncApplyOptions, SyncChange, SyncConflict, SyncMerge, SyncMergePreview,
};
mod validate;
pub const PROTECTED_REFERENCE: SyncError = SyncError {
    code: "SYNC_PROTECTED_REFERENCE",
    en: "A change would affect a protected exit or strict rule",
    zh: "更改会影响受保护的出口或严格规则",
};
pub(crate) mod restore;

#[derive(Debug, serde::Serialize)]
pub struct SyncApplyReport {
    pub preview: SyncMergePreview,
    pub recovery_path: std::path::PathBuf,
    pub routing_changed_while_connected: bool,
}
