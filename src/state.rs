use crate::{backup::Runner, config::Config, crypto::MasterKey};
use sqlx::SqlitePool;
use std::sync::Arc;

/// Shared by every request handler. Cheap to clone: every field is a
/// reference-counted handle.
#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub config: Arc<Config>,
    pub master_key: MasterKey,
    /// Starts manual backups.
    pub runner: Runner,
}
