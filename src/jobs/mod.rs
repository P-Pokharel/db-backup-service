//! Backup jobs (`backup_jobs`) and their run history (`job_history`).
//!
//! A job backs up one database on one connection, once a day at `run_at`
//! local time in `timezone`. The scheduler (`backup::scheduler`) keeps
//! `next_run_at` up to date; the API recomputes it whenever the schedule or
//! `is_enabled` changes.

mod handlers;
mod history;
pub mod schedule;

use crate::{
    error::{AppError, AppResult},
    state::AppState,
    validate,
};
use axum::{
    Router,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/jobs", get(handlers::list).post(handlers::create))
        .route(
            "/jobs/{id}",
            get(handlers::get).patch(handlers::update).delete(handlers::delete),
        )
        .route("/jobs/{id}/run", post(handlers::run_now))
        .route("/jobs/{id}/history", get(history::list_for_job))
        .route("/history", get(history::list))
        .route("/history/{id}", get(history::get))
}

/// A full row from `backup_jobs`. Holds no secrets, so it is the API
/// response as well.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Job {
    pub id: i64,
    pub name: String,
    pub connection_id: i64,
    pub database_name: String,
    pub run_at: String,
    pub timezone: String,
    pub is_enabled: bool,
    pub paused_until: Option<String>,
    pub next_run_at: Option<String>,
    pub retention_days: i64,
    pub created_by: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(rename_all = "lowercase")]
pub enum Trigger {
    Scheduled,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(rename_all = "lowercase")]
pub enum RunStatus {
    Running,
    Succeeded,
    Failed,
    Skipped,
}

/// The longest retention we accept: ten years.
const MAX_RETENTION_DAYS: i64 = 3650;

pub fn validate_name(name: &str) -> AppResult<String> {
    validate::label("name", name, 100)
}

/// Database names end up as arguments to the dump tools and as path
/// components in URIs, so a few characters are refused outright.
pub fn validate_database_name(name: &str) -> AppResult<String> {
    let name = validate::label("database_name", name, 64)?;
    if name.starts_with('-') || name.contains(['/', '\\', '\0']) {
        return Err(AppError::BadRequest(
            "database_name must not start with '-' or contain '/' or '\\'".into(),
        ));
    }
    Ok(name)
}

pub fn validate_retention_days(days: i64) -> AppResult<i64> {
    if (1..=MAX_RETENTION_DAYS).contains(&days) {
        Ok(days)
    } else {
        Err(AppError::BadRequest(format!(
            "retention_days must be between 1 and {MAX_RETENTION_DAYS}"
        )))
    }
}
