//! Backup run history (`job_history`). Read-only for everyone signed in.
//!
//! | Route                     | Returns                                  |
//! |---------------------------|------------------------------------------|
//! | `GET /history`            | recent runs of every job, newest first   |
//! | `GET /history/{id}`       | one run                                  |
//! | `GET /jobs/{id}/history`  | recent runs of one job, newest first     |
//!
//! The lists take `?status=failed`, `?limit=` (default 50, max 500) and
//! `?before_id=` (pass the last `id` you got to fetch the next page).

use super::{RunStatus, Trigger};
use crate::{
    auth::AuthUser,
    error::{AppError, AppResult},
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 500;

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct HistoryEntry {
    pub id: i64,
    pub job_id: i64,
    pub job_name: String,
    pub trigger: Trigger,
    pub triggered_by: Option<i64>,
    pub scheduled_for: Option<String>,
    pub status: RunStatus,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub duration_ms: Option<i64>,
    /// Relative to `BACKUP_DIR`. `null` once retention has deleted the file,
    /// or if the run did not produce one.
    pub file_path: Option<String>,
    pub size_bytes: Option<i64>,
    /// SHA-256 of the encrypted file as stored.
    pub sha256: Option<String>,
    pub error: Option<String>,
    pub stderr_tail: Option<String>,
    pub notified_at: Option<String>,
}

/// The history SELECT followed by `$rest` (a literal, so the SQL stays static).
macro_rules! select_history {
    ($rest:literal) => {
        concat!(
            "SELECT h.id, h.job_id, j.name AS job_name, h.trigger, h.triggered_by,
                    h.scheduled_for, h.status, h.started_at, h.finished_at, h.duration_ms,
                    h.file_path, h.size_bytes, h.sha256, h.error, h.stderr_tail, h.notified_at
             FROM job_history h JOIN backup_jobs j ON j.id = h.job_id ",
            $rest
        )
    };
}

pub async fn fetch(db: &SqlitePool, id: i64) -> sqlx::Result<Option<HistoryEntry>> {
    sqlx::query_as(select_history!("WHERE h.id = ?"))
        .bind(id)
        .fetch_optional(db)
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    status: Option<RunStatus>,
    limit: Option<i64>,
    before_id: Option<i64>,
}

async fn query(db: &SqlitePool, job_id: Option<i64>, p: ListParams) -> AppResult<Vec<HistoryEntry>> {
    let limit = p.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(AppError::BadRequest(format!("limit must be between 1 and {MAX_LIMIT}")));
    }
    let rows = sqlx::query_as(select_history!(
        "WHERE (?1 IS NULL OR h.job_id = ?1)
           AND (?2 IS NULL OR h.status = ?2)
           AND (?3 IS NULL OR h.id < ?3)
         ORDER BY h.id DESC
         LIMIT ?4"
    ))
    .bind(job_id)
    .bind(p.status)
    .bind(p.before_id)
    .bind(limit)
    .fetch_all(db)
    .await?;
    Ok(rows)
}

/// `GET /api/history`
pub async fn list(
    State(state): State<AppState>,
    _user: AuthUser,
    Query(params): Query<ListParams>,
) -> AppResult<Json<Vec<HistoryEntry>>> {
    Ok(Json(query(&state.db, None, params).await?))
}

/// `GET /api/jobs/{id}/history`
pub async fn list_for_job(
    State(state): State<AppState>,
    _user: AuthUser,
    Path(job_id): Path<i64>,
    Query(params): Query<ListParams>,
) -> AppResult<Json<Vec<HistoryEntry>>> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM backup_jobs WHERE id = ?)")
        .bind(job_id)
        .fetch_one(&state.db)
        .await?;
    if !exists {
        return Err(AppError::NotFound);
    }
    Ok(Json(query(&state.db, Some(job_id), params).await?))
}

/// `GET /api/history/{id}`
pub async fn get(
    State(state): State<AppState>,
    _user: AuthUser,
    Path(id): Path<i64>,
) -> AppResult<Json<HistoryEntry>> {
    Ok(Json(fetch(&state.db, id).await?.ok_or(AppError::NotFound)?))
}
