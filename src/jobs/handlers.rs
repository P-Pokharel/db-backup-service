//! Backup job management.
//!
//! | Route                    | Admin                              | Viewer |
//! |--------------------------|------------------------------------|--------|
//! | `GET    /jobs`           | list                               | same   |
//! | `GET    /jobs/{id}`      | one                                | same   |
//! | `POST   /jobs`           | create                             | 403    |
//! | `PATCH  /jobs/{id}`      | update, pause, enable/disable      | 403    |
//! | `DELETE /jobs/{id}`      | delete, only if it has never run   | 403    |
//! | `POST   /jobs/{id}/run`  | start a backup now                 | 403    |

use super::{
    Job, schedule, validate_database_name, validate_name, validate_retention_days,
    history::{self, HistoryEntry},
};
use crate::{
    audit,
    auth::{AdminUser, AuthUser},
    error::{AppError, AppResult, is_foreign_key_violation},
    patch,
    state::AppState,
    time,
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::SqliteConnection;

const DEFAULT_RETENTION_DAYS: i64 = 14;

fn unique_conflict(e: sqlx::Error) -> AppError {
    match e.as_database_error() {
        Some(db) if db.is_unique_violation() => {
            if db.message().contains("database_name") {
                AppError::Conflict("another job already backs up this database on this connection".into())
            } else {
                AppError::Conflict("a job with this name already exists".into())
            }
        }
        _ => e.into(),
    }
}

async fn ensure_connection_exists(conn: &mut SqliteConnection, id: i64) -> AppResult<()> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM db_connections WHERE id = ?)")
        .bind(id)
        .fetch_one(conn)
        .await?;
    if exists {
        Ok(())
    } else {
        Err(AppError::BadRequest(format!("connection {id} does not exist")))
    }
}

fn parse_paused_until(value: &str) -> AppResult<String> {
    DateTime::parse_from_rfc3339(value.trim())
        .map(|t| time::format(t.with_timezone(&Utc)))
        .map_err(|_| {
            AppError::BadRequest(
                "paused_until must be an RFC 3339 time like \"2026-12-31T00:00:00Z\"".into(),
            )
        })
}

/// `next_run_at` for a job with this schedule, or `None` if it is disabled.
fn next_run(run_at: &str, timezone: &str, enabled: bool) -> AppResult<Option<String>> {
    if !enabled {
        return Ok(None);
    }
    let at = schedule::parse_run_at(run_at)?;
    let tz = schedule::parse_timezone(timezone)?;
    Ok(Some(time::format(schedule::next_run_after(at, tz, Utc::now()))))
}

/// `GET /api/jobs`
pub async fn list(State(state): State<AppState>, _user: AuthUser) -> AppResult<Json<Vec<Job>>> {
    let jobs: Vec<Job> = sqlx::query_as("SELECT * FROM backup_jobs ORDER BY name")
        .fetch_all(&state.db)
        .await?;
    Ok(Json(jobs))
}

/// `GET /api/jobs/{id}`
pub async fn get(
    State(state): State<AppState>,
    _user: AuthUser,
    Path(id): Path<i64>,
) -> AppResult<Json<Job>> {
    let job: Job = sqlx::query_as("SELECT * FROM backup_jobs WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(job))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateJobRequest {
    name: String,
    connection_id: i64,
    database_name: String,
    /// Daily local time, "HH:MM".
    run_at: String,
    /// IANA name, e.g. "Asia/Kathmandu".
    timezone: String,
    /// Defaults to 14.
    retention_days: Option<i64>,
    /// Defaults to true.
    is_enabled: Option<bool>,
}

/// `POST /api/jobs`
pub async fn create(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(req): Json<CreateJobRequest>,
) -> AppResult<(StatusCode, Json<Job>)> {
    let name = validate_name(&req.name)?;
    let database_name = validate_database_name(&req.database_name)?;
    let retention_days = validate_retention_days(req.retention_days.unwrap_or(DEFAULT_RETENTION_DAYS))?;
    let timezone = req.timezone.trim().to_string();
    let is_enabled = req.is_enabled.unwrap_or(true);
    // Validates run_at and timezone even when the job starts disabled.
    let next_run_at = next_run(&req.run_at, &timezone, true)?.filter(|_| is_enabled);

    let mut tx = state.db.begin().await?;
    ensure_connection_exists(&mut tx, req.connection_id).await?;
    let job: Job = sqlx::query_as(
        "INSERT INTO backup_jobs
             (name, connection_id, database_name, run_at, timezone, is_enabled,
              next_run_at, retention_days, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         RETURNING *",
    )
    .bind(&name)
    .bind(req.connection_id)
    .bind(&database_name)
    .bind(&req.run_at)
    .bind(&timezone)
    .bind(is_enabled)
    .bind(&next_run_at)
    .bind(retention_days)
    .bind(admin.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(unique_conflict)?;
    audit::record(
        &mut tx,
        Some(admin.id),
        "job.create",
        Some(("job", job.id)),
        Some(json!({
            "name": name,
            "connection_id": req.connection_id,
            "database_name": database_name,
            "run_at": req.run_at,
            "timezone": timezone,
            "retention_days": retention_days,
            "is_enabled": is_enabled,
        })),
    )
    .await?;
    tx.commit().await?;

    tracing::info!(job_id = job.id, job = %job.name, next_run_at = ?job.next_run_at, "backup job created");
    Ok((StatusCode::CREATED, Json(job)))
}

/// Every field is optional; only the ones present change.
///
/// `paused_until` postpones the job: scheduled runs before that time are
/// recorded as skipped. `null` clears it. Manual runs ignore it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateJobRequest {
    name: Option<String>,
    connection_id: Option<i64>,
    database_name: Option<String>,
    run_at: Option<String>,
    timezone: Option<String>,
    retention_days: Option<i64>,
    is_enabled: Option<bool>,
    #[serde(default, deserialize_with = "patch::nullable")]
    paused_until: Option<Option<String>>,
}

/// `PATCH /api/jobs/{id}`
pub async fn update(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<i64>,
    Json(req): Json<UpdateJobRequest>,
) -> AppResult<Json<Job>> {
    let name = req.name.as_deref().map(validate_name).transpose()?;
    let database_name = req.database_name.as_deref().map(validate_database_name).transpose()?;
    let retention_days = req.retention_days.map(validate_retention_days).transpose()?;
    let timezone = req.timezone.as_deref().map(|t| t.trim().to_string());
    let paused_until = req
        .paused_until
        .map(|p| p.as_deref().map(parse_paused_until).transpose())
        .transpose()?;

    let mut changes = Map::new();
    if let Some(v) = &name {
        changes.insert("name".into(), json!(v));
    }
    if let Some(v) = req.connection_id {
        changes.insert("connection_id".into(), json!(v));
    }
    if let Some(v) = &database_name {
        changes.insert("database_name".into(), json!(v));
    }
    if let Some(v) = &req.run_at {
        changes.insert("run_at".into(), json!(v));
    }
    if let Some(v) = &timezone {
        changes.insert("timezone".into(), json!(v));
    }
    if let Some(v) = retention_days {
        changes.insert("retention_days".into(), json!(v));
    }
    if let Some(v) = req.is_enabled {
        changes.insert("is_enabled".into(), json!(v));
    }
    if let Some(v) = &paused_until {
        changes.insert("paused_until".into(), json!(v));
    }
    if changes.is_empty() {
        return Err(AppError::BadRequest("provide at least one field to change".into()));
    }

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let current: Job = sqlx::query_as("SELECT * FROM backup_jobs WHERE id = ?")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
    if let Some(connection_id) = req.connection_id {
        ensure_connection_exists(&mut tx, connection_id).await?;
    }

    let run_at = req.run_at.unwrap_or_else(|| current.run_at.clone());
    let timezone = timezone.unwrap_or_else(|| current.timezone.clone());
    let is_enabled = req.is_enabled.unwrap_or(current.is_enabled);
    let schedule_changed = run_at != current.run_at || timezone != current.timezone;
    let next_run_at = if schedule_changed || is_enabled != current.is_enabled || current.next_run_at.is_none() {
        // Validates run_at and timezone even when the job is disabled.
        next_run(&run_at, &timezone, true)?.filter(|_| is_enabled)
    } else {
        current.next_run_at.clone()
    };

    let updated: Job = sqlx::query_as(
        "UPDATE backup_jobs
         SET name = ?, connection_id = ?, database_name = ?, run_at = ?, timezone = ?,
             is_enabled = ?, paused_until = ?, next_run_at = ?, retention_days = ?, updated_at = ?
         WHERE id = ?
         RETURNING *",
    )
    .bind(name.as_deref().unwrap_or(&current.name))
    .bind(req.connection_id.unwrap_or(current.connection_id))
    .bind(database_name.as_deref().unwrap_or(&current.database_name))
    .bind(&run_at)
    .bind(&timezone)
    .bind(is_enabled)
    .bind(paused_until.unwrap_or(current.paused_until))
    .bind(&next_run_at)
    .bind(retention_days.unwrap_or(current.retention_days))
    .bind(time::now())
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(unique_conflict)?;
    audit::record(&mut tx, Some(admin.id), "job.update", Some(("job", id)), Some(Value::Object(changes))).await?;
    tx.commit().await?;

    tracing::info!(job_id = id, next_run_at = ?updated.next_run_at, "backup job updated");
    Ok(Json(updated))
}

/// `DELETE /api/jobs/{id}`: only for a job that has never run. A job with
/// history is kept so its backups stay traceable (the schema's
/// `ON DELETE RESTRICT`); disable it instead.
pub async fn delete(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<i64>,
) -> AppResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    let name: Option<String> = sqlx::query_scalar("DELETE FROM backup_jobs WHERE id = ? RETURNING name")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            if is_foreign_key_violation(&e) {
                AppError::Conflict(
                    "this job has backup history, so it can't be deleted; disable it instead".into(),
                )
            } else {
                e.into()
            }
        })?;
    let name = name.ok_or(AppError::NotFound)?;
    audit::record(&mut tx, Some(admin.id), "job.delete", Some(("job", id)), Some(json!({ "name": name }))).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/jobs/{id}/run`: starts a backup now, even if the job is
/// disabled or paused. Returns 202 with the new history entry; poll
/// `GET /api/history/{id}` to follow it.
pub async fn run_now(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<i64>,
) -> AppResult<(StatusCode, Json<HistoryEntry>)> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let connection_disabled: Option<bool> = sqlx::query_scalar(
        "SELECT c.is_disabled FROM backup_jobs j JOIN db_connections c ON c.id = j.connection_id
         WHERE j.id = ?",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    match connection_disabled {
        None => return Err(AppError::NotFound),
        Some(true) => {
            return Err(AppError::Conflict(
                "this job's connection is disabled; enable it first".into(),
            ));
        }
        Some(false) => {}
    }

    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO job_history (job_id, trigger, triggered_by) VALUES (?, 'manual', ?) RETURNING id",
    )
    .bind(id)
    .bind(admin.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e.as_database_error() {
        // job_history_one_running
        Some(db) if db.is_unique_violation() => {
            AppError::Conflict("a backup of this job is already running".into())
        }
        _ => e.into(),
    })?;
    audit::record(&mut tx, Some(admin.id), "job.run", Some(("job", id)), Some(json!({ "run_id": run_id }))).await?;
    tx.commit().await?;

    tracing::info!(job_id = id, run_id, user_id = admin.id, "manual backup requested");
    state.runner.spawn(run_id);

    let entry = history::fetch(&state.db, run_id).await?.ok_or(AppError::NotFound)?;
    Ok((StatusCode::ACCEPTED, Json(entry)))
}
