//! Deletes backup files older than their job's `retention_days`.
//!
//! Runs at startup and then hourly. The newest successful backup of each job
//! is always kept, however old, so a job that has been failing for weeks
//! still has something to restore from. The `job_history` row stays; only
//! its `file_path` is cleared.

use sqlx::SqlitePool;
use std::{
    path::{Component, Path, PathBuf},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

const EVERY: Duration = Duration::from_secs(60 * 60);

pub async fn run(db: SqlitePool, backup_dir: PathBuf, shutdown: CancellationToken) {
    let mut interval = tokio::time::interval(EVERY);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = shutdown.cancelled() => break,
        }
        if let Err(e) = sweep(&db, &backup_dir).await {
            tracing::error!(error = %e, "retention: could not check for expired backups");
        }
    }
}

async fn sweep(db: &SqlitePool, backup_dir: &Path) -> sqlx::Result<()> {
    let expired: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT h.id, h.job_id, h.file_path
         FROM job_history h JOIN backup_jobs j ON j.id = h.job_id
         WHERE h.status = 'succeeded'
           AND h.file_path IS NOT NULL
           AND h.finished_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-' || j.retention_days || ' days')
           AND h.id <> (
               SELECT newest.id FROM job_history newest
               WHERE newest.job_id = h.job_id AND newest.status = 'succeeded'
                 AND newest.file_path IS NOT NULL
               ORDER BY newest.finished_at DESC, newest.id DESC
               LIMIT 1
           )",
    )
    .fetch_all(db)
    .await?;

    for (run_id, job_id, file_path) in expired {
        // file_path is written by the runner, but never follow one that
        // could point outside BACKUP_DIR.
        if !Path::new(&file_path).components().all(|c| matches!(c, Component::Normal(_))) {
            tracing::error!(run_id, %file_path, "retention: refusing to delete a path outside BACKUP_DIR");
            continue;
        }
        match tokio::fs::remove_file(backup_dir.join(&file_path)).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::warn!(run_id, %file_path, "retention: backup file was already gone");
            }
            Err(e) => {
                tracing::error!(run_id, %file_path, error = %e, "retention: could not delete expired backup");
                continue;
            }
        }
        sqlx::query("UPDATE job_history SET file_path = NULL WHERE id = ?")
            .bind(run_id)
            .execute(db)
            .await?;
        tracing::info!(job_id, run_id, %file_path, "deleted expired backup");
    }
    Ok(())
}
