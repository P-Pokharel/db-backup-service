//! Taking backups: the scheduler decides when, the runner does the work, and
//! retention cleans up. Files are written under `BACKUP_DIR` as
//! `job-<id>/<job-name>-<UTC time>-r<run id>.<ext>.age`; `job_history.file_path`
//! stores that relative path, so the directory can move (or the files can
//! move to object storage) without rewriting history.

mod dump;
pub mod encryption;
pub mod retention;
mod runner;
pub mod scheduler;
mod writer;

pub use runner::Runner;

use crate::{config::BackupConfig, time};
use anyhow::Context;
use sqlx::SqlitePool;
use std::{os::unix::fs::DirBuilderExt, path::Path, time::Duration};

/// Startup work, before the scheduler starts.
pub async fn prepare(db: &SqlitePool, cfg: &BackupConfig) -> anyhow::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&cfg.dir)
        .with_context(|| format!("could not create BACKUP_DIR {}", cfg.dir.display()))?;
    let probe = cfg.dir.join(".write-test");
    std::fs::write(&probe, b"")
        .and_then(|()| std::fs::remove_file(&probe))
        .with_context(|| format!("BACKUP_DIR {} is not writable", cfg.dir.display()))?;

    recover_interrupted_runs(db, &cfg.dir).await?;
    scheduler::fill_missing_next_runs(db).await?;
    // In the background: a hung tool shouldn't delay startup.
    tokio::spawn(log_tool_versions(cfg.clone()));
    Ok(())
}

/// A run still marked `running` at startup was interrupted by the process
/// stopping (crash, kill, power loss). Mark it failed, so it's reported and
/// no longer blocks the job, and delete any half-written files.
async fn recover_interrupted_runs(db: &SqlitePool, dir: &Path) -> anyhow::Result<()> {
    let result = sqlx::query(
        "UPDATE job_history
         SET status = 'failed', finished_at = ?,
             error = 'interrupted: the service stopped while this backup was running'
         WHERE status = 'running'",
    )
    .bind(time::now())
    .execute(db)
    .await?;
    if result.rows_affected() > 0 {
        tracing::warn!(count = result.rows_affected(), "marked backups interrupted by the last shutdown as failed");
    }

    for job_dir in std::fs::read_dir(dir)?.flatten() {
        if !job_dir.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        for file in std::fs::read_dir(job_dir.path())?.flatten() {
            let path = file.path();
            if path.extension().is_some_and(|e| e == "partial") {
                match std::fs::remove_file(&path) {
                    Ok(()) => tracing::info!(path = %path.display(), "deleted partial backup file"),
                    Err(e) => tracing::warn!(path = %path.display(), error = %e, "could not delete partial backup file"),
                }
            }
        }
    }
    Ok(())
}

/// Logs which dump tools are installed, so a missing one shows up at
/// startup rather than at 2 a.m.
async fn log_tool_versions(cfg: BackupConfig) {
    for (engine, program) in [
        ("postgres", &cfg.pg_dump_bin),
        ("mysql", &cfg.mysqldump_bin),
        ("mongodb", &cfg.mongodump_bin),
    ] {
        let output = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::process::Command::new(program).arg("--version").kill_on_drop(true).output(),
        )
        .await;
        match output {
            Ok(Ok(out)) if out.status.success() => {
                let version = String::from_utf8_lossy(&out.stdout);
                let version = version.lines().next().unwrap_or("").trim();
                tracing::info!(engine, %program, %version, "dump tool found");
            }
            Ok(Ok(out)) => tracing::warn!(engine, %program, status = %out.status, "dump tool did not report a version"),
            Ok(Err(e)) => tracing::warn!(engine, %program, error = %e, "dump tool not available; {engine} backups will fail"),
            Err(_) => tracing::warn!(engine, %program, "dump tool did not answer --version within 10s"),
        }
    }
}
