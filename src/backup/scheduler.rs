//! Starts scheduled backups.
//!
//! Every 30 seconds: find enabled jobs whose `next_run_at` has passed, and
//! for each one, in a single transaction, record the run for that slot and
//! move `next_run_at` to the following day's slot. The schema's unique
//! indexes back this up: a slot can be recorded only once
//! (`job_history_one_per_slot`) and a job can have only one running backup
//! (`job_history_one_running`).
//!
//! If the service was down over one or more slots, the job runs once as
//! soon as the service is back, then resumes its normal schedule.
//!
//! This assumes a single instance of the service per database file.

use super::runner::Runner;
use crate::{
    jobs::{Job, schedule},
    time,
};
use chrono::{DateTime, Utc};
use sqlx::SqlitePool;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const TICK: Duration = Duration::from_secs(30);
/// A run starting this much after its slot gets a "late" warning.
const LATE_AFTER: chrono::Duration = chrono::Duration::minutes(5);

pub async fn run(db: SqlitePool, runner: Runner, shutdown: CancellationToken) {
    tracing::info!(every_s = TICK.as_secs(), "scheduler started");
    let mut interval = tokio::time::interval(TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = shutdown.cancelled() => break,
        }
        if let Err(e) = tick(&db, &runner).await {
            tracing::error!(error = %e, "scheduler: could not check for due jobs");
        }
    }
    tracing::info!("scheduler stopped");
}

async fn tick(db: &SqlitePool, runner: &Runner) -> sqlx::Result<()> {
    let due: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM backup_jobs WHERE is_enabled = 1 AND next_run_at <= ? ORDER BY next_run_at",
    )
    .bind(time::now())
    .fetch_all(db)
    .await?;

    for job_id in due {
        match claim(db, job_id).await {
            Ok(Some(run_id)) => runner.spawn(run_id),
            Ok(None) => {}
            Err(e) => tracing::error!(job_id, error = %e, "scheduler: could not start a due backup"),
        }
    }
    Ok(())
}

/// Records the due slot for one job and advances its schedule. Returns the
/// new run's id if a backup should start, or `None` if the slot was skipped
/// or is no longer due.
async fn claim(db: &SqlitePool, job_id: i64) -> sqlx::Result<Option<i64>> {
    let now = Utc::now();
    let now_s = time::format(now);
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;

    // Re-read under the write lock: the API may have changed the job since
    // the due query ran.
    let Some(job): Option<Job> = sqlx::query_as(
        "SELECT * FROM backup_jobs WHERE id = ? AND is_enabled = 1 AND next_run_at <= ?",
    )
    .bind(job_id)
    .bind(&now_s)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(None);
    };
    let slot = job.next_run_at.clone().expect("selected with next_run_at <= now");

    // Scheduler bookkeeping, not an edit: updated_at is left alone.
    let next = next_slot(&job, now);
    sqlx::query("UPDATE backup_jobs SET next_run_at = ? WHERE id = ?")
        .bind(&next)
        .bind(job_id)
        .execute(&mut *tx)
        .await?;

    let already_recorded: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM job_history WHERE job_id = ? AND scheduled_for = ?)",
    )
    .bind(job_id)
    .bind(&slot)
    .fetch_one(&mut *tx)
    .await?;
    if already_recorded {
        tx.commit().await?;
        return Ok(None);
    }

    let connection_disabled: bool = sqlx::query_scalar("SELECT is_disabled FROM db_connections WHERE id = ?")
        .bind(job.connection_id)
        .fetch_one(&mut *tx)
        .await?;
    let still_running: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM job_history WHERE job_id = ? AND status = 'running')",
    )
    .bind(job_id)
    .fetch_one(&mut *tx)
    .await?;

    let skip_reason = match &job.paused_until {
        Some(until) if until.as_str() > slot.as_str() => Some(format!("job is paused until {until}")),
        _ if connection_disabled => Some("the job's connection is disabled".to_string()),
        _ if still_running => Some("the previous backup of this job was still running".to_string()),
        _ => None,
    };

    if let Some(reason) = skip_reason {
        sqlx::query(
            "INSERT INTO job_history (job_id, trigger, scheduled_for, status, finished_at, error)
             VALUES (?, 'scheduled', ?, 'skipped', ?, ?)",
        )
        .bind(job_id)
        .bind(&slot)
        .bind(&now_s)
        .bind(&reason)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::info!(job_id, job = %job.name, scheduled_for = %slot, next_run_at = ?next, %reason, "scheduled backup skipped");
        return Ok(None);
    }

    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO job_history (job_id, trigger, scheduled_for) VALUES (?, 'scheduled', ?) RETURNING id",
    )
    .bind(job_id)
    .bind(&slot)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let late_by = slot.parse::<DateTime<Utc>>().ok().map(|s| now - s).filter(|d| *d > LATE_AFTER);
    match late_by {
        Some(d) => tracing::warn!(
            job_id, run_id, job = %job.name, scheduled_for = %slot, late_by_min = d.num_minutes(),
            "starting a missed scheduled backup (was the service down?)"
        ),
        None => tracing::info!(job_id, run_id, job = %job.name, scheduled_for = %slot, "scheduled backup due"),
    }
    Ok(Some(run_id))
}

/// The job's next slot after `now`. A job whose stored schedule can't be
/// parsed (only possible if the row was edited by hand) is left with no
/// next run, which stops it, and an error is logged.
fn next_slot(job: &Job, now: DateTime<Utc>) -> Option<String> {
    let parsed = schedule::parse_run_at(&job.run_at)
        .and_then(|at| schedule::parse_timezone(&job.timezone).map(|tz| (at, tz)));
    match parsed {
        Ok((at, tz)) => Some(time::format(schedule::next_run_after(at, tz, now))),
        Err(e) => {
            tracing::error!(job_id = job.id, error = %e, "job has an invalid schedule; it will not run again until fixed");
            None
        }
    }
}

/// Gives every enabled job without a `next_run_at` one. Run at startup.
pub async fn fill_missing_next_runs(db: &SqlitePool) -> sqlx::Result<()> {
    let jobs: Vec<Job> = sqlx::query_as("SELECT * FROM backup_jobs WHERE is_enabled = 1 AND next_run_at IS NULL")
        .fetch_all(db)
        .await?;
    let now = Utc::now();
    for job in jobs {
        if let Some(next) = next_slot(&job, now) {
            sqlx::query("UPDATE backup_jobs SET next_run_at = ? WHERE id = ?")
                .bind(&next)
                .bind(job.id)
                .execute(db)
                .await?;
            tracing::info!(job_id = job.id, next_run_at = %next, "scheduled job");
        }
    }
    Ok(())
}
