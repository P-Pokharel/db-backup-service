//! Executes backups: one `job_history` row in, one encrypted file out.
//!
//! For each run:
//! 1. wait for a free slot (`BACKUP_MAX_CONCURRENT`);
//! 2. start the engine's dump tool (`dump.rs`);
//! 3. stream its output through gzip/age into `<file>.partial` (`writer.rs`),
//!    logging progress every 30 seconds;
//! 4. on success rename the file into place and record its size and SHA-256;
//!    on failure (tool error, timeout, shutdown, disk error) delete the
//!    partial file and record the error and the end of the tool's stderr.

use super::{
    dump::{self, Dump},
    encryption::BackupEncryption,
    writer::{self, Written},
};
use crate::{config::Config, connections::Connection, crypto::MasterKey, jobs::Job, time};
use std::{
    collections::VecDeque,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use sqlx::SqlitePool;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::ChildStderr,
    sync::Semaphore,
};
use tokio_util::{io::SyncIoBridge, sync::CancellationToken, task::TaskTracker};
use tracing::Instrument;

const PROGRESS_LOG_EVERY: Duration = Duration::from_secs(30);
/// How much of the tool's stderr is kept in `job_history.stderr_tail`.
const STDERR_TAIL_LINES: usize = 40;
const STDERR_LINE_MAX_CHARS: usize = 500;
const ERROR_MAX_CHARS: usize = 1000;

/// Cheap to clone; every clone shares the same concurrency limit.
#[derive(Clone)]
pub struct Runner {
    inner: Arc<Inner>,
}

struct Inner {
    db: SqlitePool,
    config: Arc<Config>,
    master_key: MasterKey,
    encryption: Arc<BackupEncryption>,
    permits: Semaphore,
    tracker: TaskTracker,
    shutdown: CancellationToken,
}

/// Why a run failed, as stored in `job_history`.
struct Failure {
    error: String,
    stderr_tail: Option<String>,
}

impl Failure {
    fn new(error: impl Into<String>) -> Self {
        Self { error: error.into(), stderr_tail: None }
    }
}

struct Done {
    file_path: String,
    written: Written,
}

impl Runner {
    pub fn new(
        db: SqlitePool,
        config: Arc<Config>,
        master_key: MasterKey,
        encryption: BackupEncryption,
        tracker: TaskTracker,
        shutdown: CancellationToken,
    ) -> Self {
        let permits = Semaphore::new(config.backup.max_concurrent);
        Self {
            inner: Arc::new(Inner {
                db,
                config,
                master_key,
                encryption: Arc::new(encryption),
                permits,
                tracker,
                shutdown,
            }),
        }
    }

    /// Runs the backup for a `job_history` row already inserted with status
    /// `running`, in the background. The row is always finished, one way or
    /// another, unless the process itself dies (startup recovery handles that).
    pub fn spawn(&self, run_id: i64) {
        let this = self.clone();
        self.inner
            .tracker
            .spawn(async move { this.execute(run_id).await }.instrument(tracing::info_span!("backup", run_id)));
    }

    async fn execute(&self, run_id: i64) {
        if self.inner.permits.available_permits() == 0 {
            tracing::info!(
                limit = self.inner.config.backup.max_concurrent,
                "waiting for another backup to finish (BACKUP_MAX_CONCURRENT)"
            );
        }
        let permit = tokio::select! {
            permit = self.inner.permits.acquire() => permit.expect("the semaphore is never closed"),
            _ = self.inner.shutdown.cancelled() => {
                let failure = Failure::new("cancelled: the service shut down before this backup started");
                self.record_failure(run_id, None, &failure).await;
                return;
            }
        };

        let started = Instant::now();
        let result = self.perform(run_id).await;
        drop(permit);
        let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);

        match result {
            Ok(done) => {
                tracing::info!(
                    file = %done.file_path,
                    size = %human_bytes(done.written.size_bytes),
                    size_bytes = done.written.size_bytes,
                    sha256 = %done.written.sha256,
                    duration_s = duration_ms / 1000,
                    "backup succeeded"
                );
                self.record_success(run_id, duration_ms, &done).await;
            }
            Err(failure) => {
                tracing::error!(
                    error = %failure.error,
                    stderr_tail = failure.stderr_tail.as_deref().unwrap_or(""),
                    duration_s = duration_ms / 1000,
                    "backup failed"
                );
                self.record_failure(run_id, Some(duration_ms), &failure).await;
            }
        }
    }

    async fn perform(&self, run_id: i64) -> Result<Done, Failure> {
        let db = &self.inner.db;
        let cfg = &self.inner.config.backup;
        let db_err = |e: sqlx::Error| Failure::new(format!("database error: {e}"));

        // started_at was set when the run was queued; restart the clock now
        // that it actually begins.
        sqlx::query("UPDATE job_history SET started_at = ? WHERE id = ?")
            .bind(time::now())
            .bind(run_id)
            .execute(db)
            .await
            .map_err(db_err)?;
        let job: Job = sqlx::query_as(
            "SELECT j.* FROM backup_jobs j JOIN job_history h ON h.job_id = j.id WHERE h.id = ?",
        )
        .bind(run_id)
        .fetch_one(db)
        .await
        .map_err(db_err)?;
        let conn: Connection = sqlx::query_as("SELECT * FROM db_connections WHERE id = ?")
            .bind(job.connection_id)
            .fetch_one(db)
            .await
            .map_err(db_err)?;

        tracing::info!(
            job_id = job.id,
            job = %job.name,
            connection = %conn.name,
            engine = conn.engine.as_str(),
            database = %job.database_name,
            "backup started"
        );

        let dump = dump::build(&conn, &self.inner.master_key, &job.database_name, cfg)
            .map_err(|e| Failure::new(format!("could not prepare the dump: {e:#}")))?;

        let file_path = format!(
            "job-{}/{}-{}-r{run_id}.{}.age",
            job.id,
            slug(&job.name),
            chrono::Utc::now().format("%Y%m%dT%H%M%SZ"),
            dump.file_ext
        );
        let final_path = cfg.dir.join(&file_path);
        let partial_path = PathBuf::from(format!("{}.partial", final_path.display()));
        if let Some(parent) = final_path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| Failure::new(format!("could not create {}: {e}", parent.display())))?;
        }

        let result = match self.run_dump(dump, &partial_path).await {
            Ok(written) => tokio::fs::rename(&partial_path, &final_path)
                .await
                .map(|()| Done { file_path, written })
                .map_err(|e| Failure::new(format!("could not move the finished backup into place: {e}"))),
            Err(failure) => Err(failure),
        };
        if result.is_err() {
            remove_if_exists(&partial_path).await;
        }
        result
    }

    async fn run_dump(&self, dump: Dump, partial_path: &Path) -> Result<Written, Failure> {
        let Dump { mut command, program, program_setting, gzip, secrets, _credentials_file, .. } = dump;
        let secrets = Arc::new(secrets);
        let timeout = self.inner.config.backup.timeout;

        let mut child = command.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Failure::new(format!("{program} was not found: install it, or set {program_setting} to its path"))
            } else {
                Failure::new(format!("could not start {program}: {e}"))
            }
        })?;
        let stdout = child.stdout.take().expect("stdout is piped");
        let stderr = child.stderr.take().expect("stderr is piped");

        let stderr_task = tokio::spawn(collect_stderr(stderr, secrets.clone()).in_current_span());
        let progress = Arc::new(AtomicU64::new(0));
        let writer_task = tokio::task::spawn_blocking({
            // SyncIoBridge must be created inside the runtime.
            let input = SyncIoBridge::new(stdout);
            let path = partial_path.to_path_buf();
            let encryption = self.inner.encryption.clone();
            let progress = progress.clone();
            move || writer::write_encrypted(input, &path, gzip, &encryption, progress)
        });

        let started = Instant::now();
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + PROGRESS_LOG_EVERY, PROGRESS_LOG_EVERY);
        let mut aborted: Option<String> = None;

        let status = loop {
            tokio::select! {
                status = child.wait() => break status,
                _ = ticker.tick() => tracing::info!(
                    written = %human_bytes(progress.load(Ordering::Relaxed)),
                    elapsed_s = started.elapsed().as_secs(),
                    "backup in progress"
                ),
                _ = &mut deadline, if aborted.is_none() => {
                    tracing::warn!("backup timed out; stopping {program}");
                    aborted = Some(format!(
                        "timed out after {} minutes (BACKUP_TIMEOUT_MINUTES)",
                        timeout.as_secs() / 60
                    ));
                    let _ = child.start_kill();
                }
                _ = self.inner.shutdown.cancelled(), if aborted.is_none() => {
                    tracing::warn!("service is shutting down; stopping {program}");
                    aborted = Some("cancelled: the service shut down during this backup".into());
                    let _ = child.start_kill();
                }
            }
        };

        // The writer ends when the tool closes stdout, i.e. when it exits.
        let written = writer_task.await;
        let stderr_tail = stderr_task.await.unwrap_or_default();
        let fail = |error: String| Failure {
            error: truncate(&dump::redact(&error, &secrets), ERROR_MAX_CHARS),
            stderr_tail: (!stderr_tail.is_empty()).then(|| stderr_tail.clone()),
        };

        if let Some(reason) = aborted {
            return Err(fail(reason));
        }
        let status = status.map_err(|e| fail(format!("waiting for {program} failed: {e}")))?;
        // A writer error (e.g. disk full) also makes the tool fail with a
        // broken pipe, so report it first: it's the real cause.
        let written = match written {
            Ok(Ok(w)) => w,
            Ok(Err(e)) => return Err(fail(format!("writing the backup file failed: {e:#}"))),
            Err(e) => return Err(fail(format!("the backup writer crashed: {e}"))),
        };
        if !status.success() {
            let reason = error_line(&stderr_tail).map(|l| format!(": {l}")).unwrap_or_default();
            return Err(fail(format!("{program} failed ({status}){reason}")));
        }
        Ok(written)
    }

    async fn record_success(&self, run_id: i64, duration_ms: i64, done: &Done) {
        let result = sqlx::query(
            "UPDATE job_history
             SET status = 'succeeded', finished_at = ?, duration_ms = ?, file_path = ?,
                 size_bytes = ?, sha256 = ?
             WHERE id = ?",
        )
        .bind(time::now())
        .bind(duration_ms)
        .bind(&done.file_path)
        .bind(i64::try_from(done.written.size_bytes).unwrap_or(i64::MAX))
        .bind(&done.written.sha256)
        .bind(run_id)
        .execute(&self.inner.db)
        .await;
        if let Err(e) = result {
            tracing::error!(error = %e, file = %done.file_path, "backup file written but its result could not be recorded");
        }
    }

    async fn record_failure(&self, run_id: i64, duration_ms: Option<i64>, failure: &Failure) {
        let result = sqlx::query(
            "UPDATE job_history
             SET status = 'failed', finished_at = ?, duration_ms = ?, error = ?, stderr_tail = ?
             WHERE id = ?",
        )
        .bind(time::now())
        .bind(duration_ms)
        .bind(&failure.error)
        .bind(&failure.stderr_tail)
        .bind(run_id)
        .execute(&self.inner.db)
        .await;
        if let Err(e) = result {
            tracing::error!(error = %e, "could not record the backup failure");
        }
    }
}

/// Reads the tool's stderr to the end (so the tool never blocks on a full
/// pipe), logs each line at debug level, and returns the last lines.
async fn collect_stderr(stderr: ChildStderr, secrets: Arc<Vec<String>>) -> String {
    let mut reader = BufReader::new(stderr);
    let mut tail: VecDeque<String> = VecDeque::with_capacity(STDERR_TAIL_LINES);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) => break,
            Ok(_) => {
                let line = String::from_utf8_lossy(&buf);
                let line = dump::redact(line.trim_end(), &secrets);
                if line.is_empty() {
                    continue;
                }
                tracing::debug!(target: "backup::tool", "{line}");
                if tail.len() == STDERR_TAIL_LINES {
                    tail.pop_front();
                }
                tail.push_back(truncate(&line, STDERR_LINE_MAX_CHARS));
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not read the dump tool's stderr");
                break;
            }
        }
    }
    Vec::from(tail).join("\n")
}

/// The most useful single line of stderr for the error summary: the last
/// one mentioning an error, else the last one.
fn error_line(stderr_tail: &str) -> Option<&str> {
    let lines: Vec<&str> = stderr_tail.lines().filter(|l| !l.trim().is_empty()).collect();
    lines
        .iter()
        .rev()
        .find(|l| {
            let l = l.to_ascii_lowercase();
            l.contains("error") || l.contains("fatal") || l.contains("failed")
        })
        .or(lines.last())
        .copied()
}

async fn remove_if_exists(path: &Path) {
    match tokio::fs::remove_file(path).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(path = %path.display(), error = %e, "could not delete partial backup file"),
    }
}

/// A filesystem-safe version of a job name.
fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out: String = out.trim_matches('-').chars().take(40).collect();
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() { "job".into() } else { out }
}

fn truncate(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{n} B") } else { format!("{value:.1} {}", UNITS[unit]) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slug("Prod: Orders DB (nightly)"), "prod-orders-db-nightly");
        assert_eq!(slug("../../etc"), "etc");
        assert_eq!(slug("日本"), "job");
    }

    #[test]
    fn picks_the_error_line() {
        let tail = "pg_dump: reading schemas\npg_dump: error: connection failed: FATAL: password authentication failed\npg_dump: detail: x";
        assert_eq!(
            error_line(tail),
            Some("pg_dump: error: connection failed: FATAL: password authentication failed")
        );
        assert_eq!(error_line("just one line"), Some("just one line"));
        assert_eq!(error_line(""), None);
    }

    #[test]
    fn formats_sizes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn truncates_on_char_boundary() {
        assert_eq!(truncate("héllo", 2), "hé…");
        assert_eq!(truncate("hi", 5), "hi");
    }
}
