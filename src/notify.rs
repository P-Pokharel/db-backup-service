//! Failure emails.
//!
//! Every minute, finds failed runs with no `notified_at`, emails them, and
//! sets `notified_at`. Because the database is the queue, an SMTP outage only
//! delays emails: they go out once the server is reachable again. Failures
//! older than a day are never emailed, so turning SMTP on doesn't send a
//! flood of old news.
//!
//! Recipients: `ALERT_EMAILS` if set, otherwise every enabled admin.

use crate::config::{SmtpConfig, SmtpSecurity};
use anyhow::Context;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::authentication::Credentials,
};
use sqlx::SqlitePool;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const EVERY: Duration = Duration::from_secs(60);
const BATCH: i64 = 20;

pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    alert_to: Vec<Mailbox>,
}

#[derive(sqlx::FromRow)]
struct FailedRun {
    id: i64,
    job_id: i64,
    job_name: String,
    connection_name: String,
    database_name: String,
    trigger: String,
    started_at: String,
    finished_at: Option<String>,
    error: Option<String>,
    stderr_tail: Option<String>,
}

impl Mailer {
    pub fn new(cfg: &SmtpConfig) -> anyhow::Result<Self> {
        let builder = match cfg.security {
            SmtpSecurity::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)?,
            SmtpSecurity::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host)?,
            SmtpSecurity::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host),
        };
        let mut builder = builder.port(cfg.port).timeout(Some(Duration::from_secs(30)));
        if let (Some(user), Some(password)) = (&cfg.username, &cfg.password) {
            builder = builder.credentials(Credentials::new(user.clone(), password.clone()));
        }
        Ok(Self {
            transport: builder.build(),
            from: cfg.from.parse().context("SMTP_FROM is not a valid email address")?,
            alert_to: cfg
                .alert_to
                .iter()
                .map(|a| a.parse().with_context(|| format!("ALERT_EMAILS: {a:?} is not a valid email address")))
                .collect::<anyhow::Result<_>>()?,
        })
    }

    async fn recipients(&self, db: &SqlitePool) -> anyhow::Result<Vec<Mailbox>> {
        if !self.alert_to.is_empty() {
            return Ok(self.alert_to.clone());
        }
        let admins: Vec<(String, String)> =
            sqlx::query_as("SELECT name, email FROM users WHERE is_admin = 1 AND is_disabled = 0")
                .fetch_all(db)
                .await?;
        Ok(admins
            .into_iter()
            .filter_map(|(name, email)| Some(Mailbox::new(Some(name), email.parse().ok()?)))
            .collect())
    }

    async fn send(&self, to: &[Mailbox], run: &FailedRun) -> anyhow::Result<()> {
        let mut builder = Message::builder()
            .from(self.from.clone())
            .subject(format!("Backup failed: {}", run.job_name))
            .header(ContentType::TEXT_PLAIN);
        for mailbox in to {
            builder = builder.to(mailbox.clone());
        }
        let body = format!(
            "A backup failed.\n\n\
             Job:         {job} (id {job_id})\n\
             Connection:  {connection}\n\
             Database:    {database}\n\
             Trigger:     {trigger}\n\
             Started:     {started} UTC\n\
             Finished:    {finished} UTC\n\
             Run id:      {run_id}\n\n\
             Error:\n{error}\n\n\
             Last lines from the dump tool:\n{stderr}\n",
            job = run.job_name,
            job_id = run.job_id,
            connection = run.connection_name,
            database = run.database_name,
            trigger = run.trigger,
            started = run.started_at,
            finished = run.finished_at.as_deref().unwrap_or("-"),
            run_id = run.id,
            error = run.error.as_deref().unwrap_or("(none recorded)"),
            stderr = run.stderr_tail.as_deref().unwrap_or("(none)"),
        );
        self.transport.send(builder.body(body)?).await?;
        Ok(())
    }
}

pub async fn run(db: SqlitePool, mailer: Mailer, shutdown: CancellationToken) {
    let mut interval = tokio::time::interval(EVERY);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = shutdown.cancelled() => break,
        }
        if let Err(e) = send_pending(&db, &mailer).await {
            tracing::warn!(error = %format!("{e:#}"), "failure emails not sent; will retry");
        }
    }
}

async fn send_pending(db: &SqlitePool, mailer: &Mailer) -> anyhow::Result<()> {
    let pending: Vec<FailedRun> = sqlx::query_as(
        "SELECT h.id, h.job_id, j.name AS job_name, c.name AS connection_name, j.database_name,
                h.trigger, h.started_at, h.finished_at, h.error, h.stderr_tail
         FROM job_history h
         JOIN backup_jobs j ON j.id = h.job_id
         JOIN db_connections c ON c.id = j.connection_id
         WHERE h.status = 'failed' AND h.notified_at IS NULL
           AND h.finished_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 day')
         ORDER BY h.id
         LIMIT ?",
    )
    .bind(BATCH)
    .fetch_all(db)
    .await?;
    if pending.is_empty() {
        return Ok(());
    }

    let to = mailer.recipients(db).await?;
    if to.is_empty() {
        anyhow::bail!("no recipients: set ALERT_EMAILS or create an enabled admin with a valid email");
    }
    for run in pending {
        // Stop at the first error: it's usually the SMTP server, and the
        // rest will be retried next minute anyway.
        mailer
            .send(&to, &run)
            .await
            .with_context(|| format!("sending the email for run {}", run.id))?;
        sqlx::query("UPDATE job_history SET notified_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?")
            .bind(run.id)
            .execute(db)
            .await?;
        tracing::info!(run_id = run.id, job_id = run.job_id, recipients = to.len(), "failure email sent");
    }
    Ok(())
}
