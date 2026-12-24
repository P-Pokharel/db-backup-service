mod audit;
mod auth;
mod backup;
mod bootstrap;
mod config;
mod connections;
mod crypto;
mod error;
mod jobs;
mod notify;
mod patch;
mod state;
mod time;
mod users;
mod validate;

use axum::{Router, routing::get};
use backup::{Runner, encryption::BackupEncryption};
use config::Config;
use crypto::MasterKey;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use state::AppState;
use std::{str::FromStr, sync::Arc, time::Duration};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing_subscriber::EnvFilter;

/// How long running backups get to stop and record their result after a
/// shutdown signal. Keep it under Docker's stop timeout (10s by default).
const SHUTDOWN_GRACE: Duration = Duration::from_secs(8);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let config = Arc::new(Config::from_env()?);
    let master_key = MasterKey::from_env()?;
    let encryption = BackupEncryption::from_env()?;
    tracing::info!(
        backup_dir = %config.backup.dir.display(),
        encryption = %encryption.describe(),
        max_concurrent = config.backup.max_concurrent,
        timeout_min = config.backup.timeout.as_secs() / 60,
        "backup settings"
    );

    let opts = SqliteConnectOptions::from_str(&config.database_url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        // The scheduler, backups and the API all write; wait for the lock
        // instead of failing with "database is locked".
        .busy_timeout(Duration::from_secs(10));
    let db = SqlitePoolOptions::new().connect_with(opts).await?;

    sqlx::migrate!("./migrations").run(&db).await?;
    bootstrap::ensure_first_admin(&db).await?;
    spawn_expired_session_cleanup(db.clone());
    backup::prepare(&db, &config.backup).await?;

    // Background work (scheduler, running backups, retention, emails) is
    // tracked so shutdown can wait for it to record its results.
    let shutdown = CancellationToken::new();
    let tracker = TaskTracker::new();
    let runner = Runner::new(
        db.clone(),
        config.clone(),
        master_key.clone(),
        encryption,
        tracker.clone(),
        shutdown.clone(),
    );
    tracker.spawn(backup::scheduler::run(db.clone(), runner.clone(), shutdown.clone()));
    tracker.spawn(backup::retention::run(db.clone(), config.backup.dir.clone(), shutdown.clone()));
    match &config.smtp {
        Some(smtp) => {
            let mailer = notify::Mailer::new(smtp)?;
            tracing::info!(host = %smtp.host, port = smtp.port, "failure emails enabled");
            tracker.spawn(notify::run(db.clone(), mailer, shutdown.clone()));
        }
        None => tracing::warn!("SMTP_HOST is not set: failed backups will only be logged, not emailed"),
    }

    let state = AppState {
        db,
        config: config.clone(),
        master_key,
        runner,
    };

    let api = Router::new()
        .route("/health", get(|| async { "ok" }))
        .merge(auth::router())
        .merge(users::router())
        .merge(connections::router())
        .merge(jobs::router());
    let app = Router::new().nest("/api", api).with_state(state);

    tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            shutdown_signal().await;
            shutdown.cancel();
        }
    });

    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    tracing::info!("listening on http://{}", config.bind_addr);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown.clone().cancelled_owned())
        .await?;

    // The HTTP server has stopped; let background work finish recording.
    shutdown.cancel();
    tracker.close();
    if tokio::time::timeout(SHUTDOWN_GRACE, tracker.wait()).await.is_err() {
        tracing::warn!("background tasks did not stop in time; interrupted backups are marked failed at next start");
    }
    tracing::info!("stopped");
    Ok(())
}

/// Expired sessions are already rejected by the auth extractors; this just
/// stops the table from growing forever.
fn spawn_expired_session_cleanup(db: SqlitePool) {
    tokio::spawn(async move {
        let mut every_hour = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            every_hour.tick().await;
            match sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
                .bind(time::now())
                .execute(&db)
                .await
            {
                Ok(r) if r.rows_affected() > 0 => {
                    tracing::info!(removed = r.rows_affected(), "deleted expired sessions")
                }
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "failed to delete expired sessions"),
            }
        }
    });
}

/// Resolves on Ctrl+C or SIGTERM (what `docker stop` sends), letting
/// in-flight requests finish before the process exits.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.expect("failed to listen for Ctrl+C");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to listen for SIGTERM")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutting down");
}
