use anyhow::{Context, bail};
use std::{env, fmt, net::SocketAddr, path::PathBuf, str::FromStr, time::Duration};

/// Non-secret settings from the environment. Secrets (`MASTER_KEY`, the
/// backup encryption key) are loaded by their own modules and never live
/// here, so this struct is safe to log.
#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: SocketAddr,
    pub session_ttl_hours: i64,
    pub backup: BackupConfig,
    pub smtp: Option<SmtpConfig>,
}

#[derive(Debug, Clone)]
pub struct BackupConfig {
    /// Where encrypted backup files are written.
    pub dir: PathBuf,
    /// How many backups may run at the same time.
    pub max_concurrent: usize,
    /// A backup still running after this long is killed and marked failed.
    pub timeout: Duration,
    pub pg_dump_bin: String,
    pub mysqldump_bin: String,
    pub mongodump_bin: String,
}

#[derive(Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub security: SmtpSecurity,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from: String,
    /// Who receives failure emails. Empty means every enabled admin.
    pub alert_to: Vec<String>,
}

// Written by hand so the SMTP password never ends up in a log.
impl fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("security", &self.security)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("from", &self.from)
            .field("alert_to", &self.alert_to)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpSecurity {
    /// Plain connection upgraded with STARTTLS (usually port 587).
    Starttls,
    /// TLS from the first byte (usually port 465).
    Tls,
    /// No encryption. Only for a relay on localhost or a private network.
    None,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            database_url: env::var("DATABASE_URL").context("DATABASE_URL must be set")?,
            bind_addr: parse_var("BIND_ADDR", "0.0.0.0:8080", "an address like 0.0.0.0:8080")?,
            session_ttl_hours: parse_var("SESSION_TTL_HOURS", "12", "a whole number")?,
            backup: BackupConfig::from_env()?,
            smtp: SmtpConfig::from_env()?,
        })
    }
}

impl BackupConfig {
    fn from_env() -> anyhow::Result<Self> {
        let max_concurrent: usize = parse_var("BACKUP_MAX_CONCURRENT", "2", "a whole number")?;
        if max_concurrent == 0 {
            bail!("BACKUP_MAX_CONCURRENT must be at least 1");
        }
        let timeout_minutes: u64 = parse_var("BACKUP_TIMEOUT_MINUTES", "360", "a whole number")?;
        if timeout_minutes == 0 {
            bail!("BACKUP_TIMEOUT_MINUTES must be at least 1");
        }
        Ok(Self {
            dir: env::var("BACKUP_DIR").unwrap_or_else(|_| "data/backups".into()).into(),
            max_concurrent,
            timeout: Duration::from_secs(timeout_minutes * 60),
            pg_dump_bin: env::var("PG_DUMP_BIN").unwrap_or_else(|_| "pg_dump".into()),
            mysqldump_bin: env::var("MYSQLDUMP_BIN").unwrap_or_else(|_| "mariadb-dump".into()),
            mongodump_bin: env::var("MONGODUMP_BIN").unwrap_or_else(|_| "mongodump".into()),
        })
    }
}

impl SmtpConfig {
    /// `None` when `SMTP_HOST` is unset: failure emails are then disabled.
    fn from_env() -> anyhow::Result<Option<Self>> {
        let Some(host) = non_empty_var("SMTP_HOST") else {
            return Ok(None);
        };
        let security = match non_empty_var("SMTP_SECURITY").as_deref().unwrap_or("starttls") {
            "starttls" => SmtpSecurity::Starttls,
            "tls" => SmtpSecurity::Tls,
            "none" => SmtpSecurity::None,
            other => bail!("SMTP_SECURITY must be starttls, tls or none, not {other:?}"),
        };
        let default_port = match security {
            SmtpSecurity::Starttls => "587",
            SmtpSecurity::Tls => "465",
            SmtpSecurity::None => "25",
        };
        let username = non_empty_var("SMTP_USERNAME");
        let password = non_empty_var("SMTP_PASSWORD");
        if username.is_some() != password.is_some() {
            bail!("set both SMTP_USERNAME and SMTP_PASSWORD, or neither");
        }
        Ok(Some(Self {
            host,
            port: parse_var("SMTP_PORT", default_port, "a port number")?,
            security,
            username,
            password,
            from: non_empty_var("SMTP_FROM").context("SMTP_FROM must be set when SMTP_HOST is set")?,
            alert_to: non_empty_var("ALERT_EMAILS")
                .map(|list| {
                    list.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default(),
        }))
    }
}

fn non_empty_var(name: &str) -> Option<String> {
    env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn parse_var<T: FromStr>(name: &str, default: &str, expected: &str) -> anyhow::Result<T> {
    let raw = non_empty_var(name).unwrap_or_else(|| default.to_string());
    raw.parse()
        .ok()
        .with_context(|| format!("{name} must be {expected}, got {raw:?}"))
}
