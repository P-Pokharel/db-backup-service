//! Builds the dump command for each engine.
//!
//! | Engine   | Tool                     | Output                                  | File          |
//! |----------|--------------------------|-----------------------------------------|---------------|
//! | postgres | `pg_dump`                | custom format (compressed; `pg_restore`)| `.dump.age`   |
//! | mysql    | `mariadb-dump`           | plain SQL, gzipped by us                | `.sql.gz.age` |
//! | mongodb  | `mongodump`              | gzipped archive (`mongorestore --archive --gzip`) | `.archive.gz.age` |
//!
//! Credentials never appear on a command line, where any local user could
//! read them with `ps`: Postgres and MySQL get the password through an
//! environment variable, MongoDB through a temporary config file only the
//! service's user can read. Each tool also starts with an empty environment
//! plus a short allow-list, so it never inherits `MASTER_KEY` or the SMTP
//! password.

use crate::{
    config::BackupConfig,
    connections::{Connection, Engine, SslMode, uri::ConnectionUri},
    crypto::MasterKey,
};
use anyhow::Context;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::{env, io::Write, process::Stdio};
use tempfile::NamedTempFile;
use tokio::process::Command;

/// Variables passed through from the service's environment to the tools.
const PASSED_ENV: &[&str] = &["PATH", "HOME", "TZ", "LANG", "LC_ALL", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR"];

pub struct Dump {
    pub command: Command,
    /// The tool, for messages ("pg_dump exited with ...").
    pub program: String,
    /// Which setting changes the tool's path, for "not found" messages.
    pub program_setting: &'static str,
    /// Extension before `.age`.
    pub file_ext: &'static str,
    /// Whether the output still needs compressing.
    pub gzip: bool,
    /// Strings to scrub from the tool's output before it is logged or stored.
    pub secrets: Vec<String>,
    /// Keeps a temporary credentials file alive until the dump is done.
    pub _credentials_file: Option<NamedTempFile>,
}

pub fn build(conn: &Connection, key: &MasterKey, database: &str, cfg: &BackupConfig) -> anyhow::Result<Dump> {
    match conn.engine {
        Engine::Postgres => postgres(conn, key, database, cfg),
        Engine::Mysql => mysql(conn, key, database, cfg),
        Engine::Mongodb => mongodb(conn, key, database, cfg),
    }
}

fn base_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear();
    for name in PASSED_ENV {
        if let Some(value) = env::var_os(name) {
            cmd.env(name, value);
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

fn host_parts(conn: &Connection) -> anyhow::Result<(&str, i64, &str)> {
    Ok((
        conn.host.as_deref().context("connection has neither a uri nor a host")?,
        conn.port.context("connection has no port")?,
        conn.username.as_deref().context("connection has no username")?,
    ))
}

fn postgres(conn: &Connection, key: &MasterKey, database: &str, cfg: &BackupConfig) -> anyhow::Result<Dump> {
    let mut cmd = base_command(&cfg.pg_dump_bin);
    cmd.args(["--format=custom", "--verbose", "--no-password"])
        .env("PGSSLMODE", conn.ssl_mode.as_str())
        .env("PGCONNECT_TIMEOUT", "30")
        .env("PGAPPNAME", "db_backup_service");
    let mut secrets = Vec::new();

    if let Some(uri) = conn.uri(key)? {
        // An sslmode inside the URI takes precedence over PGSSLMODE.
        let parsed = ConnectionUri::parse(&uri).context("stored uri is malformed")?;
        if let Some(password) = parsed.decoded_password() {
            cmd.env("PGPASSWORD", &password);
            secrets.push(password);
        }
        secrets.extend(parsed.password.map(String::from));
        cmd.arg(format!("--dbname={}", parsed.without_password_for_database(database)));
        secrets.push(uri);
    } else {
        let (host, port, user) = host_parts(conn)?;
        // PGDATABASE, unlike --dbname, is never parsed as a connection
        // string, so a database name containing "host=..." can't redirect
        // the connection.
        cmd.env("PGHOST", host)
            .env("PGPORT", port.to_string())
            .env("PGUSER", user)
            .env("PGDATABASE", database);
        if let Some(password) = conn.password(key)? {
            cmd.env("PGPASSWORD", &password);
            secrets.push(password);
        }
    }

    Ok(Dump {
        command: cmd,
        program: cfg.pg_dump_bin.clone(),
        program_setting: "PG_DUMP_BIN",
        file_ext: "dump",
        gzip: false,
        secrets,
        _credentials_file: None,
    })
}

/// Targets MariaDB's `mariadb-dump`, which Debian ships and which also backs
/// up MySQL servers. Oracle's `mysqldump` spells the TLS options differently.
fn mysql(conn: &Connection, key: &MasterKey, database: &str, cfg: &BackupConfig) -> anyhow::Result<Dump> {
    let (host, port, user) = host_parts(conn)?;
    let mut cmd = base_command(&cfg.mysqldump_bin);
    cmd.arg(format!("--host={host}"))
        .arg(format!("--port={port}"))
        .arg(format!("--user={user}"))
        .arg("--protocol=TCP");
    // Closest equivalents of the Postgres sslmode names.
    let tls: &[&str] = match conn.ssl_mode {
        SslMode::Disable => &["--skip-ssl"],
        SslMode::Prefer => &["--skip-ssl-verify-server-cert"],
        SslMode::Require => &["--ssl", "--skip-ssl-verify-server-cert"],
        SslMode::VerifyCa | SslMode::VerifyFull => &["--ssl", "--ssl-verify-server-cert"],
    };
    cmd.args(tls).args([
        "--single-transaction", // consistent snapshot of InnoDB tables without locking
        "--quick",              // stream rows instead of buffering whole tables
        "--routines",
        "--triggers",
        "--events",
        "--hex-blob",
        "--no-tablespaces",
        "--verbose",
    ]);
    // validate_database_name() guarantees this can't be read as an option.
    cmd.arg(database);

    let mut secrets = Vec::new();
    if let Some(password) = conn.password(key)? {
        cmd.env("MYSQL_PWD", &password);
        secrets.push(password);
    }

    Ok(Dump {
        command: cmd,
        program: cfg.mysqldump_bin.clone(),
        program_setting: "MYSQLDUMP_BIN",
        file_ext: "sql.gz",
        gzip: true,
        secrets,
        _credentials_file: None,
    })
}

fn mongodb(conn: &Connection, key: &MasterKey, database: &str, cfg: &BackupConfig) -> anyhow::Result<Dump> {
    let mut secrets = Vec::new();
    // With a stored URI, its own options (tls, authSource, ...) apply and
    // ssl_mode is not used.
    let uri = match conn.uri(key)? {
        Some(uri) => {
            if let Some(p) = ConnectionUri::parse(&uri).and_then(|u| u.password.map(String::from)) {
                secrets.push(p);
            }
            uri
        }
        None => {
            let password = conn.password(key)?;
            let uri = mongodb_uri(conn, password.as_deref())?;
            secrets.extend(password);
            uri
        }
    };
    secrets.push(uri.clone());

    // mongodump reads `uri` (credentials included) from a YAML config file,
    // keeping it off the command line. tempfile creates it with mode 0600.
    let mut file = tempfile::Builder::new()
        .prefix("mongodump-")
        .suffix(".yaml")
        .tempfile()
        .context("could not create the temporary mongodump config file")?;
    // A JSON string is a valid YAML double-quoted scalar.
    writeln!(file, "uri: {}", serde_json::to_string(&uri)?)?;
    file.flush()?;

    let mut cmd = base_command(&cfg.mongodump_bin);
    cmd.arg(format!("--config={}", file.path().display()))
        .arg(format!("--db={database}"))
        .args(["--archive", "--gzip"]);

    Ok(Dump {
        command: cmd,
        program: cfg.mongodump_bin.clone(),
        program_setting: "MONGODUMP_BIN",
        file_ext: "archive.gz",
        gzip: false,
        secrets,
        _credentials_file: Some(file),
    })
}

fn mongodb_uri(conn: &Connection, password: Option<&str>) -> anyhow::Result<String> {
    let (host, port, user) = host_parts(conn)?;
    let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    let credentials = match password {
        Some(p) => format!("{}:{}@", enc(user), enc(p)),
        None => format!("{}@", enc(user)),
    };
    let tls = match conn.ssl_mode {
        SslMode::Disable => "&tls=false",
        // MongoDB has no "try TLS, fall back to plain": prefer means plain.
        SslMode::Prefer => "",
        SslMode::Require => "&tls=true&tlsInsecure=true",
        SslMode::VerifyCa => "&tls=true&tlsAllowInvalidHostnames=true",
        SslMode::VerifyFull => "&tls=true",
    };
    Ok(format!("mongodb://{credentials}{host}:{port}/?authSource=admin{tls}"))
}

/// Replaces every secret (4+ characters) in `text` with `****`.
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    // Longest first, so a URI is replaced whole before the password inside it.
    let mut secrets: Vec<&String> = secrets.iter().filter(|s| s.len() >= 4).collect();
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for s in secrets {
        out = out.replace(s.as_str(), "****");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(engine: Engine, ssl_mode: SslMode) -> Connection {
        Connection {
            id: 1,
            name: "c".into(),
            engine,
            host: Some("db.example.com".into()),
            port: Some(27017),
            username: Some("back up".into()),
            password_enc: None,
            uri_enc: None,
            ssl_mode,
            is_disabled: false,
            created_by: 1,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn mongodb_uri_encodes_credentials() {
        let uri = mongodb_uri(&conn(Engine::Mongodb, SslMode::VerifyFull), Some("p@ss:/w")).unwrap();
        assert_eq!(uri, "mongodb://back%20up:p%40ss%3A%2Fw@db.example.com:27017/?authSource=admin&tls=true");
    }

    #[test]
    fn mongodb_uri_brackets_ipv6() {
        let mut c = conn(Engine::Mongodb, SslMode::Prefer);
        c.host = Some("::1".into());
        assert_eq!(mongodb_uri(&c, None).unwrap(), "mongodb://back%20up@[::1]:27017/?authSource=admin");
    }

    #[test]
    fn redacts_longest_first() {
        let secrets = vec!["hunter22".to_string(), "mongodb://u:hunter22@h".to_string(), "ab".into()];
        assert_eq!(
            redact("failed: mongodb://u:hunter22@h and hunter22, ab", &secrets),
            "failed: **** and ****, ab"
        );
    }
}
