//! Database servers to back up (`db_connections`).
//!
//! A connection is given either as `host` + `port` + `username` (+ optional
//! `password`), or as one full `uri` (Postgres and MongoDB only, e.g.
//! `mongodb+srv://...`). Passwords and URIs are encrypted with `MASTER_KEY`
//! before they are stored and are never returned by the API: responses carry
//! `has_password` and a copy of the URI with its password masked.

mod handlers;
pub mod uri;

use crate::{
    crypto::{MasterKey, Purpose},
    error::{AppError, AppResult},
    state::AppState,
    validate,
};
use axum::{Router, routing::get};
use serde::{Deserialize, Serialize};
use uri::ConnectionUri;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/connections", get(handlers::list).post(handlers::create))
        .route(
            "/connections/{id}",
            get(handlers::get).patch(handlers::update).delete(handlers::delete),
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(rename_all = "lowercase")]
pub enum Engine {
    Postgres,
    Mysql,
    Mongodb,
}

impl Engine {
    pub fn default_port(self) -> i64 {
        match self {
            Engine::Postgres => 5432,
            Engine::Mysql => 3306,
            Engine::Mongodb => 27017,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Postgres => "postgres",
            Engine::Mysql => "mysql",
            Engine::Mongodb => "mongodb",
        }
    }
}

/// Uses Postgres' `sslmode` names; each engine maps them to its own options
/// (see `backup::dump`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "kebab-case")]
#[sqlx(rename_all = "kebab-case")]
pub enum SslMode {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl SslMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SslMode::Disable => "disable",
            SslMode::Prefer => "prefer",
            SslMode::Require => "require",
            SslMode::VerifyCa => "verify-ca",
            SslMode::VerifyFull => "verify-full",
        }
    }
}

/// A full row from `db_connections`.
///
/// Deliberately not `Serialize` or `Debug`: it holds encrypted secrets. Use
/// [`ConnectionResponse`] for the API and [`Connection::password`] /
/// [`Connection::uri`] to decrypt.
#[derive(Clone, sqlx::FromRow)]
pub struct Connection {
    pub id: i64,
    pub name: String,
    pub engine: Engine,
    pub host: Option<String>,
    pub port: Option<i64>,
    pub username: Option<String>,
    pub password_enc: Option<Vec<u8>>,
    pub uri_enc: Option<Vec<u8>>,
    pub ssl_mode: SslMode,
    pub is_disabled: bool,
    pub created_by: i64,
    pub created_at: String,
    pub updated_at: String,
}

impl Connection {
    pub fn password(&self, key: &MasterKey) -> anyhow::Result<Option<String>> {
        self.password_enc
            .as_deref()
            .map(|blob| key.decrypt(blob, Purpose::ConnectionPassword))
            .transpose()
    }

    pub fn uri(&self, key: &MasterKey) -> anyhow::Result<Option<String>> {
        self.uri_enc
            .as_deref()
            .map(|blob| key.decrypt(blob, Purpose::ConnectionUri))
            .transpose()
    }
}

#[derive(Debug, Serialize)]
pub struct ConnectionResponse {
    pub id: i64,
    pub name: String,
    pub engine: Engine,
    pub host: Option<String>,
    pub port: Option<i64>,
    pub username: Option<String>,
    pub has_password: bool,
    /// The URI with its password replaced by `****`.
    pub uri: Option<String>,
    pub ssl_mode: SslMode,
    pub is_disabled: bool,
    pub created_by: i64,
    pub created_at: String,
    pub updated_at: String,
}

impl ConnectionResponse {
    pub fn new(c: Connection, key: &MasterKey) -> Self {
        let uri = match c.uri(key) {
            Ok(uri) => uri.map(|u| ConnectionUri::parse(&u).map_or_else(|| "****".into(), |p| p.redacted())),
            Err(e) => {
                tracing::warn!(connection_id = c.id, error = %e, "cannot decrypt connection URI");
                None
            }
        };
        Self {
            id: c.id,
            name: c.name,
            engine: c.engine,
            host: c.host,
            port: c.port,
            username: c.username,
            has_password: c.password_enc.is_some(),
            uri,
            ssl_mode: c.ssl_mode,
            is_disabled: c.is_disabled,
            created_by: c.created_by,
            created_at: c.created_at,
            updated_at: c.updated_at,
        }
    }
}

pub fn validate_name(name: &str) -> AppResult<String> {
    validate::label("name", name, 100)
}

/// A hostname, IPv4 address or IPv6 address (brackets optional).
pub fn validate_host(host: &str) -> AppResult<String> {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && !host.chars().any(|c| c.is_whitespace() || c.is_control() || "/@?#,;\\'\"".contains(c));
    if !ok {
        return Err(AppError::BadRequest(
            "host must be a hostname or IP address, without scheme, port or path".into(),
        ));
    }
    Ok(host.to_string())
}

pub fn validate_port(port: i64) -> AppResult<i64> {
    if (1..=65535).contains(&port) {
        Ok(port)
    } else {
        Err(AppError::BadRequest("port must be between 1 and 65535".into()))
    }
}

pub fn validate_username(username: &str) -> AppResult<String> {
    let username = validate::label("username", username, 128)?;
    if username.starts_with('-') {
        return Err(AppError::BadRequest("username must not start with '-'".into()));
    }
    Ok(username)
}

pub fn validate_password(password: &str) -> AppResult<String> {
    validate::secret("password", password, 1024)
}

pub fn validate_uri(engine: Engine, uri: &str) -> AppResult<String> {
    let uri = uri.trim();
    if uri.len() > 4096 || uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::BadRequest(
            "uri must be at most 4096 characters, without spaces".into(),
        ));
    }
    let parsed = ConnectionUri::parse(uri).ok_or_else(|| {
        AppError::BadRequest("uri must look like scheme://user:password@host:port/...".into())
    })?;
    let allowed: &[&str] = match engine {
        Engine::Postgres => &["postgres", "postgresql"],
        Engine::Mongodb => &["mongodb", "mongodb+srv"],
        Engine::Mysql => {
            return Err(AppError::BadRequest(
                "mysql connections take host, port, username and password instead of a uri".into(),
            ));
        }
    };
    if !allowed.contains(&parsed.scheme) {
        return Err(AppError::BadRequest(format!(
            "a {} uri must start with {}",
            engine.as_str(),
            allowed.iter().map(|s| format!("{s}://")).collect::<Vec<_>>().join(" or ")
        )));
    }
    // pg_dump gets the URI on its command line (minus the userinfo password),
    // so a password in the query string would be visible to `ps`.
    if engine == Engine::Postgres
        && parsed.query.split('&').any(|kv| kv.split('=').next() == Some("password"))
    {
        return Err(AppError::BadRequest(
            "put the password in the uri's user:password@ part, not in ?password=".into(),
        ));
    }
    Ok(uri.to_string())
}

/// Checks that the final combination of fields describes exactly one way to
/// connect. The individual values have already been validated.
pub fn check_target(
    uri: bool,
    host: Option<&str>,
    port: Option<i64>,
    username: Option<&str>,
    password: bool,
) -> AppResult<()> {
    if uri {
        if host.is_some() || port.is_some() || username.is_some() || password {
            return Err(AppError::BadRequest(
                "give either a uri, or host + port + username (+ password), not both; \
                 put credentials inside the uri"
                    .into(),
            ));
        }
        return Ok(());
    }
    if host.is_none() || port.is_none() || username.is_none() {
        return Err(AppError::BadRequest(
            "give either a uri, or host, port and username".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_validation() {
        assert_eq!(validate_host(" db.example.com ").unwrap(), "db.example.com");
        assert_eq!(validate_host("[::1]").unwrap(), "::1");
        assert!(validate_host("postgres://db").is_err());
        assert!(validate_host("db/x").is_err());
        assert!(validate_host("-oProxyCommand").is_err());
        assert!(validate_host("a b").is_err());
    }

    #[test]
    fn uri_validation() {
        assert!(validate_uri(Engine::Postgres, "postgresql://u:p@h/db").is_ok());
        assert!(validate_uri(Engine::Mongodb, "mongodb+srv://u:p@c.example.net/").is_ok());
        assert!(validate_uri(Engine::Postgres, "mongodb://h").is_err());
        assert!(validate_uri(Engine::Mysql, "mysql://u:p@h/db").is_err());
        assert!(validate_uri(Engine::Postgres, "postgres://u:p@h/db\nx").is_err());
        assert!(validate_uri(Engine::Postgres, "postgres://u@h/db?sslmode=require&password=x").is_err());
    }

    #[test]
    fn target_combinations() {
        assert!(check_target(true, None, None, None, false).is_ok());
        assert!(check_target(true, Some("h"), None, None, false).is_err());
        assert!(check_target(true, None, None, None, true).is_err());
        assert!(check_target(false, Some("h"), Some(5432), Some("u"), false).is_ok());
        assert!(check_target(false, Some("h"), Some(5432), None, true).is_err());
        assert!(check_target(false, None, None, None, false).is_err());
    }
}
