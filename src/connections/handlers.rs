//! Connection management.
//!
//! | Route                         | Admin                    | Viewer |
//! |-------------------------------|--------------------------|--------|
//! | `GET    /connections`         | list (secrets masked)    | same   |
//! | `GET    /connections/{id}`    | one (secrets masked)     | same   |
//! | `POST   /connections`         | create                   | 403    |
//! | `PATCH  /connections/{id}`    | update                   | 403    |
//! | `DELETE /connections/{id}`    | delete, if no jobs use it| 403    |

use super::{
    Connection, ConnectionResponse, Engine, SslMode, check_target, validate_host, validate_name,
    validate_password, validate_port, validate_uri, validate_username,
};
use crate::{
    audit,
    auth::{AdminUser, AuthUser},
    crypto::Purpose,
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
use serde::Deserialize;
use serde_json::{Map, Value, json};

fn name_conflict(e: sqlx::Error) -> AppError {
    match e.as_database_error() {
        Some(db) if db.is_unique_violation() => {
            AppError::Conflict("a connection with this name already exists".into())
        }
        _ => e.into(),
    }
}

/// `GET /api/connections`
pub async fn list(
    State(state): State<AppState>,
    _user: AuthUser,
) -> AppResult<Json<Vec<ConnectionResponse>>> {
    let rows: Vec<Connection> = sqlx::query_as("SELECT * FROM db_connections ORDER BY name")
        .fetch_all(&state.db)
        .await?;
    Ok(Json(
        rows.into_iter()
            .map(|c| ConnectionResponse::new(c, &state.master_key))
            .collect(),
    ))
}

/// `GET /api/connections/{id}`
pub async fn get(
    State(state): State<AppState>,
    _user: AuthUser,
    Path(id): Path<i64>,
) -> AppResult<Json<ConnectionResponse>> {
    let c: Connection = sqlx::query_as("SELECT * FROM db_connections WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(ConnectionResponse::new(c, &state.master_key)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateConnectionRequest {
    name: String,
    engine: Engine,
    host: Option<String>,
    /// Defaults to the engine's standard port when `host` is given.
    port: Option<i64>,
    username: Option<String>,
    password: Option<String>,
    uri: Option<String>,
    /// Defaults to `require`.
    ssl_mode: Option<SslMode>,
}

/// `POST /api/connections`
pub async fn create(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(req): Json<CreateConnectionRequest>,
) -> AppResult<(StatusCode, Json<ConnectionResponse>)> {
    let name = validate_name(&req.name)?;
    let uri = req.uri.as_deref().map(|u| validate_uri(req.engine, u)).transpose()?;
    let host = req.host.as_deref().map(validate_host).transpose()?;
    let port = req
        .port
        .map(validate_port)
        .transpose()?
        .or_else(|| host.as_ref().map(|_| req.engine.default_port()));
    let username = req.username.as_deref().map(validate_username).transpose()?;
    let password = req.password.as_deref().map(validate_password).transpose()?;
    check_target(uri.is_some(), host.as_deref(), port, username.as_deref(), password.is_some())?;
    let ssl_mode = req.ssl_mode.unwrap_or(SslMode::Require);

    let key = &state.master_key;
    let password_enc = password.map(|p| key.encrypt(&p, Purpose::ConnectionPassword)).transpose()?;
    let uri_enc = uri.map(|u| key.encrypt(&u, Purpose::ConnectionUri)).transpose()?;

    let mut tx = state.db.begin().await?;
    let c: Connection = sqlx::query_as(
        "INSERT INTO db_connections
             (name, engine, host, port, username, password_enc, uri_enc, ssl_mode, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         RETURNING *",
    )
    .bind(&name)
    .bind(req.engine)
    .bind(&host)
    .bind(port)
    .bind(&username)
    .bind(&password_enc)
    .bind(&uri_enc)
    .bind(ssl_mode)
    .bind(admin.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(name_conflict)?;
    audit::record(
        &mut tx,
        Some(admin.id),
        "connection.create",
        Some(("connection", c.id)),
        Some(json!({
            "name": name,
            "engine": req.engine,
            "host": host,
            "port": port,
            "username": username,
            "has_password": c.password_enc.is_some(),
            "uses_uri": c.uri_enc.is_some(),
            "ssl_mode": ssl_mode,
        })),
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(ConnectionResponse::new(c, key))))
}

/// Every field is optional; only the ones present change. For `host`, `port`,
/// `username`, `password` and `uri`, `null` clears the value.
///
/// Switching style: setting `uri` clears host, port, username and password
/// unless the request sets them too (which is then rejected); setting `host`
/// on a URI connection clears the uri. The engine cannot be changed: create a
/// new connection instead.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateConnectionRequest {
    name: Option<String>,
    #[serde(default, deserialize_with = "patch::nullable")]
    host: Option<Option<String>>,
    #[serde(default, deserialize_with = "patch::nullable")]
    port: Option<Option<i64>>,
    #[serde(default, deserialize_with = "patch::nullable")]
    username: Option<Option<String>>,
    #[serde(default, deserialize_with = "patch::nullable")]
    password: Option<Option<String>>,
    #[serde(default, deserialize_with = "patch::nullable")]
    uri: Option<Option<String>>,
    ssl_mode: Option<SslMode>,
    is_disabled: Option<bool>,
}

/// Applies one PATCH field. When `cleared_if_absent`, an absent field
/// becomes `None` instead of keeping `current` (used when switching between
/// URI and host style).
fn merge<T>(patch: Option<Option<T>>, current: Option<T>, cleared_if_absent: bool) -> Option<T> {
    match patch {
        Some(value) => value,
        None if cleared_if_absent => None,
        None => current,
    }
}

/// `PATCH /api/connections/{id}`
pub async fn update(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<i64>,
    Json(req): Json<UpdateConnectionRequest>,
) -> AppResult<Json<ConnectionResponse>> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let current: Connection = sqlx::query_as("SELECT * FROM db_connections WHERE id = ?")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
    let engine = current.engine;
    let key = &state.master_key;

    let to_uri_style = matches!(req.uri, Some(Some(_)));
    let to_host_style = matches!(req.host, Some(Some(_))) && req.uri.is_none();

    // Validate each value that was sent, then merge with the current row.
    let name = req.name.as_deref().map(validate_name).transpose()?;
    let host = req.host.map(|h| h.as_deref().map(validate_host).transpose()).transpose()?;
    let port = req.port.map(|p| p.map(validate_port).transpose()).transpose()?;
    let username = req.username.map(|u| u.as_deref().map(validate_username).transpose()).transpose()?;
    let password = req.password.map(|p| p.as_deref().map(validate_password).transpose()).transpose()?;
    let uri = req.uri.map(|u| u.as_deref().map(|u| validate_uri(engine, u)).transpose()).transpose()?;

    let mut changes = Map::new();
    if let Some(n) = &name {
        changes.insert("name".into(), json!(n));
    }
    for (field, value) in [("host", &host), ("username", &username)] {
        if let Some(v) = value {
            changes.insert(field.into(), json!(v));
        }
    }
    if let Some(p) = &port {
        changes.insert("port".into(), json!(p));
    }
    // Never log secrets, only that they changed.
    for (field, value) in [("password", &password), ("uri", &uri)] {
        if let Some(v) = value {
            changes.insert(field.into(), json!(v.as_ref().map(|_| "<changed>")));
        }
    }
    if let Some(s) = req.ssl_mode {
        changes.insert("ssl_mode".into(), json!(s));
    }
    if let Some(d) = req.is_disabled {
        changes.insert("is_disabled".into(), json!(d));
    }
    if changes.is_empty() {
        return Err(AppError::BadRequest("provide at least one field to change".into()));
    }

    let host = merge(host, current.host.clone(), to_uri_style);
    let mut port = merge(port, current.port, to_uri_style);
    if host.is_some() && port.is_none() {
        port = Some(engine.default_port());
    }
    let username = merge(username, current.username.clone(), to_uri_style);
    let password_enc = merge(
        password.map(|p| p.map(|p| key.encrypt(&p, Purpose::ConnectionPassword)).transpose()).transpose()?,
        current.password_enc.clone(),
        to_uri_style,
    );
    let uri_enc = merge(
        uri.map(|u| u.map(|u| key.encrypt(&u, Purpose::ConnectionUri)).transpose()).transpose()?,
        current.uri_enc.clone(),
        to_host_style,
    );
    check_target(uri_enc.is_some(), host.as_deref(), port, username.as_deref(), password_enc.is_some())?;

    let updated: Connection = sqlx::query_as(
        "UPDATE db_connections
         SET name = ?, host = ?, port = ?, username = ?, password_enc = ?, uri_enc = ?,
             ssl_mode = ?, is_disabled = ?, updated_at = ?
         WHERE id = ?
         RETURNING *",
    )
    .bind(name.as_deref().unwrap_or(&current.name))
    .bind(&host)
    .bind(port)
    .bind(&username)
    .bind(&password_enc)
    .bind(&uri_enc)
    .bind(req.ssl_mode.unwrap_or(current.ssl_mode))
    .bind(req.is_disabled.unwrap_or(current.is_disabled))
    .bind(time::now())
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(name_conflict)?;
    audit::record(
        &mut tx,
        Some(admin.id),
        "connection.update",
        Some(("connection", id)),
        Some(Value::Object(changes)),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(ConnectionResponse::new(updated, key)))
}

/// `DELETE /api/connections/{id}`: refused while any backup job uses the
/// connection (the schema's `ON DELETE RESTRICT`).
pub async fn delete(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<i64>,
) -> AppResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    let name: Option<String> = sqlx::query_scalar("DELETE FROM db_connections WHERE id = ? RETURNING name")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            if is_foreign_key_violation(&e) {
                AppError::Conflict(
                    "backup jobs still use this connection; delete or move them first, \
                     or disable the connection instead"
                        .into(),
                )
            } else {
                e.into()
            }
        })?;
    let name = name.ok_or(AppError::NotFound)?;
    audit::record(
        &mut tx,
        Some(admin.id),
        "connection.delete",
        Some(("connection", id)),
        Some(json!({ "name": name })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
