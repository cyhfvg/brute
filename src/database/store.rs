//! SQLite row mapping, query helpers, connection URL formatting, and store permissions.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use rusqlite::Connection;

use crate::{cli::Protocol, credentials::CredentialSet};

use super::SavedCredential;

/// Builds a scanner-friendly connection URL for saved credentials.
///
/// # Parameters
///
/// - `protocol`: Stable lowercase protocol name.
/// - `credential`: Credential fields including optional Oracle `service_name` or `sid`.
/// - `host`: Target host or IP address.
/// - `port`: Effective service port.
///
/// # Returns
///
/// Percent-encoded connection URL, with `?service=` or `?sid=` appended when present.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// let url = build_conn_url("ssh", &cred, "192.168.5.5", 22);
/// ```
pub(crate) fn build_conn_url(
    protocol: &str,
    credential: &CredentialSet,
    host: &str,
    port: u16,
) -> String {
    let username = encode_userinfo_component(credential.username.as_deref().unwrap_or_default());
    let password = encode_userinfo_component(credential.password.as_deref().unwrap_or_default());
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };

    let base = format!("{protocol}://{username}:{password}@{host}:{port}");
    if let Some(service) = credential
        .service_name
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        format!("{base}?service={}", encode_userinfo_component(service))
    } else if let Some(sid) = credential.sid.as_deref().filter(|value| !value.is_empty()) {
        format!("{base}?sid={}", encode_userinfo_component(sid))
    } else {
        base
    }
}

/// Percent-encodes a username, password, or query component for use in URLs.
///
/// # Parameters
///
/// - `value`: Raw credential or identifier string.
///
/// # Returns
///
/// Percent-encoded ASCII string.
///
/// # Errors
///
/// This function does not return errors.
pub(super) fn encode_userinfo_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Maps a SQLite row into a saved credential record.
///
/// # Parameters
///
/// - `row`: SQLite query row with columns `(id, workspace, protocol, host, port, username, password, conn_url)`.
///
/// # Returns
///
/// Parsed [`SavedCredential`].
///
/// # Errors
///
/// Returns `rusqlite::Error` when a column type does not match.
pub(super) fn saved_credential_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<SavedCredential> {
    let port: u16 = row.get(4)?;
    Ok(SavedCredential {
        id: row.get(0)?,
        workspace: row.get(1)?,
        protocol: row.get(2)?,
        host: row.get(3)?,
        port,
        username: row.get(5)?,
        password: row.get(6)?,
        conn_url: row.get(7)?,
    })
}

/// Lists saved credentials on an existing connection.
///
/// # Parameters
///
/// - `conn`: Open SQLite connection or transaction.
/// - `workspace`: Workspace name to search.
/// - `protocol`: Optional protocol filter.
/// - `host`: Optional exact host filter.
/// - `username`: Optional exact username filter.
/// - `ids`: Optional id allow-list. Empty means do not filter by id.
///
/// # Returns
///
/// Matching credentials ordered by id.
///
/// # Errors
///
/// Returns an error when the query cannot be prepared or a row cannot be read.
pub(super) fn query_saved(
    conn: &Connection,
    workspace: &str,
    protocol: Option<Protocol>,
    host: Option<&str>,
    username: Option<&str>,
    ids: &[i64],
) -> Result<Vec<SavedCredential>> {
    let mut sql = String::from(
        r#"
        SELECT c.id, w.name, c.protocol, c.host, c.port, c.username, c.password, c.conn_url
        FROM credentials c
        JOIN workspaces w ON w.id = c.workspace_id
        WHERE w.name = ?1
          AND (?2 IS NULL OR c.protocol = ?2)
          AND (?3 IS NULL OR c.host = ?3)
          AND (?4 IS NULL OR c.username = ?4)
        "#,
    );
    if !ids.is_empty() {
        sql.push_str(" AND c.id IN (");
        for index in 0..ids.len() {
            if index > 0 {
                sql.push(',');
            }
            sql.push('?');
        }
        sql.push(')');
    }
    sql.push_str(" ORDER BY c.id");

    let protocol_name = protocol.map(|protocol| protocol.as_str().to_string());
    let host_value = host.map(str::to_owned);
    let username_value = username.map(str::to_owned);
    let mut values = vec![
        rusqlite::types::Value::Text(workspace.to_owned()),
        match protocol_name {
            Some(name) => rusqlite::types::Value::Text(name),
            None => rusqlite::types::Value::Null,
        },
        match host_value {
            Some(host) => rusqlite::types::Value::Text(host),
            None => rusqlite::types::Value::Null,
        },
        match username_value {
            Some(username) => rusqlite::types::Value::Text(username),
            None => rusqlite::types::Value::Null,
        },
    ];
    for id in ids {
        values.push(rusqlite::types::Value::Integer(*id));
    }

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        rusqlite::params_from_iter(values.iter()),
        saved_credential_from_row,
    )?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// Creates the database parent directory when the path has one.
///
/// # Parameters
///
/// - `path`: Database file path.
///
/// # Returns
///
/// `true` when this call created the immediate parent directory.
///
/// # Errors
///
/// Returns an error when `create_dir_all` fails.
///
/// # Examples
///
/// ```ignore
/// let created = prepare_store_directory(Path::new("/tmp/brute-store/brute.db"))?;
/// ```
pub(super) fn prepare_store_directory(path: &Path) -> Result<bool> {
    let Some(parent) = store_parent(path) else {
        return Ok(false);
    };
    let created = !parent.exists();
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create database directory: {}", parent.display()))?;
    Ok(created)
}

/// Applies owner-only permissions to the credential-store directory on Unix.
///
/// # Parameters
///
/// - `path`: Database file path whose immediate parent may be restricted.
/// - `created`: Whether this process just created that parent.
///
/// # Returns
///
/// Nothing. Shared directories such as the process temp dir are skipped.
///
/// # Errors
///
/// Returns an error when reading or setting the directory mode fails.
///
/// # Examples
///
/// ```ignore
/// restrict_store_directory(Path::new("/tmp/brute-store/brute.db"), true)?;
/// ```
pub(super) fn restrict_store_directory(path: &Path, created: bool) -> Result<()> {
    let Some(parent) = store_parent(path) else {
        return Ok(());
    };
    if !created && is_shared_directory(parent) {
        return Ok(());
    }
    apply_unix_mode(parent, 0o700, created)
}

/// Applies owner-only permissions to the database file and SQLite sidecars.
///
/// # Parameters
///
/// - `path`: Database file path.
/// - `created`: Whether the file did not exist before this open.
///
/// # Returns
///
/// Nothing. Missing sidecars are ignored.
///
/// # Errors
///
/// Returns an error when reading or setting a file mode fails.
///
/// # Examples
///
/// ```ignore
/// restrict_database_file(Path::new("/tmp/brute-store/brute.db"), true)?;
/// ```
pub(super) fn restrict_database_file(path: &Path, created: bool) -> Result<()> {
    apply_unix_mode(path, 0o600, created)?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = sidecar_path(path, suffix);
        if sidecar.exists() {
            apply_unix_mode(&sidecar, 0o600, false)?;
        }
    }
    Ok(())
}

fn store_parent(path: &Path) -> Option<&Path> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
}

fn is_shared_directory(path: &Path) -> bool {
    if path == Path::new("/") {
        return true;
    }
    if path == env::temp_dir() {
        return true;
    }
    matches!(
        path.to_str(),
        Some("/tmp" | "/var/tmp" | "/dev/shm" | "/private/tmp")
    )
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut owned = path.as_os_str().to_os_string();
    owned.push(suffix);
    PathBuf::from(owned)
}

fn apply_unix_mode(path: &Path, mask: u32, exact: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path)
            .with_context(|| format!("failed to read permissions: {}", path.display()))?;
        let current = metadata.permissions().mode() & 0o777;
        let next = if exact { mask } else { current & mask };
        if next != current {
            let mut permissions = metadata.permissions();
            permissions.set_mode(next);
            fs::set_permissions(path, permissions)
                .with_context(|| format!("failed to set permissions on {}", path.display()))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mask, exact);
        Ok(())
    }
}
