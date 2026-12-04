//! SQLite-backed workspace and credential storage.

mod store;
#[cfg(test)]
mod tests;

use std::{env, path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::{cli::Protocol, credentials::CredentialSet};

pub(crate) use store::build_conn_url;
use store::{
    prepare_store_directory, query_saved, restrict_database_file, restrict_store_directory,
    saved_credential_from_row,
};

/// Default workspace name used when the database is first created.
pub const DEFAULT_WORKSPACE: &str = "default";

/// Database path relative to the user's home directory (`~/.config/brute/brute.db`).
const DEFAULT_DATABASE_RELATIVE_PATH: &str = ".config/brute/brute.db";

/// Local SQLite database wrapper.
#[derive(Debug, Clone)]
pub struct CredentialDatabase {
    path: PathBuf,
}

/// One workspace record.
#[derive(Debug, Clone)]
pub struct WorkspaceRecord {
    pub name: String,
    pub is_current: bool,
}

/// One saved credential record.
#[derive(Debug, Clone)]
pub struct SavedCredential {
    pub id: i64,
    pub workspace: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub conn_url: String,
}

/// Input fields for adding or updating a credential directly.
#[derive(Debug, Clone)]
pub struct CredentialInput {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl CredentialDatabase {
    /// Returns the default SQLite database path under `~/.config/brute/brute.db`.
    ///
    /// # Parameters
    ///
    /// None. The path is derived from the `HOME` environment variable.
    ///
    /// # Returns
    ///
    /// Absolute path to `~/.config/brute/brute.db`.
    ///
    /// # Errors
    ///
    /// Returns an error when `HOME` is unset.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use brute::database::CredentialDatabase;
    ///
    /// let path = CredentialDatabase::default_path().expect("HOME must be set");
    /// assert!(path.ends_with(".config/brute/brute.db"));
    /// ```
    pub fn default_path() -> Result<PathBuf> {
        let home = env::var_os("HOME").context("HOME environment variable is not set")?;
        Ok(PathBuf::from(home).join(DEFAULT_DATABASE_RELATIVE_PATH))
    }

    /// Opens the default SQLite database and reports whether it had to be initialized.
    ///
    /// # Parameters
    ///
    /// None. Uses [`Self::default_path`].
    ///
    /// # Returns
    ///
    /// `(database, initialized)` where `initialized` is `true` when the file did not exist
    /// before this call and was created during open.
    ///
    /// # Errors
    ///
    /// Returns an error when the default path cannot be resolved, the parent directory cannot
    /// be created, or the SQLite schema cannot be applied.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use brute::database::CredentialDatabase;
    ///
    /// let (database, initialized) = CredentialDatabase::open_default()?;
    /// if initialized {
    ///     println!("created {}", database.path().display());
    /// }
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    pub fn open_default() -> Result<(Self, bool)> {
        let path = Self::default_path()?;
        let initialized = !path.exists();
        let database = Self::open(path)?;
        Ok((database, initialized))
    }

    /// Opens or creates the SQLite database and restricts Unix store permissions.
    ///
    /// # Parameters
    ///
    /// - `path`: Database file path. Missing parent directories are created.
    ///
    /// # Returns
    ///
    /// An open [`CredentialDatabase`]. On Unix a parent directory created by this
    /// call is `0o700`. An existing private parent loses mode bits outside `0o700`.
    /// Shared parents such as `/tmp` are left unchanged. A new database file is
    /// `0o600`; an existing file loses mode bits outside `0o600`. Windows skips
    /// Unix mode bits.
    ///
    /// # Errors
    ///
    /// Returns an error when the parent directory cannot be created, permissions
    /// cannot be applied, or the SQLite schema cannot be initialized.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let database = CredentialDatabase::open("/tmp/brute-store/brute.db")?;
    /// ```
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let database = Self { path: path.into() };
        let created_dir = prepare_store_directory(&database.path)?;
        restrict_store_directory(&database.path, created_dir)?;
        let created_file = !database.path.exists();
        let conn = database.connect()?;
        database.init_schema(&conn)?;
        database.ensure_workspace(&conn, DEFAULT_WORKSPACE)?;
        database.ensure_current_workspace(&conn)?;
        restrict_database_file(&database.path, created_file)?;
        Ok(database)
    }

    /// Returns the database path.
    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    /// Returns the currently selected workspace.
    pub fn current_workspace(&self) -> Result<String> {
        let conn = self.connect()?;
        self.ensure_current_workspace(&conn)
    }

    /// Marks an existing workspace as current inside an immediate transaction.
    ///
    /// # Parameters
    ///
    /// - `name`: Existing workspace name to mark as current.
    ///
    /// # Returns
    ///
    /// `Ok(())` once the current-workspace pointer is updated atomically.
    ///
    /// # Errors
    ///
    /// Returns an error when the workspace does not exist or the transaction fails.
    pub fn set_current_workspace(&self, name: &str) -> Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let workspace_id = tx
            .query_row(
                "SELECT id FROM workspaces WHERE name = ?1",
                params![name],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;

        if workspace_id.is_none() {
            bail!("workspace '{name}' does not exist; create it with `brute workspace new {name}`");
        }

        tx.execute("UPDATE workspaces SET is_current = 0", [])?;
        tx.execute(
            "UPDATE workspaces SET is_current = 1 WHERE name = ?1",
            params![name],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Creates a workspace and returns true when it was newly inserted.
    pub fn create_workspace(&self, name: &str) -> Result<bool> {
        if name.trim().is_empty() {
            bail!("workspace name cannot be empty");
        }

        let conn = self.connect()?;
        let changes = conn.execute(
            "INSERT OR IGNORE INTO workspaces (name, is_current) VALUES (?1, 0)",
            params![name],
        )?;
        Ok(changes > 0)
    }

    /// Deletes a workspace and its saved credentials inside an immediate transaction.
    ///
    /// # Parameters
    ///
    /// - `name`: Workspace name to delete (cannot be `default`).
    ///
    /// # Returns
    ///
    /// `true` when the workspace existed and was deleted, `false` when absent.
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is `default` or the transaction fails.
    pub fn delete_workspace(&self, name: &str) -> Result<bool> {
        if name == DEFAULT_WORKSPACE {
            bail!("default workspace cannot be deleted");
        }

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let is_current = tx
            .query_row(
                "SELECT is_current FROM workspaces WHERE name = ?1",
                params![name],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;

        let Some(is_current) = is_current else {
            return Ok(false);
        };

        tx.execute("DELETE FROM workspaces WHERE name = ?1", params![name])?;

        if is_current == 1 {
            tx.execute("UPDATE workspaces SET is_current = 0", [])?;
            tx.execute(
                "UPDATE workspaces SET is_current = 1 WHERE name = ?1",
                params![DEFAULT_WORKSPACE],
            )?;
        }

        tx.commit()?;
        Ok(true)
    }

    /// Lists all workspaces.
    pub fn list_workspaces(&self) -> Result<Vec<WorkspaceRecord>> {
        let conn = self.connect()?;
        let mut stmt =
            conn.prepare("SELECT name, is_current FROM workspaces ORDER BY is_current DESC, name")?;
        let rows = stmt.query_map([], |row| {
            Ok(WorkspaceRecord {
                name: row.get(0)?,
                is_current: row.get::<_, i64>(1)? == 1,
            })
        })?;

        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// Saves a successful credential in the selected workspace.
    pub fn save_success(
        &self,
        workspace: &str,
        protocol: Protocol,
        host: &str,
        port: u16,
        credential: &CredentialSet,
    ) -> Result<()> {
        let conn = self.connect()?;
        let workspace_id = self.ensure_workspace(&conn, workspace)?;
        upsert_credential_row(&conn, workspace_id, protocol, host, port, credential)
    }

    /// Saves multiple credentials atomically in a single SQLite transaction.
    ///
    /// # Parameters
    ///
    /// - `workspace`: Target workspace name.
    /// - `entries`: Slice of `(protocol, host, port, credential)` tuples to upsert.
    ///
    /// # Returns
    ///
    /// `Ok(())` once every entry is committed.
    ///
    /// # Errors
    ///
    /// Returns an error if the workspace is invalid or any upsert fails (rolling back all rows).
    pub fn save_successes(
        &self,
        workspace: &str,
        entries: &[(Protocol, String, u16, CredentialSet)],
    ) -> Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let workspace_id = self.ensure_workspace(&tx, workspace)?;
        for (protocol, host, port, credential) in entries {
            upsert_credential_row(&tx, workspace_id, *protocol, host, *port, credential)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Loads one saved credential by id within the selected workspace.
    pub fn get_credential(&self, id: i64, workspace: &str) -> Result<SavedCredential> {
        let conn = self.connect()?;
        let credential = conn
            .query_row(
                r#"
                SELECT c.id, w.name, c.protocol, c.host, c.port, c.username, c.password, c.conn_url
                FROM credentials c
                JOIN workspaces w ON w.id = c.workspace_id
                WHERE c.id = ?1 AND w.name = ?2
                "#,
                params![id, workspace],
                saved_credential_from_row,
            )
            .optional()?;

        credential
            .with_context(|| format!("credential id {id} was not found in workspace '{workspace}'"))
    }

    /// Adds a credential directly, without requiring a verified login.
    ///
    /// The unique key `(workspace, protocol, host, port, username, password)` is
    /// upserted, so re-adding an existing credential is idempotent.
    ///
    /// # Parameters
    ///
    /// - `workspace`: Workspace name.
    /// - `input`: Credential fields to store.
    ///
    /// # Returns
    ///
    /// The stored credential, including its id and generated connection URL.
    ///
    /// # Errors
    ///
    /// Returns an error when the workspace is empty or the database write fails.
    pub fn add_credential(
        &self,
        workspace: &str,
        input: &CredentialInput,
    ) -> Result<SavedCredential> {
        let conn = self.connect()?;
        let workspace_id = self.ensure_workspace(&conn, workspace)?;
        let protocol_name = input.protocol.as_str();
        let credential = CredentialSet {
            username: input.username.clone(),
            password: input.password.clone(),
            service_name: None,
            sid: None,
        };
        let conn_url = build_conn_url(protocol_name, &credential, &input.host, input.port);

        let id: i64 = conn.query_row(
            r#"
            INSERT INTO credentials (
                workspace_id, protocol, host, port, username, password, conn_url, created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, datetime('now'), datetime('now'))
            ON CONFLICT(workspace_id, protocol, host, port, username, password)
            DO UPDATE SET conn_url = excluded.conn_url, updated_at = datetime('now')
            RETURNING id
            "#,
            params![
                workspace_id,
                protocol_name,
                input.host,
                input.port,
                input.username.as_deref().unwrap_or_default(),
                input.password.as_deref().unwrap_or_default(),
                conn_url
            ],
            |row| row.get(0),
        )?;
        self.get_credential(id, workspace)
    }

    /// Updates an existing credential by id within one workspace.
    ///
    /// # Parameters
    ///
    /// - `id`: Credential id to update.
    /// - `workspace`: Workspace the id must belong to.
    /// - `input`: New credential fields.
    ///
    /// # Returns
    ///
    /// The updated credential.
    ///
    /// # Errors
    ///
    /// Returns an error when the id is not in the workspace or the write fails.
    pub fn update_credential(
        &self,
        id: i64,
        workspace: &str,
        input: &CredentialInput,
    ) -> Result<SavedCredential> {
        let conn = self.connect()?;
        let workspace_id = self.ensure_workspace(&conn, workspace)?;
        let protocol_name = input.protocol.as_str();
        let credential = CredentialSet {
            username: input.username.clone(),
            password: input.password.clone(),
            service_name: None,
            sid: None,
        };
        let conn_url = build_conn_url(protocol_name, &credential, &input.host, input.port);

        let changes = conn.execute(
            r#"
            UPDATE credentials
            SET protocol = ?1, host = ?2, port = ?3, username = ?4, password = ?5,
                conn_url = ?6, updated_at = datetime('now')
            WHERE id = ?7 AND workspace_id = ?8
            "#,
            params![
                protocol_name,
                input.host,
                input.port,
                input.username.as_deref().unwrap_or_default(),
                input.password.as_deref().unwrap_or_default(),
                conn_url,
                id,
                workspace_id
            ],
        )?;
        if changes == 0 {
            bail!("credential id {id} was not found in workspace '{workspace}'");
        }
        self.get_credential(id, workspace)
    }

    /// Lists saved credentials with optional workspace and protocol filters.
    pub fn list_credentials(
        &self,
        workspace: &str,
        protocol: Option<Protocol>,
        host: Option<&str>,
        username: Option<&str>,
    ) -> Result<Vec<SavedCredential>> {
        let conn = self.connect()?;
        query_saved(&conn, workspace, protocol, host, username, &[])
    }

    /// Deletes saved credentials in one workspace.
    ///
    /// # Parameters
    ///
    /// - `workspace`: Workspace name. Rows in other workspaces are never deleted.
    /// - `protocol`: Optional protocol filter. `None` matches every protocol.
    /// - `host`: Optional exact host filter. `None` matches every host.
    /// - `ids`: Credential ids to delete. An empty slice does not filter by id.
    ///
    /// # Returns
    ///
    /// Credentials that were deleted, ordered by id. Requested ids that do not
    /// match the workspace and filters are omitted.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be opened or the delete
    /// transaction fails.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let deleted = database.delete_credentials("default", Some(Protocol::Ssh), None, &[3])?;
    /// ```
    pub fn delete_credentials(
        &self,
        workspace: &str,
        protocol: Option<Protocol>,
        host: Option<&str>,
        ids: &[i64],
    ) -> Result<Vec<SavedCredential>> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let matched = query_saved(&tx, workspace, protocol, host, None, ids)?;
        for row in &matched {
            tx.execute("DELETE FROM credentials WHERE id = ?1", params![row.id])?;
        }
        tx.commit()?;
        Ok(matched)
    }

    /// Opens a SQLite connection with a small busy timeout for concurrent success writes.
    fn connect(&self) -> Result<Connection> {
        let conn = Connection::open(&self.path)
            .with_context(|| format!("failed to open database: {}", self.path.display()))?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(Duration::from_secs(5))?;
        Ok(conn)
    }

    /// Creates the required database schema if it does not exist.
    fn init_schema(&self, conn: &Connection) -> Result<()> {
        conn.execute_batch(
            r#"
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = WAL;

            CREATE TABLE IF NOT EXISTS workspaces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                is_current INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0, 1)),
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_workspaces_one_current
            ON workspaces(is_current)
            WHERE is_current = 1;

            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                protocol TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
                username TEXT,
                password TEXT,
                conn_url TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(workspace_id, protocol, host, port, username, password)
            );

            CREATE INDEX IF NOT EXISTS idx_credentials_lookup
            ON credentials(workspace_id, protocol, host, port);
            "#,
        )?;
        Ok(())
    }

    /// Ensures a workspace exists and returns its id.
    fn ensure_workspace(&self, conn: &Connection, name: &str) -> Result<i64> {
        if name.trim().is_empty() {
            bail!("workspace name cannot be empty");
        }

        conn.execute(
            "INSERT OR IGNORE INTO workspaces (name, is_current) VALUES (?1, 0)",
            params![name],
        )?;

        conn.query_row(
            "SELECT id FROM workspaces WHERE name = ?1",
            params![name],
            |row| row.get(0),
        )
        .map_err(Into::into)
    }

    /// Ensures exactly one current workspace exists and returns its name.
    fn ensure_current_workspace(&self, conn: &Connection) -> Result<String> {
        let current = conn
            .query_row(
                "SELECT name FROM workspaces WHERE is_current = 1 LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(current) = current {
            return Ok(current);
        }

        conn.execute(
            "UPDATE workspaces SET is_current = 1 WHERE name = ?1",
            params![DEFAULT_WORKSPACE],
        )?;
        Ok(DEFAULT_WORKSPACE.to_string())
    }
}

/// Inserts or updates a single credential row on an existing connection or transaction.
fn upsert_credential_row(
    conn: &Connection,
    workspace_id: i64,
    protocol: Protocol,
    host: &str,
    port: u16,
    credential: &CredentialSet,
) -> Result<()> {
    let protocol_name = protocol.as_str();
    let conn_url = build_conn_url(protocol_name, credential, host, port);

    conn.execute(
        r#"
        INSERT INTO credentials (
            workspace_id, protocol, host, port, username, password, conn_url, created_at, updated_at
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, datetime('now'), datetime('now'))
        ON CONFLICT(workspace_id, protocol, host, port, username, password)
        DO UPDATE SET conn_url = excluded.conn_url, updated_at = datetime('now')
        "#,
        params![
            workspace_id,
            protocol_name,
            host,
            port,
            credential.username.as_deref().unwrap_or_default(),
            credential.password.as_deref().unwrap_or_default(),
            conn_url
        ],
    )?;

    Ok(())
}
