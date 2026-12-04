//! Unit tests for the SQLite workspace and credential store.

use std::{fs, path::PathBuf, time::SystemTime};

use anyhow::Result;
use rusqlite::Connection;

use crate::{cli::Protocol, credentials::CredentialSet};

use super::{
    CredentialDatabase, DEFAULT_DATABASE_RELATIVE_PATH, DEFAULT_WORKSPACE, store::build_conn_url,
};

/// Creates a unique temporary database path for SQLite tests.
fn temp_database_path() -> PathBuf {
    let suffix = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("system time before unix epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("brute-test-{suffix}.sqlite"))
}

#[test]
fn saves_and_lists_credentials_by_workspace_and_protocol() -> Result<()> {
    let path = temp_database_path();
    let database = CredentialDatabase::open(path.clone())?;

    assert_eq!(database.current_workspace()?, DEFAULT_WORKSPACE);
    database.create_workspace("audit")?;
    database.set_current_workspace("audit")?;
    assert_eq!(database.current_workspace()?, "audit");

    let credential = CredentialSet {
        username: Some("admin".to_string()),
        password: Some("123456".to_string()),
        service_name: None,
        sid: None,
    };
    database.save_success("audit", Protocol::Ssh, "192.168.5.5", 22, &credential)?;

    let credentials = database.list_credentials("audit", Some(Protocol::Ssh), None, None)?;
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].protocol, "ssh");
    assert_eq!(credentials[0].conn_url, "ssh://admin:123456@192.168.5.5:22");

    let credentials = database.list_credentials("audit", None, Some("192.168.5.5"), None)?;
    assert_eq!(credentials.len(), 1);

    let by_username = database.list_credentials("audit", None, None, Some("admin"))?;
    assert_eq!(by_username.len(), 1);
    assert!(
        database
            .list_credentials("audit", None, None, Some("root"))?
            .is_empty()
    );

    let saved = database.get_credential(credentials[0].id, "audit")?;
    assert_eq!(saved.username.as_deref(), Some("admin"));
    assert_eq!(saved.password.as_deref(), Some("123456"));

    assert!(database.delete_workspace("audit")?);
    let raw_connection = Connection::open(&path)?;
    let remaining_credentials: i64 =
        raw_connection.query_row("SELECT COUNT(*) FROM credentials", [], |row| row.get(0))?;
    assert_eq!(remaining_credentials, 0);
    assert_eq!(database.current_workspace()?, DEFAULT_WORKSPACE);
    assert!(
        database
            .list_credentials("audit", Some(Protocol::Ssh), None, None)?
            .is_empty()
    );

    let _ = fs::remove_file(path);
    Ok(())
}

#[test]
fn deletes_credentials_without_crossing_workspaces() -> Result<()> {
    let path = temp_database_path();
    let _ = fs::remove_file(&path);
    let database = CredentialDatabase::open(&path)?;
    database.create_workspace("audit")?;
    let credential = CredentialSet {
        username: Some("admin".to_string()),
        password: Some("123456".to_string()),
        service_name: None,
        sid: None,
    };
    database.save_success("default", Protocol::Ssh, "10.0.0.8", 22, &credential)?;
    database.save_success("default", Protocol::Smb, "10.0.0.9", 445, &credential)?;
    database.save_success("audit", Protocol::Ssh, "10.0.0.8", 22, &credential)?;

    let default_rows = database.list_credentials("default", None, None, None)?;
    let ssh_id = default_rows
        .iter()
        .find(|row| row.protocol == "ssh")
        .expect("ssh row")
        .id;
    let audit_id = database.list_credentials("audit", None, None, None)?[0].id;

    let deleted = database.delete_credentials("default", None, None, &[ssh_id, audit_id])?;
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].id, ssh_id);
    assert!(database.get_credential(audit_id, "audit").is_ok());

    let deleted =
        database.delete_credentials("default", Some(Protocol::Smb), Some("10.0.0.9"), &[])?;
    assert_eq!(deleted.len(), 1);
    assert!(
        database
            .list_credentials("default", None, None, None)?
            .is_empty()
    );
    assert_eq!(
        database.list_credentials("audit", None, None, None)?.len(),
        1
    );

    let _ = fs::remove_file(path);
    Ok(())
}

#[test]
fn connection_url_encodes_user_info_and_brackets_ipv6_hosts() {
    let credential = CredentialSet {
        username: Some("admin@example.com".to_string()),
        password: Some("p@ss".to_string()),
        service_name: None,
        sid: None,
    };

    assert_eq!(
        build_conn_url("ssh", &credential, "2001:db8::1", 22),
        "ssh://admin%40example.com:p%40ss@[2001:db8::1]:22"
    );
}

#[test]
fn connection_url_appends_oracle_service_or_sid_query() {
    let with_service = CredentialSet {
        username: Some("app".to_string()),
        password: Some("pw".to_string()),
        service_name: Some("XE".to_string()),
        sid: None,
    };
    assert_eq!(
        build_conn_url("oracle", &with_service, "10.0.0.5", 1521),
        "oracle://app:pw@10.0.0.5:1521?service=XE"
    );

    let with_sid = CredentialSet {
        username: Some("app".to_string()),
        password: Some("pw".to_string()),
        service_name: None,
        sid: Some("ORCL".to_string()),
    };
    assert_eq!(
        build_conn_url("oracle", &with_sid, "10.0.0.5", 1521),
        "oracle://app:pw@10.0.0.5:1521?sid=ORCL"
    );
}

#[test]
fn default_database_relative_path_is_under_config_brute() {
    assert_eq!(DEFAULT_DATABASE_RELATIVE_PATH, ".config/brute/brute.db");
    let joined = PathBuf::from("/home/example").join(DEFAULT_DATABASE_RELATIVE_PATH);
    assert_eq!(
        joined,
        PathBuf::from("/home/example/.config/brute/brute.db")
    );
}

#[cfg(unix)]
#[test]
fn open_restricts_private_store_and_leaves_shared_temp_dir() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let private = std::env::temp_dir().join(format!(
        "brute-store-{}",
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_nanos()
    ));
    fs::create_dir(&private)?;
    let mut loose_dir = fs::metadata(&private)?.permissions();
    loose_dir.set_mode(0o755);
    fs::set_permissions(&private, loose_dir)?;
    let existing = private.join("creds.sqlite");
    fs::write(&existing, [])?;
    let mut loose_file = fs::metadata(&existing)?.permissions();
    loose_file.set_mode(0o644);
    fs::set_permissions(&existing, loose_file)?;

    let _database = CredentialDatabase::open(&existing)?;
    assert_eq!(unix_mode(&private), 0o700);
    assert_eq!(unix_mode(&existing), 0o600);

    let fresh_parent = std::env::temp_dir().join(format!(
        "brute-store-fresh-{}",
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_nanos()
    ));
    let fresh = fresh_parent.join("brute.db");
    let _created = CredentialDatabase::open(&fresh)?;
    assert_eq!(unix_mode(&fresh_parent), 0o700);
    assert_eq!(unix_mode(&fresh), 0o600);

    let shared = temp_database_path();
    let temp_before = unix_mode(&std::env::temp_dir());
    let _shared_db = CredentialDatabase::open(&shared)?;
    assert_eq!(unix_mode(&shared), 0o600);
    assert_eq!(unix_mode(&std::env::temp_dir()), temp_before);

    let _ = fs::remove_dir_all(&private);
    let _ = fs::remove_dir_all(&fresh_parent);
    let _ = fs::remove_file(shared);
    Ok(())
}

#[cfg(unix)]
fn unix_mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}
