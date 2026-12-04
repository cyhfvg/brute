use super::*;

#[test]
fn help_lists_primary_command_groups_without_protocols() {
    let home = TempHome::new("help");

    let output = run_with_home(&home, ["--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("commands"));
    assert!(stdout.contains("combo"));
    assert!(stdout.contains("workspace"));
    assert!(stdout.contains("creds"));
    assert!(stdout.contains("mcp"));
    assert!(stdout.contains("Examples:"));
    assert!(
        stdout.contains("|_.__/"),
        "root --help must include the brute banner\nstdout:\n{stdout}"
    );
    assert!(
        stdout.contains("Author: cyhfvg <https://github.com/cyhfvg/brute>"),
        "root --help must show author info\nstdout:\n{stdout}"
    );
    // Protocol subcommands moved to `--list-protocol` and stay out of `--help`.
    assert!(!stdout.contains("own stuff using"));
    assert!(!stdout.contains("zookeeper"));
}

#[test]
fn list_protocol_flag_lists_supported_protocols() {
    let home = TempHome::new("list-protocol");

    let output = run_with_home(&home, ["--list-protocol"]);

    assert_success(&output);
    let stdout = stdout(&output);
    for protocol in [
        "ssh",
        "ftp",
        "mysql",
        "postgresql",
        "redis",
        "tomcat",
        "smb",
        "rdp",
        "winrm",
        "oracle",
        "http",
        "vnc",
        "zookeeper",
        "memcached",
        "mongodb",
        "elasticsearch",
        "docker",
        "snmp",
        "activemq",
        "rabbitmq",
        "rsync",
        "mssql",
        "kafka",
        "kibana",
        "nfs",
        "telnet",
        "ldap",
        "grafana",
        "prometheus",
        "jenkins",
        "couchdb",
        "clickhouse",
        "neo4j",
        "etcd",
        "influxdb",
        "solr",
        "minio",
        "nacos",
        "nexus",
        "jboss",
        "druid",
        "spark",
        "hadoop",
        "kubelet",
        "gitlab",
        "harbor",
        "weblogic",
        "websphere",
    ] {
        assert!(
            stdout.contains(protocol),
            "--list-protocol must include {protocol}\nstdout:\n{stdout}"
        );
    }
    assert!(stdout.contains("port"));
}

#[test]
fn default_database_lives_under_config_brute() {
    let home = TempHome::new("config-db");

    let output = run_with_home(&home, ["workspace", "current"]);
    assert_success(&output);

    let expected = home.path().join(".config/brute/brute.db");
    assert!(
        expected.is_file(),
        "expected default database at {}\nstdout:\n{}\nstderr:\n{}",
        expected.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !home.path().join(".brute/brute.db").exists(),
        "legacy ~/.brute/brute.db must not be created by default"
    );
}

#[test]
fn workspace_commands_use_isolated_database() {
    let home = TempHome::new("workspace");

    let output = run_with_home(&home, ["workspace", "current"]);
    assert_success(&output);
    assert!(stdout(&output).contains("default"));

    let output = run_with_home(&home, ["workspace", "new", "audit"]);
    assert_success(&output);
    assert!(stdout(&output).contains("created workspace: audit"));

    let output = run_with_home(&home, ["workspace", "use", "audit"]);
    assert_success(&output);
    assert!(stdout(&output).contains("current workspace: audit"));

    let output = run_with_home(&home, ["workspace", "list"]);
    assert_success(&output);
    let listing = stdout(&output);
    assert!(listing.contains("* audit"));
    assert!(listing.contains("  default"));

    let output = run_with_home(&home, ["workspace", "delete", "audit"]);
    assert_success(&output);
    assert!(stdout(&output).contains("deleted workspace: audit"));

    let output = run_with_home(&home, ["workspace", "current"]);
    assert_success(&output);
    assert!(stdout(&output).ends_with("default\n"));
}

#[test]
fn creds_list_renders_empty_table() {
    let home = TempHome::new("creds");

    let output = run_with_home(&home, ["creds", "list", "--conn-url"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("ID"));
    assert!(stdout.contains("PROTOCOL"));
    assert!(stdout.contains("CONN_URL"));
}

#[test]
fn creds_delete_removes_selected_rows_and_refuses_unscoped_delete() {
    let home = TempHome::new("creds-delete");
    let db_path = home.path().join(".config/brute/brute.db");
    let database = brute::database::CredentialDatabase::open(&db_path).expect("open database");
    let credential = brute::credentials::CredentialSet {
        username: Some("admin".into()),
        password: Some("secret".into()),
        service_name: None,
        sid: None,
    };
    database
        .save_success(
            "default",
            brute::cli::Protocol::Ssh,
            "10.0.0.8",
            22,
            &credential,
        )
        .expect("save ssh");
    database
        .save_success(
            "default",
            brute::cli::Protocol::Smb,
            "10.0.0.9",
            445,
            &credential,
        )
        .expect("save smb");
    let ssh_id = database
        .list_credentials("default", Some(brute::cli::Protocol::Ssh), None, None)
        .expect("list ssh")[0]
        .id;
    drop(database);

    let refused = run_with_home(&home, ["creds", "delete"]);
    assert!(
        !refused.status.success(),
        "unscoped delete should fail\n{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("refusing to delete"),
        "stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );

    let help = run_with_home(&home, ["creds", "--help"]);
    assert_success(&help);
    assert!(stdout(&help).contains("delete"));

    let deleted = run_with_home(&home, ["creds", "delete", &ssh_id.to_string()]);
    assert_success(&deleted);
    let deleted_text = stdout(&deleted);
    assert!(deleted_text.contains(&format!(
        "deleted credential: {ssh_id} ssh admin@10.0.0.8:22"
    )));
    assert!(deleted_text.contains("deleted 1 credential"));
    assert!(!deleted_text.contains("secret"));

    let listed = run_with_home(&home, ["creds", "list"]);
    assert_success(&listed);
    let listed_text = stdout(&listed);
    assert!(listed_text.contains("10.0.0.9"));
    assert!(!listed_text.contains("10.0.0.8"));

    let filtered = run_with_home(
        &home,
        ["creds", "delete", "--protocol", "smb", "--host", "10.0.0.9"],
    );
    assert_success(&filtered);
    assert!(stdout(&filtered).contains("deleted 1 credential"));

    let all = run_with_home(&home, ["creds", "delete", "--all"]);
    assert_success(&all);
    assert!(stdout(&all).contains("deleted 0 credentials"));

    let missing = run_with_home(&home, ["creds", "delete", "999"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("credential not found: 999"));
}

#[test]
fn creds_delete_targets_only_the_current_workspace() {
    let home = TempHome::new("creds-delete-current");
    let db_path = home.path().join(".config/brute/brute.db");
    let database = brute::database::CredentialDatabase::open(&db_path).expect("open database");
    database
        .create_workspace("audit")
        .expect("create audit workspace");
    let credential = brute::credentials::CredentialSet {
        username: Some("admin".into()),
        password: Some("secret".into()),
        service_name: None,
        sid: None,
    };
    database
        .save_success(
            "default",
            brute::cli::Protocol::Ssh,
            "10.0.0.8",
            22,
            &credential,
        )
        .expect("save default credential");
    database
        .save_success(
            "audit",
            brute::cli::Protocol::Ssh,
            "10.0.0.9",
            22,
            &credential,
        )
        .expect("save audit credential");
    let audit_id = database
        .list_credentials("audit", None, None, None)
        .expect("list audit")[0]
        .id;
    drop(database);

    let help = run_with_home(&home, ["creds", "delete", "--help"]);
    assert_success(&help);
    let help_text = stdout(&help);
    assert!(
        !help_text.contains("--workspace <"),
        "delete help must not offer --workspace:\n{help_text}"
    );
    assert!(
        help_text.contains("current workspace"),
        "delete help should name the current workspace:\n{help_text}"
    );
    assert!(
        help_text.contains("workspace use"),
        "delete help should require an explicit switch:\n{help_text}"
    );

    let rejected = run_with_home(&home, ["creds", "delete", "--workspace", "audit", "--all"]);
    assert!(
        !rejected.status.success(),
        "creds delete --workspace must be rejected"
    );
    let rejected_err = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        rejected_err.contains("unexpected argument") && rejected_err.contains("--workspace"),
        "stderr: {rejected_err}"
    );

    let foreign = run_with_home(&home, ["creds", "delete", &audit_id.to_string()]);
    assert!(!foreign.status.success());
    assert!(
        String::from_utf8_lossy(&foreign.stderr)
            .contains(&format!("credential not found: {audit_id}"))
    );
    assert!(stdout(&foreign).contains("current workspace: default"));

    let database = brute::database::CredentialDatabase::open(&db_path).expect("reopen database");
    let audit_rows = database
        .list_credentials("audit", None, None, None)
        .expect("list audit after foreign delete");
    assert_eq!(audit_rows.len(), 1);
    assert_eq!(audit_rows[0].host, "10.0.0.9");
    drop(database);

    let switched = run_with_home(&home, ["workspace", "use", "audit"]);
    assert_success(&switched);

    let deleted = run_with_home(&home, ["creds", "delete", &audit_id.to_string()]);
    assert_success(&deleted);
    let deleted_text = stdout(&deleted);
    assert!(deleted_text.contains("current workspace: audit"));
    assert!(deleted_text.contains(&format!(
        "deleted credential: {audit_id} ssh admin@10.0.0.9:22"
    )));

    let remaining = run_with_home(&home, ["creds", "list"]);
    assert_success(&remaining);
    assert!(!stdout(&remaining).contains("10.0.0.9"));

    let database = brute::database::CredentialDatabase::open(&db_path).expect("reopen database");
    let default_rows = database
        .list_credentials("default", None, None, None)
        .expect("list default after audit delete");
    assert_eq!(default_rows.len(), 1);
    assert_eq!(default_rows[0].host, "10.0.0.8");
}

#[test]
fn creds_list_targets_only_the_current_workspace() {
    let home = TempHome::new("creds-list-current");
    let db_path = home.path().join(".config/brute/brute.db");
    let database = brute::database::CredentialDatabase::open(&db_path).expect("open database");
    database
        .create_workspace("audit")
        .expect("create audit workspace");
    let credential = brute::credentials::CredentialSet {
        username: Some("admin".into()),
        password: Some("secret".into()),
        service_name: None,
        sid: None,
    };
    database
        .save_success(
            "default",
            brute::cli::Protocol::Ssh,
            "10.0.0.8",
            22,
            &credential,
        )
        .expect("save default credential");
    database
        .save_success(
            "audit",
            brute::cli::Protocol::Smb,
            "10.0.0.9",
            445,
            &credential,
        )
        .expect("save audit credential");
    drop(database);

    let help = run_with_home(&home, ["creds", "list", "--help"]);
    assert_success(&help);
    let help_text = stdout(&help);
    assert!(
        !help_text.contains("--workspace <"),
        "list help must not offer --workspace:\n{help_text}"
    );
    assert!(
        help_text.contains("current workspace"),
        "list help should name the current workspace:\n{help_text}"
    );
    assert!(
        help_text.contains("workspace use"),
        "list help should require an explicit switch:\n{help_text}"
    );

    let rejected = run_with_home(&home, ["creds", "list", "--workspace", "audit"]);
    assert!(
        !rejected.status.success(),
        "creds list --workspace must be rejected"
    );
    let rejected_err = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        rejected_err.contains("unexpected argument") && rejected_err.contains("--workspace"),
        "stderr: {rejected_err}"
    );

    let listed = run_with_home(&home, ["creds", "list"]);
    assert_success(&listed);
    let listed_text = stdout(&listed);
    assert!(listed_text.contains("current workspace: default"));
    assert!(listed_text.contains("10.0.0.8"));
    assert!(!listed_text.contains("10.0.0.9"));

    let switched = run_with_home(&home, ["workspace", "use", "audit"]);
    assert_success(&switched);

    let audit = run_with_home(&home, ["creds", "list"]);
    assert_success(&audit);
    let audit_text = stdout(&audit);
    assert!(audit_text.contains("current workspace: audit"));
    assert!(audit_text.contains("10.0.0.9"));
    assert!(!audit_text.contains("10.0.0.8"));
}

#[test]
fn zero_concurrency_options_are_rejected() {
    let home = TempHome::new("invalid-concurrency");

    let output = run_with_home(
        &home,
        [
            "http",
            "127.0.0.1",
            "-u",
            "admin",
            "-p",
            "secret",
            "--threads",
            "0",
        ],
    );

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("value must be at least 1"));
}

#[test]
fn http_help_exposes_path_protocol_and_is_implemented() {
    let home = TempHome::new("http-help");

    let output = run_with_home(&home, ["http", "--help"]);
    assert_success(&output);
    let help = stdout(&output);
    assert!(
        help.contains("--path"),
        "http help should document --path:\n{help}"
    );
    assert!(
        help.contains("--protocol"),
        "http help should document --protocol:\n{help}"
    );
    assert!(
        help.contains("http") && help.contains("https"),
        "http help should list http/https scheme values:\n{help}"
    );
    assert!(
        !help.to_ascii_lowercase().contains("not implemented")
            && !help.to_ascii_lowercase().contains("scaffolded"),
        "http help must not describe the module as unimplemented:\n{help}"
    );
    // clap option lines look like "      --execute" / "  -x, --execute"; prose may
    // mention that -x is omitted, so only reject actual option definitions.
    let defines_execute_option = help.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("-x,")
            || trimmed.starts_with("--execute")
            || trimmed.contains("-x, --execute")
    });
    assert!(
        !defines_execute_option,
        "http help must not define -x/--execute as an option:\n{help}"
    );
}

#[test]
fn http_attempt_against_closed_port_is_not_unimplemented_stub() {
    let home = TempHome::new("http-closed-port");

    // 127.0.0.1:1 is almost certainly closed; the shipped HTTP Basic module must
    // report a transport/error outcome rather than the old scaffold stub.
    let output = run_with_home(
        &home,
        [
            "--no-color",
            "http",
            "127.0.0.1",
            "--port",
            "1",
            "-u",
            "admin",
            "-p",
            "not-a-real-password",
            "--threads",
            "1",
            "--timeout-ms",
            "500",
            "--retries",
            "0",
        ],
    );

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(
        !stdout.contains("scaffolded but not implemented"),
        "http must not use the unimplemented stub:\n{stdout}"
    );
    assert!(
        stdout.contains("admin:not-a-real-password"),
        "expected credential columns in output:\n{stdout}"
    );
    assert!(
        stdout.contains("[!]") || stdout.contains("[-]"),
        "expected failure or error marker for closed port:\n{stdout}"
    );
}

#[test]
fn http_https_scheme_against_closed_port_is_not_unimplemented_stub() {
    let home = TempHome::new("http-https-closed-port");

    let output = run_with_home(
        &home,
        [
            "--no-color",
            "http",
            "127.0.0.1",
            "--port",
            "1",
            "--protocol",
            "https",
            "-u",
            "admin",
            "-p",
            "not-a-real-password",
            "--threads",
            "1",
            "--timeout-ms",
            "500",
            "--retries",
            "0",
        ],
    );

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(
        !stdout.contains("scaffolded but not implemented"),
        "http --protocol https must not use the unimplemented stub:\n{stdout}"
    );
    assert!(
        stdout.contains("admin:not-a-real-password"),
        "expected credential columns in output:\n{stdout}"
    );
    assert!(
        stdout.contains("[!]") || stdout.contains("[-]"),
        "expected failure or error marker for closed HTTPS port:\n{stdout}"
    );
    // Error text from reqwest typically embeds the attempted URL with https://
    assert!(
        stdout.contains("https://") || stdout.contains("http request failed"),
        "expected https request path evidence:\n{stdout}"
    );
}

#[test]
fn http_rejects_invalid_protocol_scheme() {
    let home = TempHome::new("http-bad-protocol");

    let output = run_with_home(
        &home,
        [
            "http",
            "127.0.0.1",
            "-u",
            "admin",
            "-p",
            "secret",
            "--protocol",
            "ftp",
        ],
    );

    assert!(!output.status.success());
    let err = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        err.to_ascii_lowercase().contains("possible values")
            || err.to_ascii_lowercase().contains("invalid")
            || err.contains("http")
            || err.contains("https"),
        "invalid --protocol should be rejected by clap:\n{err}"
    );
}

#[test]
fn smb_help_exposes_shares_and_rejects_execute() {
    let home = TempHome::new("smb-help");

    let output = run_with_home(&home, ["smb", "--help"]);
    assert_success(&output);
    let help = stdout(&output);
    assert!(
        help.contains("--shares"),
        "smb help should document --shares:\n{help}"
    );
    // clap option lines look like "      --execute" / "  -x, --execute"; prose may
    // mention that -x is omitted, so only reject actual option definitions.
    let defines_execute_option = help.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("-x,")
            || trimmed.starts_with("--execute")
            || trimmed.contains("-x, --execute")
    });
    assert!(
        !defines_execute_option,
        "smb help must not define -x/--execute as an option:\n{help}"
    );

    let rejected = run_with_home(
        &home,
        [
            "smb",
            "127.0.0.1",
            "-u",
            "admin",
            "-p",
            "secret",
            "-x",
            "whoami",
        ],
    );
    assert!(!rejected.status.success(), "smb must reject -x/--execute");
}

#[test]
fn rdp_help_documents_login_and_rejects_execute() {
    let home = TempHome::new("rdp-help");

    let output = run_with_home(&home, ["rdp", "--help"]);
    assert_success(&output);
    let help = stdout(&output);
    assert!(
        help.contains("RDP") || help.to_ascii_lowercase().contains("rdp"),
        "rdp help should mention RDP:\n{help}"
    );
    assert!(
        help.contains("--threads"),
        "rdp help must document --threads:\n{help}"
    );
    assert!(
        !help.contains("--target-threads"),
        "rdp help must not list removed --target-threads:\n{help}"
    );
    // clap option lines look like "      --execute" / "  -x, --execute"; prose may
    // mention that -x is omitted, so only reject actual option definitions.
    let defines_execute_option = help.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("-x,")
            || trimmed.starts_with("--execute")
            || trimmed.contains("-x, --execute")
    });
    assert!(
        !defines_execute_option,
        "rdp help must not define -x/--execute as an option:\n{help}"
    );

    let rejected = run_with_home(
        &home,
        [
            "rdp",
            "127.0.0.1",
            "-u",
            "admin",
            "-p",
            "secret",
            "-x",
            "whoami",
        ],
    );
    assert!(!rejected.status.success(), "rdp must reject -x/--execute");
}

#[test]
fn rdp_accepts_threads_flag_and_rejects_target_threads() {
    let home = TempHome::new("rdp-threads-parse");

    // Closed port: prove the shipped CLI accepts --threads on the RDP path
    // and reaches the real module (not a clap parse error / stub).
    let output = run_with_home(
        &home,
        [
            "--no-color",
            "rdp",
            "127.0.0.1",
            "--port",
            "1",
            "-u",
            "admin",
            "-p",
            "not-a-real-password",
            "--threads",
            "4",
            "--timeout-ms",
            "500",
            "--retries",
            "0",
        ],
    );

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(
        !stdout.contains("scaffolded but not implemented"),
        "rdp must not use the unimplemented stub:\n{stdout}"
    );
    assert!(
        stdout.contains("admin:not-a-real-password"),
        "expected credential attempt output:\n{stdout}"
    );

    let rejected = run_with_home(
        &home,
        [
            "rdp",
            "127.0.0.1",
            "-u",
            "admin",
            "-p",
            "secret",
            "--target-threads",
            "2",
        ],
    );
    assert!(
        !rejected.status.success(),
        "rdp must reject removed --target-threads"
    );
}

