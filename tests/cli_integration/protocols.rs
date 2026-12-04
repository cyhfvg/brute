use super::*;

#[test]
fn rdp_attempt_against_closed_port_is_not_unimplemented_stub() {
    let home = TempHome::new("rdp-closed-port");

    // 127.0.0.1:1 is almost certainly closed; the shipped RDP module must
    // report a transport/error outcome rather than the old scaffold stub.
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
        "rdp must not use the unimplemented stub:\n{stdout}"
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
fn smb_attempt_against_closed_port_is_not_unimplemented_stub() {
    let home = TempHome::new("smb-closed-port");

    // 127.0.0.1:1 is almost certainly closed; the shipped SMB module must
    // report a transport/error outcome rather than the old scaffold stub.
    let output = run_with_home(
        &home,
        [
            "--no-color",
            "smb",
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
        "smb must not use the unimplemented stub:\n{stdout}"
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
fn oracle_help_exposes_sql_query_execution() {
    let home = TempHome::new("oracle-help");

    let output = run_with_home(&home, ["oracle", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("--service-name <SERVICE_NAME>"));
    assert!(stdout.contains("--sid <SID>"));
    assert!(stdout.contains("select * from dual"));
}

#[test]
fn zookeeper_help_exposes_command_execution() {
    let home = TempHome::new("zookeeper-help");

    let output = run_with_home(&home, ["zookeeper", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("ls /"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn memcached_help_exposes_command_execution() {
    let home = TempHome::new("memcached-help");

    let output = run_with_home(&home, ["memcached", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("stats"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn mongodb_help_exposes_command_execution() {
    let home = TempHome::new("mongodb-help");

    let output = run_with_home(&home, ["mongodb", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("listDatabases"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn elasticsearch_help_exposes_command_execution() {
    let home = TempHome::new("elasticsearch-help");

    let output = run_with_home(&home, ["elasticsearch", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("indices"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn docker_help_exposes_command_execution() {
    let home = TempHome::new("docker-help");

    let output = run_with_home(&home, ["docker", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("containers"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn snmp_help_exposes_command_execution() {
    let home = TempHome::new("snmp-help");

    let output = run_with_home(&home, ["snmp", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("sysName"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn activemq_help_exposes_command_execution() {
    let home = TempHome::new("activemq-help");

    let output = run_with_home(&home, ["activemq", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("hello"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn rabbitmq_help_exposes_command_execution() {
    let home = TempHome::new("rabbitmq-help");

    let output = run_with_home(&home, ["rabbitmq", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("brute"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn rsync_help_exposes_module_option() {
    let home = TempHome::new("rsync-help");

    let output = run_with_home(&home, ["rsync", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("--module"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn mssql_help_exposes_command_execution() {
    let home = TempHome::new("mssql-help");

    let output = run_with_home(&home, ["mssql", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("@@VERSION"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn kafka_help_exposes_command_execution() {
    let home = TempHome::new("kafka-help");

    let output = run_with_home(&home, ["kafka", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("metadata"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn kibana_help_exposes_command_execution() {
    let home = TempHome::new("kibana-help");

    let output = run_with_home(&home, ["kibana", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("status"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn nfs_help_exposes_command_execution() {
    let home = TempHome::new("nfs-help");

    let output = run_with_home(&home, ["nfs", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("dump"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn telnet_help_exposes_command_execution() {
    let home = TempHome::new("telnet-help");

    let output = run_with_home(&home, ["telnet", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("id"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn ldap_help_exposes_command_execution() {
    let home = TempHome::new("ldap-help");

    let output = run_with_home(&home, ["ldap", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("whoami"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn grafana_help_exposes_command_execution() {
    let home = TempHome::new("grafana-help");

    let output = run_with_home(&home, ["grafana", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("org"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn prometheus_help_exposes_command_execution() {
    let home = TempHome::new("prometheus-help");

    let output = run_with_home(&home, ["prometheus", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("query"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn jenkins_help_exposes_command_execution() {
    let home = TempHome::new("jenkins-help");

    let output = run_with_home(&home, ["jenkins", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("whoami"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn couchdb_help_exposes_command_execution() {
    let home = TempHome::new("couchdb-help");

    let output = run_with_home(&home, ["couchdb", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("dbs"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn clickhouse_help_exposes_command_execution() {
    let home = TempHome::new("clickhouse-help");

    let output = run_with_home(&home, ["clickhouse", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("version"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn neo4j_help_exposes_command_execution() {
    let home = TempHome::new("neo4j-help");

    let output = run_with_home(&home, ["neo4j", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("ping"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn etcd_help_exposes_command_execution() {
    let home = TempHome::new("etcd-help");

    let output = run_with_home(&home, ["etcd", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("version"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn influxdb_help_exposes_command_execution() {
    let home = TempHome::new("influxdb-help");

    let output = run_with_home(&home, ["influxdb", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("dbs"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn solr_help_exposes_command_execution() {
    let home = TempHome::new("solr-help");

    let output = run_with_home(&home, ["solr", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("cores"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn minio_help_exposes_command_execution() {
    let home = TempHome::new("minio-help");

    let output = run_with_home(&home, ["minio", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("buckets"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn nacos_help_exposes_command_execution() {
    let home = TempHome::new("nacos-help");

    let output = run_with_home(&home, ["nacos", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("namespaces"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn nexus_help_exposes_command_execution() {
    let home = TempHome::new("nexus-help");

    let output = run_with_home(&home, ["nexus", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("repos"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn jboss_help_exposes_command_execution() {
    let home = TempHome::new("jboss-help");

    let output = run_with_home(&home, ["jboss", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("version"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn druid_help_exposes_command_execution() {
    let home = TempHome::new("druid-help");

    let output = run_with_home(&home, ["druid", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("status"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn spark_help_exposes_command_execution() {
    let home = TempHome::new("spark-help");

    let output = run_with_home(&home, ["spark", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("json"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn hadoop_help_exposes_command_execution() {
    let home = TempHome::new("hadoop-help");

    let output = run_with_home(&home, ["hadoop", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("jmx"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn kubelet_help_exposes_command_execution() {
    let home = TempHome::new("kubelet-help");

    let output = run_with_home(&home, ["kubelet", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("pods"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn gitlab_help_exposes_command_execution() {
    let home = TempHome::new("gitlab-help");

    let output = run_with_home(&home, ["gitlab", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("user"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn harbor_help_exposes_command_execution() {
    let home = TempHome::new("harbor-help");

    let output = run_with_home(&home, ["harbor", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("projects"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn weblogic_help_exposes_command_execution() {
    let home = TempHome::new("weblogic-help");

    let output = run_with_home(&home, ["weblogic", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("console"));
    assert!(stdout.contains("192.168.5.10"));
}

#[test]
fn websphere_help_exposes_command_execution() {
    let home = TempHome::new("websphere-help");

    let output = run_with_home(&home, ["websphere", "--help"]);

    assert_success(&output);
    let stdout = stdout(&output);
    assert!(stdout.contains("-x, --execute <COMMAND>"));
    assert!(stdout.contains("console"));
    assert!(stdout.contains("192.168.5.10"));
}
#[test]
fn protocol_help_documents_cidr_targets() {
    let home = TempHome::new("cidr-help");

    let output = run_with_home(&home, ["tomcat", "--help"]);
    assert_success(&output);
    let help = stdout(&output);
    assert!(
        help.contains("CIDR"),
        "tomcat help should document CIDR TARGET expansion:\n{help}"
    );
}

#[test]
fn cidr_target_is_expanded_across_protocol_spray() {
    let home = TempHome::new("cidr-expand");

    // 127.0.0.1/30 -> 127.0.0.0..127.0.0.3. Port 1 is almost certainly closed,
    // so the spray should still emit one outcome line per expanded host.
    let output = run_with_home(
        &home,
        [
            "--no-color",
            "tomcat",
            "127.0.0.1/30",
            "--port",
            "1",
            "-u",
            "admin",
            "-p",
            "admin123",
            "--threads",
            "4",
            "--timeout-ms",
            "300",
            "--retries",
            "0",
        ],
    );

    assert_success(&output);
    let stdout = stdout(&output);
    for host in ["127.0.0.0", "127.0.0.1", "127.0.0.2", "127.0.0.3"] {
        assert!(
            stdout.contains(host),
            "expected expanded CIDR host {host} in spray output:\n{stdout}"
        );
    }
    assert!(
        !stdout.contains("127.0.0.1/30"),
        "CIDR token must be expanded, not used as a literal host:\n{stdout}"
    );
}

#[test]
fn ipv6_target_is_rejected() {
    let home = TempHome::new("ipv6-reject");

    let output = run_with_home(
        &home,
        [
            "--no-color",
            "tomcat",
            "2001:db8::1",
            "-u",
            "admin",
            "-p",
            "admin123",
        ],
    );

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("IPv6 targets are not supported"),
        "expected IPv6 rejection on stderr:\n{stderr}"
    );
}

#[test]
fn format_json_emits_a_single_report_document() {
    let home = TempHome::new("format-json");

    let output = run_with_home(
        &home,
        [
            "--format",
            "json",
            "tomcat",
            "127.0.0.1",
            "--port",
            "1",
            "-u",
            "admin",
            "-p",
            "admin123",
            "--threads",
            "1",
            "--timeout-ms",
            "300",
            "--retries",
            "0",
        ],
    );

    assert_success(&output);
    let stdout = stdout(&output);
    let report: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|err| panic!("expected a JSON report:\n{stdout}\nerror: {err}"));
    assert_eq!(report["protocol"], "tomcat");
    assert_eq!(report["workspace"], "default");
    assert!(report["successes"].is_array());
    assert!(report["error_count"].is_u64());
    assert!(
        !stdout.contains('\x1b'),
        "JSON output must not contain ANSI escapes:\n{stdout}"
    );
}

#[test]
fn format_ndjson_streams_one_object_per_line() {
    let home = TempHome::new("format-ndjson");

    let output = run_with_home(
        &home,
        [
            "--format",
            "ndjson",
            "tomcat",
            "127.0.0.1",
            "--port",
            "1",
            "-u",
            "admin",
            "-p",
            "admin123",
            "--threads",
            "1",
            "--timeout-ms",
            "300",
            "--retries",
            "0",
        ],
    );

    assert_success(&output);
    let stdout = stdout(&output);
    let lines: Vec<&str> = stdout.lines().filter(|line| !line.is_empty()).collect();
    assert!(
        !lines.is_empty(),
        "ndjson must stream at least one line:\n{stdout}"
    );
    let first = lines[0];
    let attempt: serde_json::Value = serde_json::from_str(first)
        .unwrap_or_else(|err| panic!("expected a JSON line:\n{first}\nerror: {err}"));
    assert_eq!(attempt["type"], "attempt");
    assert_eq!(attempt["host"], "127.0.0.1");
    assert!(
        !stdout.contains('\x1b'),
        "ndjson output must not contain ANSI escapes:\n{stdout}"
    );
}

#[test]
fn creds_import_and_export_round_trip() {
    let home = TempHome::new("creds-import-export");

    let import_path = home.path().join("creds.json");
    fs::write(
        &import_path,
        r#"[{"protocol":"ssh","host":"10.0.0.8","port":22,"username":"root","password":"toor"},{"protocol":"http","host":"10.0.0.9","port":80,"username":null,"password":"a,b\"c"}]"#,
    )
    .expect("write import file");

    let imported = run_with_home(
        &home,
        [
            "creds",
            "import",
            import_path.to_str().expect("path"),
            "--format",
            "json",
        ],
    );
    assert_success(&imported);
    assert!(stdout(&imported).contains("imported 2 credentials"));

    let listed = run_with_home(&home, ["creds", "list"]);
    assert_success(&listed);
    let list_text = stdout(&listed);
    assert!(list_text.contains("10.0.0.8"));
    assert!(list_text.contains("10.0.0.9"));

    let export_path = home.path().join("creds.csv");
    let exported = run_with_home(
        &home,
        [
            "creds",
            "export",
            "--format",
            "csv",
            "--output",
            export_path.to_str().expect("path"),
        ],
    );
    assert_success(&exported);
    let csv = fs::read_to_string(&export_path).expect("read export");
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines[0], "protocol,host,port,username,password");
    assert!(csv.contains("ssh,10.0.0.8,22,root,toor"));
    assert!(csv.contains("\"a,b\"\"c\""));

    // Re-importing the CSV is idempotent (upsert), not a duplicate insert.
    let reimported = run_with_home(
        &home,
        [
            "creds",
            "import",
            export_path.to_str().expect("path"),
            "--format",
            "csv",
        ],
    );
    assert_success(&reimported);
    let final_list = run_with_home(&home, ["creds", "list"]);
    assert_success(&final_list);
    assert_eq!(
        stdout(&final_list)
            .lines()
            .filter(|line| line.contains("10.0.0."))
            .count(),
        2,
        "import must upsert, not duplicate:\n{}",
        stdout(&final_list)
    );
}
