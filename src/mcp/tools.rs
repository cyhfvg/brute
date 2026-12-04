//! MCP tool input types and conversion into engine requests.

use rmcp::schemars;
use serde::Deserialize;

use crate::engine::SprayRequest;
use crate::proxy::ProxyConfig;

/// Shared protocol options accepted by verify and spray tools.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
pub struct ProtocolOptions {
    /// TCP port override. Defaults to the protocol service port.
    pub port: Option<u16>,
    /// Per-attempt timeout in milliseconds. Default: 5000.
    pub timeout_ms: Option<u64>,
    /// Extra attempts after a transport error. Auth failures and lockouts are not retried. Default: 3.
    pub retries: Option<usize>,
    /// Fixed wait before each credential attempt, in milliseconds. Default: 0.
    pub delay_ms: Option<u64>,
    /// Inclusive extra random wait added to `delay_ms`, in milliseconds. Default: 0.
    pub jitter_ms: Option<u64>,
    /// Outbound proxy URL: `http://[user[:pass]@]host:port` or `socks5://...`.
    pub proxy: Option<String>,
    /// Workspace for `--id` lookup and success persistence. Defaults to current.
    pub workspace: Option<String>,
    /// Post-auth command for ssh/ftp/mysql/postgresql/redis/oracle/winrm/zookeeper/memcached/mongodb/elasticsearch/docker/snmp/activemq/rabbitmq/mssql/kafka/kibana/nfs/telnet/ldap/grafana/prometheus/jenkins/couchdb/clickhouse/neo4j/etcd/influxdb/solr/minio/nacos/nexus/jboss/druid/spark/hadoop/kubelet/gitlab/harbor/weblogic/websphere.
    pub execute: Option<String>,
    /// HTTP/Tomcat request path, or rsync daemon module name.
    pub path: Option<String>,
    /// HTTP URL scheme: `http` or `https`. Omitted values use `https` for kubelet and websphere, otherwise `http`.
    pub url_scheme: Option<String>,
    /// Oracle Service Name values or wordlist paths. Mutually exclusive with `sids`.
    #[serde(default)]
    pub service_names: Vec<String>,
    /// Oracle SID values or wordlist paths. Mutually exclusive with `service_names`.
    #[serde(default)]
    pub sids: Vec<String>,
    /// Enumerate SMB shares after a successful login.
    #[serde(default)]
    pub shares: bool,
    /// WinRM shell type: `cmd` or `powershell`.
    pub shell_type: Option<String>,
    /// PostgreSQL SSL mode: `disable`, `require`, or `verify-full`.
    pub ssl_mode: Option<String>,
    /// Credential traversal order: `username-first` or `password-first`.
    pub order: Option<String>,
}

/// Parameters for a single-account validity check.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct VerifyAccountParams {
    /// Protocol name: ssh, ftp, mysql, postgresql, redis, oracle, tomcat, smb, rdp, winrm, http, vnc, zookeeper, memcached, mongodb, elasticsearch, docker, snmp, activemq, rabbitmq, rsync, mssql, kafka, kibana, nfs, telnet, ldap, grafana, prometheus, jenkins, couchdb, clickhouse, neo4j, etcd, influxdb, solr, minio, nacos, nexus, jboss, druid, spark, hadoop, kubelet, gitlab, harbor, weblogic, websphere.
    pub protocol: String,
    /// Target IPv4 address, IPv4 CIDR, hostname, FQDN, or target-file path. IPv6 is not supported.
    pub target: String,
    /// Username. Use an empty string for password-only services. Required unless `credential_id` is set.
    pub username: Option<String>,
    /// Password. Use an empty string for empty-password logins. Required unless `credential_id` is set.
    pub password: Option<String>,
    /// Saved credential id from the selected workspace. Mutually exclusive with username/password.
    pub credential_id: Option<i64>,
    /// Shared protocol options.
    #[serde(default)]
    pub options: ProtocolOptions,
}

/// Parameters for running a post-auth command against a verified credential.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct ExecuteCommandParams {
    /// Protocol name: ssh, ftp, mysql, postgresql, redis, oracle, winrm, zookeeper, memcached, mongodb, elasticsearch, docker, snmp, activemq, rabbitmq, mssql, kafka, kibana, nfs, telnet, ldap, grafana, prometheus, jenkins, couchdb, clickhouse, neo4j, etcd, influxdb, solr, minio, nacos, nexus, jboss, druid, spark, hadoop, kubelet, gitlab, harbor, weblogic, websphere.
    pub protocol: String,
    /// Target IPv4 address, IPv4 CIDR, hostname, FQDN, or target-file path. IPv6 is not supported.
    pub target: String,
    /// Username. Required unless `credential_id` is set.
    pub username: Option<String>,
    /// Password. Required unless `credential_id` is set.
    pub password: Option<String>,
    /// Saved credential id from the selected workspace. Mutually exclusive with username/password.
    pub credential_id: Option<i64>,
    /// Command to run after authentication succeeds.
    pub command: String,
    /// Shared protocol options.
    #[serde(default)]
    pub options: ProtocolOptions,
}

impl ExecuteCommandParams {
    /// Converts execute-tool arguments into a single-target engine request.
    ///
    /// # Parameters
    ///
    /// None. Uses the fields on `self`.
    ///
    /// # Returns
    ///
    /// A single-target [`SprayRequest`] whose `execute` carries the command.
    ///
    /// # Errors
    ///
    /// Returns an error when protocol, proxy, or credential sources are invalid.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let request = params.into_request()?;
    /// ```
    pub fn into_request(self) -> anyhow::Result<SprayRequest> {
        let mut request = SprayRequest {
            protocol: crate::engine::parse_protocol(&self.protocol)?,
            targets: vec![self.target],
            credential_id: self.credential_id,
            execute: Some(self.command),
            ..SprayRequest::default()
        };
        if self.credential_id.is_none() {
            request.usernames = vec![self.username.unwrap_or_default()];
            request.passwords = vec![self.password.unwrap_or_default()];
        }
        apply_options(&mut request, self.options)?;
        Ok(request)
    }
}

/// Parameters for a multi-account password spray.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct SprayPasswordsParams {
    /// Protocol name: ssh, ftp, mysql, postgresql, redis, oracle, tomcat, smb, rdp, winrm, http, vnc, zookeeper, memcached, mongodb, elasticsearch, docker, snmp, activemq, rabbitmq, rsync, mssql, kafka, kibana, nfs, telnet, ldap, grafana, prometheus, jenkins, couchdb, clickhouse, neo4j, etcd, influxdb, solr, minio, nacos, nexus, jboss, druid, spark, hadoop, kubelet, gitlab, harbor, weblogic, websphere.
    pub protocol: String,
    /// Target IPv4 hosts, IPv4 CIDR prefixes, and/or target-file paths. IPv6 is not supported.
    pub targets: Vec<String>,
    /// Usernames and/or username wordlist paths. Required unless `credential_id` is set.
    #[serde(default)]
    pub usernames: Vec<String>,
    /// Passwords and/or password wordlist paths. Required unless `credential_id` is set.
    #[serde(default)]
    pub passwords: Vec<String>,
    /// Saved credential id from the selected workspace. Mutually exclusive with usernames/passwords.
    pub credential_id: Option<i64>,
    /// Global in-flight attempt cap. Default: 16.
    pub threads: Option<usize>,
    /// Continue a target after the first success. Default: false.
    #[serde(default)]
    pub continue_on_success: bool,
    /// Shared protocol options.
    #[serde(default)]
    pub options: ProtocolOptions,
}

/// Parameters for listing saved credentials.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
pub struct ListCredentialsParams {
    /// Workspace to search. Defaults to the current workspace.
    pub workspace: Option<String>,
    /// Protocol filter such as `ssh` or `http`.
    pub protocol: Option<String>,
    /// Exact host/IP filter.
    pub host: Option<String>,
    /// Exact username filter.
    pub username: Option<String>,
}

/// Parameters for deleting saved credentials.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
pub struct DeleteCredentialsParams {
    /// Credential ids to delete. Empty deletes by filter instead.
    #[serde(default)]
    pub ids: Vec<i64>,
    /// Workspace to delete from. Defaults to the current workspace.
    pub workspace: Option<String>,
    /// Protocol filter such as `ssh` or `http`.
    pub protocol: Option<String>,
    /// Exact host/IP filter.
    pub host: Option<String>,
    /// Delete every credential in the workspace. Refused when combined with ids or filters.
    #[serde(default)]
    pub all: bool,
}

/// Parameters for adding a credential directly.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct AddCredentialParams {
    /// Protocol name such as `ssh` or `http`.
    pub protocol: String,
    /// Target host.
    pub host: String,
    /// Service port.
    pub port: u16,
    /// Username. Empty string means an empty username.
    pub username: Option<String>,
    /// Password. Empty string means an empty password.
    pub password: Option<String>,
    /// Workspace to add to. Defaults to the current workspace.
    pub workspace: Option<String>,
}

/// Parameters for updating an existing credential by id.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct UpdateCredentialParams {
    /// Credential id to update.
    pub id: i64,
    /// New protocol name such as `ssh` or `http`.
    pub protocol: String,
    /// New host.
    pub host: String,
    /// New port.
    pub port: u16,
    /// New username. Empty string means an empty username.
    pub username: Option<String>,
    /// New password. Empty string means an empty password.
    pub password: Option<String>,
    /// Workspace the id belongs to. Defaults to the current workspace.
    pub workspace: Option<String>,
}

/// Parameters for probing one target.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct ProbeTargetParams {
    /// Protocol name such as `ssh` or `http`.
    pub protocol: String,
    /// Target IPv4 address, hostname, or FQDN. IPv6 is not supported.
    pub target: String,
    /// TCP port override. Defaults to the protocol service port.
    pub port: Option<u16>,
    /// Per-attempt timeout in milliseconds. Default: 5000.
    pub timeout_ms: Option<u64>,
    /// Outbound proxy URL: `http://[user[:pass]@]host:port` or `socks5://...`.
    pub proxy: Option<String>,
    /// HTTP URL scheme: `http` or `https`. Omitted uses `https` for kubelet and websphere, otherwise `http`.
    pub url_scheme: Option<String>,
}

impl VerifyAccountParams {
    /// Converts verify-tool arguments into an engine request.
    ///
    /// # Parameters
    ///
    /// None. Uses the fields on `self`.
    ///
    /// # Returns
    ///
    /// A single-target [`SprayRequest`].
    ///
    /// # Errors
    ///
    /// Returns an error when protocol, proxy, or credential sources are invalid.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let request = params.into_request()?;
    /// ```
    pub fn into_request(self) -> anyhow::Result<SprayRequest> {
        let mut request = SprayRequest {
            protocol: crate::engine::parse_protocol(&self.protocol)?,
            targets: vec![self.target],
            credential_id: self.credential_id,
            ..SprayRequest::default()
        };
        if self.credential_id.is_none() {
            request.usernames = vec![self.username.unwrap_or_default()];
            request.passwords = vec![self.password.unwrap_or_default()];
        }
        apply_options(&mut request, self.options)?;
        Ok(request)
    }
}

impl SprayPasswordsParams {
    /// Converts spray-tool arguments into an engine request.
    ///
    /// # Parameters
    ///
    /// None. Uses the fields on `self`.
    ///
    /// # Returns
    ///
    /// A multi-target [`SprayRequest`].
    ///
    /// # Errors
    ///
    /// Returns an error when protocol, proxy, or credential sources are invalid.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let request = params.into_request()?;
    /// ```
    pub fn into_request(self) -> anyhow::Result<SprayRequest> {
        if self.targets.is_empty() {
            anyhow::bail!("targets must not be empty");
        }
        let mut request = SprayRequest {
            protocol: crate::engine::parse_protocol(&self.protocol)?,
            targets: self.targets,
            usernames: self.usernames,
            passwords: self.passwords,
            credential_id: self.credential_id,
            threads: self.threads.unwrap_or(16),
            continue_on_success: self.continue_on_success,
            ..SprayRequest::default()
        };
        apply_options(&mut request, self.options)?;
        Ok(request)
    }
}

fn apply_options(request: &mut SprayRequest, options: ProtocolOptions) -> anyhow::Result<()> {
    if let Some(port) = options.port {
        request.port = Some(port);
    }
    if let Some(timeout_ms) = options.timeout_ms {
        request.timeout_ms = timeout_ms;
    }
    if let Some(retries) = options.retries {
        request.retries = retries;
    }
    if let Some(delay_ms) = options.delay_ms {
        request.delay_ms = delay_ms;
    }
    if let Some(jitter_ms) = options.jitter_ms {
        request.jitter_ms = jitter_ms;
    }
    if let Some(proxy) = options.proxy {
        request.proxy = Some(ProxyConfig::parse(&proxy).map_err(anyhow::Error::msg)?);
    }
    request.workspace = options.workspace;
    if let Some(execute) = options.execute {
        request.execute = Some(execute);
    }
    request.path = options.path;
    if let Some(scheme) = options.url_scheme {
        request.url_scheme = crate::engine::parse_http_scheme(&scheme)?;
    } else {
        request.url_scheme = crate::cli::default_http_url_scheme(request.protocol);
    }
    request.service_names = options.service_names;
    request.sids = options.sids;
    request.shares = options.shares;
    if let Some(shell) = options.shell_type {
        request.shell_type = Some(crate::engine::parse_shell_type(&shell)?);
    }
    if let Some(ssl_mode) = options.ssl_mode {
        request.ssl_mode = crate::engine::parse_pg_ssl_mode(&ssl_mode)?;
    }
    if let Some(order) = options.order {
        request.order = crate::engine::parse_credential_order(&order)?;
    }
    Ok(())
}

/// Options shared by every connection URL in one `verify_connections` call.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
pub struct ConnectionOptions {
    /// In-flight attempt cap within each protocol group. Default: 16.
    pub threads: Option<usize>,
    /// Per-attempt timeout in milliseconds. Default: 5000.
    pub timeout_ms: Option<u64>,
    /// Extra attempts after a transport error. Auth failures and lockouts are not retried. Default: 3.
    pub retries: Option<usize>,
    /// Fixed wait before each credential attempt, in milliseconds. Default: 0.
    pub delay_ms: Option<u64>,
    /// Inclusive extra random wait added to `delay_ms`, in milliseconds. Default: 0.
    pub jitter_ms: Option<u64>,
    /// Continue a host:port after the first success. Default: false.
    #[serde(default)]
    pub continue_on_success: bool,
    /// Outbound proxy URL: `http://[user[:pass]@]host:port` or `socks5://...`.
    pub proxy: Option<String>,
    /// Workspace for success persistence. Defaults to current.
    pub workspace: Option<String>,
    /// Post-auth command for protocols that already support `-x`.
    pub execute: Option<String>,
    /// Enumerate SMB shares after a successful login.
    #[serde(default)]
    pub shares: bool,
    /// WinRM shell type: `cmd` or `powershell`.
    pub shell_type: Option<String>,
}

/// Parameters for verifying paired connection URLs.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct VerifyConnectionsParams {
    /// UTF-8 connection URL file. One `scheme://...` URL per line.
    pub file: Option<String>,
    /// Inline connection URLs. Used with `file` when both are set; file lines come first.
    #[serde(default)]
    pub urls: Vec<String>,
    /// Shared attempt options. User, password, host, and port come from each URL.
    #[serde(default)]
    pub options: ConnectionOptions,
}

impl VerifyConnectionsParams {
    /// Converts tool input into connection sources and runner options.
    ///
    /// # Returns
    ///
    /// File path and inline URLs, in that order, plus [`crate::combo::ComboOptions`].
    ///
    /// # Errors
    ///
    /// Returns an error when neither `file` nor `urls` is set, or an option is invalid.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let params = VerifyConnectionsParams {
    ///     file: None,
    ///     urls: vec!["ssh://root:password@192.168.5.1:22".into()],
    ///     options: Default::default(),
    /// };
    /// let (sources, options) = params.into_run()?;
    /// assert_eq!(sources.len(), 1);
    /// assert_eq!(options.threads, 16);
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    pub fn into_run(self) -> anyhow::Result<(Vec<String>, crate::combo::ComboOptions)> {
        let mut sources = Vec::new();
        if let Some(file) = self.file.filter(|file| !file.trim().is_empty()) {
            sources.push(file);
        }
        sources.extend(self.urls.into_iter().filter(|url| !url.trim().is_empty()));
        if sources.is_empty() {
            anyhow::bail!("file or urls is required");
        }
        Ok((sources, self.options.into_combo()?))
    }
}

impl ConnectionOptions {
    /// Converts MCP options into runner options.
    ///
    /// # Errors
    ///
    /// Returns an error when threads or timeout is zero, or proxy/shell text is invalid.
    fn into_combo(self) -> anyhow::Result<crate::combo::ComboOptions> {
        let threads = self.threads.unwrap_or(16);
        let timeout_ms = self.timeout_ms.unwrap_or(5_000);
        if threads == 0 {
            anyhow::bail!("threads must be >= 1");
        }
        if timeout_ms == 0 {
            anyhow::bail!("timeout_ms must be >= 1");
        }
        let proxy = match self.proxy {
            Some(proxy) => Some(ProxyConfig::parse(&proxy).map_err(anyhow::Error::msg)?),
            None => None,
        };
        let shell_type = match self.shell_type {
            Some(shell) => Some(crate::engine::parse_shell_type(&shell)?),
            None => None,
        };
        Ok(crate::combo::ComboOptions {
            threads,
            retries: self.retries.unwrap_or(3),
            timeout_ms,
            delay_ms: self.delay_ms.unwrap_or(0),
            jitter_ms: self.jitter_ms.unwrap_or(0),
            continue_on_success: self.continue_on_success,
            proxy,
            execute: self.execute,
            shares: self.shares,
            shell_type,
            workspace: self.workspace,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{HttpUrlScheme, Protocol};

    /// Verifies verify-tool params become a single-target engine request.
    #[test]
    fn verify_params_build_single_target_request() {
        let params = VerifyAccountParams {
            protocol: "ssh".into(),
            target: "10.0.0.8".into(),
            username: Some("root".into()),
            password: Some("toor".into()),
            credential_id: None,
            options: ProtocolOptions {
                port: Some(2222),
                timeout_ms: Some(1_000),
                ..ProtocolOptions::default()
            },
        };
        let request = params.into_request().expect("verify params should convert");
        assert_eq!(request.protocol, Protocol::Ssh);
        assert_eq!(request.targets, ["10.0.0.8"]);
        assert_eq!(request.usernames, ["root"]);
        assert_eq!(request.passwords, ["toor"]);
        assert_eq!(request.port, Some(2222));
        assert_eq!(request.timeout_ms, 1_000);
    }

    /// Verifies HTTP scheme and Oracle identifier options are parsed.
    #[test]
    fn spray_params_parse_http_and_oracle_options() {
        let params = SprayPasswordsParams {
            protocol: "http".into(),
            targets: vec!["app.internal".into()],
            usernames: vec!["admin".into()],
            passwords: vec!["secret".into()],
            credential_id: None,
            threads: Some(4),
            continue_on_success: true,
            options: ProtocolOptions {
                url_scheme: Some("https".into()),
                path: Some("/login".into()),
                delay_ms: Some(25),
                jitter_ms: Some(5),
                ..ProtocolOptions::default()
            },
        };
        let request = params
            .into_request()
            .expect("http spray params should convert");
        assert_eq!(request.protocol, Protocol::Http);
        assert_eq!(request.url_scheme, HttpUrlScheme::Https);
        assert_eq!(request.path.as_deref(), Some("/login"));
        assert_eq!(request.threads, 4);
        assert!(request.continue_on_success);
        assert_eq!(request.delay_ms, 25);
        assert_eq!(request.jitter_ms, 5);
    }

    /// Verifies connection tool input requires a file or inline URL.
    #[test]
    fn connection_params_require_a_source_and_keep_defaults() {
        let missing = VerifyConnectionsParams {
            file: None,
            urls: Vec::new(),
            options: ConnectionOptions::default(),
        };
        assert!(missing.into_run().is_err());

        let params = VerifyConnectionsParams {
            file: Some("connections.txt".into()),
            urls: vec!["ssh://root:password@192.168.5.1".into()],
            options: ConnectionOptions {
                threads: Some(8),
                delay_ms: Some(40),
                jitter_ms: Some(0),
                ..ConnectionOptions::default()
            },
        };
        let (sources, options) = params.into_run().expect("sources");
        assert_eq!(
            sources,
            ["connections.txt", "ssh://root:password@192.168.5.1"]
        );
        assert_eq!(options.threads, 8);
        assert_eq!(options.timeout_ms, 5_000);
        assert_eq!(options.delay_ms, 40);
        assert_eq!(options.jitter_ms, 0);
    }

    /// Verifies execute_command keeps its command when options.execute is omitted.
    #[test]
    fn execute_command_params_preserve_command() {
        let params = ExecuteCommandParams {
            protocol: "ssh".into(),
            target: "10.0.0.8".into(),
            username: Some("root".into()),
            password: Some("toor".into()),
            credential_id: None,
            command: "id".into(),
            options: ProtocolOptions::default(),
        };
        let request = params
            .into_request()
            .expect("execute params should convert");
        assert_eq!(request.execute.as_deref(), Some("id"));
    }
}
