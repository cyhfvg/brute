# brute

`brute` is a Rust-based multi-protocol credential attack and login verification CLI.
It is designed for authorized security testing, lab validation, and internal credential auditing.

Chinese documentation is available here: [README.zh-CN.md](README.zh-CN.md).

## Focus

`brute` is built for field-friendly usage:

- Static single-file release builds.
- No runtime OpenSSL/libssh2/native-tls dynamic library dependency.
- Offline-environment friendly deployment.
- NetExec-style protocol-first command layout.
- Clean terminal output with highlighted successful credentials.
- Local SQLite credential storage with workspace isolation.

- MCP stdio server so an LLM host can verify accounts, spray passwords, and query saved credentials.

The intended workflow is simple: build once, copy one binary to an authorized test environment, run it without installing extra shared libraries.

## Acknowledgements

Thanks to [NetExec](https://github.com/Pennyw0rth/NetExec) for inspiring the protocol-oriented CLI style and readable operator output. `brute` also borrows common usage ideas from Hydra and Medusa for HTTP/Tomcat-style authentication testing.

This project was implemented with coding assistance from the AI tool Codex.

## Supported Protocols

Implemented modules:

- `ssh`
- `ftp`
- `mysql`
- `postgresql`
- `redis`
- `oracle`
- `tomcat-manager` alias: `tomcat`
- `smb` (no `-x`; optional `--shares` for share/Access enumeration)
- `rdp` (login/brute only, no `-x`)
- `winrm` (`-x` + `--shell-type {cmd,powershell}`, default **powershell**;
- `vnc` (login/brute only, no `-x`;)
- `http` (HTTP Basic Auth login/brute; `--path`, default `/`; `--protocol {http,https}`, default `http`; HTTPS skips cert verify; no `-x`)
- `zookeeper` (alias `zk`; login/brute/unauthorized; `-x` zkCli-style commands; default port `2181`)
- `memcached` (alias `memcache`; login/brute/unauthorized; `-x` stats/get/set; default port `11211`)
- `mongodb` (alias `mongo`; login/brute/unauthorized; `-x` ping/listDatabases; default port `27017`)
- `elasticsearch` (alias `es`; login/brute/unauthorized HTTP Basic; `-x` `_cat` paths; default port `9200`)
- `docker` (alias `docker-api`; unauthorized Docker Engine API; `-x` `/info` `/containers/json`; default port `2375`)
- `snmp` (SNMPv2c community; `-x` OID GET; default port `161/udp`)
- `activemq` (alias `amq`; STOMP CONNECT; `-x` SEND; default port `61613`)
- `rabbitmq` (alias `amqp`; AMQP 0-9-1; `-x` queue.declare; default port `5672`)
- `rsync` (daemon module AUTHREQD; `--module`; default port `873`)
- `mssql` (alias `sqlserver`; TDS login; `-x` SQL; default port `1433`)
- `kafka` (SASL/PLAIN; `-x` metadata; default port `9092`)
- `kibana` (HTTP login; `-x` status API; default port `5601`)
- `nfs` (NFSv3 ONC RPC AUTH_NULL/AUTH_UNIX; `-x` dump; default port `2049`)
- `telnet` (IAC + login/password; `-x` shell command; default port `23`)
- `ldap` (simple bind; `-x` whoami/search; default port `389`)
- `grafana` (HTTP login; `-x` org API; default port `3000`)
- `prometheus` (alias `prom`; HTTP Basic; `-x` query/metrics; default port `9090`)
- `jenkins` (HTTP Basic; `-x` whoami/api; default port `8080`)
- `couchdb` (alias `couch`; HTTP Basic; `-x` dbs; default port `5984`)
- `clickhouse` (alias `ch`; HTTP SQL; `-x` version; default port `8123`)
- `neo4j` (HTTP Cypher; `-x` ping; default port `7474`)
- `etcd` (v3 HTTP; `-x` version; default port `2379`)
- `influxdb` (alias `influx`; InfluxQL HTTP; `-x` dbs; default port `8086`)
- `solr` (admin HTTP; `-x` cores; default port `8983`)
- `minio` (console HTTP; `-x` buckets; default port `9001`)
- `nacos` (HTTP; `-x` namespaces; default port `8848`)
- `nexus` (REST HTTP; `-x` repos; default port `8081`)
- `jboss` (alias `wildfly`; management Digest; `-x` version; default port `9990`)
- `druid` (SQL HTTP; `-x` status; default port `8888`)
- `spark` (master UI; `-x` json; default port `8080`)
- `hadoop` (alias `hdfs`; NameNode HTTP; `-x` jmx; default port `9870`)
- `kubelet` (HTTPS; token in `-p`; `-x` pods; default port `10250`)
- `gitlab` (HTTP; `-x` user; default port `80`)
- `harbor` (HTTP; `-x` projects; default port `80`)
- `weblogic` (alias `wls`; console form login; `-x` console; default port `7001`)
- `websphere` (alias `was`; console form login; `-x` console; default port `9043`)

HTTP-family modules (`http`, `tomcat`, `elasticsearch`, `docker`, `kibana`, `grafana`, `prometheus`, `jenkins`, `couchdb`, `clickhouse`, `neo4j`, `etcd`, `influxdb`, `solr`, `minio`, `nacos`, `nexus`, `jboss`, `druid`, `spark`, `hadoop`, `kubelet`, `gitlab`, `harbor`, `weblogic`, `websphere`) accept `--protocol http|https`. Omitted values use `https` for kubelet and websphere, otherwise `http`. HTTPS skips certificate verification.

See [docs/index.md](docs/index.md) for the documentation index and the current protocol backlog.

## Installation

### Download prebuilt release

Download the latest prebuilt binary from the [GitHub Releases](https://github.com/cyhfvg/brute/releases) page, make it executable, and run it:

```bash
# Example: Linux x86_64 musl static binary
chmod +x brute
./brute --help
```

Prefer the musl / static build when available so the binary can run without extra system libraries.

### Build from source

Build a normal development binary:

```bash
cargo build
```

Build an optimized release binary:

```bash
cargo build --release
```

Build a static Linux musl release:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

The static binary will be generated at:

```text
target/x86_64-unknown-linux-musl/release/brute
```

You can verify static linking with:

```bash
ldd target/x86_64-unknown-linux-musl/release/brute
```

Expected result:

```text
statically linked
```

## Quick Start

Basic command shape:

```bash
brute <protocol> <target|target_file>... (-u <username|user_file>... -p <password|pass_file>... | --id <credential_id>) [options]
```

Examples:

```bash
brute ssh 192.168.10.5 -u root admin -p 123456 password --port 22
brute ssh 192.168.10.5 -u admin -p 123456 -x 'id'
brute ssh targets.txt -u users.txt -p pass.txt --threads 32
brute ftp 192.168.10.5 -u users.txt -p pass.txt -x 'PWD'
brute mysql db.internal -u root -p weakpass --port 3306 -x 'show databases;'
brute postgresql 192.168.10.5 -u pg_users.txt -p pg_pass.txt -x 'select version();'
brute oracle db.internal -u system -p oracle --service-name ORCLPDB1 -x 'select * from dual'
brute oracle db.internal -u users.txt -p pass.txt --service-name services.txt
brute redis 192.168.10.5 -u '' -p redis_pass.txt -x 'INFO server'
brute tomcat 192.168.10.5/29 -u admin -p admin123
brute tomcat 192.168.10.5 -u user.txt -p passwd.txt --port 8080 --path /manager/html
brute http 192.168.10.5 -u admin -p 123456 --path /
brute http 192.168.10.5 -u users.txt -p pass.txt --port 8080 --path /manager/html --threads 16
brute http 192.168.10.5 -u admin -p secret --protocol https --port 8443 --path /
brute smb 192.168.10.5 -u users.txt -p pass.txt --port 445
brute smb 192.168.10.5 -u admin -p 'P@ssw0rd' --shares
brute rdp 192.168.10.5 -u users.txt -p pass.txt --port 3389
brute vnc 192.168.10.5 -u '' -p 'secret' --port 5900
brute vnc 192.168.10.5 -u users.txt -p pass.txt --port 5901 --threads 16
brute winrm 192.168.10.5 -u users.txt -p pass.txt --port 5985
brute winrm 192.168.10.5 -u admin -p 'P@ssw0rd' -x 'whoami'
brute winrm 192.168.10.5 -u admin -p 'P@ssw0rd' --shell-type powershell -x 'whoami'
brute winrm 192.168.10.5 -u admin -p 'P@ssw0rd' --shell-type cmd -x @script.bat
brute winrm 192.168.10.5 -u admin -p 'P@ssw0rd' --shell-type powershell -x @script.ps1
brute zookeeper 192.168.5.10 -u zkadmin -p 'zkadmin_pass'
brute zookeeper 192.168.5.10 -u '' -p ''
brute zookeeper 192.168.5.10 -u user.txt -p pass.txt --continue-on-success
brute zookeeper 192.168.5.10 -u zkadmin -p 'zkadmin_pass' -x 'ls /'
brute memcached 192.168.5.10 -u admin -p 'memcached_pass'
brute memcached 192.168.5.10 -u '' -p ''
brute memcached 192.168.5.10 -u user.txt -p pass.txt --continue-on-success
brute memcached 192.168.5.10 -u admin -p 'memcached_pass' -x 'stats'
brute mongodb 192.168.5.10 -u admin -p 'mongodb_pass'
brute mongodb 192.168.5.10 -u '' -p ''
brute mongodb 192.168.5.10 -u user.txt -p pass.txt --continue-on-success
brute mongodb 192.168.5.10 -u admin -p 'mongodb_pass' -x 'listDatabases'
brute elasticsearch 192.168.5.10 -u elastic -p 'elastic_pass'
brute elasticsearch 192.168.5.10 -u '' -p ''
brute elasticsearch 192.168.5.10 -u elastic -p 'elastic_pass' -x 'indices'
brute docker 192.168.5.10 -u '' -p ''
brute docker 192.168.5.10 -u '' -p '' -x 'containers'
brute snmp 192.168.5.10 -u '' -p secret
brute snmp 192.168.5.10 -u '' -p secret -x sysName
brute activemq 192.168.5.10 -u admin -p admin
brute activemq 192.168.5.10 -u admin -p admin -x 'hello'
brute rabbitmq 192.168.5.10 -u admin -p 'rabbit_pass'
brute rabbitmq 192.168.5.10 -u admin -p 'rabbit_pass' -x brute
brute rsync 192.168.5.10 -u admin -p secret --module files
brute mssql 192.168.5.10 -u sa -p 'Your_password1'
brute mssql 192.168.5.10 -u sa -p 'Your_password1' -x 'SELECT @@VERSION'
brute kafka 192.168.5.10 -u admin -p kafka_pass
brute kafka 192.168.5.10 -u admin -p kafka_pass -x metadata
brute kibana 192.168.5.10 -u elastic -p elastic_pass
brute kibana 192.168.5.10 -u elastic -p elastic_pass -x status
brute nfs 192.168.5.10 -u '' -p ''
brute nfs 192.168.5.10 -u 0 -p '' -x dump
brute telnet 192.168.5.10 -u admin -p telnet_pass
brute telnet 192.168.5.10 -u '' -p ''
brute telnet 192.168.5.10 -u admin -p telnet_pass -x id
brute ldap 192.168.5.10 -u 'cn=admin,dc=example,dc=org' -p ldap_pass
brute ldap 192.168.5.10 -u '' -p ''
brute ldap 192.168.5.10 -u 'cn=admin,dc=example,dc=org' -p ldap_pass -x whoami
brute grafana 192.168.5.10 -u admin -p grafana_pass
brute grafana 192.168.5.10 -u '' -p ''
brute grafana 192.168.5.10 -u admin -p grafana_pass -x org
brute prometheus 192.168.5.10 -u admin -p prometheus_pass
brute prometheus 192.168.5.10 -u '' -p ''
brute prometheus 192.168.5.10 -u admin -p prometheus_pass -x query
brute jenkins 192.168.5.10 -u admin -p jenkins_pass
brute jenkins 192.168.5.10 -u '' -p ''
brute jenkins 192.168.5.10 -u admin -p jenkins_pass -x whoami
brute couchdb 192.168.5.10 -u admin -p couch_pass
brute couchdb 192.168.5.10 -u '' -p ''
brute couchdb 192.168.5.10 -u admin -p couch_pass -x dbs
brute clickhouse 192.168.5.10 -u admin -p click_pass
brute clickhouse 192.168.5.10 -u '' -p ''
brute clickhouse 192.168.5.10 -u admin -p click_pass -x version
brute neo4j 192.168.5.10 -u neo4j -p neo4j_pass
brute neo4j 192.168.5.10 -u '' -p ''
brute neo4j 192.168.5.10 -u neo4j -p neo4j_pass -x ping
brute etcd 192.168.5.10 -u root -p etcd_pass
brute etcd 192.168.5.10 -u '' -p ''
brute etcd 192.168.5.10 -u root -p etcd_pass -x version
brute influxdb 192.168.5.10 -u admin -p influx_pass
brute influxdb 192.168.5.10 -u '' -p ''
brute influxdb 192.168.5.10 -u admin -p influx_pass -x dbs
brute solr 192.168.5.10 -u solr -p solr_pass
brute solr 192.168.5.10 -u '' -p ''
brute solr 192.168.5.10 -u solr -p solr_pass -x cores
brute minio 192.168.5.10 -u minioadmin -p minio_pass
brute minio 192.168.5.10 -u '' -p ''
brute minio 192.168.5.10 -u minioadmin -p minio_pass -x buckets
brute nacos 192.168.5.10 -u nacos -p nacos
brute nacos 192.168.5.10 -u '' -p ''
brute nacos 192.168.5.10 -u nacos -p nacos -x namespaces
brute nexus 192.168.5.10 -u admin -p nexus_pass
brute nexus 192.168.5.10 -u '' -p ''
brute nexus 192.168.5.10 -u admin -p nexus_pass -x repos
brute jboss 192.168.5.10 -u admin -p jboss_pass
brute jboss 192.168.5.10 -u '' -p ''
brute jboss 192.168.5.10 -u admin -p jboss_pass -x version
brute druid 192.168.5.10 -u admin -p druid_pass
brute druid 192.168.5.10 -u '' -p ''
brute druid 192.168.5.10 -u admin -p druid_pass -x status
brute spark 192.168.5.10 -u spark -p spark_pass
brute spark 192.168.5.10 -u '' -p ''
brute spark 192.168.5.10 -u spark -p spark_pass -x json
brute hadoop 192.168.5.10 -u hdfs -p hadoop_pass
brute hadoop 192.168.5.10 -u '' -p ''
brute hadoop 192.168.5.10 -u hdfs -p hadoop_pass -x jmx
brute kubelet 192.168.5.10 -u '' -p k8s-token
brute kubelet 192.168.5.10 -u '' -p ''
brute kubelet 192.168.5.10 -u '' -p k8s-token -x pods
brute gitlab 192.168.5.10 -u root -p Gl7ab-Rx9p2q
brute gitlab 192.168.5.10 -u '' -p ''
brute gitlab 192.168.5.10 -u root -p Gl7ab-Rx9p2q -x user
brute harbor 192.168.5.10 -u admin -p Harbor12345
brute harbor 192.168.5.10 -u '' -p ''
brute harbor 192.168.5.10 -u admin -p Harbor12345 -x projects
brute weblogic 192.168.5.10 -u weblogic -p Webl0gic-Pass1
brute weblogic 192.168.5.10 -u '' -p ''
brute weblogic 192.168.5.10 -u weblogic -p Webl0gic-Pass1 -x console
brute websphere 192.168.5.10 -u wsadmin -p WsbPassw0rd1
brute websphere 192.168.5.10 -u '' -p ''
brute websphere 192.168.5.10 -u wsadmin -p WsbPassw0rd1 -x console
```

Paired connection URLs are a separate command. They are not crossed with `-u`/`-p`:

```bash
brute combo connections.txt --threads 32
brute urls 'ssh://root:password@192.168.5.1:22' 'ssh://:@192.168.5.2'
```

Each source is a UTF-8 file (one URL per line), `-` for stdin, or an inline `scheme://...` value. A missing username, an empty username, and an empty password are still attempted. A missing or empty port uses the protocol default; `https` with no port uses `443`. Alias: `urls`.

## Global Options

These flags are top-level (same level as `--version`) and must appear **before** the protocol subcommand:

- `--proxy <PROXY_URL>`: Supported schemes: `http` and `socks5`. URL form: `protocol://[username[:password]@]host:port`. Examples: `brute --proxy socks5://user:pass@127.0.0.1:1080 ssh 10.0.0.1 -u admin -p pass`, `brute --proxy http://127.0.0.1:8080 http 10.0.0.1 -u admin -p pass`.
- `--no-color`: Disable colored output.
- `--list-protocol`: List supported protocols and their default ports, then exit. The protocol list is no longer shown by `--help`; run `brute --list-protocol` to see it.

## MCP Server

`brute mcp` starts a stdio [Model Context Protocol](https://modelcontextprotocol.io/) server in the same static binary. The server talks JSON-RPC on stdin/stdout and must not be mixed with the colored CLI output.

```bash
brute mcp
```

Example host configuration:

```json
{
  "mcpServers": {
    "brute": {
      "command": "/path/to/brute",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed to the model:

- `verify_account`: check one username/password (or a saved `--id`) against one target.
- `spray_passwords`: spray username/password lists or wordlist paths across one or more targets.
- `list_credentials`: query credentials already verified and stored in `~/.config/brute/brute.db`.
- `delete_credentials`: delete saved credentials in one workspace by id, protocol, host, or `all`. An unscoped delete is refused.
- `list_workspaces`: list local workspaces and the current workspace.
- `list_protocols`: list supported protocols and default ports.
- `verify_connections`: verify paired connection URLs from a file and/or inline list. Empty username, empty password, and omitted port are attempted.


Detailed natural-language prompts and the matching tool JSON are in [docs/MCP.example.md](docs/MCP.example.md).

Successful MCP verifications are saved to the selected workspace, same as the CLI. Use these tools only against authorized targets.

Ctrl-C and MCP request cancellation stop attempts that have not started and interrupt in-flight attempts at delay, retry backoff, async I/O, and blocking waits. Without `--continue-on-success`, the first success on a target cancels only that target.


## Common Options

- `TARGET`: Target IPv4 address, IPv4 CIDR, hostname, FQDN, or a file containing those values (one per line). IPv4 CIDR expands to every address in the prefix, including network and broadcast (`192.168.50.24/29` -> `192.168.50.24`..`192.168.50.31`). One CIDR may expand to at most 65536 addresses (`/16`). IPv6 is not supported. Multiple targets are allowed.
- `-u, --username <USERNAME...>`: Username values or files containing usernames. Use `-u ''` for an empty username.
- `-p, --password <PASSWORD...>`: Password values or files containing passwords. Use `-p ''` for an empty password.
- `--id <ID>`: Load a saved credential from the current workspace. Mutually exclusive with `-u/-p`.
- `--port <PORT>`: Override the protocol default port.
- `--threads <N>`: Concurrent in-flight login attempts (global cap across targets and credentials). Default: `16`; must be at least `1`.
- `--retries <N>`: Extra attempts after a transient transport error. Authentication failures and lockouts are not retried. MCP reports count those outcomes as `failure_count`, `lockout_count`, and `error_count` instead of returning each record. Applies to every protocol. Default: `3`.
- `--delay <MS>`: Fixed wait before each credential attempt, in milliseconds. Default: `0`. Also accepted by `brute combo`.
- `--jitter <MS>`: Inclusive extra random wait added to `--delay`, in milliseconds. Default: `0`. Transport retries keep their own backoff and do not add this wait again.
- `--timeout-ms <MS>`: Per-attempt timeout in milliseconds. Default: `5000`; must be at least `1`.
- Ctrl-C: Cancel attempts that have not started and interrupt in-flight attempts. A successful login cancels only that target unless `--continue-on-success` is set.
- `--continue-on-success`: Continue attempts against a target after a successful credential is found.

`-u/-p` and `--id` are mutually exclusive. Use `-u/-p` for normal spraying or brute force, and `--id` to reuse a saved credential.

## Command Execution

The following modules support post-auth command execution with `-x, --execute <COMMAND>`:

- `ssh`: remote shell command, for example `-x 'id'`
- `ftp`: FTP control command, for example `-x 'PWD'`
- `mysql`: SQL query, for example `-x 'show databases;'`
- `postgresql`: SQL query, for example `-x 'select version();'`
- `oracle`: SQL query, for example `-x 'select * from dual'`
- `redis`: Redis command, for example `-x 'INFO server'`
- `winrm`: remote command via `--shell-type powershell` (default when `-x` omits the flag) or `cmd`; use `-x @path` to load a local script;
- `zookeeper`: zkCli-style command, for example `-x 'ls /'`
- `memcached`: ASCII/binary command, for example `-x 'stats'`
- `mongodb`: admin command, for example `-x 'listDatabases'`
- `elasticsearch`: HTTP GET path, for example `-x 'indices'`
- `docker`: Engine API GET path, for example `-x 'containers'`
- `snmp`: SNMPv2c GET, for example `-x 'sysName'`
- `mssql`: SQL query, for example `-x 'SELECT @@VERSION'`
- `activemq`: STOMP SEND to `/queue/brute`, for example `-x 'hello'`
- `rabbitmq`: queue.declare, for example `-x 'brute'`
- `kafka`: Metadata request, for example `-x 'metadata'`
- `kibana`: status API, for example `-x 'status'`
- `nfs`: MOUNT DUMP attempt, for example `-x 'dump'`
- `telnet`: remote shell command, for example `-x 'id'`
- `ldap`: whoami or LDAP search, for example `-x 'whoami'`
- `grafana`: org API, for example `-x 'org'`
- `prometheus`: PromQL query, for example `-x 'query'`
- `jenkins`: Jenkins API, for example `-x 'whoami'`
- `couchdb`: `_all_dbs`, for example `-x 'dbs'`
- `clickhouse`: SQL query, for example `-x 'version'`
- `neo4j`: Cypher, for example `-x 'ping'`
- `etcd`: version/range API, for example `-x 'version'`
- `influxdb`: InfluxQL, for example `-x 'dbs'`
- `solr`: Solr admin API, for example `-x 'cores'`
- `minio`: MinIO console API, for example `-x 'buckets'`
- `nacos`: Nacos API, for example `-x 'namespaces'`
- `nexus`: Nexus REST API, for example `-x 'repos'`
- `jboss`: WildFly management, for example `-x 'version'`
- `druid`: Druid SQL, for example `-x 'status'`
- `spark`: Spark master UI, for example `-x 'json'`
- `hadoop`: Hadoop NameNode, for example `-x 'jmx'`
- `kubelet`: kubelet HTTPS, for example `-x 'pods'`
- `gitlab`: GitLab API, for example `-x 'user'`
- `harbor`: Harbor API, for example `-x 'projects'`
- `weblogic`: WebLogic console, for example `-x 'console'`
- `websphere`: WebSphere console, for example `-x 'console'`

Example:

```bash
brute ssh 192.168.10.5 -u admin -p 123456 -x 'id'
brute winrm 192.168.10.5 -u admin -p 123456 --shell-type powershell -x 'whoami'
```

Once authentication succeeds, a post-auth command error is reported separately and the verified credential is still saved to the current workspace.

## WinRM

Login and dictionary spray against WinRM HTTP (default port `5985`)

```bash
brute winrm 192.168.10.5 -u admin -p 'P@ssw0rd'
brute winrm 192.168.10.5 -u users.txt -p pass.txt --port 5985 --threads 16
brute winrm 192.168.10.5 -u admin -p 'P@ssw0rd' -x 'whoami'
brute winrm 192.168.10.5 -u admin -p 'P@ssw0rd' --shell-type powershell -x @script.ps1
```

Usernames support `DOMAIN\user` or `user@domain`. Connection and protocol errors print a non-empty reason on the error line. HTTPS (5986), Kerberos, CredSSP, and NTLM hash login are not implemented yet.

## SMB

Optional post-auth share enumeration:

```bash
brute smb 192.168.10.5 -u admin -p 'P@ssw0rd' --shares
```

With `--shares`, a successful login is followed by share names and Access permissions (`READ`, and `READ,WRITE` when a non-invasive write probe succeeds). Share enumeration failures are reported under the success path and do not discard a verified credential.

Usernames may include `DOMAIN\user` or `user@domain` forms.

## RDP

Login and dictionary brute only (no `-x` / `--execute`):

```bash
brute rdp 192.168.10.5 -u admin -p 'P@ssw0rd'
brute rdp 192.168.10.5 -u users.txt -p pass.txt --port 3389 --threads 16
```

Uses pure-Rust `rdp-rs` for NLA/CredSSP (NTLM). OpenSSL is vendored statically so release binaries do not depend on system `libssl`. Usernames may include `DOMAIN\user` or `user@domain`.

## VNC

Login and dictionary brute only (no `-x` / `--execute`):

```bash
brute vnc 192.168.10.5 -u '' -p 'secret'
brute vnc 192.168.10.5 -u users.txt -p pass.txt --port 5900 --threads 16
```

Classic RFB path uses VNC Authentication (security type 2, DES challenge-response; password effectively truncated to 8 characters). When the server selects security type None (no authentication), an empty password succeeds while a non-empty password reports that the server requires no authentication. When the published port is a web-VNC HTTPS gateway (no RFB banner), the module probes without credentials first (reporting unauthorized access on 2xx) and retries HTTP Basic Auth on 401.

## ZooKeeper

Login, dictionary spray, unauthorized access (`-u '' -p ''`), and post-auth zkCli-style commands (default port `2181`):

```bash
brute zookeeper 192.168.5.10 -u zkadmin -p 'zkadmin_pass'
brute zookeeper 192.168.5.10 -u '' -p ''
brute zookeeper 192.168.5.10 -u user.txt -p pass.txt --continue-on-success
brute zookeeper 192.168.5.10 -u zkadmin -p 'zkadmin_pass' -x 'ls /'
```

Empty credentials probe unauthenticated `getChildren("/")` and report unauthorized access when the cluster allows anonymous reads. Non-empty credentials use SASL DIGEST-MD5 (JAAS `DigestLoginModule`). `-x` accepts `ls`, `get`, `stat`, `create`, `set`, `delete`, `deleteall`, and `mkdir`. Command failures do not discard a verified login. Alias: `zk`.

## Memcached

Login, dictionary spray, unauthorized access (`-u '' -p ''`), and post-auth commands (default port `11211`):

```bash
brute memcached 192.168.5.10 -u admin -p 'memcached_pass'
brute memcached 192.168.5.10 -u '' -p ''
brute memcached 192.168.5.10 -u user.txt -p pass.txt --continue-on-success
brute memcached 192.168.5.10 -u admin -p 'memcached_pass' -x 'stats'
```

Empty credentials probe unauthenticated binary `STAT` and report unauthorized access when the daemon allows anonymous commands. Non-empty credentials use binary-protocol SASL PLAIN. `-x` accepts `stats`/`version`/`get`/`set`/`delete`/`flush_all`. Command failures do not discard a verified login. Alias: `memcache`.

## MongoDB

Login, dictionary spray, unauthorized access (`-u '' -p ''`), and post-auth commands (default port `27017`):

```bash
brute mongodb 192.168.5.10 -u admin -p 'mongodb_pass'
brute mongodb 192.168.5.10 -u '' -p ''
brute mongodb 192.168.5.10 -u user.txt -p pass.txt --continue-on-success
brute mongodb 192.168.5.10 -u admin -p 'mongodb_pass' -x 'listDatabases'
```

Empty credentials probe unauthenticated `listDatabases` on `admin` and report unauthorized access when the deployment allows anonymous commands. Non-empty credentials authenticate against `authSource=admin` (SCRAM). `-x` accepts JSON documents or shorthand `ping`/`listDatabases`/`serverStatus`/`buildInfo`. Command failures do not discard a verified login. Alias: `mongo`.

## Elasticsearch

Login, dictionary spray, unauthorized access (`-u '' -p ''`), and post-auth HTTP API GETs (default port `9200`):

```bash
brute elasticsearch 192.168.5.10 -u elastic -p 'elastic_pass'
brute elasticsearch 192.168.5.10 -u '' -p ''
brute elasticsearch 192.168.5.10 -u elastic -p 'elastic_pass' -x 'indices'
```

Empty credentials send `GET /` without Authorization and report unauthorized access on 2xx. Non-empty credentials use HTTP Basic Auth. `-x` is a GET path (`indices`, `health`, `nodes`, or any absolute path). Command failures do not discard a verified login. Alias: `es`.



## Docker API

Unauthorized Docker Engine API access (`-u '' -p ''`) and optional HTTP Basic Auth (default port `2375`):

```bash
brute docker 192.168.5.10 -u '' -p ''
brute docker 192.168.5.10 -u admin -p 'docker_pass'
brute docker 192.168.5.10 -u '' -p '' -x 'containers'
```

Empty credentials send `GET /version` without Authorization and report unauthorized access on 2xx. Non-empty credentials use HTTP Basic Auth (for reverse-proxied APIs). `-x` is a GET path (`info`, `containers`, `images`, `version`, or any absolute path). Command failures do not discard a verified login. Alias: `docker-api`.


## SNMP

SNMPv2c community spray (default port `161/udp`). The password is the community string; empty credentials probe `public`.

```bash
brute snmp 192.168.5.10 -u '' -p secret
brute snmp 192.168.5.10 -u '' -p communities.txt --continue-on-success
brute snmp 192.168.5.10 -u '' -p secret -x sysName
```

A GET of `sysDescr.0` is used to validate the community. `-x` accepts a dotted OID or shorthand `sysDescr`/`sysName`/`sysUptime`. No TCP `--proxy` (UDP). Command failures do not discard a verified community.


## ActiveMQ

STOMP CONNECT login and dictionary spray (default port `61613`):

```bash
brute activemq 192.168.5.10 -u admin -p admin
brute activemq 192.168.5.10 -u '' -p ''
brute activemq 192.168.5.10 -u admin -p admin -x 'hello'
```

Empty credentials probe anonymous CONNECT. Non-empty credentials send STOMP `login`/`passcode`. `-x` SENDs the body to `/queue/brute`. Command failures do not discard a verified login. Alias: `amq`.


## RabbitMQ

AMQP 0-9-1 login and dictionary spray (default port `5672`):

```bash
brute rabbitmq 192.168.5.10 -u admin -p 'rabbit_pass'
brute rabbitmq 192.168.5.10 -u '' -p ''
brute rabbitmq 192.168.5.10 -u admin -p 'rabbit_pass' -x brute
```

Empty credentials probe `guest`/`guest`. Non-empty credentials use SASL PLAIN. `-x` declares the named queue (default `brute`). Command failures do not discard a verified login. Alias: `amqp`.

## rsync

rsync daemon module login and dictionary spray (default port `873`):

```bash
brute rsync 192.168.5.10 -u admin -p secret
brute rsync 192.168.5.10 -u '' -p '' --module files
brute rsync 192.168.5.10 -u admin -p secret --module files
```

`--module` selects the daemon module (default `files`). Empty credentials succeed only when the module does not require a password. AUTHREQD negotiates `sha512`/`sha256`/`sha1`/`md5` from the daemon greeting (defaulting to `md5` for legacy greetings) and hashes `H(password || challenge)`. No `-x`/`--execute`.



## MSSQL

SQL Server TDS login and dictionary spray (default port `1433`):

```bash
brute mssql 192.168.5.10 -u sa -p 'Your_password1'
brute mssql 192.168.5.10 -u sa -p 'Your_password1' -x 'SELECT @@VERSION'
```

SQL authentication via `tiberius`. `-x` runs a SQL batch and previews up to 10 rows. Command failures do not discard a verified login. Alias: `sqlserver`.


## Kafka

Kafka SASL/PLAIN login and dictionary spray (default port `9092`):

```bash
brute kafka 192.168.5.10 -u admin -p kafka_pass
brute kafka 192.168.5.10 -u admin -p kafka_pass -x metadata
```

Uses Kafka `SaslHandshake` + `SaslAuthenticate` with PLAIN (`\0user\0pass`). `-x` issues a Metadata request. Command failures do not discard a verified login.


## Kibana

Kibana login and dictionary spray (default port `5601`):

```bash
brute kibana 192.168.5.10 -u elastic -p elastic_pass
brute kibana 192.168.5.10 -u '' -p ''
brute kibana 192.168.5.10 -u elastic -p elastic_pass -x status
```

Empty credentials probe `GET /api/status` without following redirects. Non-empty credentials POST `/internal/security/login` and require a non-empty session cookie. `-x` GETs a Kibana API path (default `/api/status`) using the login cookie. Command failures do not discard a verified login.


## NFS

NFSv3 ONC RPC probe (default port `2049`):

```bash
brute nfs 192.168.5.10 -u '' -p ''
brute nfs 192.168.5.10 -u 0 -p '' -x dump
```

Empty credentials use AUTH_NULL. A non-empty username is treated as a UNIX uid when numeric (otherwise uid 0). NFS has no password. `-x` attempts a MOUNT DUMP on the same TCP session.

## Telnet

Telnet login and dictionary spray (default port `23`):

```bash
brute telnet 192.168.5.10 -u admin -p telnet_pass
brute telnet 192.168.5.10 -u '' -p ''
brute telnet 192.168.5.10 -u admin -p telnet_pass -x id
```

Empty credentials probe whether the peer drops into a shell without a login prompt. Non-empty credentials answer `login:` / `Password:` after refusing Telnet options. `-x` runs a shell command on the same session. Command failures do not discard a verified login.

## LDAP

LDAP simple bind and dictionary spray (default port `389`):

```bash
brute ldap 192.168.5.10 -u 'cn=admin,dc=example,dc=org' -p ldap_pass
brute ldap 192.168.5.10 -u '' -p ''
brute ldap 192.168.5.10 -u 'cn=admin,dc=example,dc=org' -p ldap_pass -x whoami
```

`-u` is the bind DN. Empty credentials probe anonymous bind plus a Root DSE read. `-x` runs `whoami`, `rootdse`, an LDAP filter, or a DN search. Command failures do not discard a verified login.

## Grafana

Grafana login and dictionary spray (default port `3000`):

```bash
brute grafana 192.168.5.10 -u admin -p grafana_pass
brute grafana 192.168.5.10 -u '' -p ''
brute grafana 192.168.5.10 -u admin -p grafana_pass -x org
```

Empty credentials probe `GET /api/org` without following redirects. Non-empty credentials POST `/login` and require a non-empty session cookie. `-x` GETs a Grafana API path (default `/api/org`) using the login cookie. Command failures do not discard a verified login.

## Prometheus

Prometheus HTTP Basic login and dictionary spray (default port `9090`):

```bash
brute prometheus 192.168.5.10 -u admin -p prometheus_pass
brute prometheus 192.168.5.10 -u '' -p ''
brute prometheus 192.168.5.10 -u admin -p prometheus_pass -x query
```

Empty credentials probe `GET /api/v1/status/buildinfo` without Authorization. Non-empty credentials use HTTP Basic Auth. `-x` GETs `query`/`targets`/`metrics` or a caller path. Command failures do not discard a verified login.

## Jenkins

Jenkins HTTP Basic login and dictionary spray (default port `8080`):

```bash
brute jenkins 192.168.5.10 -u admin -p jenkins_pass
brute jenkins 192.168.5.10 -u '' -p ''
brute jenkins 192.168.5.10 -u admin -p jenkins_pass -x whoami
```

Empty credentials probe `GET /api/json` without Authorization. Non-empty credentials use HTTP Basic Auth. `401`/`403` are authentication failures. `-x` GETs `whoami`/`queue`/`computers` or a caller path. Command failures do not discard a verified login.

## CouchDB

CouchDB HTTP Basic login and dictionary spray (default port `5984`):

```bash
brute couchdb 192.168.5.10 -u admin -p couch_pass
brute couchdb 192.168.5.10 -u '' -p ''
brute couchdb 192.168.5.10 -u admin -p couch_pass -x dbs
```

Empty credentials probe `GET /` without Authorization. Non-empty credentials use HTTP Basic Auth. `-x` GETs `_all_dbs`/`_up` or a caller path. Command failures do not discard a verified login.

## ClickHouse

ClickHouse HTTP login and dictionary spray (default port `8123`):

```bash
brute clickhouse 192.168.5.10 -u admin -p click_pass
brute clickhouse 192.168.5.10 -u '' -p ''
brute clickhouse 192.168.5.10 -u admin -p click_pass -x version
```

Empty credentials probe `SELECT 1` without Authorization. Non-empty credentials use HTTP Basic Auth. `-x` runs SQL (`version`/`databases` or a query). Command failures do not discard a verified login.

## Neo4j

Neo4j HTTP Cypher login and dictionary spray (default port `7474`):

```bash
brute neo4j 192.168.5.10 -u neo4j -p neo4j_pass
brute neo4j 192.168.5.10 -u '' -p ''
brute neo4j 192.168.5.10 -u neo4j -p neo4j_pass -x ping
```

Empty credentials probe `RETURN 1` without Authorization. Non-empty credentials POST `/db/neo4j/tx/commit` with HTTP Basic Auth. `-x` runs Cypher (`ping`/`labels` or a statement). Command failures do not discard a verified login.

## etcd

etcd v3 HTTP login and dictionary spray (default port `2379`):

```bash
brute etcd 192.168.5.10 -u root -p etcd_pass
brute etcd 192.168.5.10 -u '' -p ''
brute etcd 192.168.5.10 -u root -p etcd_pass -x version
```

Empty credentials probe `POST /v3/kv/range` without a token. Non-empty credentials POST `/v3/auth/authenticate`. `-x` GETs `/version` or POSTs `/v3/kv/range`. Command failures do not discard a verified login.

## InfluxDB

InfluxDB 1.x HTTP Basic login and dictionary spray (default port `8086`):

```bash
brute influxdb 192.168.5.10 -u admin -p influx_pass
brute influxdb 192.168.5.10 -u '' -p ''
brute influxdb 192.168.5.10 -u admin -p influx_pass -x dbs
```

Empty credentials probe `SHOW DATABASES` without Authorization. Non-empty credentials use HTTP Basic Auth. `-x` runs InfluxQL (`dbs`/`users` or a query). Command failures do not discard a verified login.

## Solr

Solr HTTP login and dictionary spray (default port `8983`):

```bash
brute solr 192.168.5.10 -u solr -p solr_pass
brute solr 192.168.5.10 -u '' -p ''
brute solr 192.168.5.10 -u solr -p solr_pass -x cores
```

Empty credentials probe `GET /solr/admin/info/system` without Authorization. Non-empty credentials use HTTP Basic Auth. `-x` GETs cores/system (or a path). Command failures do not discard a verified login.

## MinIO

MinIO console login and dictionary spray (default port `9001`):

```bash
brute minio 192.168.5.10 -u minioadmin -p minio_pass
brute minio 192.168.5.10 -u '' -p ''
brute minio 192.168.5.10 -u minioadmin -p minio_pass -x buckets
```

Empty credentials probe `GET /api/v1/buckets` without a session cookie and require a valid JSON buckets payload. Non-empty credentials POST `/api/v1/login` and require a non-empty `token` session cookie. `-x` GETs buckets/info (or a path). Command failures do not discard a verified login.

## Nacos

Nacos HTTP login and dictionary spray (default port `8848`):

```bash
brute nacos 192.168.5.10 -u nacos -p nacos
brute nacos 192.168.5.10 -u '' -p ''
brute nacos 192.168.5.10 -u nacos -p nacos -x namespaces
```

Empty credentials probe the config list without a token. Non-empty credentials POST `/nacos/v1/auth/login`. `-x` GETs namespaces/configs (or a path). Command failures do not discard a verified login.

## Nexus

Nexus Repository Manager REST login and dictionary spray (default port `8081`):

```bash
brute nexus 192.168.5.10 -u admin -p nexus_pass
brute nexus 192.168.5.10 -u '' -p ''
brute nexus 192.168.5.10 -u admin -p nexus_pass -x repos
```

Login uses `GET /service/rest/v1/security/users` with HTTP Basic Auth. Empty credentials fail when anonymous is disabled. `-x` GETs repos/status (or a path). Command failures do not discard a verified login.

## JBoss / WildFly

WildFly HTTP management Digest login and dictionary spray (default port `9990`):

```bash
brute jboss 192.168.5.10 -u admin -p jboss_pass
brute jboss 192.168.5.10 -u '' -p ''
brute jboss 192.168.5.10 -u admin -p jboss_pass -x version
```

Empty credentials probe `GET /management` without Authorization. Non-empty credentials use HTTP Digest. `-x` POSTs management operations (`version`/`state` or JSON). Command failures do not discard a verified login.

## Druid

Druid SQL HTTP login and dictionary spray (default port `8888`):

```bash
brute druid 192.168.5.10 -u admin -p druid_pass
brute druid 192.168.5.10 -u '' -p ''
brute druid 192.168.5.10 -u admin -p druid_pass -x status
```

Empty credentials POST `/druid/v2/sql` without Authorization. Non-empty credentials use HTTP Basic Auth. `-x` GETs status or POSTs SQL. Command failures do not discard a verified login.

## Spark

Spark master UI login and dictionary spray (default port `8080`):

```bash
brute spark 192.168.5.10 -u spark -p spark_pass
brute spark 192.168.5.10 -u '' -p ''
brute spark 192.168.5.10 -u spark -p spark_pass -x json
```

Empty credentials probe `GET /json/` without Authorization. Non-empty credentials use HTTP Basic Auth. `-x` GETs json/env (or a path). Command failures do not discard a verified login.

## Hadoop

Hadoop NameNode HTTP login and dictionary spray (default port `9870`):

```bash
brute hadoop 192.168.5.10 -u hdfs -p hadoop_pass
brute hadoop 192.168.5.10 -u '' -p ''
brute hadoop 192.168.5.10 -u hdfs -p hadoop_pass -x jmx
```

Empty credentials probe `GET /jmx` without Authorization. Non-empty credentials use HTTP Basic Auth. `-x` GETs jmx/webhdfs (or a path). Command failures do not discard a verified login.

## Kubelet

Kubelet HTTPS login and dictionary spray (default port `10250`):

```bash
brute kubelet 192.168.5.10 -u '' -p k8s-token
brute kubelet 192.168.5.10 -u '' -p ''
brute kubelet 192.168.5.10 -u '' -p k8s-token -x pods
```

Empty credentials probe `GET /runningpods/` without Authorization. Non-empty `-p` is sent as `Authorization: Bearer`. HTTP 401 is auth failure; 403 and 2xx are credential hits. `-x` GETs pods/healthz (or a path). TLS certificate verification is skipped. Command failures do not discard a verified login.

## GitLab

GitLab HTTP login and dictionary spray (default port `80`):

```bash
brute gitlab 192.168.5.10 -u root -p Gl7ab-Rx9p2q
brute gitlab 192.168.5.10 -u '' -p ''
brute gitlab 192.168.5.10 -u root -p Gl7ab-Rx9p2q -x user
```

Empty credentials probe `GET /api/v4/user` without a token. Non-empty credentials POST `/oauth/token` with the password grant. `-x` GETs user/projects with the bearer token. Command failures do not discard a verified login.

## Harbor

Harbor API login and dictionary spray (default port `80`):

```bash
brute harbor 192.168.5.10 -u admin -p Harbor12345
brute harbor 192.168.5.10 -u '' -p ''
brute harbor 192.168.5.10 -u admin -p Harbor12345 -x projects
```

Empty credentials probe `GET /api/v2.0/users` without Authorization. Non-empty credentials use HTTP Basic Auth. `-x` GETs projects/users (or a path). Command failures do not discard a verified login.

## WebLogic

WebLogic admin console login and dictionary spray (default port `7001`):

```bash
brute weblogic 192.168.5.10 -u weblogic -p Webl0gic-Pass1
brute weblogic 192.168.5.10 -u '' -p ''
brute weblogic 192.168.5.10 -u weblogic -p Webl0gic-Pass1 -x console
```

Credentials POST `/console/j_security_check` as `j_username`/`j_password`. A redirect back to `LoginForm.jsp` or an in-place 2xx re-render is an auth failure; a redirect to `console.portal` with a non-empty session cookie is a hit. `-x` GETs the console page with the captured session cookie. Command failures do not discard a verified login.

## WebSphere

WebSphere admin console login and dictionary spray (default port `9043`, HTTPS):

```bash
brute websphere 192.168.5.10 -u wsadmin -p WsbPassw0rd1
brute websphere 192.168.5.10 -u '' -p ''
brute websphere 192.168.5.10 -u wsadmin -p WsbPassw0rd1 -x console
```

Credentials POST `/ibm/console/j_security_check` as `j_username`/`j_password`. A redirect back to a logon page or an in-place 2xx re-render is an auth failure; a redirect to an authenticated console page with a non-empty session cookie is a hit. TLS certificate verification is skipped. `-x` GETs the console page with the captured session cookie. Command failures do not discard a verified login.

## Oracle

`oracle` requires exactly one database identifier mode; `TARGET` must be a hostname/IP and its default port is `1521` (override with `--port`).

- `--service-name <SERVICE_NAME...>` uses Oracle Easy Connect: `//host:port/service_name`. Accepts multiple Service Names and/or wordlist files (same rules as `-u`/`-p`).
- `--sid <SID...>` uses a full Oracle Net connect descriptor. Accepts multiple SIDs and/or wordlist files. Mutually exclusive with `--service-name`.

When Service Names or SIDs are provided, brute expands the full cartesian product:

```text
service-name × username × password
# or
sid × username × password
```

That includes the cases where all three sources are files, or any two of them are files (or multi-value inline lists). Console output prefixes the credential as `SERVICE/user:pass` or `sid:SID/user:pass`. Account-level skip keys include the database identifier, so the same username can still be tried against other services or SIDs. Default target-level stop-on-first-success still applies; use `--continue-on-success` when enumerating multiple identifiers or accounts.

```bash
brute oracle cloud.home.lab -u APPUSER -p PASSWORD --service-name XE -x 'select * from dual'
brute oracle cloud.home.lab -u users.txt -p pass.txt --service-name services.txt --port 11521 --continue-on-success
brute oracle cloud.home.lab -u users.txt -p pass.txt --sid sids.txt --port 11521 --continue-on-success
brute oracle db.internal -u system -p oracle --sid ORCL -x 'select * from dual'
```

`-x` executes a SQL query after authentication and previews up to 10 result rows as `COLUMN=VALUE`. Trailing whitespace and one or more client-side semicolons are removed before the query is sent to Oracle. The query uses `--timeout-ms`; query failures and timeouts are reported separately and do not discard a verified credential.

The Oracle module uses the pure Rust `oracle-rs` Thin driver. It requires no Oracle Client, OCI, ODPI-C, or Oracle shared library at build or runtime. The repository uses the `cyhfvg/oracle-rs` fork, which includes the Oracle 18c completion-message decoding fix.

Oracle Database 11g Release 2 (11.2) or later is supported. Servers older than 11g R2 are detected and reported as unsupported protocol versions instead of being misreported as authentication failures.

## Output

Output uses fixed NetExec-style columns:

```text
SSH        192.168.10.5     22     [-] admin:123456
SSH        192.168.10.5     22     [+] root:toor  Linux - Shell access!
SSH        192.168.10.5     22     [+] Executed command
SSH        192.168.10.5     22     uid=0(root) gid=0(root) groups=0(root)
```

Successful credential pairs are highlighted when color output is enabled.

## Credential Database

Successful logins are saved automatically to a local SQLite database:

```text
~/.config/brute/brute.db
```

On first run, `brute` initializes the database, creates the default workspace, and prints an initialization message. Existing databases are opened silently.

Saved credential fields include:

- `id`
- `workspace`
- `protocol`
- `host`
- `port`
- `username`
- `password`
- `conn_url`

Database values are stored in plaintext. On Unix, `brute` creates the parent directory as `0700` and the database file as `0600`, and tightens an existing private store if it is looser. Shared directories such as `/tmp` are not changed. Windows does not apply Unix mode bits. Protect `~/.config/brute/brute.db` according to your engagement rules and local security requirements.

### Workspaces

Workspaces isolate saved credentials by project. The default workspace is `default`.

```bash
brute workspace current
brute workspace new project-a
brute workspace use project-a
brute workspace delete project-a
brute workspace list
```

Notes:

- `workspace new <NAME>` creates a workspace without switching to it.
- `workspace use <NAME>` switches to an existing workspace.
- `workspace delete <NAME>` deletes the workspace and its saved credentials.
- `default` cannot be deleted.
- If the current workspace is deleted, `brute` falls back to `default`.

### Searching Saved Credentials

`creds list` only lists credentials in the current workspace. It does not accept `--workspace`. To list another workspace, switch first with `workspace use`. Each listing prints the current workspace name.

```bash
brute creds list
brute workspace use project-a
brute creds list
brute creds list --protocol ssh
brute creds list --host 192.168.10.5
brute creds list --protocol ssh --host 192.168.10.5
brute creds list --protocol ssh --conn-url
```

Default output does not include `conn_url`.

With `--conn-url`, output is reduced to only:

```text
ID     PROTOCOL     CONN_URL
1      ssh          ssh://admin:123456@192.168.10.5:22
```

This avoids repeating host, port, username, and password because they are already encoded in the URL.

### Deleting Saved Credentials

`creds delete` only deletes credentials in the current workspace. It does not accept `--workspace`. To delete credentials in another workspace, switch first with `workspace use`. Each delete prints the current workspace name.

```bash
brute creds delete 3
brute creds delete 3 7
brute workspace use project-a
brute creds delete 3
brute creds delete --protocol ssh --host 192.168.10.5
brute creds delete --all
```

`brute creds delete` with no id, protocol, host, or `--all` fails. `--all` cannot be combined with ids or filters, and it deletes every saved credential in the current workspace only. A requested id that is missing from the current workspace exits non-zero after printing the rows that were deleted. Filter deletes that match nothing print `deleted 0 credentials` and succeed. Output does not include passwords.

### Reusing Saved Credentials

Use `--id` to load a saved credential from the current workspace:

```bash
brute ssh 192.168.10.5 --id 3
```

`--id` does not enforce protocol matching. This is intentional so operators can test password reuse and credential spraying across protocols.

## HTTP Basic Auth

Generic HTTP Basic Auth login and dictionary spray (default port `80`). Use `--path` to set the request path (default `/`). Use `--protocol {http,https}` to select the URL scheme (default `http`). When `--protocol https` is set, TLS certificate verification is skipped by default (self-signed and invalid certificates are accepted). Concurrent sprays use global `--threads`. No `-x` / `--execute`.

```bash
brute http 192.168.10.5 -u admin -p 123456 --path /
brute http 192.168.10.5 -u users.txt -p pass.txt --port 8080 --path /manager/html --threads 16
brute http 192.168.10.5 -u admin -p secret --protocol https --port 8443 --path /
```

Result handling:

- `2xx`: authentication succeeded
- `403 Forbidden`: credentials accepted, but the resource denied access (still reported as a hit)
- `401 Unauthorized`: authentication failed
- other statuses / transport errors: reported as errors

Form-based login, Digest, NTLM, Bearer, cookie flows, and strict CA verification are not implemented.

## Tomcat Manager

The `tomcat-manager` module is a dedicated HTTP Basic Auth module for Tomcat Manager. It supports `tomcat` as an alias.

```bash
brute tomcat 192.168.10.5 -u user.txt -p passwd.txt --port 8080 --path /manager/html
```

Result handling:

- `200 OK`: authentication succeeded
- `403 Forbidden`: credential is valid, but the user may lack `manager-*` roles
- `401 Unauthorized`: authentication failed

## Project Layout

```text
src/
  app.rs            # command orchestration
  cli.rs            # clap command definitions
  credentials.rs    # username/password loading and expansion
  database.rs       # SQLite workspace and credential storage
  error.rs          # error types
  output.rs         # console rendering
  targets.rs        # target and target-file loading
  connections.rs    # paired connection URL parsing
  combo.rs          # protocol grouping for connection URLs
  engine/           # programmatic verify/spray/query engine
  mcp/              # MCP stdio server and tool schemas

  protocol/
    mod.rs          # protocol abstraction
    ssh.rs
    ftp.rs
    mysql.rs
    postgresql.rs
    oracle.rs
    redis.rs
    tomcat.rs
    http.rs         # HTTP Basic Auth
    http_attempt.rs # shared attempt timeout, outcome mapping, and request construction
    http_request.rs # HTTP client, URL, and Basic Auth construction
```

## Development

Format:

```bash
cargo fmt
```

Check:

```bash
cargo check
```

Test:

```bash
cargo test
```

Local release build:

```bash
scripts/local_build.sh --release
```

Run the same checks required by CI before committing:

```bash
scripts/pre_commit_check.sh
```

Use `scripts/pre_commit_check.sh --fix` to apply Rust formatting before running the checks.

## Security and Legal Notice

Use this tool only for:

- Explicitly authorized security assessments.
- Lab and training environments.
- Credential auditing on assets you own or are permitted to test.

Do not use `brute` against unauthorized targets. You are responsible for legal, compliance, and operational consequences.
