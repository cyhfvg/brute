# 开发过程说明

> 本文档是开发过程的实现细节说明。文档总入口与待办清单见 [index.md](index.md)。
> 阅读约定为「索引式」：先读 `index.md` 索引，再按需阅读本文件与其它专题文档。

## 目标

围绕“类 NetExec 风格的 Rust 爆破工具”构建首版工程，优先实现：

- `ssh`
- `ftp`
- `mysql`
- `postgresql`
- `redis`
- `oracle`
- `tomcat manager`
- `smb`
- `rdp`
- `winrm`
- `vnc`
- `http` (HTTP Basic Auth)
- `zookeeper`
- `memcached`
- `mongodb`
- `elasticsearch`
- `docker`
- `snmp`
- `activemq`
- `rabbitmq`
- `rsync`
- `mssql`
- `kafka`
- `kibana`
- `nfs`
- `telnet`
- `ldap`
- `grafana`
- `prometheus`
- `jenkins`
- `couchdb`
- `clickhouse`
- `neo4j`
- `etcd`
- `influxdb`
- `solr`
- `minio`
- `nacos`
- `nexus`
- `jboss`
- `druid`
- `spark`
- `hadoop`
- `kubelet`
- `gitlab`
- `harbor`
- `weblogic`
- `websphere`

同时为后续协议扩展保留统一抽象。

## 设计原则

1. 使用 `clap` 做清晰稳定的 CLI 定义
2. 使用协议模块抽象，避免逻辑堆在 `main.rs`
3. 对同步库采用 `spawn_blocking + timeout` 包裹
4. 对异步库采用 Tokio 并发编排
5. 输出层与协议层解耦，便于后续增加 JSON 输出
6. 新协议直接实现 `BruteModule`, 不保留未接入 CLI 的占位模块
7. 将目标来源解析与协议尝试上下文分离，便于支持目标文件、CIDR 与范围扩展
8. 将 SQLite 凭据存储封装为独立模块，避免协议实现直接感知数据库细节

9. 将喷洒/验证与凭据查询抽成 `engine`, CLI 与 MCP 共用同一调度与 SQLite 持久化路径

## 当前实现范围

### 已实现

- `ssh`: 基于纯 Rust SSH 客户端 `russh`
- `ftp`: 基于 `suppaftp`
- `mysql`: 基于 `mysql`；默认开启机会式 TLS（接受自签名证书、跳过域名校验），使 MySQL 8 默认的 `caching_sha2_password` 完整认证走加密通道，避免依赖服务器 RSA 公钥交换。错误按 MySQL code 分类：1045/1044/1698 为认证失败，1129/3118 为主机封禁或账号锁定（记 lockout，不重试），1130 为主机被拒（不重试），其余（如 1040 连接数耗尽）为传输错误
- `postgresql`: 基于 `tokio-postgres`；支持 `--sslmode {disable,require,verify-full}`（默认 `require`，即 TLS 但不校验证书；`verify-full` 用内置 Mozilla CA 根校验证书链与主机名）。连接先尝试 `postgres` 库，`3D000` 时复用 `--proxy` 通道改试 `template1`；任意库返回 `42501`（缺少 `CONNECT` 权限，仅在认证通过后触发）视为认证成功；`28*` SQLSTATE 为认证失败，其余为传输错误
- `redis`: 基于 `redis`。仅 `WRONGPASS`/`NOAUTH` 或消息含 `wrongpass`/`noauth`/`invalid password`/`invalid username-password`/`authentication required`/`no password is set`/`without any password configured`（大小写不敏感）为认证失败，`LOADING`/`READONLY`/`MOVED` 等为传输错误
- `oracle`: 基于纯 Rust 的 `oracle-rs`，使用互斥且必选的 `--service-name` 或 `--sid`；两者均支持多值与字典文件，并与 `-u`/`-p` 做 `identifier × user × password` 笛卡尔展开；支持 Oracle Database 11g R2 (11.2)+，无需 Oracle Client 或动态链接库；依赖 cyhfvg/oracle-rs 的 11g 兼容与 18c 完成报文修复；`-x` 查询受 `--timeout-ms` 约束，执行前移除 SQL 尾部空白与客户端分号
- `tomcat`: 基于 `reqwest` + Basic Auth
- `smb`: 基于纯 Rust 的 `smb2`（SMB2/3 + NTLM），默认端口 `445`；不提供 `-x`/`--execute`；可选 `--shares` 在认证成功后枚举 share 名称与 Access（tree-connect 为 READ，磁盘 share 可额外探测 WRITE）；share 枚举失败不回退为认证失败；目标探测在服务可达时输出简要就绪信息
- `rdp`: 基于纯 Rust 协议栈 `rdp-rs`（NLA/CredSSP + NTLM），默认端口 `3389`；仅登录/爆破，不提供 `-x`/`--execute`；用户名支持 `DOMAIN\\user` / `user@domain`。依赖选择说明：IronRDP 0.8+ 与现有 `smb2` 在 `aes-gcm` 版本上冲突且禁止 vendor patch，故采用 `rdp-rs`；TLS 经 `native-tls` 走 OpenSSL 时使用 `openssl` 的 `vendored` 特性静态编入，避免运行时依赖 `libssl.so`
- `winrm`: 基于 git 依赖 [`cyhfvg/winrm-rs`](https://github.com/cyhfvg/winrm-rs)（密封 NTLM + 真 PSRP），默认端口 `5985`；支持登录/并发爆破、`-x`/`--execute` 与 `--shell-type {cmd,powershell}`（**默认 powershell**；省略时 `-x` 用 powershell）；`-x @path` 本地脚本；
- `vnc`: 纯 Rust RFB 握手 + VNC Authentication（security type 2，DES challenge-response，密码有效 8 字节 bit-reverse 密钥），默认端口 `5900`；仅登录/爆破，不提供 `-x`/`--execute`。经典 VNC Auth 为密码-only（CLI 仍接受 `-u`，与 NetExec 一致可忽略用户名）。security type None（无认证）下空密码命中；带密码则报「服务器无需认证」并记传输错误。若对端未发送 RFB banner（常见于 linuxserver webtop / noVNC 等 HTTPS 网关），则回退为 HTTPS HTTP Basic Auth：先无凭据探测，2xx 记未授权访问，401 再带 Basic 重试；带凭据却 2xx 说明密码未验证，记失败。无模块级全局互斥锁，并发走调度层 `--threads`。源码按职责拆分为 `protocol/vnc/{mod,auth,rfb,web,util}.rs`（单文件 ≤600 行）
- `http`: 基于 `reqwest` 的 HTTP Basic Auth 登录/爆破，默认端口 `80`；`--path` 指定请求路径（默认 `/`）；`--protocol {http,https}` 选择 URL 方案（默认 `http`）；对 `{scheme}://host:port<path>` 发起带 `Authorization: Basic` 的 GET；`https` 时默认跳过 TLS 证书校验（自签名/无效证书可连）；`2xx` 与 `403` 记为凭据命中（403 表示认证通过但资源/角色受限），`401` 为认证失败，其它状态与传输错误记为 error。无模块级全局互斥锁，并发走调度层 `--threads`。不提供 `-x`/`--execute`。表单登录、Digest、NTLM、Bearer、Cookie、严格 CA 校验等后续扩展
- `zookeeper`: 基于 `zookeeper-client`（`tokio` + `sasl-digest-md5`），默认端口 `2181`，别名 `zk`。空用户名/空密码探测未授权 `getChildren("/")`；非空凭据走 SASL DIGEST-MD5（JAAS DigestLoginModule）。支持 `-x` zkCli 风格命令（`ls`/`get`/`stat`/`create`/`set`/`delete`/`deleteall`/`mkdir`）。目标探测发送 four-letter `srvr`。`host:port` 客户端经本机 TCP bridge 走 `--proxy`
- `memcached`: 纯 Rust 二进制 SASL PLAIN，默认端口 `11211`，别名 `memcache`。空用户名/空密码探测未授权二进制 `STAT`；非空凭据走 SASL PLAIN。支持 `-x`（`stats`/`version`/`get`/`set`/`delete`/`flush_all`）。目标探测发送二进制 VERSION，必要时回退 ASCII `version`。TCP 流经 `--proxy` 注入（`connect_async`）
- `mongodb`: 官方 `mongodb` crate（`bson-3` + `rustls-tls`，无 `mongocrypt`），默认端口 `27017`，别名 `mongo`。空用户名/空密码探测未授权 `admin.listDatabases`；非空凭据走 `authSource=admin` SCRAM。支持 `-x` JSON 或简写 `ping`/`listDatabases`/`serverStatus`/`buildInfo`。目标探测发送 `buildInfo`/`hello`。`host:port` 客户端经本机 TCP bridge 走 `--proxy`
- `elasticsearch`: `reqwest` HTTP Basic 登录/爆破，默认端口 `9200`，别名 `es`。空用户名/空密码对 `GET /` 不带 Authorization；非空凭据走 Basic Auth。2xx/403 为命中，401 为认证失败。`-x` GET 路径（`indices`/`health`/`nodes` 或任意路径）。目标探测解析 root JSON `version.number`。HTTP 代理走 `reqwest::Proxy`
- `docker`: `reqwest` Docker Engine API，默认端口 `2375`，别名 `docker-api`。空用户名/空密码对 `GET /version` 不带 Authorization；非空凭据走 HTTP Basic（反向代理）。2xx/403 为命中，401 为认证失败。`-x` GET 路径（`info`/`containers`/`images`/`version`）。HTTP 代理走 `reqwest::Proxy`
- `snmp`: 纯 Rust SNMPv2c，默认端口 `161/udp`。密码即 community；空凭据探测 `public`。用 `sysDescr.0` GET 校验。`-x` 点分 OID 或 `sysDescr`/`sysName`/`sysUptime`。UDP，不走 TCP `--proxy`
- `activemq`: 纯 Rust STOMP CONNECT，默认端口 `61613`，别名 `amq`。空凭据探测匿名 CONNECT；非空凭据发 `login`/`passcode`。`-x` SEND 到 `/queue/brute`。TCP 流经 `--proxy` 注入
- `rabbitmq`: `amqprs` AMQP 0-9-1，默认端口 `5672`，别名 `amqp`。空凭据探测 `guest`/`guest`；非空凭据 SASL PLAIN。`-x` `queue.declare`。`host:port` 经 TCP bridge 走 `--proxy`
- `rsync`: 纯 Rust rsync daemon AUTHREQD，默认端口 `873`。`--module`（默认 `files`）选择模块。空凭据仅在模块无密码时成功。按服务端 greeting 协商 `sha512`/`sha256`/`sha1`/`md5`（旧版默认 `md5`），计算无填充 Base64 `H(password||challenge)`。TCP 流经 `--proxy` 注入。无 `-x`
- `mssql`: `tiberius` TDS，默认端口 `1433`，别名 `sqlserver`。SQL 认证。`-x` 执行 SQL 预览最多 10 行。`host:port` 经 TCP bridge 走 `--proxy`
- `kafka`: 纯 Rust Kafka SASL/PLAIN，默认端口 `9092`。`SaslHandshake` + `SaslAuthenticate`。`-x` Metadata。TCP 流经 `--proxy` 注入
- `kibana`: `reqwest` Kibana 登录，默认端口 `5601`。空凭据探测 `GET /api/status`；非空凭据 POST `/internal/security/login`；登录成功须返回非空会话 cookie（`sid`），2xx 无 cookie 记认证失败；请求不跟随重定向。`-x` GET API。HTTP 代理走 `reqwest::Proxy`
- `nfs`: 纯 Rust NFSv3 ONC RPC，默认端口 `2049`。空凭据 AUTH_NULL；非空用户名为 uid。无密码。`-x` MOUNT DUMP。TCP 流经 `--proxy` 注入
- `telnet`: 纯 Rust IAC 协商 + `login:`/`Password:` 提示，默认端口 `23`。空凭据探测未授权 shell；非空凭据应答登录提示。支持 `-x` 远程 shell 命令。TCP 流经 `--proxy` 注入
- `ldap`: `ldap3` simple bind，默认端口 `389`。`-u` 为 bind DN；空凭据匿名 bind 并读 Root DSE。`-x` whoami/rootdse/filter。`host:port` 经 TCP bridge 走 `--proxy`
- `grafana`: `reqwest` Grafana 登录，默认端口 `3000`。空凭据探测 `GET /api/org`；非空凭据 POST `/login`；登录成功须返回非空会话 cookie（`grafana_session`），2xx 无有效 cookie 记认证失败；请求不跟随重定向。`-x` GET API。HTTP 代理走 `reqwest::Proxy`
- `prometheus`: `reqwest` HTTP Basic，默认端口 `9090`，别名 `prom`。空凭据探测 `GET /api/v1/status/buildinfo`；非空凭据走 Basic Auth。`-x` query/targets/metrics。HTTP 代理走 `reqwest::Proxy`
- `jenkins`: `reqwest` HTTP Basic，默认端口 `8080`。空凭据探测 `GET /api/json`；非空凭据走 Basic Auth。401/403 为认证失败。`-x` whoami/queue。HTTP 代理走 `reqwest::Proxy`
- `couchdb`: `reqwest` HTTP Basic，默认端口 `5984`，别名 `couch`。空凭据探测 `GET /`；非空凭据走 Basic Auth。`-x` `_all_dbs`/`_up`。HTTP 代理走 `reqwest::Proxy`
- `clickhouse`: `reqwest` HTTP，默认端口 `8123`，别名 `ch`。空凭据探测无认证 `SELECT 1`；非空凭据走 Basic Auth。`-x` SQL。HTTP 代理走 `reqwest::Proxy`
- `neo4j`: `reqwest` HTTP Cypher，默认端口 `7474`。空凭据探测无认证 `RETURN 1`；非空凭据走 Basic Auth。`-x` Cypher。HTTP 代理走 `reqwest::Proxy`
- `etcd`: `reqwest` etcd v3 HTTP，默认端口 `2379`。空凭据探测 `/v3/kv/range`（401/403 均记未授权关闭）；非空凭据 POST `/v3/auth/authenticate`；2xx 非 JSON 或缺 token 记传输错误，401 为认证失败；携带已认证 token 时无 range 权限（403 + permission denied）记成功。`-x` version/range。HTTP 代理走 `reqwest::Proxy`
- `influxdb`: `reqwest` InfluxDB 1.x HTTP Basic，默认端口 `8086`，别名 `influx`。空凭据探测 `SHOW DATABASES`；非空凭据走 Basic Auth。`-x` InfluxQL。HTTP 代理走 `reqwest::Proxy`
- `solr`: `reqwest` Solr HTTP，默认端口 `8983`。空凭据探测 `/solr/admin/info/system`；非空凭据走 Basic Auth。`-x` cores/system。HTTP 代理走 `reqwest::Proxy`
- `minio`: `reqwest` MinIO console HTTP，默认端口 `9001`。空凭据先探测 `GET /api/v1/buckets`（401/403、重定向或 SPA HTML 回退均记匿名访问关闭，仅 2xx 且返回 buckets JSON 记未授权命中）；带凭据 POST `/api/v1/login`，2xx/204 且返回非空 `token=` 会话 cookie 才记命中。`-x` buckets/info。HTTP 代理走 `reqwest::Proxy`
- `nacos`: `reqwest` Nacos HTTP，默认端口 `8848`。空凭据探测配置列表；非空凭据 POST `/nacos/v1/auth/login`；缺 `accessToken` 记传输错误而非认证失败。`-x` namespaces/configs。HTTP 代理走 `reqwest::Proxy`
- `nexus`: `reqwest` Nexus REST，默认端口 `8081`。登录 GET `/service/rest/v1/security/users`（Basic Auth）；空凭据在关闭匿名时失败。`-x` repos/status。HTTP 代理走 `reqwest::Proxy`
- `jboss`: `reqwest` WildFly HTTP management Digest，默认端口 `9990`，别名 `wildfly`。空凭据探测 `GET /management`；非空凭据走 Digest。`-x` version/state。HTTP 代理走 `reqwest::Proxy`
- `druid`: `reqwest` Druid SQL HTTP，默认端口 `8888`。空凭据 POST `/druid/v2/sql`；非空凭据走 Basic Auth。`-x` status/sql。HTTP 代理走 `reqwest::Proxy`
- `spark`: `reqwest` Spark master UI，默认端口 `8080`。空凭据探测 `GET /json/`；非空凭据走 Basic Auth。`-x` json/env。HTTP 代理走 `reqwest::Proxy`
- `hadoop`: `reqwest` Hadoop NameNode HTTP，默认端口 `9870`，别名 `hdfs`。空凭据探测 `GET /jmx`；非空凭据走 Basic Auth。`-x` jmx/webhdfs。HTTP 代理走 `reqwest::Proxy`
- `kubelet`: `reqwest` kubelet HTTPS，默认端口 `10250`。空凭据探测 `GET /runningpods/`；非空密码走 Bearer token（`-p`）。401 失败，403/2xx 命中。`-x` pods/healthz。HTTP 代理走 `reqwest::Proxy`
- `gitlab`: `reqwest` GitLab HTTP，默认端口 `80`。空凭据探测 `/api/v4/user`；非空凭据 POST `/oauth/token` password grant。`-x` user/projects。HTTP 代理走 `reqwest::Proxy`
- `harbor`: `reqwest` Harbor HTTP，默认端口 `80`。空凭据探测 `/api/v2.0/users`；非空凭据走 Basic Auth。`-x` projects/users。HTTP 代理走 `reqwest::Proxy`
- `weblogic`: `reqwest` WebLogic 控制台表单登录，默认端口 `7001`，别名 `wls`。POST `/console/j_security_check`；成功须为 301/302/303/307/308 跳往非空且非登录页（Location 不含 `loginform`/`j_security_check`）并签发非空会话 cookie；2xx 视为登录页重渲染即认证失败，无会话 cookie 的重定向记传输错误，401/403 记认证失败。`-x` 带会话 cookie 访问 `console.portal`。HTTP 代理走 `reqwest::Proxy`
- `websphere`: `reqwest` WebSphere 控制台表单登录（HTTPS），默认端口 `9043`，别名 `was`。POST `/ibm/console/j_security_check`；成功须为 301/302/303/307/308 跳往非空且非登录页（Location 不含 `logon`/`logon.jsp`/`logonerror.jsp`/`j_security_check`）并签发非空会话 cookie；2xx 视为失败，无会话 cookie 的重定向记传输错误。`-x` 带会话 cookie 访问控制台。HTTP 代理走 `reqwest::Proxy`

### 命令执行

`ssh`、`ftp`、`mysql`、`postgresql`、`oracle`、`redis`、`winrm`、`zookeeper`、`memcached`、`mongodb`、`elasticsearch`、`docker`、`snmp`、`activemq`、`rabbitmq`、`mssql`、`kafka`、`kibana`、`nfs`、`telnet`、`ldap`、`grafana`、`prometheus`、`jenkins`、`couchdb`、`clickhouse`、`neo4j`、`etcd`、`influxdb`、`solr`、`minio`、`nacos`、`nexus`、`jboss`、`druid`、`spark`、`hadoop`、`kubelet`、`gitlab`、`harbor`、`weblogic`、`websphere` 支持模块级 `-x, --execute <COMMAND>`。`oracle` 必须且只能指定 `--service-name` 或 `--sid`；两者均可传多个值或字典文件，调度层将数据库标识并入凭据维度并与用户名/密码做全组合展开，输出格式为 `SERVICE/user:pass` 或 `sid:SID/user:pass`。其 `-x` 执行 SQL 查询并最多预览 10 行结果。`winrm` 额外支持 `--shell-type` 选择 `cmd` 或 `powershell`，以及 `-x @script.bat` / `-x @script.ps1` 本地脚本装载。`zookeeper` 的 `-x` 执行 zkCli 风格命令。`memcached` 的 `-x` 执行 `stats`/`version`/`get`/`set`/`delete`/`flush_all`。`mongodb` 的 `-x` 对 `admin` 执行 JSON/`ping`/`listDatabases` 等命令。`elasticsearch` 的 `-x` 对集群发起 HTTP GET。`docker` 的 `-x` 对 Engine API 发起 HTTP GET。`snmp` 的 `-x` 发起 SNMPv2c GET。`activemq` 的 `-x` 向 `/queue/brute` SEND。`telnet` 的 `-x` 在登录后的 shell 执行命令。`ldap` 的 `-x` 执行 whoami 或 LDAP search。`grafana` 的 `-x` GET Grafana API。`prometheus` 的 `-x` GET Prometheus API。`jenkins` 的 `-x` GET Jenkins API。`couchdb` 的 `-x` GET CouchDB API。`clickhouse` 的 `-x` 执行 SQL。`neo4j` 的 `-x` 执行 Cypher。`etcd` 的 `-x` GET/POST etcd API。`influxdb` 的 `-x` 执行 InfluxQL。`solr` 的 `-x` GET Solr admin API。`minio` 的 `-x` GET MinIO console API。`nacos` 的 `-x` GET Nacos API。`nexus` 的 `-x` GET Nexus REST API。`jboss` 的 `-x` POST WildFly management。`druid` 的 `-x` GET status 或 POST SQL。`spark` 的 `-x` GET master UI。`hadoop` 的 `-x` GET NameNode JMX/WebHDFS。`kubelet` 的 `-x` GET kubelet HTTPS API。`gitlab` 的 `-x` GET GitLab API。`harbor` 的 `-x` GET Harbor API。`weblogic` 的 `-x` 带会话 cookie GET WebLogic 控制台页。`websphere` 的 `-x` 带会话 cookie GET WebSphere 控制台页。



`smb` 使用 `--shares` 代替 `-x`：认证成功后枚举 shares 与 Access，输出挂在成功登录行之后（不打印 “Executed command” 横幅）。

### HTTP 认证判定

HTTP 家族的凭据判定集中在 `src/protocol/http_auth.rs`。401 一律是认证失败，2xx 一律是命中，其它非 403 状态是传输错误。403 由协议策略决定：

- `CredentialHit`（403 表示凭据已接受但资源拒绝）：`http`、`tomcat`、`elasticsearch`、`docker`、`couchdb`、`kubelet`、`prometheus`。
- `AuthFailure`（403 表示认证失败）：`jenkins`、`grafana`、`gitlab`、`harbor`、`hadoop`、`clickhouse`、`influxdb`、`druid`、`neo4j`、`nexus`、`solr`、`spark`、`weblogic`、`websphere`、`kibana`、`jboss`、`minio`、`nacos`。

协议特有信号仍保留在各模块：MinIO 的 400、Nacos 响应体、GitLab 的 `invalid_grant`/`400`、WebLogic/WebSphere 的登录回跳、etcd 的响应体启发式。探测路径里的 401/403 只表示服务在线，不走这张表。单次尝试的超时与 Auth/Transport/Command 结果映射集中在 `src/protocol/http_attempt.rs` 的 `run_http_attempt`；401/403 判定仍只在 `http_auth.rs`。Kafka、Kibana、MSSQL、RabbitMQ 继续用各自的 `is_auth_error`，不剥 `auth:` 前缀。SNMP 超时仍记为认证失败，不走这个 helper。

HTTP 家族的 client 构造、URL、空凭据判断和 Basic Auth 应用集中在 `src/protocol/http_request.rs`，并由 `http_attempt.rs` 再导出。`classify_basic_status` 只调用 `http_auth.rs` 的 401/403 表，不复制 2xx/401/403 规则。`http` 与 `tomcat` 仍使用各自的 client 失败文案，不走 `open_attempt_client`。`etcd`、`gitlab`、`grafana`、`kibana`、`jboss`、`minio`、`nacos`、`weblogic`、`websphere`、`kubelet` 只复用 client 与 URL，认证方案留在各模块。ClickHouse 匿名非 2xx 仍使用 `anonymous ping rejected`，不走共享分类器。

直接依赖 `reqwest` 0.13（`default-features = false`，features 为 `rustls`、`http2`、`socks`），与 `winrm-rs` 共用同一份 crate。0.12 的 `rustls-tls` feature 已改为 `rustls`。JSON/form 仍手写 body，不启用 `json`、`form`、`query`。跳过证书校验使用 `tls_danger_accept_invalid_certs`。


### HTTP scheme

HTTP 家族支持可省略的 `--protocol http|https`。家族包括 `http`、`tomcat`、`elasticsearch`、`docker`、`kibana`、`grafana`、`prometheus`、`jenkins`、`couchdb`、`clickhouse`、`neo4j`、`etcd`、`influxdb`、`solr`、`minio`、`nacos`、`nexus`、`jboss`、`druid`、`spark`、`hadoop`、`kubelet`、`gitlab`、`harbor`、`weblogic`、`websphere`。SSH、FTP 等非 HTTP 协议不接受该 flag。

省略时 `kubelet` 与 `websphere` 默认为 `https`，其余默认为 `http`。显式值同时进入 HTTP client 与请求 URL。HTTPS 默认跳过证书校验。MCP 省略 `url_scheme` 时套用同一默认。`brute combo` 仍只把 URL scheme `https` 映射为 `Protocol::Http` + `Https`，不在这里扩展其它协议的 URL scheme 解析。

### 凭据展开

`-u` / `-p` 支持内联多值与字典文件；路径存在且为文件时按行展开（去空行）。`oracle` 的 `--service-name` 与 `--sid` 使用同一规则（二者互斥）。展开后：

- 无 Oracle 标识（非 Oracle 协议）：`usernames × passwords`
- 有 Service Name：`service_names × usernames × passwords`
- 有 SID：`sids × usernames × passwords`

`--order {username-first,password-first}`（默认 `username-first`）控制用户与密码的遍历顺序；`password-first` 先遍历密码再遍历用户，用于密码喷洒/跨主机密码复用场景更快收敛。Oracle 标识维度始终在最外层。

账号级成功跳过键为 `(host, service_name, sid, username)`，避免同一用户在不同 Service Name/SID 上被误跳过。目标级首次成功即停策略不变；多标识枚举需 `--continue-on-success`。

`brute combo`（别名 `urls`）不走上面的笛卡尔积。每个参数是连接 URL 文件、`-` 或内联 `scheme://[user[:password]@]host[:port][/path][?query]`。空用户名、空密码、省略端口都会尝试；省略端口使用协议默认端口，`https` 省略端口记为 `443`。同一文件可混合协议，调度层按 `(protocol, url_scheme)` 分组后调用 `engine::run_paired_spray`。成功跳过键包含有效端口，因此 `:22` 与 `:2222` 互不影响。

### 凭据数据库

`database.rs` 使用 SQLite 保存成功凭据。数据库固定路径为 `~/.config/brute/brute.db`（与 XDG 风格配置目录一致，集中在 `~/.config/brute/` 下）。启动时会检测数据库是否存在；不存在时创建父目录、初始化 schema 和默认 workspace，并输出初始化提示；存在时静默打开。Unix 上本次创建的父目录为 `0700`，已有私有父目录会去掉 `0700` 以外的权限位；`/tmp` 等共享目录不改。新建数据库文件为 `0600`，已有文件去掉 `0600` 以外的权限位，SQLite 的 `-wal`/`-shm` 同样收紧。Windows 不设置 Unix 权限位。Schema 包含：

- `workspaces`: 保存 workspace 名称与 `is_current` 标识，默认 workspace 为 `default`
- `credentials`: 保存 `id`、`workspace_id`、`protocol`、`host`、`port`、`username`、`password`、`conn_url` 和时间戳

每个 SQLite 连接都会启用外键约束，因此删除 workspace 会级联删除其凭据。认证成功后的命令执行错误会作为认证成功的附加状态输出，确保有效凭据仍会写入数据库。保存的 `conn_url` 会对用户名和密码进行 URL 编码，并为 IPv6 主机添加方括号。

协议调度层在 `AttemptOutcome::Success` 时写入数据库，并用 `(workspace_id, protocol, host, port, username, password)` 去重。`workspace current/new/use/delete/list` 负责 workspace 管理；`delete` 会级联删除该 workspace 下的凭据，且不允许删除 `default`。`creds list` 与 `creds delete` 都不接受 `--workspace`，只操作当前 workspace，并打印当前 workspace 名称。其它 workspace 必须先 `workspace use` 显式切换。`list` 支持 `--protocol`、`--host`、`--username` 和 `--conn-url`；`delete` 按 id、`--protocol`、`--host` 或 `--all` 删除，无选择器时拒绝，不跨 workspace，CLI 不回显密码。`creds export` / `creds import` 用 `--format {json,csv}` 在文件（或 `-` 的 stdin/stdout）间迁移当前 workspace 的凭据，导入按唯一键 upsert。MCP `list_credentials` / `delete_credentials` 仍可传入 `workspace`，因为 MCP 不会切换全局 current workspace。

### MCP

`brute mcp` 启动官方 `rmcp` stdio JSON-RPC 服务, 不向 stdout 打印 CLI 初始化横幅. 工具层调用 `engine::run_spray` / `engine::run_paired_spray` / `query_credentials` / `delete_credentials`:

- `verify_account`: 单目标单账户验证
- `spray_passwords`: 用户名 x 密码喷洒
- `verify_connections`: 文件和/或内联连接 URL 的配对验证
- `execute_command`: 对已验证凭据（显式或 `credential_id`）认证后运行 `-x` 命令
- `list_credentials`: 按 workspace/protocol/host/username 查询已验证凭据
- `delete_credentials`: 按 id、protocol、host 或 `all` 删除已保存凭据; 无选择器时拒绝
- `add_credential` / `update_credential`: 直接写入/修改外部发现的凭据（upsert/按 id 更新）
- `probe_target`: 单目标探测，返回 banner 与在线状态
- `list_workspaces` / `list_protocols`: 发现本地 workspace 与协议能力

成功凭据仍写入 `~/.config/brute/brute.db`, 与 CLI 共用同一 schema.
自然语言提问与 tool 对照示例: [MCP.example.md](MCP.example.md).



所有协议模块都支持 `--id <ID>`，用于从当前 workspace 读取已保存凭据并填充登录尝试。`--id` 与 `-u/-p` 互斥；读取时不校验凭据原始 protocol，允许密码喷洒和跨协议密码复用验证。

### SSH Banner

SSH banner 获取在 target 级探测中进行，与凭据喷洒重叠，不作为喷洒前的串行门槛。探测返回可选 banner（`Option<String>`）：有文本才记录，没有 banner 不表示目标已确认就绪，也不表示目标不可达。失败时静默，不阻止该 target 的凭据尝试，避免因网络波动或 banner 被修改而漏测。

SSH 单次登录中的连接、session 创建、handshake 等传输层错误返回 `AttemptOutcome::Error`，类别是 `AttemptFaultClass::Transport`，消息是 `ssh transport failed`，不暴露 `Failed getting banner` 等低层错误细节。认证失败返回 `Failure`，类别是 `Auth`，不重试。账户或服务锁定返回 `Failure`，类别是 `Lockout`，不重试。SSH 模块本身只尝试一次，重试由调度层统一处理，避免与 `--retries` 相乘。

调度层对全部协议的凭据尝试使用 `attempt_with_retries`，`run_spray` 与 `run_paired_spray` 共用。`--retries` 是首次尝试之外的额外次数，默认 3，因此最多尝试 4 次。只重试 `AttemptFaultClass::Transport`；`Success`、`Auth` 与 `Lockout` 立即返回。两次尝试之间退避 `150ms * (已失败次数)`，第一次额外尝试等待 150ms。报告只记录最终结果，中间传输错误不单独入账。CLI 通过 `SprayReporter` 即时打印每次结果。返回的 `SprayReport` 只保留 `successes`，非成功结果按 `failure_count`、`lockout_count`、`error_count` 计数，不再把整次喷洒的失败记录攒在内存里一次返回。MCP 使用同一报告形状。

`--delay` 与 `--jitter` 是每次凭据尝试前的等待，单位毫秒，默认都是 0。实际等待是 `delay + random(0..=jitter)`。两者都为 0 时不 sleep。这段等待发生在 `attempt_with_retries` 的循环之前，所以 `run_spray` 与 `run_paired_spray` 共用，且不会乘进传输层重试。重试之间仍只退避 `150ms * (已失败次数)`。`brute combo` 与 MCP `options.delay_ms` / `options.jitter_ms` 使用同一语义。delay、jitter 与重试退避都可被取消令牌打断。

Ctrl-C 与 MCP 请求取消共用 `CancellationToken`。取消后不再领取新的凭据任务；已领取任务在 delay、重试退避、异步尝试和 blocking 超时等待处停止。blocking 线程本身不能被强制中断，调用方停止等待后由监督任务接手 join，因此超时或取消不会提前拆掉该线程持有的 proxy bridge。未开始或被取消的任务计入 `skipped`。每个 target 首次成功且未设置 `--continue-on-success` 时，只取消该 target 的后续尝试，其它 target 继续。

调度层使用 `for_each_concurrent` 实施全局 `--threads` 限流：跨目标与凭据的同时进行尝试数不超过该值。不再使用 `--target-threads` 或单目标信号量。target 探测与凭据尝试重叠执行；探测并发同样不超过 `--threads`，但不占用尝试槽位，也不过滤目标。任务按 credential -> target 惰性生成，成功账号状态按需记录，不会预分配完整的凭据与目标笛卡尔积。`--threads` 和 `--timeout-ms` 必须大于 0。RDP 尝试走 `spawn_blocking`（`run_blocking_with_timeout`），不在模块内加全局互斥锁。

默认情况下，每个 target 命中 1 组成功凭据后会停止该 target 的后续尝试；`--continue-on-success` 用于显式开启继续爆破模式。

`--proxy <PROXY_URL>` 是与 `--version` / `--no-color` 同级的**顶级** CLI 参数（定义在 `Cli` 上，写在协议子命令之前）。`run_protocol` 将其注入到运行时 `CommonArgs.proxy`（`#[arg(skip)]`，非子命令 flag）供各协议模块读取。URL 形式为 `protocol://[username[:password]@]host:port`，协议支持 `http`（HTTP CONNECT）与 `socks5`；用户名/密码可省略。解析与隧道逻辑集中在 `src/proxy.rs`：
- 可注入 stream 的协议（`ssh` / `ftp` / `postgresql` / `rdp` / `vnc` RFB / `memcached` / `activemq` / `rsync` / `kafka` / `nfs` / `telnet`）：SOCKS5 经 `tokio-socks`，HTTP CONNECT 经 `async-http-proxy`（async）或自实现握手（blocking）
- HTTP 系（`http` / `tomcat` / `winrm` / VNC web Basic / `elasticsearch` / `docker` / `kibana` / `grafana` / `prometheus` / `jenkins` / `couchdb` / `clickhouse` / `neo4j` / `etcd` / `influxdb` / `solr` / `minio` / `nacos` / `nexus` / `jboss` / `druid` / `spark` / `hadoop` / `kubelet` / `gitlab` / `harbor` / `weblogic` / `websphere`）：`reqwest::Proxy`（`reqwest` 启用 `socks` feature）；`winrm-rs` 使用 `WinrmConfig.proxy`
- 仅接受 `host:port` 的协议（`mysql` / `redis` / `oracle` / `smb` / `zookeeper` / `mongodb` / `rabbitmq` / `mssql` / `ldap`）：本机 `127.0.0.1:ephemeral` TCP bridge，将客户端连接经代理隧道转发到真实目标；bridge 生命周期与单次 attempt 绑定


代理作用于登录、爆破、目标探测与认证后命令路径。

`--list-protocol` 是与 `--version` / `--no-color` 同级的顶级参数（定义在 `Cli` 上）。执行 `brute --list-protocol` 输出支持的协议名与默认端口（按端口升序）后退出，不打开凭据数据库。`brute --help` 不再列出 48 个协议子命令，改为展示 ASCII 艺术字（无颜色序列）、顶级参数与几个使用示例；协议子命令仍可正常解析（`hide = true`），仅从根 help 中隐藏。

### 目标加载

`TARGET` 支持直接传入多个目标，也支持传入文件路径。目标文件按行读取，忽略空行和以 `#` 开头的注释行。

每个目标 token（含文件中的每一行）若形如 IPv4 CIDR（`a.b.c.d/prefix`），则展开为该前缀内的全部地址，包括网络地址与广播地址。例如 `192.168.10.24/29` 展开为 `192.168.10.24` 至 `192.168.10.31` 共 8 个主机。若形如 IPv4 last-octet range（`a.b.c.d-m`），则在同一 `/24` 内展开，例如 `192.168.10.24-31` 展开为 `192.168.10.24` 至 `192.168.10.31`。主机名、FQDN、裸 IPv4 保持原样。单个 CIDR 最多展开 65536 个地址（IPv4 `/16`），超出则报错。解析集中在 `src/targets.rs`，CLI 与 MCP、全部协议共用 `load_targets`。

**brute 不支持 IPv6。** `TARGET` 不接受 IPv6 地址或 IPv6 CIDR；此类输入会报错并拒绝展开。


## 协议环境测试

`tests/docker/` 下的协议环境只在本地手动运行。`.github/workflows/ci.yml` 与 `release.yml` 不启动这些环境，也不执行 `docker compose`。`scripts/pre_commit_check.sh` 会拒绝把 `tests/docker`、`docker-compose` 或 `docker compose` 写进 workflow。

## Release CI

`.github/workflows/release.yml` 在推送 `v*` 标签后矩阵构建并打包发布资产。每个 target 使用对应平台的 GitHub-hosted runner **原生编译**，不做跨 OS 交叉编译：

| Target | Runner | 说明 | 归档 |
| ------ | ------ | ---- | ---- |
| `x86_64-unknown-linux-musl` | `ubuntu-latest` | Linux musl 静态链接 | `.tar.gz` |
| `x86_64-pc-windows-msvc` | `windows-latest` | Windows 原生 MSVC | `.zip` |
| `aarch64-apple-darwin` | `macos-latest` | Apple Silicon 原生 | `.tar.gz` |

各 target 共用 checkout / toolchain / cache / `cargo build --locked --release` / 打包 / artifact 上传步骤；打包脚本统一 `shell: bash`。Linux 额外安装 apt 依赖。Windows MSVC 因 `openssl` vendored 源码编译需要完整 Perl 与 NASM：安装 NASM，并将镜像自带的 Strawberry Perl 前置到 `PATH`；**构建步骤使用 `pwsh`**，避免 `shell: bash` 优先命中 Git/MSYS 残缺 `perl`（会报缺少 `Locale::Maketext::Simple`）。`publish` job 在 `ubuntu-latest` 汇总 artifact、生成 `SHA256SUMS.txt` 与 release notes，再通过 `softprops/action-gh-release` 发布。

### 局域网 Gitea CI

通过局域网 Gitea 仓库（配置在 `scripts/ci.env` 中，默认 `brute-ci`）在本地/局域网 runner 上触发 Linux 与 Windows 原生验证编译：

- `scripts/ci.env`：集中存放项目相关的 CI 变量（`GITEA_REPO`、分支、workflow 名称/文件、缓存目录、日志路径与轮询参数），支持外部环境变量覆盖；使 `linux_ci_loop.sh` 与 `win_ci_loop.sh` 可无修改复用到其它项目。
- `scripts/linux_ci_loop.sh`：自动加载 `scripts/ci.env`（可用 `CI_ENV_FILE` 覆盖），将工作区快照（遵循 `.gitignore`）强推至 `ci/snapshot-linux`，触发 `.gitea/workflows/linux-build.yml`（`ubuntu-latest`），轮询等待运行完成并保存日志到 `/tmp/linux-ci.log`。
- `scripts/win_ci_loop.sh`：自动加载 `scripts/ci.env`（可用 `CI_ENV_FILE` 覆盖），将工作区快照强推至 `ci/snapshot`，触发 `.gitea/workflows/windows-build.yml`（`windows-host`，`x86_64-pc-windows-msvc` + `sccache`），轮询等待运行完成并保存日志到 `/tmp/win-ci.log`。

运行前需配置环境变量 `GITEA_URL`、`GITEA_USER`、`GITEA_TOKEN`。

## 输出前缀

控制台固定前缀仅显示协议、目标和端口；协议专属的探测信息使用独立输出行，避免不可靠或重复的通用主机名列。

SMB 目标级探测在服务响应时输出独立 `[*]` 行；后续可在解析 NTLM TargetInfo 后补充 `name:` / `domain:`。
