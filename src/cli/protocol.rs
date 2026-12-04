//! Protocol subcommand definitions and protocol metadata.

use clap::{Subcommand, ValueEnum};

use super::{
    CommonArgs, ExecuteArgs, HttpArgs, HttpExecuteArgs, HttpUrlScheme, OracleArgs, PostgresArgs,
    RsyncArgs, SmbArgs, TomcatArgs, WinrmArgs, WinrmShellType, default_http_url_scheme,
};

/// Supported protocol subcommands.
#[derive(Debug, Subcommand)]
pub enum ProtocolArgs {
    #[command(
        hide = true,
        about = "own stuff using SSH",
        override_usage = "brute ssh <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute ssh 192.168.5.5 -u admin -p 123456 -x 'id'"
    )]
    Ssh(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using FTP",
        override_usage = "brute ftp <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute ftp 192.168.5.5 -u admin -p 123456 -x 'PWD'"
    )]
    Ftp(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using MYSQL",
        override_usage = "brute mysql <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute mysql 192.168.5.5 -u root -p 123456 -x 'show databases;'"
    )]
    Mysql(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using POSTGRESQL",
        override_usage = "brute postgresql <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute postgresql 192.168.5.5 -u postgres -p 123456 -x 'select version();'\n  brute postgresql 192.168.5.5 -u postgres -p 123456 --sslmode verify-full"
    )]
    Postgresql(PostgresArgs),

    #[command(
        hide = true,
        about = "own stuff using REDIS",
        override_usage = "brute redis <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute redis 192.168.5.5 -u '' -p 123456 -x 'INFO server'"
    )]
    Redis(ExecuteArgs),

    #[command(
        hide = true,
        name = "tomcat-manager",
        visible_alias = "tomcat",
        about = "own stuff using TOMCAT MANAGER",
        override_usage = "brute tomcat-manager <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute tomcat 192.168.5.5 -u tomcat -p s3cret --path /manager/html"
    )]
    Tomcat(TomcatArgs),

    #[command(
        hide = true,
        about = "own stuff using SMB",
        override_usage = "brute smb <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute smb 192.168.5.5 -u admin -p 123456\n  brute smb 192.168.5.5 -u admin -p 123456 --shares"
    )]
    Smb(SmbArgs),

    #[command(
        hide = true,
        about = "own stuff using RDP",
        override_usage = "brute rdp <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute rdp 192.168.5.5 -u admin -p 123456"
    )]
    Rdp(CommonArgs),

    #[command(
        hide = true,
        about = "own stuff using WINRM",
        override_usage = "brute winrm <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute winrm 192.168.5.5 -u admin -p 123456\n  brute winrm 192.168.5.5 -u admin -p 123456 -x 'whoami'\n  brute winrm 192.168.5.5 -u admin -p 123456 --shell-type cmd -x 'whoami'\n  brute winrm 192.168.5.5 -u admin -p 123456 --shell-type powershell\n  brute winrm 192.168.5.5 -u admin -p 123456 --shell-type cmd -x @script.bat\n  brute winrm 192.168.5.5 -u admin -p 123456 -x @script.ps1"
    )]
    Winrm(WinrmArgs),

    #[command(
        hide = true,
        about = "own stuff using ORACLE",
        override_usage = "brute oracle <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute oracle cloud.home.lab -u APPUSER -p PASSWORD --service-name XE -x 'select * from dual'\n  brute oracle cloud.home.lab -u users.txt -p pass.txt --service-name services.txt\n  brute oracle cloud.home.lab -u users.txt -p pass.txt --sid sids.txt"
    )]
    Oracle(OracleArgs),

    #[command(
        hide = true,
        about = "own stuff using HTTP Basic Auth",
        override_usage = "brute http <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute http 192.168.10.5 -u admin -p 123456 --path /\n  brute http 192.168.10.5 -u users.txt -p pass.txt --port 8080 --path /manager/html --threads 16\n  brute http 192.168.10.5 -u admin -p secret --protocol https --port 8443 --path /"
    )]
    Http(HttpArgs),

    #[command(
        hide = true,
        about = "own stuff using VNC",
        override_usage = "brute vnc <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute vnc 192.168.10.5 -u '' -p 123456\n  brute vnc 192.168.10.5 -u users.txt -p pass.txt --port 5900 --threads 16"
    )]
    Vnc(CommonArgs),

    #[command(
        hide = true,
        about = "own stuff using ZOOKEEPER",
        visible_alias = "zk",
        override_usage = "brute zookeeper <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute zookeeper 192.168.5.10 -u zkadmin -p 'zkadmin_pass'\n  brute zookeeper 192.168.5.10 -u '' -p ''\n  brute zookeeper 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute zookeeper 192.168.5.10 -u zkadmin -p 'zkadmin_pass' -x 'ls /'"
    )]
    Zookeeper(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using MEMCACHED",
        visible_alias = "memcache",
        override_usage = "brute memcached <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute memcached 192.168.5.10 -u admin -p 'memcached_pass'\n  brute memcached 192.168.5.10 -u '' -p ''\n  brute memcached 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute memcached 192.168.5.10 -u admin -p 'memcached_pass' -x 'stats'"
    )]
    Memcached(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using MONGODB",
        visible_alias = "mongo",
        override_usage = "brute mongodb <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute mongodb 192.168.5.10 -u admin -p 'mongodb_pass'\n  brute mongodb 192.168.5.10 -u '' -p ''\n  brute mongodb 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute mongodb 192.168.5.10 -u admin -p 'mongodb_pass' -x 'listDatabases'"
    )]
    Mongodb(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using ELASTICSEARCH",
        visible_alias = "es",
        override_usage = "brute elasticsearch <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute elasticsearch 192.168.5.10 -u elastic -p 'elastic_pass'\n  brute elasticsearch 192.168.5.10 -u '' -p ''\n  brute elasticsearch 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute elasticsearch 192.168.5.10 -u elastic -p 'elastic_pass' -x 'indices'"
    )]
    Elasticsearch(HttpExecuteArgs),

    #[command(
        hide = true,
        name = "docker",
        visible_alias = "docker-api",
        about = "own stuff using DOCKER API",
        override_usage = "brute docker <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute docker 192.168.5.10 -u '' -p ''\n  brute docker 192.168.5.10 -u admin -p 'docker_pass'\n  brute docker 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute docker 192.168.5.10 -u '' -p '' -x 'containers'"
    )]
    Docker(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using SNMP",
        override_usage = "brute snmp <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute snmp 192.168.5.10 -u '' -p public\n  brute snmp 192.168.5.10 -u '' -p ''\n  brute snmp 192.168.5.10 -u '' -p communities.txt --continue-on-success\n  brute snmp 192.168.5.10 -u '' -p secret -x sysName"
    )]
    Snmp(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using ACTIVEMQ",
        visible_alias = "amq",
        override_usage = "brute activemq <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute activemq 192.168.5.10 -u admin -p admin\n  brute activemq 192.168.5.10 -u '' -p ''\n  brute activemq 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute activemq 192.168.5.10 -u admin -p admin -x 'hello'"
    )]
    Activemq(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using RABBITMQ",
        visible_alias = "amqp",
        override_usage = "brute rabbitmq <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute rabbitmq 192.168.5.10 -u admin -p 'rabbit_pass'\n  brute rabbitmq 192.168.5.10 -u '' -p ''\n  brute rabbitmq 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute rabbitmq 192.168.5.10 -u admin -p 'rabbit_pass' -x brute"
    )]
    Rabbitmq(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using RSYNC",
        override_usage = "brute rsync <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute rsync 192.168.5.10 -u admin -p secret\n  brute rsync 192.168.5.10 -u '' -p '' --module files\n  brute rsync 192.168.5.10 -u users.txt -p pass.txt --module files --threads 8"
    )]
    Rsync(RsyncArgs),

    #[command(
        hide = true,
        about = "own stuff using MSSQL",
        visible_alias = "sqlserver",
        override_usage = "brute mssql <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute mssql 192.168.5.10 -u sa -p 'Your_password1'\n  brute mssql 192.168.5.10 -u sa -p 'Your_password1' -x 'SELECT @@VERSION'"
    )]
    Mssql(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using KAFKA",
        override_usage = "brute kafka <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute kafka 192.168.5.10 -u admin -p kafka_pass\n  brute kafka 192.168.5.10 -u admin -p kafka_pass -x metadata"
    )]
    Kafka(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using KIBANA",
        override_usage = "brute kibana <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute kibana 192.168.5.10 -u elastic -p changeme\n  brute kibana 192.168.5.10 -u elastic -p changeme -x status"
    )]
    Kibana(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using NFS",
        override_usage = "brute nfs <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute nfs 192.168.5.10 -u '' -p ''\n  brute nfs 192.168.5.10 -u 0 -p '' -x dump"
    )]
    Nfs(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using TELNET",
        override_usage = "brute telnet <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute telnet 192.168.5.10 -u admin -p telnet_pass\n  brute telnet 192.168.5.10 -u '' -p ''\n  brute telnet 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute telnet 192.168.5.10 -u admin -p telnet_pass -x id"
    )]
    Telnet(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using LDAP",
        override_usage = "brute ldap <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute ldap 192.168.5.10 -u 'cn=admin,dc=example,dc=org' -p ldap_pass\n  brute ldap 192.168.5.10 -u '' -p ''\n  brute ldap 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute ldap 192.168.5.10 -u 'cn=admin,dc=example,dc=org' -p ldap_pass -x whoami"
    )]
    Ldap(ExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using GRAFANA",
        override_usage = "brute grafana <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute grafana 192.168.5.10 -u admin -p grafana_pass\n  brute grafana 192.168.5.10 -u '' -p ''\n  brute grafana 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute grafana 192.168.5.10 -u admin -p grafana_pass -x org"
    )]
    Grafana(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using PROMETHEUS",
        visible_alias = "prom",
        override_usage = "brute prometheus <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute prometheus 192.168.5.10 -u admin -p prometheus_pass\n  brute prometheus 192.168.5.10 -u '' -p ''\n  brute prometheus 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute prometheus 192.168.5.10 -u admin -p prometheus_pass -x query"
    )]
    Prometheus(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using JENKINS",
        override_usage = "brute jenkins <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute jenkins 192.168.5.10 -u admin -p jenkins_pass\n  brute jenkins 192.168.5.10 -u '' -p ''\n  brute jenkins 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute jenkins 192.168.5.10 -u admin -p jenkins_pass -x whoami"
    )]
    Jenkins(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using COUCHDB",
        visible_alias = "couch",
        override_usage = "brute couchdb <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute couchdb 192.168.5.10 -u admin -p couch_pass\n  brute couchdb 192.168.5.10 -u '' -p ''\n  brute couchdb 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute couchdb 192.168.5.10 -u admin -p couch_pass -x dbs"
    )]
    Couchdb(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using CLICKHOUSE",
        visible_alias = "ch",
        override_usage = "brute clickhouse <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute clickhouse 192.168.5.10 -u admin -p click_pass\n  brute clickhouse 192.168.5.10 -u '' -p ''\n  brute clickhouse 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute clickhouse 192.168.5.10 -u admin -p click_pass -x version"
    )]
    Clickhouse(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using NEO4J",
        override_usage = "brute neo4j <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute neo4j 192.168.5.10 -u neo4j -p neo4j_pass\n  brute neo4j 192.168.5.10 -u '' -p ''\n  brute neo4j 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute neo4j 192.168.5.10 -u neo4j -p neo4j_pass -x ping"
    )]
    Neo4j(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using ETCD",
        override_usage = "brute etcd <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute etcd 192.168.5.10 -u root -p etcd_pass\n  brute etcd 192.168.5.10 -u '' -p ''\n  brute etcd 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute etcd 192.168.5.10 -u root -p etcd_pass -x version"
    )]
    Etcd(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using INFLUXDB",
        visible_alias = "influx",
        override_usage = "brute influxdb <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute influxdb 192.168.5.10 -u admin -p influx_pass\n  brute influxdb 192.168.5.10 -u '' -p ''\n  brute influxdb 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute influxdb 192.168.5.10 -u admin -p influx_pass -x dbs"
    )]
    Influxdb(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using SOLR",
        override_usage = "brute solr <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute solr 192.168.5.10 -u solr -p solr_pass\n  brute solr 192.168.5.10 -u '' -p ''\n  brute solr 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute solr 192.168.5.10 -u solr -p solr_pass -x cores"
    )]
    Solr(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using MINIO",
        override_usage = "brute minio <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute minio 192.168.5.10 -u minioadmin -p minio_pass\n  brute minio 192.168.5.10 -u '' -p ''\n  brute minio 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute minio 192.168.5.10 -u minioadmin -p minio_pass -x buckets"
    )]
    Minio(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using NACOS",
        override_usage = "brute nacos <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute nacos 192.168.5.10 -u nacos -p nacos\n  brute nacos 192.168.5.10 -u '' -p ''\n  brute nacos 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute nacos 192.168.5.10 -u nacos -p nacos -x namespaces"
    )]
    Nacos(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using NEXUS",
        override_usage = "brute nexus <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute nexus 192.168.5.10 -u admin -p nexus_pass\n  brute nexus 192.168.5.10 -u '' -p ''\n  brute nexus 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute nexus 192.168.5.10 -u admin -p nexus_pass -x repos"
    )]
    Nexus(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using JBOSS",
        visible_alias = "wildfly",
        override_usage = "brute jboss <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute jboss 192.168.5.10 -u admin -p jboss_pass\n  brute jboss 192.168.5.10 -u '' -p ''\n  brute jboss 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute jboss 192.168.5.10 -u admin -p jboss_pass -x version"
    )]
    Jboss(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using DRUID",
        override_usage = "brute druid <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute druid 192.168.5.10 -u admin -p druid_pass\n  brute druid 192.168.5.10 -u '' -p ''\n  brute druid 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute druid 192.168.5.10 -u admin -p druid_pass -x status"
    )]
    Druid(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using SPARK",
        override_usage = "brute spark <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute spark 192.168.5.10 -u spark -p spark_pass\n  brute spark 192.168.5.10 -u '' -p ''\n  brute spark 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute spark 192.168.5.10 -u spark -p spark_pass -x json"
    )]
    Spark(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using HADOOP",
        visible_alias = "hdfs",
        override_usage = "brute hadoop <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute hadoop 192.168.5.10 -u hdfs -p hadoop_pass\n  brute hadoop 192.168.5.10 -u '' -p ''\n  brute hadoop 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute hadoop 192.168.5.10 -u hdfs -p hadoop_pass -x jmx"
    )]
    Hadoop(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using KUBELET",
        override_usage = "brute kubelet <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute kubelet 192.168.5.10 -u '' -p k8s-token\n  brute kubelet 192.168.5.10 -u '' -p ''\n  brute kubelet 192.168.5.10 -u users.txt -p tokens.txt --threads 8\n  brute kubelet 192.168.5.10 -u '' -p k8s-token -x pods"
    )]
    Kubelet(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using GITLAB",
        override_usage = "brute gitlab <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute gitlab 192.168.5.10 -u root -p gitlab_pass1\n  brute gitlab 192.168.5.10 -u '' -p ''\n  brute gitlab 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute gitlab 192.168.5.10 -u root -p gitlab_pass1 -x user"
    )]
    Gitlab(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using HARBOR",
        override_usage = "brute harbor <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute harbor 192.168.5.10 -u admin -p Harbor12345\n  brute harbor 192.168.5.10 -u '' -p ''\n  brute harbor 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute harbor 192.168.5.10 -u admin -p Harbor12345 -x projects"
    )]
    Harbor(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using WEBLOGIC",
        visible_alias = "wls",
        override_usage = "brute weblogic <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute weblogic 192.168.5.10 -u weblogic -p weblogic_pass1\n  brute weblogic 192.168.5.10 -u '' -p ''\n  brute weblogic 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute weblogic 192.168.5.10 -u weblogic -p weblogic_pass1 -x console"
    )]
    Weblogic(HttpExecuteArgs),

    #[command(
        hide = true,
        about = "own stuff using WEBSPHERE",
        visible_alias = "was",
        override_usage = "brute websphere <TARGET> (-u <USERNAME>... -p <PASSWORD>... | --id <ID>) [OPTIONS] ...",
        after_help = "Example:\n  brute websphere 192.168.5.10 -u wsadmin -p WsbPassw0rd1\n  brute websphere 192.168.5.10 -u '' -p ''\n  brute websphere 192.168.5.10 -u users.txt -p pass.txt --threads 8\n  brute websphere 192.168.5.10 -u wsadmin -p WsbPassw0rd1 -x console"
    )]
    Websphere(HttpExecuteArgs),
}

impl ProtocolArgs {
    /// Returns a shared view over the common options.
    pub fn common(&self) -> &CommonArgs {
        match self {
            Self::Ssh(args)
            | Self::Ftp(args)
            | Self::Mysql(args)
            | Self::Redis(args)
            | Self::Zookeeper(args)
            | Self::Memcached(args)
            | Self::Mongodb(args)
            | Self::Snmp(args)
            | Self::Activemq(args)
            | Self::Rabbitmq(args)
            | Self::Mssql(args)
            | Self::Kafka(args)
            | Self::Nfs(args)
            | Self::Telnet(args)
            | Self::Ldap(args) => &args.common,
            Self::Elasticsearch(args)
            | Self::Docker(args)
            | Self::Kibana(args)
            | Self::Grafana(args)
            | Self::Prometheus(args)
            | Self::Jenkins(args)
            | Self::Couchdb(args)
            | Self::Clickhouse(args)
            | Self::Neo4j(args)
            | Self::Etcd(args)
            | Self::Influxdb(args)
            | Self::Solr(args)
            | Self::Minio(args)
            | Self::Nacos(args)
            | Self::Nexus(args)
            | Self::Jboss(args)
            | Self::Druid(args)
            | Self::Spark(args)
            | Self::Hadoop(args)
            | Self::Kubelet(args)
            | Self::Gitlab(args)
            | Self::Harbor(args)
            | Self::Weblogic(args)
            | Self::Websphere(args) => &args.execute.common,
            Self::Oracle(args) => &args.execute.common,
            Self::Postgresql(args) => &args.execute.common,
            Self::Smb(args) => &args.common,
            Self::Winrm(args) => &args.common,
            Self::Rdp(args) | Self::Vnc(args) => args,
            Self::Tomcat(args) => &args.common,
            Self::Http(args) => &args.common,
            Self::Rsync(args) => &args.common,
        }
    }

    /// Returns a request path for HTTP-like modules.
    pub fn path(&self) -> Option<&str> {
        match self {
            Self::Tomcat(args) => Some(&args.path),
            Self::Http(args) => Some(&args.path),
            Self::Rsync(args) => Some(&args.module),
            _ => None,
        }
    }

    /// Returns the post-authentication command for protocols that support it.
    ///
    /// SMB and RDP do not support `-x` / `--execute`; SMB uses [`ProtocolArgs::shares`] instead.
    pub fn execute(&self) -> Option<&str> {
        match self {
            Self::Ssh(args)
            | Self::Ftp(args)
            | Self::Mysql(args)
            | Self::Redis(args)
            | Self::Zookeeper(args)
            | Self::Memcached(args)
            | Self::Mongodb(args)
            | Self::Snmp(args)
            | Self::Activemq(args)
            | Self::Rabbitmq(args)
            | Self::Mssql(args)
            | Self::Kafka(args)
            | Self::Nfs(args)
            | Self::Telnet(args)
            | Self::Ldap(args) => args.execute.as_deref(),
            Self::Elasticsearch(args)
            | Self::Docker(args)
            | Self::Kibana(args)
            | Self::Grafana(args)
            | Self::Prometheus(args)
            | Self::Jenkins(args)
            | Self::Couchdb(args)
            | Self::Clickhouse(args)
            | Self::Neo4j(args)
            | Self::Etcd(args)
            | Self::Influxdb(args)
            | Self::Solr(args)
            | Self::Minio(args)
            | Self::Nacos(args)
            | Self::Nexus(args)
            | Self::Jboss(args)
            | Self::Druid(args)
            | Self::Spark(args)
            | Self::Hadoop(args)
            | Self::Kubelet(args)
            | Self::Gitlab(args)
            | Self::Harbor(args)
            | Self::Weblogic(args)
            | Self::Websphere(args) => args.execute.execute.as_deref(),
            Self::Oracle(args) => args.execute.execute.as_deref(),
            Self::Postgresql(args) => args.execute.execute.as_deref(),
            Self::Winrm(args) => args.execute.as_deref(),
            _ => None,
        }
    }

    /// Returns the HTTP URL scheme for this command.
    ///
    /// # Parameters
    ///
    /// - `self`: Parsed protocol command.
    ///
    /// # Returns
    ///
    /// Explicit `--protocol` when set. Otherwise [`default_http_url_scheme`]
    /// for the selected protocol. Non-HTTP protocols resolve to `http` and do
    /// not expose the flag.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let scheme = protocol_args.url_scheme();
    /// ```
    pub fn url_scheme(&self) -> HttpUrlScheme {
        let explicit = match self {
            Self::Http(args) => args.scheme.url_scheme,
            Self::Tomcat(args) => args.scheme.url_scheme,
            Self::Elasticsearch(args)
            | Self::Docker(args)
            | Self::Kibana(args)
            | Self::Grafana(args)
            | Self::Prometheus(args)
            | Self::Jenkins(args)
            | Self::Couchdb(args)
            | Self::Clickhouse(args)
            | Self::Neo4j(args)
            | Self::Etcd(args)
            | Self::Influxdb(args)
            | Self::Solr(args)
            | Self::Minio(args)
            | Self::Nacos(args)
            | Self::Nexus(args)
            | Self::Jboss(args)
            | Self::Druid(args)
            | Self::Spark(args)
            | Self::Hadoop(args)
            | Self::Kubelet(args)
            | Self::Gitlab(args)
            | Self::Harbor(args)
            | Self::Weblogic(args)
            | Self::Websphere(args) => args.scheme.url_scheme,
            _ => None,
        };
        explicit.unwrap_or_else(|| default_http_url_scheme(self.protocol()))
    }

    /// Returns the WinRM remote shell type when the protocol is WinRM.
    ///
    /// # Returns
    ///
    /// [`Some`] shell type for `brute winrm ...`; [`None`] for every other protocol.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let shell = protocol_args.shell_type();
    /// ```
    pub fn shell_type(&self) -> Option<WinrmShellType> {
        match self {
            Self::Winrm(args) => args.shell_type,
            _ => None,
        }
    }

    /// Returns whether SMB share enumeration was requested.
    ///
    /// Used by callers that need the flag without matching on [`ProtocolArgs::Smb`].
    ///
    /// # Returns
    ///
    /// `true` only for `brute smb ... --shares`; `false` for every other protocol.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let shares = protocol_args.shares();
    /// ```
    pub fn shares(&self) -> bool {
        matches!(self, Self::Smb(args) if args.shares)
    }
}

/// Supported protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Protocol {
    Ssh,
    Ftp,
    Mysql,
    Postgresql,
    Redis,
    Tomcat,
    Smb,
    Rdp,
    Winrm,
    Oracle,
    Http,
    Vnc,
    Zookeeper,
    Memcached,
    Mongodb,
    Elasticsearch,
    Docker,
    Snmp,
    Activemq,
    Rabbitmq,
    Rsync,
    Mssql,
    Kafka,
    Kibana,
    Nfs,
    Telnet,
    Ldap,
    Grafana,
    Prometheus,
    Jenkins,
    Couchdb,
    Clickhouse,
    Neo4j,
    Etcd,
    Influxdb,
    Kubelet,
    Gitlab,
    Solr,
    Minio,
    Nacos,
    Jboss,
    Nexus,
    Druid,
    Spark,
    Hadoop,
    Harbor,
    Weblogic,
    Websphere,
}

impl Protocol {
    /// Returns the default port associated with a protocol.
    pub fn default_port(self) -> u16 {
        match self {
            Self::Ssh => 22,
            Self::Ftp => 21,
            Self::Mysql => 3306,
            Self::Postgresql => 5432,
            Self::Redis => 6379,
            Self::Tomcat => 8080,
            Self::Http => 80,
            Self::Smb => 445,
            Self::Rdp => 3389,
            Self::Winrm => 5985,
            Self::Oracle => 1521,
            Self::Vnc => 5900,
            Self::Zookeeper => 2181,
            Self::Memcached => 11211,
            Self::Mongodb => 27017,
            Self::Elasticsearch => 9200,
            Self::Docker => 2375,
            Self::Snmp => 161,
            Self::Activemq => 61613,
            Self::Rabbitmq => 5672,
            Self::Rsync => 873,
            Self::Mssql => 1433,
            Self::Kafka => 9092,
            Self::Kibana => 5601,
            Self::Nfs => 2049,
            Self::Telnet => 23,
            Self::Ldap => 389,
            Self::Grafana => 3000,
            Self::Prometheus => 9090,
            Self::Jenkins => 8080,
            Self::Couchdb => 5984,
            Self::Clickhouse => 8123,
            Self::Neo4j => 7474,
            Self::Etcd => 2379,
            Self::Influxdb => 8086,
            Self::Kubelet => 10250,
            Self::Gitlab => 80,
            Self::Solr => 8983,
            Self::Minio => 9001,
            Self::Nacos => 8848,
            Self::Jboss => 9990,
            Self::Nexus => 8081,
            Self::Druid => 8888,
            Self::Spark => 8080,
            Self::Hadoop => 9870,
            Self::Harbor => 80,
            Self::Weblogic => 7001,
            Self::Websphere => 9043,
        }
    }

    /// Returns the stable lowercase protocol name used in storage.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Ftp => "ftp",
            Self::Mysql => "mysql",
            Self::Postgresql => "postgresql",
            Self::Redis => "redis",
            Self::Tomcat => "tomcat",
            Self::Smb => "smb",
            Self::Rdp => "rdp",
            Self::Winrm => "winrm",
            Self::Oracle => "oracle",
            Self::Http => "http",
            Self::Vnc => "vnc",
            Self::Zookeeper => "zookeeper",
            Self::Memcached => "memcached",
            Self::Mongodb => "mongodb",
            Self::Elasticsearch => "elasticsearch",
            Self::Docker => "docker",
            Self::Snmp => "snmp",
            Self::Activemq => "activemq",
            Self::Rabbitmq => "rabbitmq",
            Self::Rsync => "rsync",
            Self::Mssql => "mssql",
            Self::Kafka => "kafka",
            Self::Kibana => "kibana",
            Self::Nfs => "nfs",
            Self::Telnet => "telnet",
            Self::Ldap => "ldap",
            Self::Grafana => "grafana",
            Self::Prometheus => "prometheus",
            Self::Jenkins => "jenkins",
            Self::Couchdb => "couchdb",
            Self::Clickhouse => "clickhouse",
            Self::Neo4j => "neo4j",
            Self::Etcd => "etcd",
            Self::Influxdb => "influxdb",
            Self::Kubelet => "kubelet",
            Self::Gitlab => "gitlab",
            Self::Solr => "solr",
            Self::Minio => "minio",
            Self::Nacos => "nacos",
            Self::Jboss => "jboss",
            Self::Nexus => "nexus",
            Self::Druid => "druid",
            Self::Spark => "spark",
            Self::Hadoop => "hadoop",
            Self::Harbor => "harbor",
            Self::Weblogic => "weblogic",
            Self::Websphere => "websphere",
        }
    }
}

impl ProtocolArgs {
    /// Returns the protocol represented by this subcommand.
    pub fn protocol(&self) -> Protocol {
        match self {
            Self::Ssh(_) => Protocol::Ssh,
            Self::Ftp(_) => Protocol::Ftp,
            Self::Mysql(_) => Protocol::Mysql,
            Self::Postgresql(_) => Protocol::Postgresql,
            Self::Redis(_) => Protocol::Redis,
            Self::Tomcat(_) => Protocol::Tomcat,
            Self::Smb(_) => Protocol::Smb,
            Self::Rdp(_) => Protocol::Rdp,
            Self::Winrm(_) => Protocol::Winrm,
            Self::Oracle(_) => Protocol::Oracle,
            Self::Http(_) => Protocol::Http,
            Self::Vnc(_) => Protocol::Vnc,
            Self::Zookeeper(_) => Protocol::Zookeeper,
            Self::Memcached(_) => Protocol::Memcached,
            Self::Mongodb(_) => Protocol::Mongodb,
            Self::Elasticsearch(_) => Protocol::Elasticsearch,
            Self::Docker(_) => Protocol::Docker,
            Self::Snmp(_) => Protocol::Snmp,
            Self::Activemq(_) => Protocol::Activemq,
            Self::Rabbitmq(_) => Protocol::Rabbitmq,
            Self::Rsync(_) => Protocol::Rsync,
            Self::Mssql(_) => Protocol::Mssql,
            Self::Kafka(_) => Protocol::Kafka,
            Self::Kibana(_) => Protocol::Kibana,
            Self::Nfs(_) => Protocol::Nfs,
            Self::Telnet(_) => Protocol::Telnet,
            Self::Ldap(_) => Protocol::Ldap,
            Self::Grafana(_) => Protocol::Grafana,
            Self::Prometheus(_) => Protocol::Prometheus,
            Self::Jenkins(_) => Protocol::Jenkins,
            Self::Couchdb(_) => Protocol::Couchdb,
            Self::Clickhouse(_) => Protocol::Clickhouse,
            Self::Neo4j(_) => Protocol::Neo4j,
            Self::Etcd(_) => Protocol::Etcd,
            Self::Influxdb(_) => Protocol::Influxdb,
            Self::Kubelet(_) => Protocol::Kubelet,
            Self::Gitlab(_) => Protocol::Gitlab,
            Self::Solr(_) => Protocol::Solr,
            Self::Minio(_) => Protocol::Minio,
            Self::Nacos(_) => Protocol::Nacos,
            Self::Jboss(_) => Protocol::Jboss,
            Self::Nexus(_) => Protocol::Nexus,
            Self::Druid(_) => Protocol::Druid,
            Self::Spark(_) => Protocol::Spark,
            Self::Hadoop(_) => Protocol::Hadoop,
            Self::Harbor(_) => Protocol::Harbor,
            Self::Weblogic(_) => Protocol::Weblogic,
            Self::Websphere(_) => Protocol::Websphere,
        }
    }
}
