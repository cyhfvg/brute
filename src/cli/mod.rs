//! Command-line parsing types.

mod protocol;

pub use protocol::{Protocol, ProtocolArgs};

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// Console output format for protocol and combo runs.
///
/// `text` renders the NetExec-style colored console. `json` prints one
/// pretty-printed report document when the run finishes. `ndjson` streams one
/// JSON object per probe and attempt line as they complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum OutputFormat {
    /// NetExec-style colored console output.
    #[default]
    Text,
    /// Single pretty-printed JSON report document.
    Json,
    /// One JSON object per line, streamed as attempts complete.
    Ndjson,
}

/// File format for `-o/--output`.
///
/// Only successful credentials are written; the file is a fresh export of the
/// run's hits and does not replace the SQLite credential store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum OutputFileFormat {
    /// JSON array of [`crate::engine::AttemptRecord`] values.
    #[default]
    Json,
    /// CSV with a header row and one success per line.
    Csv,
    /// One `protocol://user:pass@host:port` line per success.
    Text,
}

/// Root CLI definition.
#[derive(Debug, Parser)]
#[command(
    name = "brute",
    version,
    author = "cyhfvg <https://github.com/cyhfvg/brute>",
    about = "A multi-protocol credential attack and login verification utility",
    help_template = "\
{before-help}{about-with-newline}\
_      _ __   _   _  _       ___\n\
| |__  | '__| | | | || |_    / _ \\\n\
| '_ \\ | |    | | | || __|  |  __/\n\
| |_) ||_|    | |_| || |_    \\___|\n\
|_.__/         \\___/  \\__|\n\
\n\
Author: {author-with-newline}\
{usage-heading} {usage}\n\
\n\
{all-args}\
{after-help}",
    after_help = "Examples:\n  \
brute ssh 192.168.5.5 -u admin -p 123456\n  \
brute ftp 192.168.5.5 -u users.txt -p pass.txt --threads 16\n  \
brute combo connections.txt --threads 32\n  \
brute --list-protocol",
    subcommand_value_name = "COMMAND",
    subcommand_help_heading = "commands"
)]
pub struct Cli {
    /// Disable ANSI colors in the terminal output.
    #[arg(long)]
    pub no_color: bool,

    /// Console output format: `text`, `json`, or `ndjson`.
    ///
    /// `json` and `ndjson` suppress colored output so the result can be piped
    /// to scripts. `json` emits one pretty-printed report at the end; `ndjson`
    /// streams one JSON object per probe/attempt line.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Write successful credentials to a file, replacing any existing file.
    ///
    /// Only hits are exported; the SQLite credential store remains the source
    /// of truth. Format is selected by `--output-format`.
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Format for `--output`: `json`, `csv`, or `text`.
    #[arg(long, value_enum, default_value_t = OutputFileFormat::Json, requires = "output")]
    pub output_format: OutputFileFormat,

    /// Outbound proxy URL: `http://[user[:pass]@]host:port` or `socks5://[user[:pass]@]host:port`.
    ///
    /// Applies to login, spray, probe, and post-auth command paths for every protocol module.
    /// Username and password may be omitted for unauthenticated proxies.
    #[arg(long = "proxy", value_name = "PROXY_URL", value_parser = crate::proxy::parse_proxy_url)]
    pub proxy: Option<crate::proxy::ProxyConfig>,

    /// List supported protocols and their default ports, then exit.
    #[arg(long = "list-protocol")]
    pub list_protocol: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Top-level command groups.
#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)] // ProtocolArgs carries full CommonArgs.
pub enum Command {
    #[command(flatten)]
    Protocol(ProtocolArgs),
    #[command(about = "Manage credential workspaces")]
    Workspace(WorkspaceArgs),
    /// Manage saved credentials.
    Creds(CredsArgs),
    /// Verify paired connection URLs from a file, stdin, or inline list.
    #[command(
        visible_alias = "urls",
        about = "Verify paired connection URLs from a file or inline list",
        after_help = "Each source is a UTF-8 file (one URL per line), `-` for stdin, or an inline URL.\n\
Blank lines and lines starting with # are ignored.\n\
\n\
Format: scheme://[username[:password]@]host[:port][/path][?query]\n\
A missing username, an empty username, and an empty password are still attempted.\n\
A missing or empty port uses the protocol default. https with no port uses 443.\n\
Passwords may contain ':' and '@'. Percent-encoded userinfo is decoded. '+' is not a space.\n\
Oracle requires ?service=NAME or ?sid=SID. IPv6 is rejected.\n\
\n\
Examples:\n  \
brute combo connections.txt --threads 32\n  \
brute urls 'ssh://root:password@192.168.5.1:22' 'ssh://:@192.168.5.2'\n  \
brute urls 'ssh://root:@192.168.5.1' 'https://admin:secret@10.0.0.9/admin'"
    )]
    Combo(ComboArgs),
    #[command(about = "Start the MCP stdio server for LLM tool use")]
    Mcp,
}

/// Sources and shared options for `brute combo`.
#[derive(Debug, Clone, Args)]
pub struct ComboArgs {
    /// Connection URL file(s), `-` for stdin, and/or inline `scheme://...` values.
    #[arg(required = true, num_args = 1.., value_name = "FILE_OR_URL")]
    pub sources: Vec<String>,
    /// Concurrent attempt cap within each protocol group.
    #[arg(long, default_value_t = 16, value_parser = parse_positive_usize)]
    pub threads: usize,
    /// Extra attempts after a transient transport error. Auth failures and lockouts are not retried.
    #[arg(long, default_value_t = 3)]
    pub retries: usize,
    /// Timeout per attempt in milliseconds.
    #[arg(long, default_value_t = 5000, value_parser = parse_positive_u64)]
    pub timeout_ms: u64,
    /// Fixed wait before each credential attempt, in milliseconds.
    #[arg(long = "delay", default_value_t = 0)]
    pub delay_ms: u64,
    /// Inclusive extra random wait added to `--delay`, in milliseconds.
    #[arg(long = "jitter", default_value_t = 0)]
    pub jitter_ms: u64,
    /// Continue a host:port after the first success.
    #[arg(long)]
    pub continue_on_success: bool,
    /// Execute a command after a successful login on protocols that support `-x`.
    #[arg(short = 'x', long = "execute", value_name = "COMMAND")]
    pub execute: Option<String>,
    /// Enumerate SMB shares after a successful login.
    #[arg(long)]
    pub shares: bool,
    /// WinRM shell type: `cmd` or `powershell`.
    #[arg(long, value_enum)]
    pub shell_type: Option<WinrmShellType>,
}

/// Parses a strictly positive concurrency value.
fn parse_positive_usize(value: &str) -> Result<usize, String> {
    value
        .parse()
        .map_err(|_| format!("{value:?} is not a valid positive integer"))
        .and_then(|parsed: usize| {
            (parsed > 0)
                .then_some(parsed)
                .ok_or_else(|| "value must be at least 1".to_string())
        })
}

/// Parses a strictly positive timeout in milliseconds.
fn parse_positive_u64(value: &str) -> Result<u64, String> {
    value
        .parse()
        .map_err(|_| format!("{value:?} is not a valid positive integer"))
        .and_then(|parsed: u64| {
            (parsed > 0)
                .then_some(parsed)
                .ok_or_else(|| "value must be at least 1".to_string())
        })
}

/// Credential traversal order for username x password cartesian expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum CredentialOrder {
    /// Iterate usernames first, then passwords (`username × password`).
    #[default]
    UsernameFirst,
    /// Iterate passwords first, then usernames (`password × username`).
    ///
    /// Useful for password-spray and cross-host password-reuse detection, where
    /// hitting a shared password across hosts converges faster.
    PasswordFirst,
}

/// Common options shared by all protocols.
#[derive(Debug, Clone, Args)]
pub struct CommonArgs {
    /// Target IPv4 address(es), IPv4 CIDR(s), hostname(s), FQDN(s), or file path(s) containing those values.
    #[arg(required = true, num_args = 1.., value_name = "TARGET")]
    pub targets: Vec<String>,
    /// Username(s) or file path(s) containing usernames; required unless --id is used.
    #[arg(
        short = 'u',
        long = "username",
        required_unless_present = "credential_id",
        conflicts_with = "credential_id",
        num_args = 1..,
        value_name = "USERNAME"
    )]
    pub usernames: Vec<String>,
    /// Password(s) or file path(s) containing passwords; required unless --id is used.
    #[arg(
        short = 'p',
        long = "password",
        required_unless_present = "credential_id",
        conflicts_with = "credential_id",
        num_args = 1..,
        value_name = "PASSWORD"
    )]
    pub passwords: Vec<String>,
    /// Saved credential id from the current workspace.
    #[arg(long = "id", value_name = "ID", conflicts_with_all = ["usernames", "passwords"])]
    pub credential_id: Option<i64>,
    /// Target service port override.
    #[arg(long)]
    pub port: Option<u16>,
    /// Concurrent attempt cap (in-flight logins across all targets and credentials).
    #[arg(long, default_value_t = 16, value_parser = parse_positive_usize)]
    pub threads: usize,
    /// Extra attempts after a transient transport error. Auth failures and lockouts are not retried.
    #[arg(long, default_value_t = 3)]
    pub retries: usize,
    /// Timeout per attempt in milliseconds.
    #[arg(long, default_value_t = 5000, value_parser = parse_positive_u64)]
    pub timeout_ms: u64,
    /// Fixed wait before each credential attempt, in milliseconds.
    #[arg(long = "delay", default_value_t = 0)]
    pub delay_ms: u64,
    /// Inclusive extra random wait added to `--delay`, in milliseconds.
    #[arg(long = "jitter", default_value_t = 0)]
    pub jitter_ms: u64,
    /// Continue authentication attempts even after successes.
    #[arg(long)]
    pub continue_on_success: bool,
    /// Credential traversal order: `username-first` or `password-first`.
    #[arg(long, value_enum, default_value_t = CredentialOrder::UsernameFirst)]
    pub order: CredentialOrder,
    /// Runtime-only outbound proxy injected from top-level `Cli::proxy` (not a subcommand flag).
    #[arg(skip)]
    pub proxy: Option<crate::proxy::ProxyConfig>,
}

/// Common protocol options plus post-authentication command execution.
#[derive(Debug, Clone, Args)]
pub struct ExecuteArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Execute the specified command after a successful login.
    #[arg(short = 'x', long = "execute", value_name = "COMMAND")]
    pub execute: Option<String>,
}

/// Remote shell type used by WinRM command execution and login probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum WinrmShellType {
    /// Run commands through `cmd.exe`.
    Cmd,
    /// Run commands through PowerShell / PSRP (default for `-x` when omitted).
    #[default]
    Powershell,
}

impl WinrmShellType {
    /// Returns the stable lowercase shell-type name used in messages and help text.
    ///
    /// # Returns
    ///
    /// `"cmd"` or `"powershell"`.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// assert_eq!(WinrmShellType::Powershell.as_str(), "powershell");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cmd => "cmd",
            Self::Powershell => "powershell",
        }
    }
}

/// WinRM-specific options: common credentials, post-auth execute, and shell type.
#[derive(Debug, Clone, Args)]
pub struct WinrmArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Execute the specified command after a successful login.
    ///
    /// Prefix with `@` to load a local script file and run its contents remotely
    /// (for example `-x @script.bat` or `-x @script.ps1`).
    #[arg(short = 'x', long = "execute", value_name = "COMMAND")]
    pub execute: Option<String>,
    /// Remote shell for `-x` and for no-`-x` capability probes.
    ///
    /// When omitted with `-x`, defaults to `powershell`. When omitted without `-x`,
    /// login probes powershell first then cmd (short-circuit). When set, only that
    /// shell is used for execute and for no-`-x` probes.
    #[arg(long = "shell-type", value_enum)]
    pub shell_type: Option<WinrmShellType>,
}

/// Oracle-specific options including the required database service identifier.
#[derive(Debug, Clone, Args)]
pub struct OracleArgs {
    #[command(flatten)]
    pub execute: ExecuteArgs,
    /// Oracle Service Name(s) or file path(s) used in Easy Connect syntax.
    ///
    /// Multiple values and wordlist files are expanded with `-u`/`-p` as a full
    /// cartesian product: `service-name × username × password`.
    #[arg(
        long,
        value_name = "SERVICE_NAME",
        required_unless_present = "sid",
        conflicts_with = "sid",
        num_args = 1..,
    )]
    pub service_name: Vec<String>,
    /// Oracle SID(s) or file path(s) used in a full Oracle Net connect descriptor.
    ///
    /// Multiple values and wordlist files are expanded with `-u`/`-p` as a full
    /// cartesian product: `sid × username × password`. Mutually exclusive with
    /// `--service-name`.
    #[arg(
        long,
        value_name = "SID",
        required_unless_present = "service_name",
        conflicts_with = "service_name",
        num_args = 1..,
    )]
    pub sid: Vec<String>,
}

/// PostgreSQL SSL mode for `--sslmode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum PgSslMode {
    /// No TLS; connect in plaintext.
    Disable,
    /// TLS with certificate verification skipped (scanner default).
    #[default]
    Require,
    /// TLS with certificate chain and hostname verification against system roots.
    VerifyFull,
}

/// PostgreSQL-specific options: common credentials, post-auth execute, and SSL mode.
#[derive(Debug, Clone, Args)]
pub struct PostgresArgs {
    #[command(flatten)]
    pub execute: ExecuteArgs,
    /// SSL mode: `disable`, `require`, or `verify-full`.
    ///
    /// `require` encrypts but skips certificate verification (scanner default).
    /// `verify-full` verifies the certificate chain and hostname.
    #[arg(long = "sslmode", value_enum, default_value_t = PgSslMode::Require)]
    pub ssl_mode: PgSslMode,
}

/// SMB-specific options: common credentials plus optional share enumeration.
///
/// SMB intentionally omits `-x` / `--execute`. After a successful login, use
/// `--shares` to list share names and Access permissions.
#[derive(Debug, Clone, Args)]
pub struct SmbArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Enumerate shares and Access permissions after successful authentication.
    #[arg(long)]
    pub shares: bool,
}

/// Options for Apache Tomcat Manager.
#[derive(Debug, Clone, Args)]
pub struct TomcatArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Request path for the Tomcat Manager endpoint.
    #[arg(long, default_value = "/manager/html")]
    pub path: String,
    #[command(flatten)]
    pub scheme: HttpSchemeArgs,
}

/// URL scheme for the HTTP Basic Auth module (`--protocol`).
///
/// Distinct from the top-level CLI protocol selector (`brute http` / `Protocol::Http`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum HttpUrlScheme {
    /// Plain HTTP (`http://`).
    #[default]
    Http,
    /// HTTPS (`https://`); TLS certificate verification is skipped by default.
    Https,
}

impl HttpUrlScheme {
    /// Returns the URL scheme string used in request URLs.
    ///
    /// # Returns
    ///
    /// `"http"` or `"https"`.
    ///
    /// # Examples
    ///
    /// ```
    /// use brute::cli::HttpUrlScheme;
    /// assert_eq!(HttpUrlScheme::Http.as_str(), "http");
    /// assert_eq!(HttpUrlScheme::Https.as_str(), "https");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// Shared optional `--protocol http|https` flag for HTTP-family modules.
#[derive(Debug, Clone, Args, Default)]
pub struct HttpSchemeArgs {
    /// URL scheme: `http` or `https`. HTTPS skips TLS certificate verification.
    ///
    /// Omitted values use the protocol default: `https` for kubelet and websphere, otherwise `http`.
    #[arg(long = "protocol", value_enum)]
    pub url_scheme: Option<HttpUrlScheme>,
}

/// Execute options plus the shared HTTP scheme flag.
#[derive(Debug, Clone, Args)]
pub struct HttpExecuteArgs {
    #[command(flatten)]
    pub execute: ExecuteArgs,
    #[command(flatten)]
    pub scheme: HttpSchemeArgs,
}

/// Returns the URL scheme used when `--protocol` is omitted.
///
/// # Parameters
///
/// - `protocol`: Selected protocol.
///
/// # Returns
///
/// `https` for kubelet and websphere. `http` for every other protocol.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::cli::{HttpUrlScheme, Protocol, default_http_url_scheme};
/// assert_eq!(default_http_url_scheme(Protocol::Kubelet), HttpUrlScheme::Https);
/// assert_eq!(default_http_url_scheme(Protocol::Websphere), HttpUrlScheme::Https);
/// assert_eq!(default_http_url_scheme(Protocol::Jenkins), HttpUrlScheme::Http);
/// ```
pub fn default_http_url_scheme(protocol: Protocol) -> HttpUrlScheme {
    match protocol {
        Protocol::Kubelet | Protocol::Websphere => HttpUrlScheme::Https,
        _ => HttpUrlScheme::Http,
    }
}

/// Options for generic HTTP Basic Auth login and spray.
#[derive(Debug, Clone, Args)]
pub struct HttpArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Request path used for the HTTP Basic Auth GET (default `/`).
    #[arg(long, default_value = "/")]
    pub path: String,
    #[command(flatten)]
    pub scheme: HttpSchemeArgs,
}

/// Options for rsync daemon module login and spray.
#[derive(Debug, Clone, Args)]
pub struct RsyncArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// rsync daemon module name (default `files`).
    #[arg(long, default_value = "files")]
    pub module: String,
}

/// Workspace management command.
#[derive(Debug, Args)]
pub struct WorkspaceArgs {
    #[command(subcommand)]
    pub action: WorkspaceAction,
}

/// Workspace management actions.
#[derive(Debug, Subcommand)]
pub enum WorkspaceAction {
    /// Show the current workspace.
    Current,
    /// Switch to an existing workspace.
    Use {
        /// Workspace name to mark as current.
        name: String,
    },
    /// Create a workspace without switching to it.
    New {
        /// Workspace name to create.
        name: String,
    },
    /// Delete a workspace and its saved credentials.
    Delete {
        /// Workspace name to delete.
        name: String,
    },
    /// List known workspaces.
    List,
}

/// Saved credential command.
#[derive(Debug, Args)]
pub struct CredsArgs {
    #[command(subcommand)]
    pub action: CredsAction,
}

/// Saved credential actions.
#[derive(Debug, Subcommand)]
pub enum CredsAction {
    /// List saved credentials in the current workspace.
    ///
    /// Does not accept `--workspace`. Run `workspace use <NAME>` before listing
    /// credentials that belong to another workspace.
    List(CredsListArgs),
    /// Delete saved credentials in the current workspace.
    ///
    /// Does not accept `--workspace`. Run `workspace use <NAME>` before deleting
    /// credentials that belong to another workspace.
    Delete(CredsDeleteArgs),
    /// Export saved credentials from the current workspace to CSV or JSON.
    Export(CredsExportArgs),
    /// Import saved credentials into the current workspace from CSV or JSON.
    Import(CredsImportArgs),
}

/// Credential import/export file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum CredsFormat {
    /// JSON array of portable credential records.
    #[default]
    Json,
    /// CSV with a header row and one credential per line.
    Csv,
}

/// Options for exporting saved credentials from the current workspace.
#[derive(Debug, Args)]
pub struct CredsExportArgs {
    /// Export format: `json` or `csv`.
    #[arg(long, value_enum, default_value_t = CredsFormat::Json)]
    pub format: CredsFormat,
    /// Destination file, or `-` for stdout.
    #[arg(long, value_name = "FILE")]
    pub output: Option<String>,
}

/// Options for importing saved credentials into the current workspace.
#[derive(Debug, Args)]
pub struct CredsImportArgs {
    /// Source file, or `-` for stdin.
    #[arg(value_name = "FILE")]
    pub source: String,
    /// Import format: `json` or `csv`.
    #[arg(long, value_enum, default_value_t = CredsFormat::Json)]
    pub format: CredsFormat,
}

/// Options for listing saved credentials in the current workspace.
///
/// This command does not accept `--workspace`. It only lists credentials in the
/// workspace selected by `workspace use`.
#[derive(Debug, Args)]
pub struct CredsListArgs {
    /// Protocol filter.
    #[arg(long, value_enum)]
    pub protocol: Option<Protocol>,
    /// Host/IP filter.
    #[arg(long)]
    pub host: Option<String>,
    /// Username filter (exact match).
    #[arg(long)]
    pub username: Option<String>,
    /// Include connection URLs in output.
    #[arg(long)]
    pub conn_url: bool,
}

/// Options for deleting saved credentials in the current workspace.
///
/// This command does not accept `--workspace`. It only deletes credentials in the
/// workspace selected by `workspace use`.
#[derive(Debug, Args)]
pub struct CredsDeleteArgs {
    /// Credential ids to delete.
    #[arg(value_name = "ID", conflicts_with = "all")]
    pub ids: Vec<i64>,
    /// Protocol filter.
    #[arg(long, value_enum, conflicts_with = "all")]
    pub protocol: Option<Protocol>,
    /// Host/IP filter.
    #[arg(long, conflicts_with = "all")]
    pub host: Option<String>,
    /// Delete every saved credential in the current workspace.
    #[arg(long)]
    pub all: bool,
}
