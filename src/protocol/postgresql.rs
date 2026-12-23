//! PostgreSQL login attempts.

use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio_postgres::tls::{MakeTlsConnect, TlsConnect};
use tokio_postgres::{Config, NoTls, SimpleQueryMessage};
use tokio_postgres_rustls::MakeRustlsConnect;

use super::{AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule};
use crate::cli::PgSslMode;

/// PostgreSQL attempt errors split auth/connect failures from post-auth command failures.
type PostgreSqlAttemptError = crate::protocol::http_attempt::HttpAttemptFailure;

/// PostgreSQL module configuration.
#[derive(Debug, Clone)]
pub struct PostgreSqlModule {
    ssl_mode: PgSslMode,
}

impl PostgreSqlModule {
    /// Creates a new PostgreSQL module instance.
    pub fn new(_timeout_ms: u64, ssl_mode: PgSslMode) -> Self {
        Self { ssl_mode }
    }
}

/// Certificate verifier for scanner-style PostgreSQL TLS negotiation.
#[derive(Debug)]
struct AcceptAnyCertificate;

impl ServerCertVerifier for AcceptAnyCertificate {
    /// Accepts any server certificate so self-signed database certificates do not hide auth results.
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    /// Accepts TLS 1.2 handshake signatures after certificate verification is bypassed.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    /// Accepts TLS 1.3 handshake signatures after certificate verification is bypassed.
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    /// Returns the signature algorithms supported by the rustls client verifier.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

#[async_trait]
impl BruteModule for PostgreSqlModule {
    fn name(&self) -> &'static str {
        "postgresql"
    }

    async fn attempt(&self, ctx: &AttemptContext) -> AttemptOutcome {
        let host = ctx.target_host.clone();
        let port = ctx.port();
        let proxy = ctx.target.proxy.clone();
        let mut config = Config::new();
        config.host(&host);
        config.port(port);
        config.user(ctx.credential.username.as_deref().unwrap_or_default());
        config.password(ctx.credential.password.as_deref().unwrap_or_default());
        config.dbname("postgres");
        let command = ctx.execute.clone();
        let ssl_mode = self.ssl_mode;

        let attempt = async move {
            match ssl_mode {
                PgSslMode::Disable => {
                    let connected = connect_postgres_with_retry(
                        &config,
                        || open_postgres_stream(&host, port, proxy.as_ref()),
                        || Ok(NoTls),
                    )
                    .await?;
                    match connected {
                        Some((client, connection)) => {
                            tokio::spawn(async move {
                                let _ = connection.await;
                            });
                            run_postgres_query(client, command).await
                        }
                        None => Ok(finish_authenticated_without_db(command)),
                    }
                }
                PgSslMode::Require | PgSslMode::VerifyFull => {
                    let connected = connect_postgres_with_retry(
                        &config,
                        || open_postgres_stream(&host, port, proxy.as_ref()),
                        || build_rustls_connect(&host, ssl_mode),
                    )
                    .await?;
                    match connected {
                        Some((client, connection)) => {
                            tokio::spawn(async move {
                                let _ = connection.await;
                            });
                            run_postgres_query(client, command).await
                        }
                        None => Ok(finish_authenticated_without_db(command)),
                    }
                }
            }
        };

        crate::protocol::http_attempt::run_http_attempt(
            ctx.timeout(),
            "postgresql",
            || "PostgreSQL access!".to_string(),
            attempt,
        )
        .await
    }
}

/// Opens a TCP connection to PostgreSQL, routing through `--proxy` when configured.
///
/// # Parameters
///
/// - `host`: Target PostgreSQL hostname or IPv4 address.
/// - `port`: Target PostgreSQL TCP port.
/// - `proxy`: Optional outbound HTTP CONNECT or SOCKS5 proxy configuration.
///
/// # Returns
///
/// An established [`tokio::net::TcpStream`] ready for PostgreSQL startup negotiation.
///
/// # Errors
///
/// Returns [`PostgreSqlAttemptError::Transport`] when direct TCP connect or proxy tunneling fails.
///
/// # Examples
///
/// ```ignore
/// let stream = open_postgres_stream("127.0.0.1", 5432, None).await?;
/// ```
async fn open_postgres_stream(
    host: &str,
    port: u16,
    proxy: Option<&crate::proxy::ProxyConfig>,
) -> Result<tokio::net::TcpStream, PostgreSqlAttemptError> {
    match proxy {
        Some(proxy) => crate::proxy::connect_async(proxy, host, port)
            .await
            .map_err(PostgreSqlAttemptError::Transport),
        None => tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(|err| PostgreSqlAttemptError::Transport(err.to_string())),
    }
}

/// Builds a single-attempt rustls `TlsConnect` state for the target host.
///
/// # Parameters
///
/// - `host`: Server hostname passed to SNI / certificate verification.
/// - `ssl_mode`: Configured PostgreSQL TLS verification level (`Require` or `VerifyFull`).
///
/// # Returns
///
/// A [`TlsConnect`] value created from the cached [`MakeRustlsConnect`] configuration.
///
/// # Errors
///
/// Returns [`PostgreSqlAttemptError::Transport`] when `host` is rejected as a TLS server name.
///
/// # Examples
///
/// ```ignore
/// let tls = build_rustls_connect("db.example.com", PgSslMode::Require)?;
/// ```
fn build_rustls_connect(
    host: &str,
    ssl_mode: PgSslMode,
) -> Result<
    <MakeRustlsConnect as MakeTlsConnect<tokio::net::TcpStream>>::TlsConnect,
    PostgreSqlAttemptError,
> {
    let mut maker = tls_connector(ssl_mode);
    <MakeRustlsConnect as MakeTlsConnect<tokio::net::TcpStream>>::make_tls_connect(&mut maker, host)
        .map_err(|err| PostgreSqlAttemptError::Transport(err.to_string()))
}

/// Connects to PostgreSQL (`postgres` database first) and retries against `template1` on `3D000`.
///
/// Both the initial connection and any `template1` retry invoke `make_stream`, ensuring
/// configured `--proxy` tunnels are preserved across retries.
///
/// # Parameters
///
/// - `config`: Connection configuration initially targeting the `postgres` catalog.
/// - `make_stream`: Async factory opening a fresh TCP or proxied stream per attempt.
/// - `make_tls`: Factory producing the per-connection [`TlsConnect`] instance (`NoTls` or rustls).
///
/// # Returns
///
/// - `Ok(Some((client, connection)))` when a usable session is established.
/// - `Ok(None)` when password authentication succeeded but the user lacks `CONNECT` privilege
///   (`SQLSTATE 42501`), leaving no active database session.
///
/// # Errors
///
/// Returns [`PostgreSqlAttemptError::Auth`] for `28*` authorization/authentication SQLSTATEs,
/// and [`PostgreSqlAttemptError::Transport`] for I/O, TLS, or non-auth server errors.
///
/// # Examples
///
/// ```ignore
/// let session = connect_postgres_with_retry(
///     &config,
///     || open_postgres_stream("127.0.0.1", 5432, None),
///     || Ok(tokio_postgres::NoTls),
/// )
/// .await?;
/// ```
async fn connect_postgres_with_retry<T, MakeStream, StreamFut, MakeTls>(
    config: &Config,
    mut make_stream: MakeStream,
    mut make_tls: MakeTls,
) -> Result<
    Option<(
        tokio_postgres::Client,
        tokio_postgres::Connection<tokio::net::TcpStream, T::Stream>,
    )>,
    PostgreSqlAttemptError,
>
where
    T: TlsConnect<tokio::net::TcpStream>,
    MakeStream: FnMut() -> StreamFut,
    StreamFut: std::future::Future<Output = Result<tokio::net::TcpStream, PostgreSqlAttemptError>>,
    MakeTls: FnMut() -> Result<T, PostgreSqlAttemptError>,
{
    let stream = make_stream().await?;
    let tls = make_tls()?;
    match config.connect_raw(stream, tls).await {
        Ok(connected) => Ok(Some(connected)),
        Err(err) => match postgres_sqlstate(&err) {
            Some(sqlstate) => match pg_connect_step(&sqlstate, "postgres") {
                PgConnectStep::RetryTemplate1 => {
                    let mut retry = config.clone();
                    retry.dbname("template1");
                    let retry_stream = make_stream().await?;
                    let retry_tls = make_tls()?;
                    match retry.connect_raw(retry_stream, retry_tls).await {
                        Ok(connected) => Ok(Some(connected)),
                        Err(retry_err) => match postgres_sqlstate(&retry_err) {
                            Some(retry_state) => match pg_connect_step(&retry_state, "template1") {
                                PgConnectStep::Authenticated => Ok(None),
                                PgConnectStep::AuthFailed => {
                                    Err(PostgreSqlAttemptError::Auth(retry_err.to_string()))
                                }
                                PgConnectStep::RetryTemplate1 | PgConnectStep::Transport => {
                                    Err(PostgreSqlAttemptError::Transport(retry_err.to_string()))
                                }
                            },
                            None => Err(PostgreSqlAttemptError::Transport(retry_err.to_string())),
                        },
                    }
                }
                PgConnectStep::Authenticated => Ok(None),
                PgConnectStep::AuthFailed => Err(PostgreSqlAttemptError::Auth(err.to_string())),
                PgConnectStep::Transport => Err(PostgreSqlAttemptError::Transport(err.to_string())),
            },
            None => Err(PostgreSqlAttemptError::Transport(err.to_string())),
        },
    }
}

/// Builds the [`AttemptSuccess`] when authentication was confirmed via `42501` without a session.
///
/// # Parameters
///
/// - `command`: Optional `-x` SQL query requested by the operator.
///
/// # Returns
///
/// Plain [`AttemptSuccess`] when no query was requested, or [`AttemptSuccess::with_command_error`]
/// explaining why `-x` could not run while preserving the verified credential hit.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// let hit = finish_authenticated_without_db(Some("SELECT 1".to_string()));
/// ```
fn finish_authenticated_without_db(command: Option<String>) -> AttemptSuccess {
    match command {
        Some(_) => AttemptSuccess::with_command_error(
            "PostgreSQL access!",
            "postgresql command execution failed: authenticated user lacks CONNECT privilege on database",
        ),
        None => AttemptSuccess::new("PostgreSQL access!"),
    }
}

/// Next connection step after a PostgreSQL database error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgConnectStep {
    /// `3D000` on `postgres`: retry against `template1`.
    RetryTemplate1,
    /// `42501` (`insufficient_privilege`): authentication succeeded, user lacks `CONNECT` privilege.
    Authenticated,
    /// Auth-related SQLSTATE (`28*`).
    AuthFailed,
    /// Transport or unrelated database error.
    Transport,
}

/// Classifies a PostgreSQL connection error by SQLSTATE.
///
/// # Parameters
///
/// - `sqlstate`: Five-character PostgreSQL SQLSTATE code.
/// - `dbname`: Database catalog name that produced the error (`"postgres"` or `"template1"`).
///
/// # Returns
///
/// The [`PgConnectStep`] instructing the caller whether to retry `template1`, record an
/// authenticated hit (`42501`), fail authentication (`28*`), or report a transport error.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::postgresql::{pg_connect_step, PgConnectStep};
///
/// assert_eq!(pg_connect_step("3D000", "postgres"), PgConnectStep::RetryTemplate1);
/// assert_eq!(pg_connect_step("42501", "postgres"), PgConnectStep::Authenticated);
/// assert_eq!(pg_connect_step("42501", "template1"), PgConnectStep::Authenticated);
/// assert_eq!(pg_connect_step("28P01", "postgres"), PgConnectStep::AuthFailed);
/// ```
pub fn pg_connect_step(sqlstate: &str, dbname: &str) -> PgConnectStep {
    if is_invalid_catalog(sqlstate) && dbname == "postgres" {
        PgConnectStep::RetryTemplate1
    } else if is_insufficient_privilege(sqlstate) {
        PgConnectStep::Authenticated
    } else if is_postgres_auth_error(sqlstate) {
        PgConnectStep::AuthFailed
    } else {
        PgConnectStep::Transport
    }
}

/// Extracts the five-character SQLSTATE code from a PostgreSQL server error, if present.
///
/// # Parameters
///
/// - `err`: Error returned by `tokio_postgres`.
///
/// # Returns
///
/// `Some(code)` when the server returned a `DbError`, otherwise `None` for I/O or TLS errors.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// let code = postgres_sqlstate(&err);
/// ```
pub fn postgres_sqlstate(err: &tokio_postgres::Error) -> Option<String> {
    err.as_db_error().map(|db| db.code().code().to_string())
}

/// Reports whether a SQLSTATE belongs to Class 28 (Invalid Authorization Specification).
///
/// # Parameters
///
/// - `sqlstate`: Five-character SQLSTATE code.
///
/// # Returns
///
/// `true` for `28000` (`invalid_authorization_specification`) and `28P01` (`invalid_password`).
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::postgresql::is_postgres_auth_error;
///
/// assert!(is_postgres_auth_error("28P01"));
/// assert!(is_postgres_auth_error("28000"));
/// assert!(!is_postgres_auth_error("53300"));
/// ```
pub fn is_postgres_auth_error(sqlstate: &str) -> bool {
    sqlstate.starts_with("28")
}

/// Reports whether a SQLSTATE means the requested database catalog does not exist.
///
/// # Parameters
///
/// - `sqlstate`: Five-character SQLSTATE code.
///
/// # Returns
///
/// `true` for `3D000` (`invalid_catalog_name`).
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::postgresql::is_invalid_catalog;
///
/// assert!(is_invalid_catalog("3D000"));
/// assert!(!is_invalid_catalog("28P01"));
/// ```
pub fn is_invalid_catalog(sqlstate: &str) -> bool {
    sqlstate == "3D000"
}

/// Reports whether a SQLSTATE means the authenticated user lacks `CONNECT` privilege on the database.
///
/// # Parameters
///
/// - `sqlstate`: Five-character SQLSTATE code.
///
/// # Returns
///
/// `true` for `42501` (`insufficient_privilege`).
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::postgresql::is_insufficient_privilege;
///
/// assert!(is_insufficient_privilege("42501"));
/// assert!(!is_insufficient_privilege("28000"));
/// ```
pub fn is_insufficient_privilege(sqlstate: &str) -> bool {
    sqlstate == "42501"
}

/// Classifies a `tokio_postgres::Error` into authentication failure or transport failure.
///
/// # Parameters
///
/// - `err`: Error returned by `tokio_postgres::Config::connect_raw`.
///
/// # Returns
///
/// [`PostgreSqlAttemptError::Auth`] for Class `28` SQLSTATEs, or
/// [`PostgreSqlAttemptError::Transport`] for other database, I/O, TLS, or protocol errors.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// let classified = classify_postgres_error(err);
/// ```
pub fn classify_postgres_error(err: tokio_postgres::Error) -> PostgreSqlAttemptError {
    if postgres_sqlstate(&err).is_some_and(|code| is_postgres_auth_error(&code)) {
        PostgreSqlAttemptError::Auth(err.to_string())
    } else {
        PostgreSqlAttemptError::Transport(err.to_string())
    }
}

/// Builds a rustls connector matching the requested verification level using cached configs.
///
/// # Parameters
///
/// - `ssl_mode`: Configured PostgreSQL SSL verification mode.
///
/// # Returns
///
/// A [`MakeRustlsConnect`] backed by a cached [`ClientConfig`].
fn tls_connector(ssl_mode: PgSslMode) -> MakeRustlsConnect {
    static VERIFY_FULL_CONFIG: OnceLock<ClientConfig> = OnceLock::new();
    static REQUIRE_CONFIG: OnceLock<ClientConfig> = OnceLock::new();

    let config = match ssl_mode {
        PgSslMode::VerifyFull => VERIFY_FULL_CONFIG.get_or_init(|| {
            ClientConfig::builder()
                .with_root_certificates(system_roots())
                .with_no_client_auth()
        }),
        PgSslMode::Require => REQUIRE_CONFIG.get_or_init(|| {
            let mut config = ClientConfig::builder()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
            config
                .dangerous()
                .set_certificate_verifier(Arc::new(AcceptAnyCertificate));
            config
        }),
        PgSslMode::Disable => {
            unreachable!("disable sslmode must not build a TLS connector")
        }
    };
    MakeRustlsConnect::new(config.clone())
}

/// Returns the bundled Mozilla CA roots used by `verify-full`.
fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// Runs an optional query on an authenticated client and formats the result.
async fn run_postgres_query(
    client: tokio_postgres::Client,
    command: Option<String>,
) -> Result<AttemptSuccess, PostgreSqlAttemptError> {
    let Some(command) = command else {
        return Ok(AttemptSuccess::new("PostgreSQL access!"));
    };
    match client.simple_query(&command).await {
        Ok(messages) => Ok(AttemptSuccess::with_command(
            "PostgreSQL access!",
            format_simple_query_messages(&messages),
        )),
        Err(err) => Ok(AttemptSuccess::with_command_error(
            "PostgreSQL access!",
            format!("postgresql command execution failed: {err}"),
        )),
    }
}

/// Formats PostgreSQL simple-query output into a compact preview.
fn format_simple_query_messages(messages: &[SimpleQueryMessage]) -> String {
    let rows = messages
        .iter()
        .filter_map(|message| match message {
            SimpleQueryMessage::Row(row) => Some(
                row.columns()
                    .iter()
                    .enumerate()
                    .map(|(index, column)| {
                        let value = row.get(index).unwrap_or("<null>");
                        format!("{}={}", column.name(), value)
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            _ => None,
        })
        .take(10)
        .collect::<Vec<_>>();

    if rows.is_empty() {
        "0 row(s) returned".to_string()
    } else {
        format!("{} row(s) returned\n{}", rows.len(), rows.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::PostAuthResult;

    #[test]
    fn pg_connect_step_classifies_catalog_privilege_auth_and_transport() {
        assert_eq!(
            pg_connect_step("3D000", "postgres"),
            PgConnectStep::RetryTemplate1
        );
        assert_eq!(
            pg_connect_step("3D000", "template1"),
            PgConnectStep::Transport
        );
        assert_eq!(
            pg_connect_step("42501", "postgres"),
            PgConnectStep::Authenticated
        );
        assert_eq!(
            pg_connect_step("42501", "template1"),
            PgConnectStep::Authenticated
        );
        assert_eq!(
            pg_connect_step("28P01", "postgres"),
            PgConnectStep::AuthFailed
        );
        assert_eq!(
            pg_connect_step("28000", "template1"),
            PgConnectStep::AuthFailed
        );
        assert_eq!(
            pg_connect_step("53300", "postgres"),
            PgConnectStep::Transport
        );
    }

    #[test]
    fn authenticated_without_db_preserves_command_failure_notice() {
        let plain = finish_authenticated_without_db(None);
        assert_eq!(plain.message, "PostgreSQL access!");
        assert!(plain.post_auth_result.is_none());

        let with_cmd = finish_authenticated_without_db(Some("SELECT 1".to_string()));
        assert_eq!(with_cmd.message, "PostgreSQL access!");
        match with_cmd.post_auth_result {
            Some(PostAuthResult::Failed(err)) => {
                assert!(err.contains("CONNECT privilege"), "{err}");
            }
            other => panic!("expected post-auth command failure, got {other:?}"),
        }
    }
}
