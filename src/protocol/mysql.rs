//! MySQL login attempts.

use async_trait::async_trait;
use mysql::{Conn, OptsBuilder, Row, SslOpts, Value, prelude::Queryable};

use super::{
    AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule, run_blocking_with_timeout,
};

/// MySQL module configuration.
#[derive(Debug, Clone)]
pub struct MySqlModule;

impl MySqlModule {
    /// Creates a new MySQL module instance.
    pub fn new(_timeout_ms: u64) -> Self {
        Self
    }
}

#[async_trait]
impl BruteModule for MySqlModule {
    fn name(&self) -> &'static str {
        "mysql"
    }

    async fn attempt(&self, ctx: &AttemptContext) -> AttemptOutcome {
        let host = ctx.target_host.clone();
        let port = ctx.port();
        let username = ctx.credential.username.clone().unwrap_or_default();
        let password = ctx.credential.password.clone().unwrap_or_default();
        let command = ctx.execute.clone();
        let timeout = ctx.timeout();

        let endpoint = match crate::proxy::resolve_tcp_endpoint(
            ctx.target.proxy.as_ref(),
            &host,
            port,
        )
        .await
        {
            Ok(endpoint) => endpoint,
            Err(err) => {
                return AttemptOutcome::error(format!("mysql proxy bridge failed: {err}"));
            }
        };
        let (connect_host, connect_port, bridge) = endpoint;

        run_blocking_with_timeout(timeout, move || {
            // The bridge must live until the blocking connect returns. Dropping it
            // here closes the local listener while the client may still be connecting.
            let _bridge = bridge;
            // MySQL 8 defaults to caching_sha2_password. Its full-auth flow needs
            // either TLS or a server-provided RSA public key. Negotiate TLS
            // opportunistically (accepting self-signed certificates) so the
            // full-auth path works even when RSA key exchange is disabled.
            let opts = OptsBuilder::default()
                .ip_or_hostname(Some(connect_host))
                .tcp_port(connect_port)
                .user(Some(username))
                .pass(Some(password))
                .prefer_socket(false)
                .stmt_cache_size(Some(0))
                .ssl_opts(Some(
                    SslOpts::default()
                        .with_danger_accept_invalid_certs(true)
                        .with_danger_skip_domain_validation(true),
                ));

            match Conn::new(opts) {
                Ok(mut conn) => {
                    if let Some(command) = command {
                        return AttemptOutcome::Success(execute_mysql_command(&mut conn, &command));
                    }

                    AttemptOutcome::Success(AttemptSuccess::new("MySQL access!"))
                }
                Err(mysql::Error::MySqlError(err)) => match classify_mysql_server_code(err.code) {
                    MysqlServerFault::Auth => {
                        AttemptOutcome::failure(format!("mysql auth failed: {err}"))
                    }
                    MysqlServerFault::Lockout => {
                        AttemptOutcome::lockout(format!("mysql lockout: {err}"))
                    }
                    MysqlServerFault::Reject => {
                        AttemptOutcome::failure(format!("mysql access denied: {err}"))
                    }
                    MysqlServerFault::Transport => {
                        AttemptOutcome::error(format!("mysql transport failed: {err}"))
                    }
                },
                Err(err) => AttemptOutcome::error(format!("mysql transport failed: {err}")),
            }
        })
        .await
    }
}

/// Executes a SQL command after authentication and formats returned rows.
fn execute_mysql_command(conn: &mut Conn, command: &str) -> AttemptSuccess {
    match conn.query::<Row, _>(command) {
        Ok(rows) => AttemptSuccess::with_command("MySQL access!", format_rows(&rows, rows.len())),
        Err(err) => AttemptSuccess::with_command_error(
            "MySQL access!",
            format!("mysql command execution failed: {err}"),
        ),
    }
}

/// Formats MySQL rows for terminal output.
fn format_rows(rows: &[Row], row_count: usize) -> String {
    if rows.is_empty() {
        return "0 row(s) returned".to_string();
    }

    let preview = rows.iter().map(format_row).collect::<Vec<_>>().join("\n");
    format!("{row_count} row(s) returned\n{preview}")
}

fn format_row(row: &Row) -> String {
    row.columns_ref()
        .iter()
        .enumerate()
        .map(|(index, column)| {
            let value = row
                .as_ref(index)
                .map(format_value)
                .unwrap_or_else(|| "<taken>".to_string());
            format!("{}={}", column.name_str(), value)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_value(value: &Value) -> String {
    match value {
        Value::NULL => "NULL".to_string(),
        Value::Bytes(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        Value::Int(value) => value.to_string(),
        Value::UInt(value) => value.to_string(),
        Value::Float(value) => value.to_string(),
        Value::Double(value) => value.to_string(),
        Value::Date(year, month, day, 0, 0, 0, 0) => {
            format!("{year:04}-{month:02}-{day:02}")
        }
        Value::Date(year, month, day, hour, minute, second, 0) => {
            format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
        }
        Value::Date(year, month, day, hour, minute, second, micros) => {
            format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{micros:06}")
        }
        Value::Time(is_negative, days, hours, minutes, seconds, 0) => {
            format_time(*is_negative, *days, *hours, *minutes, *seconds, None)
        }
        Value::Time(is_negative, days, hours, minutes, seconds, micros) => format_time(
            *is_negative,
            *days,
            *hours,
            *minutes,
            *seconds,
            Some(*micros),
        ),
    }
}

fn format_time(
    is_negative: bool,
    days: u32,
    hours: u8,
    minutes: u8,
    seconds: u8,
    micros: Option<u32>,
) -> String {
    let sign = if is_negative { "-" } else { "" };
    let day_prefix = if days == 0 {
        String::new()
    } else {
        format!("{days} ")
    };
    let fraction = micros
        .map(|micros| format!(".{micros:06}"))
        .unwrap_or_default();

    format!("{sign}{day_prefix}{hours:02}:{minutes:02}:{seconds:02}{fraction}")
}

/// Classification of a MySQL server error returned during handshake or login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MysqlServerFault {
    /// Wrong username or password (`1045`, `1044`, `1698`).
    Auth,
    /// Host blocked or account locked (`1129`, `3118`); reported as lockout and not retried.
    Lockout,
    /// Host is not allowed to connect (`1130`); reported as failure and not retried.
    Reject,
    /// Transient server or transport-level failure (for example `1040` too many connections).
    Transport,
}

/// Classifies a MySQL server error by error code.
///
/// # Parameters
///
/// - `code`: MySQL error code from [`mysql::Error`].
///
/// # Returns
///
/// [`MysqlServerFault::Auth`] for `1045`, `1044`, and `1698`;
/// [`MysqlServerFault::Lockout`] for `1129` (`ER_HOST_IS_BLOCKED`) and `3118` (`ER_ACCOUNT_HAS_BEEN_LOCKED`);
/// [`MysqlServerFault::Reject`] for `1130` (`ER_HOST_NOT_PRIVILEGED`);
/// [`MysqlServerFault::Transport`] otherwise.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::mysql::{MysqlServerFault, classify_mysql_server_code};
///
/// assert_eq!(classify_mysql_server_code(1045), MysqlServerFault::Auth);
/// assert_eq!(classify_mysql_server_code(1129), MysqlServerFault::Lockout);
/// assert_eq!(classify_mysql_server_code(3118), MysqlServerFault::Lockout);
/// assert_eq!(classify_mysql_server_code(1130), MysqlServerFault::Reject);
/// assert_eq!(classify_mysql_server_code(2003), MysqlServerFault::Transport);
/// ```
pub fn classify_mysql_server_code(code: u16) -> MysqlServerFault {
    match code {
        1045 | 1044 | 1698 => MysqlServerFault::Auth,
        1129 | 3118 => MysqlServerFault::Lockout,
        1130 => MysqlServerFault::Reject,
        _ => MysqlServerFault::Transport,
    }
}

#[cfg(test)]
mod tests {
    use mysql::Value;

    use super::{MysqlServerFault, classify_mysql_server_code, format_time, format_value};

    #[test]
    fn classifies_mysql_auth_lockout_reject_and_transport_codes() {
        assert_eq!(classify_mysql_server_code(1045), MysqlServerFault::Auth);
        assert_eq!(classify_mysql_server_code(1044), MysqlServerFault::Auth);
        assert_eq!(classify_mysql_server_code(1698), MysqlServerFault::Auth);
        assert_eq!(classify_mysql_server_code(1129), MysqlServerFault::Lockout);
        assert_eq!(classify_mysql_server_code(3118), MysqlServerFault::Lockout);
        assert_eq!(classify_mysql_server_code(1130), MysqlServerFault::Reject);
        assert_eq!(
            classify_mysql_server_code(1040),
            MysqlServerFault::Transport
        );
        assert_eq!(
            classify_mysql_server_code(2003),
            MysqlServerFault::Transport
        );
    }

    #[test]
    fn formats_bytes_without_debug_wrapper_or_truncation() {
        let value = Value::Bytes(b"db_party_long_database_name".to_vec());

        assert_eq!(format_value(&value), "db_party_long_database_name");
    }

    #[test]
    fn formats_mysql_temporal_values_for_display() {
        assert_eq!(
            format_value(&Value::Date(2026, 5, 28, 14, 3, 2, 123)),
            "2026-05-28 14:03:02.000123"
        );
        assert_eq!(format_time(true, 2, 3, 4, 5, Some(6)), "-2 03:04:05.000006");
    }
}
