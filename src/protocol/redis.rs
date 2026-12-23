//! Redis login attempts.

use async_trait::async_trait;

use super::{AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule};

/// Redis attempt errors split auth/connect failures from post-auth command failures.
type RedisAttemptError = crate::protocol::http_attempt::HttpAttemptFailure;

/// Redis module configuration.
#[derive(Debug, Clone)]
pub struct RedisModule;

impl RedisModule {
    /// Creates a new Redis module instance.
    pub fn new(_timeout_ms: u64) -> Self {
        Self
    }
}

#[async_trait]
impl BruteModule for RedisModule {
    fn name(&self) -> &'static str {
        "redis"
    }

    async fn attempt(&self, ctx: &AttemptContext) -> AttemptOutcome {
        let username = ctx.credential.username.clone().unwrap_or_default();
        let password = ctx.credential.password.clone().unwrap_or_default();
        let command = ctx.execute.clone();
        let host = ctx.target_host.clone();
        let port = ctx.port();

        let endpoint = match crate::proxy::resolve_tcp_endpoint(
            ctx.target.proxy.as_ref(),
            &host,
            port,
        )
        .await
        {
            Ok(endpoint) => endpoint,
            Err(err) => {
                return AttemptOutcome::error(format!("redis proxy bridge failed: {err}"));
            }
        };
        let (connect_host, connect_port, _bridge) = endpoint;
        let addr = format!("{connect_host}:{connect_port}");
        let url = build_redis_url(&username, &password, &addr);

        let attempt = async move {
            let client = redis::Client::open(url)
                .map_err(|err| RedisAttemptError::Transport(err.to_string()))?;
            let mut conn = client
                .get_multiplexed_async_connection()
                .await
                .map_err(classify_redis_error)?;
            let pong: String = redis::cmd("PING")
                .query_async(&mut conn)
                .await
                .map_err(classify_redis_error)?;
            if pong.eq_ignore_ascii_case("PONG") {
                if let Some(command) = command {
                    execute_redis_command(&mut conn, &command)
                        .await
                        .map_err(RedisAttemptError::Command)
                } else {
                    Ok::<_, RedisAttemptError>(AttemptSuccess::new("Redis access!"))
                }
            } else {
                Err(RedisAttemptError::Auth(format!(
                    "unexpected ping response: {pong}"
                )))
            }
        };

        crate::protocol::http_attempt::run_http_attempt(
            ctx.timeout(),
            "redis",
            || "Redis access!".to_string(),
            attempt,
        )
        .await
    }
}

/// Builds a Redis connection URL with RFC 3986 percent-encoded userinfo.
///
/// # Parameters
///
/// - `username`: Optional Redis ACL username (empty for legacy/anonymous auth).
/// - `password`: Optional Redis password (empty for unauthenticated connections).
/// - `addr`: Target `host:port` string.
///
/// # Returns
///
/// A `redis://` URL safe for credentials containing reserved URI characters.
fn build_redis_url(username: &str, password: &str, addr: &str) -> String {
    if username.is_empty() && password.is_empty() {
        format!("redis://{addr}/")
    } else if username.is_empty() {
        format!("redis://:{}@{addr}/", encode_userinfo_component(password))
    } else {
        format!(
            "redis://{}:{}@{addr}/",
            encode_userinfo_component(username),
            encode_userinfo_component(password)
        )
    }
}

/// Percent-encodes one URI userinfo component per RFC 3986 unreserved characters.
///
/// # Parameters
///
/// - `value`: Raw username or password text.
///
/// # Returns
///
/// Percent-encoded string safe to embed in `redis://user:pass@host:port/`.
fn encode_userinfo_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Classifies a Redis client error as a transport error or authentication failure.
///
/// # Parameters
///
/// - `err`: Error returned during Redis connection or `PING`.
///
/// # Returns
///
/// [`RedisAttemptError::Transport`] for I/O, timeout, and connection errors,
/// or [`RedisAttemptError::Auth`] for server authentication rejections.
fn classify_redis_error(err: redis::RedisError) -> RedisAttemptError {
    if err.is_io_error()
        || err.is_connection_dropped()
        || err.is_connection_refusal()
        || err.is_timeout()
    {
        return RedisAttemptError::Transport(err.to_string());
    }
    let detail = err.detail().unwrap_or_default().to_ascii_lowercase();
    if is_redis_auth_message(err.code(), &detail)
        || is_redis_auth_message(None, &err.to_string().to_ascii_lowercase())
    {
        RedisAttemptError::Auth(err.to_string())
    } else {
        RedisAttemptError::Transport(err.to_string())
    }
}

/// Whether a Redis error is an authentication rejection.
///
/// # Parameters
///
/// - `code`: Redis error code, if any.
/// - `message`: Error detail or message text. Compared case-insensitively.
///
/// # Returns
///
/// `true` for `WRONGPASS`, `NOAUTH`, or an authentication hint in the message.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::redis::is_redis_auth_message;
///
/// assert!(is_redis_auth_message(Some("WRONGPASS"), "WRONGPASS"));
/// assert!(is_redis_auth_message(None, "Client sent AUTH, but no password is set"));
/// assert!(!is_redis_auth_message(Some("LOADING"), "LOADING Redis is loading the dataset"));
/// ```
pub fn is_redis_auth_message(code: Option<&str>, message: &str) -> bool {
    if code.is_some_and(|c| c.eq_ignore_ascii_case("WRONGPASS") || c.eq_ignore_ascii_case("NOAUTH"))
    {
        return true;
    }
    let message = message.to_ascii_lowercase();
    message.contains("wrongpass")
        || message.contains("noauth")
        || message.contains("invalid password")
        || message.contains("invalid username-password")
        || message.contains("authentication required")
        || message.contains("no password is set")
        || message.contains("without any password configured")
}

/// Executes a Redis command parsed from a shell-like whitespace string.
async fn execute_redis_command(
    conn: &mut redis::aio::MultiplexedConnection,
    command: &str,
) -> Result<AttemptSuccess, String> {
    let parts = split_command(command);
    let Some((name, args)) = parts.split_first() else {
        return Err("empty redis command".to_string());
    };

    let mut redis_command = redis::cmd(name);
    for arg in args {
        redis_command.arg(arg);
    }

    let value: redis::Value = redis_command
        .query_async(conn)
        .await
        .map_err(|err| err.to_string())?;
    Ok(AttemptSuccess::with_command(
        "Redis access!",
        format_redis_value(&value),
    ))
}

/// Formats Redis command responses for terminal output instead of exposing raw protocol debug text.
fn format_redis_value(value: &redis::Value) -> String {
    match value {
        redis::Value::Nil => "(nil)".to_string(),
        redis::Value::Int(value) => value.to_string(),
        redis::Value::BulkString(bytes) => format_redis_bytes(bytes),
        redis::Value::Array(values) => format_redis_sequence(values, "array"),
        redis::Value::SimpleString(value) => normalize_redis_text(value),
        redis::Value::Okay => "OK".to_string(),
        redis::Value::Map(entries) => format_redis_map(entries),
        redis::Value::Attribute { data, attributes } => {
            let mut output = format_redis_value(data);
            if !attributes.is_empty() {
                output.push_str("\n(attributes)\n");
                output.push_str(&format_redis_map(attributes));
            }
            output
        }
        redis::Value::Set(values) => format_redis_sequence(values, "set"),
        redis::Value::Double(value) => value.to_string(),
        redis::Value::Boolean(value) => value.to_string(),
        redis::Value::VerbatimString { text, .. } => normalize_redis_text(text),
        redis::Value::BigNumber(value) => value.to_string(),
        redis::Value::Push { kind, data } => {
            format!(
                "push {kind:?}\n{}",
                format_redis_sequence(data, "push data")
            )
        }
        redis::Value::ServerError(err) => match err.details() {
            Some(details) => format!("{} {}", err.code(), details),
            None => err.code().to_string(),
        },
    }
}

fn format_redis_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(value) => normalize_redis_text(value),
        Err(_) => {
            let hex = bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            format!("(binary, {} bytes) {hex}", bytes.len())
        }
    }
}

fn normalize_redis_text(value: &str) -> String {
    value.replace("\r\n", "\n").replace('\r', "\n")
}

fn format_redis_sequence(values: &[redis::Value], label: &str) -> String {
    if values.is_empty() {
        return format!("(empty {label})");
    }

    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let formatted = indent_continuation_lines(&format_redis_value(value), "   ");
            format!("{}) {}", index + 1, formatted)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_redis_map(entries: &[(redis::Value, redis::Value)]) -> String {
    if entries.is_empty() {
        return "(empty map)".to_string();
    }

    entries
        .iter()
        .map(|(key, value)| {
            let key = indent_continuation_lines(&format_redis_value(key), "   ");
            let value = indent_continuation_lines(&format_redis_value(value), "   ");
            format!("{key}: {value}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn indent_continuation_lines(value: &str, indent: &str) -> String {
    let mut lines = value.lines();
    let Some(first) = lines.next() else {
        return String::new();
    };

    let mut output = first.to_string();
    for line in lines {
        output.push('\n');
        output.push_str(indent);
        output.push_str(line);
    }
    output
}

/// Splits simple command strings while preserving quoted whitespace.
fn split_command(command: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quote = None;

    for ch in command.chars() {
        match (ch, quote) {
            ('\'' | '"', None) => quote = Some(ch),
            (c, Some(q)) if c == q => quote = None,
            (c, None) if c.is_whitespace() => {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
            }
            (c, _) => current.push(c),
        }
    }

    if !current.is_empty() {
        parts.push(current);
    }

    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bulk_string_as_readable_text() {
        let value = redis::Value::BulkString(b"# Server\r\nredis_version:7.4.9\r\n".to_vec());

        assert_eq!(
            format_redis_value(&value),
            "# Server\nredis_version:7.4.9\n"
        );
    }

    #[test]
    fn formats_arrays_with_numbered_items() {
        let value = redis::Value::Array(vec![
            redis::Value::BulkString(b"key".to_vec()),
            redis::Value::Int(42),
        ]);

        assert_eq!(format_redis_value(&value), "1) key\n2) 42");
    }

    #[test]
    fn formats_binary_bulk_strings_as_hex() {
        let value = redis::Value::BulkString(vec![0xff, 0x00, 0x41]);

        assert_eq!(format_redis_value(&value), "(binary, 3 bytes) ff 00 41");
    }

    #[test]
    fn builds_encoded_and_unauthenticated_redis_urls() {
        assert_eq!(
            build_redis_url("", "", "127.0.0.1:6379"),
            "redis://127.0.0.1:6379/"
        );
        assert_eq!(
            build_redis_url("", "p@ss:w/rd#?% +", "127.0.0.1:6379"),
            "redis://:p%40ss%3Aw%2Frd%23%3F%25%20%2B@127.0.0.1:6379/"
        );
        assert_eq!(
            build_redis_url("ops:1", "a@b", "127.0.0.1:6379"),
            "redis://ops%3A1:a%40b@127.0.0.1:6379/"
        );
    }

    #[test]
    fn redis_auth_message_matches_redis5_and_redis6_acl_errors() {
        assert!(is_redis_auth_message(
            Some("WRONGPASS"),
            "invalid username-password pair or user is disabled."
        ));
        assert!(is_redis_auth_message(
            Some("NOAUTH"),
            "Authentication required."
        ));
        assert!(is_redis_auth_message(
            Some("ERR"),
            "Client sent AUTH, but no password is set"
        ));
        assert!(is_redis_auth_message(
            Some("ERR"),
            "AUTH <password> called without any password configured for the default user."
        ));
        assert!(!is_redis_auth_message(
            Some("LOADING"),
            "Redis is loading the dataset in memory"
        ));
        assert!(!is_redis_auth_message(
            Some("READONLY"),
            "You can't write against a read only replica."
        ));
    }
}
