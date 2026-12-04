//! RabbitMQ AMQP 0-9-1 login and post-auth queue declare (`-x`).
//!
//! Empty username and password probe `guest`/`guest`. Non-empty credentials use SASL PLAIN.

use amqprs::channel::QueueDeclareArguments;
use amqprs::connection::{Connection, OpenConnectionArguments};
use async_trait::async_trait;

use super::{AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule, TargetContext};

/// RabbitMQ module configuration.
#[derive(Debug, Clone)]
pub struct RabbitMqModule;

impl RabbitMqModule {
    /// Creates a new RabbitMQ module instance.
    ///
    /// # Parameters
    ///
    /// - `_timeout_ms`: Unused; timeout is read from context.
    ///
    /// # Returns
    ///
    /// A stateless [`RabbitMqModule`].
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```
    /// use brute::protocol::rabbitmq::RabbitMqModule;
    ///
    /// let _module = RabbitMqModule::new(5000);
    /// ```
    pub fn new(_timeout_ms: u64) -> Self {
        Self
    }
}

#[async_trait]
impl BruteModule for RabbitMqModule {
    fn name(&self) -> &'static str {
        "rabbitmq"
    }

    async fn probe_target(&self, ctx: &TargetContext) -> Option<String> {
        match tokio::time::timeout(ctx.timeout(), probe_amqp(ctx)).await {
            Ok(true) => Some("RabbitMQ AMQP".to_string()),
            _ => None,
        }
    }

    async fn attempt(&self, ctx: &AttemptContext) -> AttemptOutcome {
        crate::protocol::http_attempt::run_http_attempt(
            ctx.timeout(),
            "rabbitmq",
            String::new,
            async {
                attempt_once(ctx).await.map_err(|err| {
                    if is_auth_error(&err) {
                        crate::protocol::http_attempt::HttpAttemptFailure::Auth(err)
                    } else {
                        crate::protocol::http_attempt::HttpAttemptFailure::Transport(err)
                    }
                })
            },
        )
        .await
    }
}

/// Runs one AMQP login, then optional queue.declare.
async fn attempt_once(ctx: &AttemptContext) -> Result<AttemptSuccess, String> {
    let unauthenticated = is_unauthenticated(ctx);
    let username = if unauthenticated {
        "guest"
    } else {
        ctx.credential.username.as_deref().unwrap_or("")
    };
    let password = if unauthenticated {
        "guest"
    } else {
        ctx.credential.password.as_deref().unwrap_or("")
    };
    let host = ctx.target_host.as_str();
    let port = ctx.target.port.unwrap_or(ctx.protocol.default_port());
    let endpoint =
        crate::proxy::resolve_tcp_endpoint(ctx.target.proxy.as_ref(), host, port).await?;
    let (connect_host, connect_port, _bridge) = endpoint;
    let args = OpenConnectionArguments::new(&connect_host, connect_port, username, password);
    let connection = Connection::open(&args)
        .await
        .map_err(|err| err.to_string())?;
    let message = if unauthenticated {
        "RabbitMQ unauthorized access!"
    } else {
        "RabbitMQ access!"
    };
    let success = match ctx.execute.as_deref() {
        Some(command) => match connection.open_channel(None).await {
            Err(err) => AttemptSuccess::with_command_error(
                message,
                format!("rabbitmq command execution failed: {err}"),
            ),
            Ok(channel) => {
                let queue = if command.trim().is_empty() {
                    "brute"
                } else {
                    command.trim()
                };
                match channel
                    .queue_declare(QueueDeclareArguments::new(queue))
                    .await
                {
                    Ok(Some((name, messages, consumers))) => AttemptSuccess::with_command(
                        message,
                        format!("queue={name} messages={messages} consumers={consumers}"),
                    ),
                    Ok(None) => AttemptSuccess::with_command(message, format!("declared {queue}")),
                    Err(err) => AttemptSuccess::with_command_error(
                        message,
                        format!("rabbitmq command execution failed: {err}"),
                    ),
                }
            }
        },
        None => AttemptSuccess::new(message),
    };
    let _ = connection.close().await;
    Ok(success)
}

/// Returns whether an AMQP error represents authentication failure.
///
/// # Parameters
///
/// - `err`: Driver error text.
///
/// # Returns
///
/// `true` for ACCESS-REFUSED / 403 / authentication wording.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::rabbitmq::is_auth_error;
///
/// assert!(is_auth_error("ACCESS_REFUSED - Login was refused"));
/// assert!(!is_auth_error("connection refused"));
/// ```
pub fn is_auth_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    if lower.contains("connection refused")
        || lower.contains("network unreachable")
        || lower.contains("timed out")
        || lower.contains("timeout")
    {
        return false;
    }
    lower.contains("access_refused")
        || lower.contains("access-refused")
        || lower.contains("login was refused")
        || lower.contains("authentication")
        || lower.contains("403")
        || lower.contains("peer shutdown")
        || lower.contains("connection reset")
}

fn is_unauthenticated(ctx: &AttemptContext) -> bool {
    ctx.credential.username.as_deref().unwrap_or("").is_empty()
        && ctx.credential.password.as_deref().unwrap_or("").is_empty()
}

async fn probe_amqp(ctx: &TargetContext) -> bool {
    match ctx.target.proxy.as_ref() {
        Some(proxy) => crate::proxy::connect_async(proxy, &ctx.target_host, ctx.port())
            .await
            .is_ok(),
        None => tokio::net::TcpStream::connect((ctx.target_host.as_str(), ctx.port()))
            .await
            .is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn is_auth_error_detects_access_refused() {
        assert!(is_auth_error(
            "ACCESS-REFUSED - Login was refused using authentication mechanism PLAIN"
        ));
        assert!(is_auth_error("AMQP network error: peer shutdown"));
        assert!(!is_auth_error("connection refused"));
    }
}
