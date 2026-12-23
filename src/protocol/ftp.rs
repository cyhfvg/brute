//! FTP login attempts using an async client.

use async_trait::async_trait;
use suppaftp::{Status, tokio::AsyncRustlsFtpStream};

use super::{AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule};

/// FTP attempt errors split auth/connect failures from post-auth command failures.
type FtpAttemptError = crate::protocol::http_attempt::HttpAttemptFailure;

/// FTP module configuration.
#[derive(Debug, Clone)]
pub struct FtpModule;

impl FtpModule {
    /// Creates a new FTP module instance.
    pub fn new(_timeout_ms: u64) -> Self {
        Self
    }
}

#[async_trait]
impl BruteModule for FtpModule {
    fn name(&self) -> &'static str {
        "ftp"
    }

    async fn attempt(&self, ctx: &AttemptContext) -> AttemptOutcome {
        let password = ctx.credential.password.clone().unwrap_or_default();
        let username =
            match resolve_ftp_login_username(ctx.credential.username.as_deref(), &password) {
                Ok(username) => username,
                Err(reason) => {
                    return AttemptOutcome::failure(format!("ftp auth failed: {reason}"));
                }
            };
        let host = ctx.target_host.clone();
        let port = ctx.port();
        let proxy = ctx.target.proxy.clone();
        let command = ctx.execute.clone();

        let future = async move {
            let mut stream = match proxy {
                Some(proxy) => {
                    let tcp = crate::proxy::connect_async(&proxy, &host, port)
                        .await
                        .map_err(FtpAttemptError::Transport)?;
                    AsyncRustlsFtpStream::connect_with_stream(tcp)
                        .await
                        .map_err(|err| FtpAttemptError::Transport(err.to_string()))?
                }
                None => AsyncRustlsFtpStream::connect((host.as_str(), port))
                    .await
                    .map_err(|err| FtpAttemptError::Transport(err.to_string()))?,
            };
            stream
                .login(&username, &password)
                .await
                .map_err(|err| match err {
                    suppaftp::FtpError::ConnectionError(io_err) => {
                        FtpAttemptError::Transport(io_err.to_string())
                    }
                    other => FtpAttemptError::Auth(other.to_string()),
                })?;
            let message = if let Some(command) = command {
                execute_ftp_command(&mut stream, &command)
                    .await
                    .map_err(FtpAttemptError::Command)?
            } else {
                AttemptSuccess::new("FTP access!")
            };
            let _ = stream.quit().await;
            Ok::<_, FtpAttemptError>(message)
        };

        crate::protocol::http_attempt::run_http_attempt(
            ctx.timeout(),
            "ftp",
            || "FTP access!".to_string(),
            future,
        )
        .await
    }
}

/// Resolves the FTP `USER` argument from an optional credential username and password.
///
/// Empty username plus empty password probes anonymous FTP (`"anonymous"`). Empty username
/// paired with a non-empty password cannot be sent as a valid FTP `USER` command and is
/// rejected without touching the network.
///
/// # Parameters
///
/// - `username`: Optional credential username (`None` or `Some("")` when omitted/blank).
/// - `password`: Credential password string (`""` when omitted/blank).
///
/// # Returns
///
/// Resolved FTP username (`"anonymous"` when both fields are empty, otherwise the username).
///
/// # Errors
///
/// Returns a static rejection reason when `username` is empty and `password` is non-empty.
///
/// # Examples
///
/// ```ignore
/// assert_eq!(resolve_ftp_login_username(None, ""), Ok("anonymous".to_string()));
/// assert_eq!(resolve_ftp_login_username(Some(""), ""), Ok("anonymous".to_string()));
/// assert!(resolve_ftp_login_username(Some(""), "secret").is_err());
/// ```
fn resolve_ftp_login_username(
    username: Option<&str>,
    password: &str,
) -> Result<String, &'static str> {
    match username.filter(|value| !value.is_empty()) {
        Some(user) => Ok(user.to_string()),
        None if password.is_empty() => Ok("anonymous".to_string()),
        None => Err("credential line has empty username"),
    }
}

/// Executes an FTP command after authentication and returns a compact response.
async fn execute_ftp_command(
    stream: &mut AsyncRustlsFtpStream,
    command: &str,
) -> Result<AttemptSuccess, String> {
    let trimmed = command.trim();
    let upper = trimmed.to_ascii_uppercase();

    if upper == "LIST" || upper.starts_with("LIST ") {
        let path = trimmed
            .get(4..)
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let lines = stream.list(path).await.map_err(|err| err.to_string())?;
        return Ok(AttemptSuccess::with_command(
            "FTP access!",
            format_lines(&lines, lines.len()),
        ));
    }

    if upper == "NLST" || upper.starts_with("NLST ") {
        let path = trimmed
            .get(4..)
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let lines = stream.nlst(path).await.map_err(|err| err.to_string())?;
        return Ok(AttemptSuccess::with_command(
            "FTP access!",
            format_lines(&lines, lines.len()),
        ));
    }

    if upper == "PWD" {
        let pwd = stream.pwd().await.map_err(|err| err.to_string())?;
        return Ok(AttemptSuccess::with_command("FTP access!", pwd));
    }

    let response = stream
        .custom_command(trimmed, &positive_completion_statuses())
        .await
        .map_err(|err| err.to_string())?;
    Ok(AttemptSuccess::with_command(
        "FTP access!",
        response.to_string(),
    ))
}

/// Returns FTP status codes considered successful for custom control commands.
fn positive_completion_statuses() -> [Status; 15] {
    [
        Status::CommandOk,
        Status::CommandNotImplemented,
        Status::System,
        Status::Directory,
        Status::File,
        Status::Help,
        Status::Name,
        Status::Closing,
        Status::DataConnectionOpen,
        Status::ClosingDataConnection,
        Status::LoggedIn,
        Status::LoggedOut,
        Status::LogoutAck,
        Status::AuthOk,
        Status::RequestedFileActionOk,
    ]
}

/// Formats a short preview of FTP data-command lines.
fn format_lines(lines: &[String], line_count: usize) -> String {
    if lines.is_empty() {
        return "0 item(s) returned".to_string();
    }

    format!(
        "{line_count} item(s) returned\n{}",
        lines
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    )
}

#[cfg(test)]
mod tests {
    use super::resolve_ftp_login_username;

    #[test]
    fn resolves_anonymous_and_rejects_empty_user_with_password() {
        assert_eq!(
            resolve_ftp_login_username(None, ""),
            Ok("anonymous".to_string())
        );
        assert_eq!(
            resolve_ftp_login_username(Some(""), ""),
            Ok("anonymous".to_string())
        );
        assert!(resolve_ftp_login_username(None, "secret").is_err());
        assert!(resolve_ftp_login_username(Some(""), "secret").is_err());
        assert_eq!(
            resolve_ftp_login_username(Some("ftpuser"), "secret"),
            Ok("ftpuser".to_string())
        );
    }
}
