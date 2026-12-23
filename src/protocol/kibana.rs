//! Kibana login, unauthorized status probe, and post-auth HTTP API (`-x`).
//!
//! Empty credentials probe `GET /api/status` without cookies. Non-empty
//! credentials POST `/internal/security/login` (Kibana 7.10+/8).

use async_trait::async_trait;
use reqwest::{StatusCode, header};

use crate::cli::HttpUrlScheme;

use super::http_attempt::{
    credentials_absent, http_service_url, open_attempt_client_no_redirect, target_http_client,
};
use super::{AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule, TargetContext};

/// Kibana module configuration.
#[derive(Debug, Clone)]
pub struct KibanaModule;

impl KibanaModule {
    /// Creates a new Kibana module instance.
    ///
    /// # Parameters
    ///
    /// - `_timeout_ms`: Unused; timeout is read from context.
    ///
    /// # Returns
    ///
    /// A stateless [`KibanaModule`].
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```
    /// use brute::protocol::kibana::KibanaModule;
    ///
    /// let _module = KibanaModule::new(5000);
    /// ```
    pub fn new(_timeout_ms: u64) -> Self {
        Self
    }
}

#[async_trait]
impl BruteModule for KibanaModule {
    fn name(&self) -> &'static str {
        "kibana"
    }

    async fn probe_target(&self, ctx: &TargetContext) -> Option<String> {
        match tokio::time::timeout(ctx.timeout(), probe_status(ctx)).await {
            Ok(Some(message)) => Some(message),
            _ => None,
        }
    }

    async fn attempt(&self, ctx: &AttemptContext) -> AttemptOutcome {
        crate::protocol::http_attempt::run_http_attempt(
            ctx.timeout(),
            "kibana",
            String::new,
            async {
                attempt_once(ctx).await.map_err(|err| {
                    if is_auth_error(&err) {
                        crate::protocol::http_attempt::HttpAttemptFailure::Auth(
                            err.trim_start_matches("auth:").to_string(),
                        )
                    } else {
                        crate::protocol::http_attempt::HttpAttemptFailure::Transport(err)
                    }
                })
            },
        )
        .await
    }
}

/// Runs one Kibana login or anonymous status probe, then optional `-x`.
async fn attempt_once(ctx: &AttemptContext) -> Result<AttemptSuccess, String> {
    let unauthenticated = credentials_absent(ctx);
    let client = open_attempt_client_no_redirect(ctx).map_err(|err| match err {
        super::http_attempt::HttpAttemptFailure::Auth(err) => err,
        super::http_attempt::HttpAttemptFailure::Transport(err) => err,
        super::http_attempt::HttpAttemptFailure::Command(err) => err,
    })?;
    let port = ctx.port();
    let cookie = if unauthenticated {
        let url = status_url(ctx.url_scheme, &ctx.target_host, port);
        let response = client
            .get(&url)
            .header("kbn-xsrf", "true")
            .send()
            .await
            .map_err(|err| err.to_string())?;
        if response.status().is_redirection()
            || super::http_auth::classify_http_auth_status(
                response.status(),
                super::http_auth::HttpForbiddenPolicy::AuthFailure,
            ) == super::http_auth::HttpAuthDecision::AuthFailure
        {
            return Err(format!("auth:anonymous status {}", response.status()));
        }
        if !response.status().is_success() {
            return Err(format!("kibana status probe failed: {}", response.status()));
        }
        None
    } else {
        Some(login(&client, &ctx.target_host, port, ctx).await?)
    };
    let message = if unauthenticated {
        "Kibana unauthorized access!"
    } else {
        "Kibana access!"
    };
    if let Some(command) = ctx.execute.as_deref() {
        let path = execute_path(command);
        let url = http_service_url(ctx.url_scheme, &ctx.target_host, port, &path);
        let mut req = client.get(&url).header("kbn-xsrf", "true");
        if let Some(cookie) = cookie.as_deref() {
            req = req.header(header::COOKIE, cookie);
        }
        let response = match req.send().await {
            Ok(response) => response,
            Err(err) => {
                return Ok(AttemptSuccess::with_command_error(
                    message,
                    format!("kibana command failed: {err}"),
                ));
            }
        };
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if status.is_success() {
            return Ok(AttemptSuccess::with_command(message, trim_body(&body)));
        }
        return Ok(AttemptSuccess::with_command_error(
            message,
            format!("kibana command failed: {status} {}", trim_body(&body)),
        ));
    }
    Ok(AttemptSuccess::new(message))
}

/// Performs a Kibana `/internal/security/login` POST and extracts the session cookie.
///
/// # Parameters
///
/// - `client`: No-redirect HTTP client.
/// - `host`: Target Kibana hostname or IPv4 address.
/// - `port`: Target Kibana TCP port.
/// - `ctx`: Attempt context containing username and password.
///
/// # Returns
///
/// Semicolon-joined non-empty session cookie string.
///
/// # Errors
///
/// Returns `auth:...` on `401`/`403` or `2xx` without a non-empty session cookie, and a
/// transport error message otherwise.
///
/// # Examples
///
/// ```ignore
/// let cookie = login(&client, "127.0.0.1", 5601, &ctx).await?;
/// ```
async fn login(
    client: &reqwest::Client,
    host: &str,
    port: u16,
    ctx: &AttemptContext,
) -> Result<String, String> {
    let user = ctx.credential.username.as_deref().unwrap_or("");
    let pass = ctx.credential.password.as_deref().unwrap_or("");
    let url = http_service_url(ctx.url_scheme, host, port, "/internal/security/login");
    let body = serde_json::json!({
        "providerType": "basic",
        "providerName": "basic",
        "currentURL": "/login",
        "params": {"username": user, "password": pass}
    });
    let response = client
        .post(&url)
        .header("kbn-xsrf", "true")
        .header("x-elastic-internal-origin", "Kibana")
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|err| err.to_string())?;
    let status = response.status();
    let cookie = parse_session_cookie(response.headers());
    if super::http_auth::classify_http_auth_status(
        status,
        super::http_auth::HttpForbiddenPolicy::AuthFailure,
    ) == super::http_auth::HttpAuthDecision::AuthFailure
    {
        return Err(format!("auth:login {status}"));
    }
    if !status.is_success() {
        return Err(format!("kibana login failed: {status}"));
    }
    if cookie.is_empty() {
        return Err(format!("auth:login {status} without session cookie"));
    }
    Ok(cookie)
}

/// Joins non-empty `Set-Cookie` names and values with a semicolon.
///
/// Cleared cookies whose value is empty (for example `sid=; Max-Age=0`) are ignored.
///
/// # Parameters
///
/// - `headers`: Response headers.
///
/// # Returns
///
/// `""` when no non-empty `Set-Cookie` header is present.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::kibana::parse_session_cookie;
/// use reqwest::header::{HeaderMap, HeaderValue, SET_COOKIE};
///
/// let mut headers = HeaderMap::new();
/// headers.append(SET_COOKIE, HeaderValue::from_static("sid=abc; Path=/"));
/// assert_eq!(parse_session_cookie(&headers), "sid=abc");
/// ```
pub fn parse_session_cookie(headers: &header::HeaderMap) -> String {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| {
            let pair = value.split(';').next().unwrap_or(value).trim();
            let (name, val) = pair.split_once('=')?;
            let name = name.trim();
            let val = val.trim();
            if name.is_empty() || val.is_empty() {
                None
            } else {
                Some(format!("{name}={val}"))
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Builds the Kibana status URL.
///
/// # Parameters
///
/// - `scheme`: URL scheme (`http` or `https`).
/// - `host`: Target host.
/// - `port`: Service port.
///
/// # Returns
///
/// `http://host:port/api/status`.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::kibana::status_url;
///
/// assert_eq!(status_url(brute::cli::HttpUrlScheme::Http, "10.0.0.5", 5601), "http://10.0.0.5:5601/api/status");
/// ```
pub fn status_url(scheme: HttpUrlScheme, host: &str, port: u16) -> String {
    http_service_url(scheme, host, port, "/api/status")
}

/// Normalizes `-x` text into an absolute Kibana API path.
///
/// # Parameters
///
/// - `command`: CLI `-x` value.
///
/// # Returns
///
/// Absolute path.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::kibana::execute_path;
///
/// assert_eq!(execute_path("status"), "/api/status");
/// assert_eq!(execute_path("/api/status"), "/api/status");
/// ```
pub fn execute_path(command: &str) -> String {
    let trimmed = command.trim();
    match trimmed {
        "" | "status" => "/api/status".to_string(),
        path if path.starts_with('/') => path.to_string(),
        other => format!("/{other}"),
    }
}

/// Classifies Kibana login failures versus transport errors.
///
/// # Parameters
///
/// - `err`: HTTP error text.
///
/// # Returns
///
/// `true` for 401/403 / login wording.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::kibana::is_auth_error;
///
/// assert!(is_auth_error("auth:login 401 Unauthorized"));
/// assert!(!is_auth_error("connection refused"));
/// ```
pub fn is_auth_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("auth:") || lower.contains("unauthorized")
}

async fn probe_status(ctx: &TargetContext) -> Option<String> {
    let client = target_http_client(ctx).ok()?;
    let url = status_url(ctx.url_scheme, &ctx.target_host, ctx.port());
    let response = client
        .get(&url)
        .header("kbn-xsrf", "true")
        .send()
        .await
        .ok()?;
    if response.status().is_success() || response.status() == StatusCode::UNAUTHORIZED {
        Some("Kibana".to_string())
    } else {
        None
    }
}

fn trim_body(body: &str) -> String {
    const MAX: usize = 512;
    let compact = body.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.len() <= MAX {
        compact
    } else {
        format!("{}…", super::http_attempt::truncate_utf8(&compact, MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execute_path_normalizes_status() {
        assert_eq!(execute_path("status"), "/api/status");
        assert_eq!(execute_path("/api/status"), "/api/status");
    }

    #[test]
    fn is_auth_error_detects_401() {
        assert!(is_auth_error("auth:login 401 Unauthorized"));
        assert!(!is_auth_error("connection refused"));
        assert!(!is_auth_error(
            "kibana login failed: 500 Internal Server Error"
        ));
    }

    #[test]
    fn cookie_header_is_empty_without_session() {
        let mut headers = header::HeaderMap::new();
        headers.append(
            header::SET_COOKIE,
            header::HeaderValue::from_static("sid=abc; Path=/"),
        );
        let without_session = header::HeaderMap::new();
        let mut cleared = header::HeaderMap::new();
        cleared.append(
            header::SET_COOKIE,
            header::HeaderValue::from_static("sid=; Path=/; Max-Age=0"),
        );
        assert_eq!(parse_session_cookie(&headers), "sid=abc");
        assert_eq!(parse_session_cookie(&without_session), "");
        assert_eq!(parse_session_cookie(&cleared), "");
    }
}
