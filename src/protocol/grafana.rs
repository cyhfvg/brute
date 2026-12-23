//! Grafana login, anonymous org probe, and post-auth HTTP API (`-x`).
//!
//! Empty credentials probe `GET /api/org` without a session. Non-empty
//! credentials POST `/login` and reuse the session cookie.

use async_trait::async_trait;
use reqwest::header;

use crate::protocol::http::normalize_path;

use super::http_attempt::{
    credentials_absent, http_attempt_url, http_service_url, http_target_url,
    open_attempt_client_no_redirect, target_http_client, trim_body,
};
use super::{AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule, TargetContext};

/// Grafana module configuration.
#[derive(Debug, Clone)]
pub struct GrafanaModule;

impl GrafanaModule {
    /// Creates a new Grafana module instance.
    ///
    /// # Parameters
    ///
    /// - `_timeout_ms`: Unused; timeout is read from context.
    ///
    /// # Returns
    ///
    /// A stateless [`GrafanaModule`].
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```
    /// use brute::protocol::grafana::GrafanaModule;
    ///
    /// let _module = GrafanaModule::new(5000);
    /// ```
    pub fn new(_timeout_ms: u64) -> Self {
        Self
    }
}

#[async_trait]
impl BruteModule for GrafanaModule {
    fn name(&self) -> &'static str {
        "grafana"
    }

    async fn probe_target(&self, ctx: &TargetContext) -> Option<String> {
        match tokio::time::timeout(ctx.timeout(), probe_health(ctx)).await {
            Ok(Some(message)) => Some(message),
            _ => None,
        }
    }

    async fn attempt(&self, ctx: &AttemptContext) -> AttemptOutcome {
        crate::protocol::http_attempt::run_http_attempt(
            ctx.timeout(),
            "grafana",
            String::new,
            async {
                attempt_once(ctx)
                    .await
                    .map_err(crate::protocol::http_attempt::classify_auth_prefix)
            },
        )
        .await
    }
}

/// Runs one Grafana login or anonymous org probe, then optional `-x`.
///
/// # Parameters
///
/// - `ctx`: Target, credential, timeout, proxy, and optional execute path.
///
/// # Returns
///
/// [`AttemptSuccess`] when login or anonymous access is accepted.
///
/// # Errors
///
/// Returns `auth:...` on 401/403 and a transport string otherwise.
///
/// # Examples
///
/// ```ignore
/// let success = attempt_once(&ctx).await?;
/// ```
async fn attempt_once(ctx: &AttemptContext) -> Result<AttemptSuccess, String> {
    let unauthenticated = credentials_absent(ctx);
    let client = open_attempt_client_no_redirect(ctx).map_err(|err| match err {
        super::http_attempt::HttpAttemptFailure::Auth(err)
        | super::http_attempt::HttpAttemptFailure::Transport(err)
        | super::http_attempt::HttpAttemptFailure::Command(err) => err,
    })?;
    let port = ctx.port();
    let cookie = if unauthenticated {
        let url = http_attempt_url(ctx, "/api/org");
        let response = client
            .get(&url)
            .send()
            .await
            .map_err(|err| err.to_string())?;
        if response.status().is_redirection()
            || super::http_auth::classify_http_auth_status(
                response.status(),
                super::http_auth::HttpForbiddenPolicy::AuthFailure,
            ) == super::http_auth::HttpAuthDecision::AuthFailure
        {
            return Err(format!("auth:anonymous org {}", response.status()));
        }
        if !response.status().is_success() {
            return Err(format!("grafana org probe failed: {}", response.status()));
        }
        None
    } else {
        Some(login(&client, &ctx.target_host, port, ctx).await?)
    };
    let message = success_message(unauthenticated);
    if let Some(command) = ctx.execute.as_deref() {
        let path = execute_path(command);
        let url = http_attempt_url(ctx, &path);
        let mut req = client.get(&url);
        if let Some(cookie) = cookie.as_deref() {
            req = req.header(header::COOKIE, cookie);
        }
        let response = match req.send().await {
            Ok(response) => response,
            Err(err) => {
                return Ok(AttemptSuccess::with_command_error(
                    message,
                    format!("grafana command failed: {err}"),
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
            format!("grafana command failed: {status} {}", trim_body(&body)),
        ));
    }
    Ok(AttemptSuccess::new(message))
}

/// Performs a Grafana `POST /login` request and extracts the issued session cookie.
///
/// # Parameters
///
/// - `client`: No-redirect HTTP client.
/// - `host`: Target Grafana hostname or IPv4 address.
/// - `port`: Target Grafana TCP port.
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
/// let cookie = login(&client, "127.0.0.1", 3000, &ctx).await?;
/// ```
async fn login(
    client: &reqwest::Client,
    host: &str,
    port: u16,
    ctx: &AttemptContext,
) -> Result<String, String> {
    let user = ctx.credential.username.as_deref().unwrap_or("");
    let pass = ctx.credential.password.as_deref().unwrap_or("");
    let url = http_service_url(ctx.url_scheme, host, port, "/login");
    let body = serde_json::json!({ "user": user, "password": pass });
    let response = client
        .post(&url)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|err| err.to_string())?;
    let status = response.status();
    let cookie = cookie_header(response.headers());
    if super::http_auth::classify_http_auth_status(
        status,
        super::http_auth::HttpForbiddenPolicy::AuthFailure,
    ) == super::http_auth::HttpAuthDecision::AuthFailure
    {
        return Err(format!("auth:login {status}"));
    }
    if !status.is_success() {
        return Err(format!("grafana login failed: {status}"));
    }
    if cookie.is_empty() {
        return Err(format!("auth:login {status} without session cookie"));
    }
    Ok(cookie)
}

/// Joins non-empty `Set-Cookie` names and values with a semicolon.
///
/// Cleared cookies whose value is empty (for example `grafana_session=; Max-Age=0`) are ignored.
///
/// # Parameters
///
/// - `headers`: HTTP response headers.
///
/// # Returns
///
/// Semicolon-joined cookie pairs, or `""` when no non-empty cookie was issued.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// let cookie = cookie_header(response.headers());
/// ```
fn cookie_header(headers: &header::HeaderMap) -> String {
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

/// Normalizes `-x` text into a Grafana API path.
///
/// # Parameters
///
/// - `command`: CLI `-x` value (`org`, `datasources`, `health`, or a path).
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
/// use brute::protocol::grafana::execute_path;
///
/// assert_eq!(execute_path("org"), "/api/org");
/// assert_eq!(execute_path("/api/health"), "/api/health");
/// ```
pub fn execute_path(command: &str) -> String {
    let trimmed = command.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "org" => "/api/org".to_string(),
        "datasources" | "ds" => "/api/datasources".to_string(),
        "health" => "/api/health".to_string(),
        "users" => "/api/org/users".to_string(),
        other => normalize_path(other),
    }
}

/// Extracts `Grafana <version>` from `/api/health` JSON.
///
/// # Parameters
///
/// - `body`: Health response body.
///
/// # Returns
///
/// Banner such as `Grafana 11.1.0`.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::grafana::parse_health_banner;
///
/// let body = r#"{"commit":"abc","database":"ok","version":"11.1.0"}"#;
/// assert_eq!(parse_health_banner(body).as_deref(), Some("Grafana 11.1.0"));
/// ```
pub fn parse_health_banner(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let version = value.get("version").and_then(serde_json::Value::as_str)?;
    if version.is_empty() {
        None
    } else {
        Some(format!("Grafana {version}"))
    }
}

async fn probe_health(ctx: &TargetContext) -> Option<String> {
    let client = target_http_client(ctx).ok()?;
    let url = http_target_url(ctx, "/api/health");
    let response = client.get(&url).send().await.ok()?;
    let status = response.status();
    let body = response.text().await.ok()?;
    if let Some(banner) = parse_health_banner(&body) {
        return Some(banner);
    }
    if status.is_success() {
        Some("Grafana".to_string())
    } else {
        None
    }
}

fn success_message(unauthenticated: bool) -> &'static str {
    if unauthenticated {
        "Grafana unauthorized access!"
    } else {
        "Grafana access!"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execute_path_maps_shorthand() {
        assert_eq!(execute_path("org"), "/api/org");
        assert_eq!(execute_path("datasources"), "/api/datasources");
        assert_eq!(execute_path("/api/health"), "/api/health");
    }

    #[test]
    fn parse_health_banner_reads_version() {
        let body = r#"{"commit":"abc","database":"ok","version":"11.1.0"}"#;
        assert_eq!(parse_health_banner(body).as_deref(), Some("Grafana 11.1.0"));
        assert_eq!(parse_health_banner("not-json"), None);
    }

    #[test]
    fn cookie_header_is_empty_without_session() {
        let headers = header::HeaderMap::new();
        assert_eq!(cookie_header(&headers), "");

        let mut cleared = header::HeaderMap::new();
        cleared.append(
            header::SET_COOKIE,
            header::HeaderValue::from_static("grafana_session=; Path=/; Max-Age=0"),
        );
        assert_eq!(cookie_header(&cleared), "");

        let mut valid = header::HeaderMap::new();
        valid.append(
            header::SET_COOKIE,
            header::HeaderValue::from_static("grafana_session=xyz; Path=/; HttpOnly"),
        );
        assert_eq!(cookie_header(&valid), "grafana_session=xyz");
    }
}
