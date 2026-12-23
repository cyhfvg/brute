//! MinIO console login, unauthorized probe, and post-auth HTTP API (`-x`).
//!
//! Empty credentials probe `GET /api/v1/buckets` without a session cookie.
//! Non-empty credentials POST JSON login to the console API.

use async_trait::async_trait;
use reqwest::StatusCode;
use reqwest::header;
use serde_json::json;

use crate::protocol::http::normalize_path;

use super::http_attempt::{
    credentials_absent, http_attempt_url, http_target_url, open_attempt_client_no_redirect,
    target_http_client, trim_body,
};
use super::{AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule, TargetContext};

/// MinIO attempt errors split auth failures from post-auth command failures.
type MinioAttemptError = crate::protocol::http_attempt::HttpAttemptFailure;

/// MinIO module configuration.
#[derive(Debug, Clone)]
pub struct MinioModule;

impl MinioModule {
    /// Creates a new MinIO module instance.
    ///
    /// # Parameters
    ///
    /// - `_timeout_ms`: Unused; timeout is read from context.
    ///
    /// # Returns
    ///
    /// A stateless [`MinioModule`].
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```
    /// use brute::protocol::minio::MinioModule;
    ///
    /// let _module = MinioModule::new(5000);
    /// ```
    pub fn new(_timeout_ms: u64) -> Self {
        Self
    }
}

#[async_trait]
impl BruteModule for MinioModule {
    fn name(&self) -> &'static str {
        "minio"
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
            "minio",
            || success_message(credentials_absent(ctx)),
            attempt_once(ctx),
        )
        .await
    }
}

/// Runs one MinIO console login, then optional `-x`.
async fn attempt_once(ctx: &AttemptContext) -> Result<AttemptSuccess, MinioAttemptError> {
    let unauthenticated = credentials_absent(ctx);
    let client = open_attempt_client_no_redirect(ctx)?;

    if unauthenticated {
        return probe_anonymous(&client, ctx).await;
    }

    let login_url = http_attempt_url(ctx, "/api/v1/login");
    let body = json!({
        "accessKey": ctx.credential.username.as_deref().unwrap_or(""),
        "secretKey": ctx.credential.password.as_deref().unwrap_or(""),
    });
    let response = client
        .post(&login_url)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|err| MinioAttemptError::Transport(err.to_string()))?;
    let status = response.status();
    if super::http_auth::classify_http_auth_status(
        status,
        super::http_auth::HttpForbiddenPolicy::AuthFailure,
    ) == super::http_auth::HttpAuthDecision::AuthFailure
        || status == StatusCode::BAD_REQUEST
    {
        return Err(MinioAttemptError::Auth(
            "invalid access key or secret key".to_string(),
        ));
    }
    if !(status.is_success() || status == StatusCode::NO_CONTENT) {
        return Err(MinioAttemptError::Transport(format!(
            "unexpected HTTP status: {status}"
        )));
    }
    let cookie = minio_session_cookie(response.headers());
    if cookie.is_empty() {
        return Err(MinioAttemptError::Auth(
            "invalid access key or secret key".to_string(),
        ));
    }
    let message = success_message(unauthenticated);
    match ctx.execute.as_deref() {
        Some(command) => execute_command(&client, ctx, command, &cookie, message).await,
        None => Ok(AttemptSuccess::new(message)),
    }
}

/// Probes the protected MinIO console buckets API without credentials.
///
/// Using `/api/v1/buckets` rather than `/minio/health/live` avoids false-positive
/// unauthorized-access hits against password-protected deployments (where `/minio/health/live`
/// is an unauthenticated liveness check on `:9000` and falls through to SPA HTML on `:9001`).
///
/// # Parameters
///
/// - `client`: No-redirect HTTP client.
/// - `ctx`: Attempt context.
///
/// # Returns
///
/// [`AttemptSuccess`] when `/api/v1/buckets` returns a `2xx` JSON buckets payload without auth.
///
/// # Errors
///
/// Returns [`MinioAttemptError::Auth`] for `401`/`403`, redirects, or HTML SPA fallback bodies,
/// and [`MinioAttemptError::Transport`] for unexpected HTTP statuses or I/O failures.
///
/// # Examples
///
/// ```ignore
/// let success = probe_anonymous(&client, &ctx).await?;
/// ```
async fn probe_anonymous(
    client: &reqwest::Client,
    ctx: &AttemptContext,
) -> Result<AttemptSuccess, MinioAttemptError> {
    let response = client
        .get(http_attempt_url(ctx, "/api/v1/buckets"))
        .send()
        .await
        .map_err(|err| MinioAttemptError::Transport(err.to_string()))?;
    let status = response.status();
    if status.is_redirection()
        || super::http_auth::classify_http_auth_status(
            status,
            super::http_auth::HttpForbiddenPolicy::AuthFailure,
        ) == super::http_auth::HttpAuthDecision::AuthFailure
    {
        return Err(MinioAttemptError::Auth(
            "anonymous access is disabled".to_string(),
        ));
    }
    if !status.is_success() {
        return Err(MinioAttemptError::Transport(format!(
            "unexpected HTTP status: {status}"
        )));
    }
    let body = response
        .text()
        .await
        .map_err(|err| MinioAttemptError::Transport(err.to_string()))?;
    if !is_minio_buckets_json(&body) {
        return Err(MinioAttemptError::Auth(
            "anonymous access is disabled".to_string(),
        ));
    }
    let message = success_message(true);
    match ctx.execute.as_deref() {
        Some(command) => execute_command(client, ctx, command, "", message).await,
        None => Ok(AttemptSuccess::new(message)),
    }
}

/// Checks whether a `2xx` body from `/api/v1/buckets` is an actual JSON buckets payload.
///
/// # Parameters
///
/// - `body`: Response body text.
///
/// # Returns
///
/// `true` when `body` parses as a JSON object containing `"buckets"` or a JSON array.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::minio::is_minio_buckets_json;
///
/// assert!(is_minio_buckets_json(r#"{"buckets":[],"total":0}"#));
/// assert!(!is_minio_buckets_json("<!doctype html><html></html>"));
/// ```
pub fn is_minio_buckets_json(body: &str) -> bool {
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(serde_json::Value::Object(map)) => map.contains_key("buckets"),
        Ok(serde_json::Value::Array(_)) => true,
        _ => false,
    }
}

/// Extracts non-empty `Set-Cookie` pairs when a MinIO `token` session cookie is issued.
///
/// Cleared cookies (such as `token=; Max-Age=0`) and responses carrying only unrelated
/// reverse-proxy cookies without `token=<value>` return `""`.
///
/// # Parameters
///
/// - `headers`: Response headers from `POST /api/v1/login`.
///
/// # Returns
///
/// Semicolon-joined `name=value` cookie string when a non-empty `token` cookie is present,
/// otherwise `""`.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::minio::minio_session_cookie;
/// use reqwest::header::{HeaderMap, HeaderValue, SET_COOKIE};
///
/// let mut headers = HeaderMap::new();
/// headers.append(SET_COOKIE, HeaderValue::from_static("token=abc; Path=/"));
/// assert_eq!(minio_session_cookie(&headers), "token=abc");
///
/// let empty = HeaderMap::new();
/// assert_eq!(minio_session_cookie(&empty), "");
/// ```
pub fn minio_session_cookie(headers: &header::HeaderMap) -> String {
    let mut has_token = false;
    let pairs: Vec<String> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| {
            let pair = value.split(';').next().unwrap_or(value).trim();
            let (name, val) = pair.split_once('=')?;
            let name = name.trim();
            let val = val.trim();
            if name.is_empty() || val.is_empty() {
                return None;
            }
            if name.eq_ignore_ascii_case("token") {
                has_token = true;
            }
            Some(format!("{name}={val}"))
        })
        .collect();
    if has_token {
        pairs.join("; ")
    } else {
        String::new()
    }
}

async fn execute_command(
    client: &reqwest::Client,
    ctx: &AttemptContext,
    command: &str,
    cookie: &str,
    success_message: &str,
) -> Result<AttemptSuccess, MinioAttemptError> {
    let path = execute_path(command);
    let url = http_attempt_url(ctx, &path);
    let mut request = client.get(&url);
    if !cookie.is_empty() {
        request = request.header(reqwest::header::COOKIE, cookie);
    }
    let response = request
        .send()
        .await
        .map_err(|err| MinioAttemptError::Command(err.to_string()))?;
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|err| MinioAttemptError::Command(err.to_string()))?;
    if status.is_success() {
        Ok(AttemptSuccess::with_command(
            success_message,
            trim_body(&body),
        ))
    } else {
        Err(MinioAttemptError::Command(format!(
            "HTTP {status}: {}",
            trim_body(&body)
        )))
    }
}

/// Normalizes `-x` text into a MinIO console path.
///
/// # Parameters
///
/// - `command`: CLI `-x` value (`buckets`, `info`, or a path).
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
/// use brute::protocol::minio::execute_path;
///
/// assert_eq!(execute_path("buckets"), "/api/v1/buckets");
/// assert_eq!(execute_path("/minio/health/live"), "/minio/health/live");
/// ```
pub fn execute_path(command: &str) -> String {
    let trimmed = command.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "buckets" | "list" => "/api/v1/buckets".to_string(),
        "info" | "admin" => "/api/v1/admin/info".to_string(),
        other => normalize_path(other),
    }
}

async fn probe_health(ctx: &TargetContext) -> Option<String> {
    let client = target_http_client(ctx).ok()?;
    for path in ["/minio/health/live", "/api/v1/login"] {
        let url = http_target_url(ctx, path);
        if let Ok(response) = client.get(&url).send().await {
            let status = response.status();
            if status.is_success()
                || status == StatusCode::UNAUTHORIZED
                || status == StatusCode::FORBIDDEN
                || status == StatusCode::METHOD_NOT_ALLOWED
            {
                return Some("MinIO".to_string());
            }
        }
    }
    None
}

fn success_message(unauthenticated: bool) -> &'static str {
    if unauthenticated {
        "MinIO unauthorized access!"
    } else {
        "MinIO access!"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execute_path_maps_shorthand() {
        assert_eq!(execute_path("buckets"), "/api/v1/buckets");
        assert_eq!(execute_path("info"), "/api/v1/admin/info");
    }

    #[test]
    fn session_cookie_requires_non_empty_token_and_buckets_json() {
        let headers = header::HeaderMap::new();
        assert_eq!(minio_session_cookie(&headers), "");

        let mut cleared = header::HeaderMap::new();
        cleared.append(
            header::SET_COOKIE,
            header::HeaderValue::from_static("token=; Path=/; Max-Age=0"),
        );
        assert_eq!(minio_session_cookie(&cleared), "");

        let mut proxy_only = header::HeaderMap::new();
        proxy_only.append(
            header::SET_COOKIE,
            header::HeaderValue::from_static("AWSALB=xyz; Path=/"),
        );
        assert_eq!(minio_session_cookie(&proxy_only), "");

        let mut valid = header::HeaderMap::new();
        valid.append(
            header::SET_COOKIE,
            header::HeaderValue::from_static("token=jwt123; Path=/; HttpOnly"),
        );
        assert_eq!(minio_session_cookie(&valid), "token=jwt123");

        assert!(is_minio_buckets_json(r#"{"buckets":[{"name":"data"}]}"#));
        assert!(!is_minio_buckets_json(
            "<!doctype html><title>MinIO Console</title>"
        ));
    }
}
