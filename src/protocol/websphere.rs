//! WebSphere Application Server admin console login and post-auth console page (`-x`).
//!
//! Credentials are posted as `j_username`/`j_password` to
//! `/ibm/console/j_security_check`. The admin console serves HTTPS on 9043 by
//! default, so TLS certificate verification is skipped like other HTTPS modules.

use async_trait::async_trait;
use reqwest::StatusCode;
use reqwest::header::CONTENT_TYPE;

use crate::protocol::http::normalize_path;

use super::http_attempt::{
    http_attempt_url, http_target_url, open_attempt_client_no_redirect, target_http_client,
    trim_body,
};
use super::{AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule, TargetContext};

/// WebSphere attempt errors split auth failures from post-auth command failures.
type WebsphereAttemptError = crate::protocol::http_attempt::HttpAttemptFailure;

/// WebSphere module configuration.
#[derive(Debug, Clone)]
pub struct WebsphereModule;

impl WebsphereModule {
    /// Creates a new WebSphere module instance.
    ///
    /// # Parameters
    ///
    /// - `_timeout_ms`: Unused; timeout is read from context.
    ///
    /// # Returns
    ///
    /// A stateless [`WebsphereModule`].
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```
    /// use brute::protocol::websphere::WebsphereModule;
    ///
    /// let _module = WebsphereModule::new(5000);
    /// ```
    pub fn new(_timeout_ms: u64) -> Self {
        Self
    }
}

#[async_trait]
impl BruteModule for WebsphereModule {
    fn name(&self) -> &'static str {
        "websphere"
    }

    async fn probe_target(&self, ctx: &TargetContext) -> Option<String> {
        match tokio::time::timeout(ctx.timeout(), probe_logon(ctx)).await {
            Ok(Some(message)) => Some(message),
            _ => None,
        }
    }

    async fn attempt(&self, ctx: &AttemptContext) -> AttemptOutcome {
        crate::protocol::http_attempt::run_http_attempt(
            ctx.timeout(),
            "websphere",
            || "WebSphere access!".to_string(),
            attempt_once(ctx),
        )
        .await
    }
}

/// Runs one WebSphere console login, then optional `-x`.
async fn attempt_once(ctx: &AttemptContext) -> Result<AttemptSuccess, WebsphereAttemptError> {
    let client = open_attempt_client_no_redirect(ctx)?;
    let username = ctx.credential.username.as_deref().unwrap_or("");
    let password = ctx.credential.password.as_deref().unwrap_or("");
    let url = http_attempt_url(ctx, "/ibm/console/j_security_check");
    let form = format!(
        "j_username={}&j_password={}",
        encode_form(username),
        encode_form(password),
    );
    let response = client
        .post(&url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .map_err(|err| WebsphereAttemptError::Transport(err.to_string()))?;
    let status = response.status();
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let cookie = session_cookie(response.headers());
    classify_login(status, &location)?;
    if cookie.is_empty() {
        return Err(WebsphereAttemptError::Transport(format!(
            "login redirect {status} missing session cookie"
        )));
    }
    match ctx.execute.as_deref() {
        Some(command) => execute_command(&client, ctx, command, &cookie).await,
        None => Ok(AttemptSuccess::new("WebSphere access!")),
    }
}

/// Classifies a WebSphere `j_security_check` HTTP status and `Location` header.
///
/// # Parameters
///
/// - `status`: HTTP response status from `/ibm/console/j_security_check`.
/// - `location`: `Location` header value, or `""` when absent.
///
/// # Returns
///
/// `Ok(())` when the response redirects to an authenticated console page.
///
/// # Errors
///
/// Returns [`WebsphereAttemptError::Auth`] on logon bounces, `2xx` re-renders, or `401`/`403`,
/// and [`WebsphereAttemptError::Transport`] for other statuses or empty redirect targets.
///
/// # Examples
///
/// ```ignore
/// classify_login(StatusCode::FOUND, "/ibm/console/secured.jsp")?;
/// ```
fn classify_login(status: StatusCode, location: &str) -> Result<(), WebsphereAttemptError> {
    match super::http_auth::classify_http_login_redirect(
        status,
        location,
        &["logon", "logon.jsp", "logonerror.jsp", "j_security_check"],
    ) {
        super::http_auth::HttpLoginRedirect::Authenticated => Ok(()),
        super::http_auth::HttpLoginRedirect::Rejected => Err(WebsphereAttemptError::Auth(
            "invalid username or password".to_string(),
        )),
        super::http_auth::HttpLoginRedirect::Unexpected => super::http_auth::require_http_auth(
            status,
            super::http_auth::HttpForbiddenPolicy::AuthFailure,
            || WebsphereAttemptError::Auth("invalid username or password".to_string()),
            |status| WebsphereAttemptError::Transport(format!("unexpected HTTP status: {status}")),
        ),
    }
}

async fn execute_command(
    client: &reqwest::Client,
    ctx: &AttemptContext,
    command: &str,
    cookie: &str,
) -> Result<AttemptSuccess, WebsphereAttemptError> {
    let path = execute_path(command);
    let url = http_attempt_url(ctx, &path);
    let mut request = client.get(&url);
    if !cookie.is_empty() {
        request = request.header(reqwest::header::COOKIE, cookie);
    }
    let response = request
        .send()
        .await
        .map_err(|err| WebsphereAttemptError::Command(err.to_string()))?;
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|err| WebsphereAttemptError::Command(err.to_string()))?;
    if status.is_success() {
        Ok(AttemptSuccess::with_command(
            "WebSphere access!",
            trim_body(&body),
        ))
    } else {
        Err(WebsphereAttemptError::Command(format!(
            "HTTP {status}: {}",
            trim_body(&body)
        )))
    }
}

/// Normalizes `-x` text into an admin console path.
///
/// # Parameters
///
/// - `command`: CLI `-x` value (`console`, `serverinfo`, or a path).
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
/// use brute::protocol::websphere::execute_path;
///
/// assert_eq!(execute_path("console"), "/ibm/console/login.do?action=secure");
/// ```
pub fn execute_path(command: &str) -> String {
    let trimmed = command.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "console" | "home" | "serverinfo" | "info" => {
            "/ibm/console/login.do?action=secure".to_string()
        }
        other => normalize_path(other),
    }
}

/// Extracts non-empty `name=value` session cookies from response headers.
///
/// # Parameters
///
/// - `headers`: HTTP response headers.
///
/// # Returns
///
/// Semicolon-joined cookie string, or `""` when no non-empty cookie value was set.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// let cookie = session_cookie(response.headers());
/// ```
fn session_cookie(headers: &reqwest::header::HeaderMap) -> String {
    headers
        .get_all(reqwest::header::SET_COOKIE)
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

fn encode_form(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn probe_logon(ctx: &TargetContext) -> Option<String> {
    let client = target_http_client(ctx).ok()?;
    let url = http_target_url(ctx, "/ibm/console/logon.jsp");
    let response = client.get(&url).send().await.ok()?;
    if response.status().is_success() || response.status() == StatusCode::FORBIDDEN {
        Some("WebSphere".to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execute_path_maps_shorthand() {
        assert_eq!(
            execute_path("console"),
            "/ibm/console/login.do?action=secure"
        );
    }

    #[test]
    fn classify_login_rejects_bounce_to_logon() {
        assert!(classify_login(StatusCode::FOUND, "/ibm/console/logon.jsp").is_err());
        assert!(classify_login(StatusCode::FOUND, "/ibm/console/logonError.do").is_err());
        assert!(classify_login(StatusCode::FOUND, "").is_err());
        assert!(classify_login(StatusCode::OK, "").is_err());
        assert!(classify_login(StatusCode::FOUND, "/ibm/console/secured.jsp").is_ok());
        assert!(classify_login(StatusCode::UNAUTHORIZED, "").is_err());

        let mut cleared = reqwest::header::HeaderMap::new();
        cleared.append(
            reqwest::header::SET_COOKIE,
            reqwest::header::HeaderValue::from_static("LtpaToken2=; Max-Age=0"),
        );
        assert_eq!(session_cookie(&cleared), "");
    }
}
