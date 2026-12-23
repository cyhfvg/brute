//! WebLogic Server admin console login and post-auth console page (`-x`).
//!
//! Credentials are posted as `j_username`/`j_password` to
//! `/console/j_security_check`. The admin console serves HTTP on 7001 by default.

use async_trait::async_trait;
use reqwest::StatusCode;
use reqwest::header::CONTENT_TYPE;

use crate::protocol::http::normalize_path;

use super::http_attempt::{
    http_attempt_url, http_target_url, open_attempt_client_no_redirect, target_http_client,
    trim_body,
};
use super::{AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule, TargetContext};

/// WebLogic attempt errors split auth failures from post-auth command failures.
type WeblogicAttemptError = crate::protocol::http_attempt::HttpAttemptFailure;

/// WebLogic module configuration.
#[derive(Debug, Clone)]
pub struct WeblogicModule;

impl WeblogicModule {
    /// Creates a new WebLogic module instance.
    ///
    /// # Parameters
    ///
    /// - `_timeout_ms`: Unused; timeout is read from context.
    ///
    /// # Returns
    ///
    /// A stateless [`WeblogicModule`].
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```
    /// use brute::protocol::weblogic::WeblogicModule;
    ///
    /// let _module = WeblogicModule::new(5000);
    /// ```
    pub fn new(_timeout_ms: u64) -> Self {
        Self
    }
}

#[async_trait]
impl BruteModule for WeblogicModule {
    fn name(&self) -> &'static str {
        "weblogic"
    }

    async fn probe_target(&self, ctx: &TargetContext) -> Option<String> {
        match tokio::time::timeout(ctx.timeout(), probe_login_page(ctx)).await {
            Ok(Some(message)) => Some(message),
            _ => None,
        }
    }

    async fn attempt(&self, ctx: &AttemptContext) -> AttemptOutcome {
        crate::protocol::http_attempt::run_http_attempt(
            ctx.timeout(),
            "weblogic",
            || "WebLogic access!".to_string(),
            attempt_once(ctx),
        )
        .await
    }
}

/// Runs one WebLogic console login, then optional `-x`.
async fn attempt_once(ctx: &AttemptContext) -> Result<AttemptSuccess, WeblogicAttemptError> {
    let client = open_attempt_client_no_redirect(ctx)?;
    let username = ctx.credential.username.as_deref().unwrap_or("");
    let password = ctx.credential.password.as_deref().unwrap_or("");
    let url = http_attempt_url(ctx, "/console/j_security_check");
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
        .map_err(|err| WeblogicAttemptError::Transport(err.to_string()))?;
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
        return Err(WeblogicAttemptError::Transport(format!(
            "login redirect {status} missing session cookie"
        )));
    }
    match ctx.execute.as_deref() {
        Some(command) => execute_command(&client, ctx, command, &cookie).await,
        None => Ok(AttemptSuccess::new("WebLogic access!")),
    }
}

/// Classifies a WebLogic `j_security_check` HTTP status and `Location` header.
///
/// # Parameters
///
/// - `status`: HTTP response status from `/console/j_security_check`.
/// - `location`: `Location` header value, or `""` when absent.
///
/// # Returns
///
/// `Ok(())` when the response redirects to an authenticated console page.
///
/// # Errors
///
/// Returns [`WeblogicAttemptError::Auth`] on login-form bounces, `2xx` re-renders, or `401`/`403`,
/// and [`WeblogicAttemptError::Transport`] for other statuses or empty redirect targets.
///
/// # Examples
///
/// ```ignore
/// classify_login(StatusCode::FOUND, "/console/console.portal")?;
/// ```
fn classify_login(status: StatusCode, location: &str) -> Result<(), WeblogicAttemptError> {
    match super::http_auth::classify_http_login_redirect(
        status,
        location,
        &["loginform", "j_security_check"],
    ) {
        super::http_auth::HttpLoginRedirect::Authenticated => Ok(()),
        super::http_auth::HttpLoginRedirect::Rejected => Err(WeblogicAttemptError::Auth(
            "invalid username or password".to_string(),
        )),
        super::http_auth::HttpLoginRedirect::Unexpected => super::http_auth::require_http_auth(
            status,
            super::http_auth::HttpForbiddenPolicy::AuthFailure,
            || WeblogicAttemptError::Auth("invalid username or password".to_string()),
            |status| WeblogicAttemptError::Transport(format!("unexpected HTTP status: {status}")),
        ),
    }
}

async fn execute_command(
    client: &reqwest::Client,
    ctx: &AttemptContext,
    command: &str,
    cookie: &str,
) -> Result<AttemptSuccess, WeblogicAttemptError> {
    let path = execute_path(command);
    let url = http_attempt_url(ctx, &path);
    let mut request = client.get(&url);
    if !cookie.is_empty() {
        request = request.header(reqwest::header::COOKIE, cookie);
    }
    let response = request
        .send()
        .await
        .map_err(|err| WeblogicAttemptError::Command(err.to_string()))?;
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|err| WeblogicAttemptError::Command(err.to_string()))?;
    if status.is_success() {
        Ok(AttemptSuccess::with_command(
            "WebLogic access!",
            trim_body(&body),
        ))
    } else {
        Err(WeblogicAttemptError::Command(format!(
            "HTTP {status}: {}",
            trim_body(&body)
        )))
    }
}

/// Normalizes `-x` text into an admin console path.
///
/// # Parameters
///
/// - `command`: CLI `-x` value (`console`, `server`, or a path).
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
/// use brute::protocol::weblogic::execute_path;
///
/// assert_eq!(execute_path("console"), "/console/console.portal");
/// ```
pub fn execute_path(command: &str) -> String {
    let trimmed = command.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "console" | "home" | "portal" => "/console/console.portal".to_string(),
        "server" | "servers" => {
            "/console/console.portal?_nfpb=true&_pageLabel=ServerTablePage".to_string()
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

async fn probe_login_page(ctx: &TargetContext) -> Option<String> {
    let client = target_http_client(ctx).ok()?;
    let url = http_target_url(ctx, "/console/login/LoginForm.jsp");
    let response = client.get(&url).send().await.ok()?;
    if response.status().is_success() || response.status() == StatusCode::FORBIDDEN {
        Some("WebLogic".to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execute_path_maps_shorthand() {
        assert_eq!(execute_path("console"), "/console/console.portal");
    }

    #[test]
    fn classify_login_rejects_bounce_to_login_form() {
        assert!(classify_login(StatusCode::FOUND, "/console/login/LoginForm.jsp").is_err());
        assert!(classify_login(StatusCode::FOUND, "/console/console.portal").is_ok());
        assert!(classify_login(StatusCode::FOUND, "").is_err());
        assert!(classify_login(StatusCode::OK, "").is_err());
        assert!(classify_login(StatusCode::UNAUTHORIZED, "").is_err());
        assert!(classify_login(StatusCode::FORBIDDEN, "").is_err());
        assert!(classify_login(StatusCode::BAD_REQUEST, "").is_err());

        let mut cleared = reqwest::header::HeaderMap::new();
        cleared.append(
            reqwest::header::SET_COOKIE,
            reqwest::header::HeaderValue::from_static("ADMINCONSOLESESSION=; Max-Age=0"),
        );
        assert_eq!(session_cookie(&cleared), "");
    }
}
