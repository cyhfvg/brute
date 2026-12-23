//! Web-VNC gateway path: RFB-banner probe and HTTPS HTTP Basic Auth.

use std::{io::Read, net::TcpStream, time::Duration};

use reqwest::StatusCode;

use super::util::{apply_socket_timeouts, resolve_addr};
use crate::cli::HttpUrlScheme;
use crate::protocol::http::build_http_no_redirect_client;
use crate::protocol::{AttemptOutcome, AttemptSuccess};

/// Returns true when the peer does not present an RFB server banner (likely TLS/HTTP).
///
/// Classic VNC servers always send `RFB 00x.00y\n` first. Web gateways either wait for
/// a TLS ClientHello / HTTP request or speak non-RFB data.
///
/// # Parameters
///
/// - `host`: Target host.
/// - `port`: Target port.
/// - `timeout`: Connect and short peek timeout.
/// - `proxy`: Optional outbound proxy from CLI `--proxy`.
///
/// # Returns
///
/// `true` when RFB banner is absent and web Basic Auth should be tried first.
///
/// # Errors
///
/// Connect failures return `false` so the RFB path can still report the transport error.
///
/// # Examples
///
/// ```ignore
/// assert!(looks_like_tls_or_http_gateway("example", 443, Duration::from_secs(2), None));
/// ```
pub fn looks_like_tls_or_http_gateway(
    host: &str,
    port: u16,
    timeout: Duration,
    proxy: Option<&crate::proxy::ProxyConfig>,
) -> bool {
    let mut stream = if let Some(proxy) = proxy {
        match crate::proxy::connect_std(proxy, host, port, timeout) {
            Ok(stream) => stream,
            Err(_) => return false,
        }
    } else {
        let Ok(addr) = resolve_addr(host, port) else {
            return false;
        };
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => stream,
            Err(_) => return false,
        }
    };
    if apply_socket_timeouts(&stream, timeout).is_err() {
        return false;
    }
    // VNC speaks first. Peek with a short budget so we do not stall every attempt.
    let peek_timeout = timeout.min(Duration::from_millis(800));
    let _ = stream.set_read_timeout(Some(peek_timeout));
    let mut buf = [0u8; 12];
    match stream.read(&mut buf) {
        Ok(n) if n >= 4 && buf.starts_with(b"RFB ") => false,
        Ok(n) if n > 0 && (buf[0] == 0x16 || buf.starts_with(b"HTTP")) => true,
        // No data / timeout: typical HTTPS listener waiting for ClientHello.
        Ok(0) | Err(_) => true,
        Ok(_) => true,
    }
}

/// HTTPS Basic Auth login used by web-fronted VNC services.
///
/// # Parameters
///
/// - `host`: Target hostname or IP.
/// - `port`: HTTPS port.
/// - `username`: HTTP Basic username.
/// - `password`: HTTP Basic password.
/// - `timeout`: Request timeout.
/// - `proxy`: Optional outbound proxy from CLI `--proxy`.
///
/// # Returns
///
/// Success on HTTP 2xx, Failure on 401/403, Error otherwise.
///
/// # Errors
///
/// Mapped into [`AttemptOutcome`].
///
/// # Examples
///
/// ```ignore
/// let outcome = try_vnc_web_basic_login(
///     "192.168.10.5", 30011, "u", "p", Duration::from_secs(5), None
/// ).await;
/// ```
pub async fn try_vnc_web_basic_login(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout: Duration,
    proxy: Option<&crate::proxy::ProxyConfig>,
) -> AttemptOutcome {
    let url = format!("https://{host}:{port}/");
    let client = match build_http_no_redirect_client(timeout, HttpUrlScheme::Https, proxy) {
        Ok(client) => client,
        Err(err) => {
            return AttemptOutcome::error(format!("vnc web client build failed: {err}"));
        }
    };

    let has_credentials = !username.is_empty() || !password.is_empty();
    match client.get(&url).send().await {
        Ok(response) => {
            let status = response.status();
            match classify_vnc_web_probe(status, has_credentials) {
                VncWebProbe::AnonymousSuccess => {
                    AttemptOutcome::Success(AttemptSuccess::new("VNC web access!"))
                }
                VncWebProbe::CredentialUnverified => AttemptOutcome::failure(
                    "vnc web credentials were not tested: anonymous access".to_string(),
                ),
                VncWebProbe::Failure(code) => {
                    AttemptOutcome::failure(format!("vnc web auth failed: HTTP {code}"))
                }
                VncWebProbe::Unexpected(code) => {
                    AttemptOutcome::error(format!("vnc web unexpected status: {code}"))
                }
                VncWebProbe::Challenge => match client
                    .get(&url)
                    .basic_auth(username, Some(password))
                    .send()
                    .await
                {
                    Ok(response) if response.status().is_success() => {
                        AttemptOutcome::Success(AttemptSuccess::new("VNC web access!"))
                    }
                    Ok(response)
                        if response.status() == StatusCode::UNAUTHORIZED
                            || response.status() == StatusCode::FORBIDDEN =>
                    {
                        AttemptOutcome::failure(format!(
                            "vnc web auth failed: HTTP {}",
                            response.status().as_u16()
                        ))
                    }
                    Ok(response) => AttemptOutcome::error(format!(
                        "vnc web unexpected status: {}",
                        response.status()
                    )),
                    Err(err) => AttemptOutcome::error(format!("vnc web request failed: {err}")),
                },
            }
        }
        Err(err) => AttemptOutcome::error(format!("vnc web request failed: {err}")),
    }
}

/// Outcome of the unauthenticated web-gateway probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VncWebProbe {
    /// 2xx without credentials: anonymous access.
    AnonymousSuccess,
    /// 2xx with credentials: the password was never tested.
    CredentialUnverified,
    /// 401 with credentials: resend with Basic auth.
    Challenge,
    /// 401 without credentials or 403: rejected.
    Failure(u16),
    /// Anything else.
    Unexpected(u16),
}

/// Classifies the unauthenticated web-gateway probe.
///
/// # Parameters
///
/// - `status`: HTTP status of the unauthenticated request.
/// - `has_credentials`: Whether the attempt carries a username or password.
///
/// # Returns
///
/// [`VncWebProbe::AnonymousSuccess`] for 2xx without credentials,
/// [`VncWebProbe::CredentialUnverified`] for 2xx with credentials,
/// [`VncWebProbe::Challenge`] for 401 with credentials,
/// [`VncWebProbe::Failure`] for 401 without credentials or 403,
/// [`VncWebProbe::Unexpected`] otherwise.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::vnc::{VncWebProbe, classify_vnc_web_probe};
/// use reqwest::StatusCode;
///
/// assert_eq!(
///     classify_vnc_web_probe(StatusCode::OK, false),
///     VncWebProbe::AnonymousSuccess
/// );
/// ```
pub fn classify_vnc_web_probe(status: reqwest::StatusCode, has_credentials: bool) -> VncWebProbe {
    if status.is_success() {
        if has_credentials {
            return VncWebProbe::CredentialUnverified;
        }
        return VncWebProbe::AnonymousSuccess;
    }
    if status == StatusCode::UNAUTHORIZED {
        return if has_credentials {
            VncWebProbe::Challenge
        } else {
            VncWebProbe::Failure(401)
        };
    }
    if status == StatusCode::FORBIDDEN {
        return VncWebProbe::Failure(403);
    }
    VncWebProbe::Unexpected(status.as_u16())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_vnc_web_probe_matrix() {
        assert_eq!(
            classify_vnc_web_probe(StatusCode::OK, false),
            VncWebProbe::AnonymousSuccess
        );
        assert_eq!(
            classify_vnc_web_probe(StatusCode::OK, true),
            VncWebProbe::CredentialUnverified
        );
        assert_eq!(
            classify_vnc_web_probe(StatusCode::UNAUTHORIZED, true),
            VncWebProbe::Challenge
        );
        assert_eq!(
            classify_vnc_web_probe(StatusCode::UNAUTHORIZED, false),
            VncWebProbe::Failure(401)
        );
        assert_eq!(
            classify_vnc_web_probe(StatusCode::FORBIDDEN, false),
            VncWebProbe::Failure(403)
        );
        assert_eq!(
            classify_vnc_web_probe(StatusCode::BAD_GATEWAY, false),
            VncWebProbe::Unexpected(502)
        );
    }
}
