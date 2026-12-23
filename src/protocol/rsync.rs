//! rsync daemon module login (RSYNCD handshake + AUTHREQD MD5).
//!
//! Username/password authenticate against `--module` (default `files`).
//! Empty credentials probe unauthenticated module listing/access.

use async_trait::async_trait;
use openssl::hash::{MessageDigest, hash};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::{AttemptContext, AttemptOutcome, AttemptSuccess, BruteModule, TargetContext};

/// rsync daemon module configuration.
#[derive(Debug, Clone)]
pub struct RsyncModule;

impl RsyncModule {
    /// Creates a new rsync module instance.
    ///
    /// # Parameters
    ///
    /// - `_timeout_ms`: Unused; timeout is read from context.
    ///
    /// # Returns
    ///
    /// A stateless [`RsyncModule`].
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```
    /// use brute::protocol::rsync::RsyncModule;
    ///
    /// let _module = RsyncModule::new(5000);
    /// ```
    pub fn new(_timeout_ms: u64) -> Self {
        Self
    }
}

#[async_trait]
impl BruteModule for RsyncModule {
    fn name(&self) -> &'static str {
        "rsync"
    }

    async fn probe_target(&self, ctx: &TargetContext) -> Option<String> {
        match tokio::time::timeout(ctx.timeout(), probe_greeting(ctx)).await {
            Ok(Some(message)) => Some(message),
            _ => None,
        }
    }

    async fn attempt(&self, ctx: &AttemptContext) -> AttemptOutcome {
        crate::protocol::http_attempt::run_http_attempt(
            ctx.timeout(),
            "rsync",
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

/// Negotiated rsync daemon AUTHREQD digest algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsyncAuthDigest {
    /// SHA-512 (`sha512`).
    Sha512,
    /// SHA-256 (`sha256`).
    Sha256,
    /// SHA-1 (`sha1`).
    Sha1,
    /// MD5 (`md5`).
    Md5,
}

impl RsyncAuthDigest {
    /// Returns the wire token used in `@RSYNCD:` greeting negotiation.
    ///
    /// # Returns
    ///
    /// Lowercase rsync digest name (`"sha512"`, `"sha256"`, `"sha1"`, or `"md5"`).
    ///
    /// # Errors
    ///
    /// This method does not return errors.
    ///
    /// # Examples
    ///
    /// ```
    /// use brute::protocol::rsync::RsyncAuthDigest;
    ///
    /// assert_eq!(RsyncAuthDigest::Sha512.as_str(), "sha512");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha512 => "sha512",
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
        }
    }

    fn message_digest(self) -> MessageDigest {
        match self {
            Self::Sha512 => MessageDigest::sha512(),
            Self::Sha256 => MessageDigest::sha256(),
            Self::Sha1 => MessageDigest::sha1(),
            Self::Md5 => MessageDigest::md5(),
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        match token.to_ascii_lowercase().as_str() {
            "sha512" => Some(Self::Sha512),
            "sha256" => Some(Self::Sha256),
            "sha1" => Some(Self::Sha1),
            "md5" => Some(Self::Md5),
            _ => None,
        }
    }
}

/// Runs one rsync daemon module login.
async fn attempt_once(ctx: &AttemptContext) -> Result<AttemptSuccess, String> {
    let module = ctx
        .path
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("files");
    let unauthenticated = ctx.credential.username.as_deref().unwrap_or("").is_empty()
        && ctx.credential.password.as_deref().unwrap_or("").is_empty();
    let mut stream =
        connect_stream(&ctx.target_host, ctx.port(), ctx.target.proxy.as_ref()).await?;
    let mut reader = BufReader::new(&mut stream);
    let greeting = read_line(&mut reader).await?;
    let (_protocol, client_greeting, auth_digest) =
        negotiate_greeting(&greeting).ok_or_else(|| format!("bad greeting: {greeting}"))?;
    write_line(reader.get_mut(), &client_greeting).await?;
    write_line(reader.get_mut(), module).await?;
    let reply = read_line(&mut reader).await?;
    if reply.starts_with("@RSYNCD: OK") || reply.starts_with("@RSYNCD: EXIT") {
        if unauthenticated {
            return Ok(AttemptSuccess::new("rsync unauthorized access!"));
        }
        return Err("auth:module did not require a password".to_string());
    }
    if let Some(challenge) = reply.strip_prefix("@RSYNCD: AUTHREQD ") {
        if unauthenticated {
            return Err("auth:authentication required".to_string());
        }
        let user = ctx.credential.username.as_deref().unwrap_or("");
        let pass = ctx.credential.password.as_deref().unwrap_or("");
        let digest = rsync_auth_hash_with_digest(pass, challenge.trim(), auth_digest)?;
        write_line(reader.get_mut(), &format!("{user} {digest}")).await?;
        let result = read_line(&mut reader).await?;
        if result.starts_with("@RSYNCD: OK") {
            return Ok(AttemptSuccess::new("rsync access!"));
        }
        return Err(format!("auth:{result}"));
    }
    if reply.starts_with("@ERROR") {
        return Err(format!("auth:{reply}"));
    }
    Err(format!("unexpected reply: {reply}"))
}

async fn connect_stream(
    host: &str,
    port: u16,
    proxy: Option<&crate::proxy::ProxyConfig>,
) -> Result<TcpStream, String> {
    match proxy {
        Some(proxy) => crate::proxy::connect_async(proxy, host, port).await,
        None => TcpStream::connect((host, port))
            .await
            .map_err(|err| err.to_string()),
    }
}

async fn read_line<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<String, String> {
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|err| err.to_string())?;
    if line.is_empty() {
        return Err("connection closed".to_string());
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

async fn write_line<W: AsyncWriteExt + Unpin>(writer: &mut W, line: &str) -> Result<(), String> {
    writer
        .write_all(format!("{line}\n").as_bytes())
        .await
        .map_err(|err| err.to_string())
}

/// Parses `@RSYNCD: 31.0` into the numeric protocol version used for hashing.
///
/// # Parameters
///
/// - `greeting`: First server line.
///
/// # Returns
///
/// Protocol major version, e.g. `31`.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::rsync::parse_greeting;
///
/// assert_eq!(parse_greeting("@RSYNCD: 31.0"), Some(31));
/// ```
pub fn parse_greeting(greeting: &str) -> Option<i32> {
    let rest = greeting.strip_prefix("@RSYNCD:")?.trim();
    let major = rest.split(['.', ' ']).next()?;
    major.parse().ok()
}

/// Parses `@RSYNCD: 31.0 [digests...]` into major version, client reply line, and digest choice.
///
/// When the server advertises a digest list (rsync 3.2.0+, e.g. `@RSYNCD: 31.0 sha512 sha256 sha1 md5`),
/// selects the first supported digest in server preference order and echoes `@RSYNCD: <ver> <digest>`.
/// Legacy greetings without a digest list reply `@RSYNCD: <ver>` and default to MD5.
///
/// # Parameters
///
/// - `greeting`: First line received from the rsync daemon.
///
/// # Returns
///
/// `(major_version, client_greeting_line, chosen_digest)`, or `None` when the greeting is invalid
/// or offers no supported digest algorithm.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```
/// use brute::protocol::rsync::{RsyncAuthDigest, negotiate_greeting};
///
/// let (ver, reply, digest) =
///     negotiate_greeting("@RSYNCD: 31.0 sha512 sha256 md5").expect("valid greeting");
/// assert_eq!(ver, 31);
/// assert_eq!(reply, "@RSYNCD: 31.0 sha512");
/// assert_eq!(digest, RsyncAuthDigest::Sha512);
/// ```
pub fn negotiate_greeting(greeting: &str) -> Option<(i32, String, RsyncAuthDigest)> {
    let major = parse_greeting(greeting)?;
    let rest = greeting.strip_prefix("@RSYNCD:")?.trim();
    let mut tokens = rest.split_whitespace();
    let version_token = tokens.next()?;
    let advertised: Vec<&str> = tokens.collect();
    if advertised.is_empty() {
        return Some((
            major,
            format!("@RSYNCD: {version_token}"),
            RsyncAuthDigest::Md5,
        ));
    }
    let chosen = advertised
        .iter()
        .find_map(|token| RsyncAuthDigest::from_token(token))?;
    Some((
        major,
        format!("@RSYNCD: {version_token} {}", chosen.as_str()),
        chosen,
    ))
}

/// Computes the rsync daemon AUTHREQD response digest using a negotiated hash algorithm.
///
/// Per upstream `rsync` `authenticate.c` (`generate_hash`), the hash input is always
/// `password || challenge` (secret first, server challenge second), encoded as unpadded Base64.
///
/// # Parameters
///
/// - `password`: Module secret.
/// - `challenge`: AUTHREQD challenge string from the server.
/// - `digest`: Negotiated [`RsyncAuthDigest`] algorithm.
///
/// # Returns
///
/// Unpadded Base64 digest string.
///
/// # Errors
///
/// Returns an error if OpenSSL digest computation fails.
///
/// # Examples
///
/// ```
/// use brute::protocol::rsync::{RsyncAuthDigest, rsync_auth_hash_with_digest};
///
/// let hash = rsync_auth_hash_with_digest("secret", "challenge", RsyncAuthDigest::Sha256).unwrap();
/// assert_eq!(hash.len(), 43);
/// ```
pub fn rsync_auth_hash_with_digest(
    password: &str,
    challenge: &str,
    digest: RsyncAuthDigest,
) -> Result<String, String> {
    let mut data = Vec::with_capacity(password.len() + challenge.len());
    data.extend_from_slice(password.as_bytes());
    data.extend_from_slice(challenge.as_bytes());
    let raw = hash(digest.message_digest(), &data).map_err(|err| err.to_string())?;
    Ok(openssl::base64::encode_block(&raw)
        .chars()
        .filter(|ch| *ch != '=' && *ch != '\n')
        .collect())
}

/// Computes the classic MD5 rsync daemon AUTHREQD response digest (`MD5(password || challenge)`).
///
/// # Parameters
///
/// - `password`: Module secret.
/// - `challenge`: AUTHREQD challenge string.
/// - `_protocol`: Negotiated daemon protocol (reserved for API compatibility).
///
/// # Returns
///
/// Unpadded Base64 MD5 digest of `password || challenge`.
///
/// # Errors
///
/// Returns an error if OpenSSL hashing fails.
///
/// # Examples
///
/// ```
/// use brute::protocol::rsync::rsync_auth_hash;
///
/// let digest = rsync_auth_hash("secret", "challenge", 31).expect("hash");
/// assert_eq!(digest.len(), 22);
/// ```
pub fn rsync_auth_hash(password: &str, challenge: &str, _protocol: i32) -> Result<String, String> {
    rsync_auth_hash_with_digest(password, challenge, RsyncAuthDigest::Md5)
}

async fn probe_greeting(ctx: &TargetContext) -> Option<String> {
    let mut stream = connect_stream(&ctx.target_host, ctx.port(), ctx.target.proxy.as_ref())
        .await
        .ok()?;
    let mut reader = BufReader::new(&mut stream);
    let greeting = read_line(&mut reader).await.ok()?;
    parse_greeting(&greeting).map(|ver| format!("rsync daemon protocol {ver}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_greeting_reads_major_version() {
        assert_eq!(parse_greeting("@RSYNCD: 31.0"), Some(31));
        assert_eq!(
            parse_greeting("@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4"),
            Some(31)
        );
        assert_eq!(parse_greeting("SSH-2.0"), None);
    }

    #[test]
    fn negotiate_greeting_picks_preferred_digest_or_legacy_md5() {
        let (ver, reply, digest) =
            negotiate_greeting("@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4").unwrap();
        assert_eq!(ver, 31);
        assert_eq!(reply, "@RSYNCD: 31.0 sha512");
        assert_eq!(digest, RsyncAuthDigest::Sha512);

        let (ver_legacy, reply_legacy, digest_legacy) =
            negotiate_greeting("@RSYNCD: 30.0").unwrap();
        assert_eq!(ver_legacy, 30);
        assert_eq!(reply_legacy, "@RSYNCD: 30.0");
        assert_eq!(digest_legacy, RsyncAuthDigest::Md5);

        assert!(negotiate_greeting("@RSYNCD: 29.0 md4").is_none());
    }

    #[test]
    fn rsync_auth_hash_uses_password_then_challenge_order() {
        let expected_raw = hash(MessageDigest::md5(), b"pwch").unwrap();
        let expected: String = openssl::base64::encode_block(&expected_raw)
            .chars()
            .filter(|ch| *ch != '=' && *ch != '\n')
            .collect();
        let reversed_raw = hash(MessageDigest::md5(), b"chpw").unwrap();
        let reversed: String = openssl::base64::encode_block(&reversed_raw)
            .chars()
            .filter(|ch| *ch != '=' && *ch != '\n')
            .collect();

        let actual = rsync_auth_hash("pw", "ch", 31).unwrap();
        assert_eq!(actual, expected);
        assert_ne!(actual, reversed);
        assert_eq!(actual.len(), 22);
    }
}
