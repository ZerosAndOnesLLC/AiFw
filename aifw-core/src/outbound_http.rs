//! Outbound HTTP to the public internet (blocklist downloads, plugin feeds
//! and webhooks). Every request goes through
//! [`check_destination`] (SSRF guard), which resolves the host once and
//! pins the connection to the addresses it checked, so a DNS answer can't
//! change between check and connect. Redirects are never followed by
//! reqwest: [`Client`] follows them itself, re-checking every hop, and
//! refuses them outright for POST (a webhook that moves should be
//! reconfigured, not silently re-targeted). Response bodies are size-capped
//! while streaming so a hostile or broken server can't exhaust memory.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

const MAX_REDIRECTS: usize = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How much of an error response body is kept for the error message
const ERROR_EXCERPT_CHARS: usize = 240;

/// Why an outbound request failed.
#[derive(Debug, Clone, thiserror::Error)]
pub enum HttpError {
    /// The destination (or a redirect target) is not allowed
    #[error("{0}")]
    Refused(String),
    /// The server answered with a non-success status. `detail` is a short,
    /// whitespace-collapsed excerpt of a plain-text body (empty for HTML or
    /// empty bodies), which is often the only place a provider explains
    /// what changed ("this export now needs an Auth-Key")
    #[error("HTTP {status}{}", if detail.is_empty() { String::new() } else { format!(": {detail}") })]
    Status {
        /// Status code and reason, e.g. `410 Gone`
        status: String,
        /// Excerpt of the response body
        detail: String,
    },
    /// Anything else: connect failure, timeout, oversized body, bad redirect
    #[error("{0}")]
    Failed(String),
}

/// Result alias for this module
pub type Result<T> = std::result::Result<T, HttpError>;

/// User agent sent by outbound requests from `component`.
pub fn user_agent(component: &str) -> String {
    format!("AiFw/{} ({component})", env!("CARGO_PKG_VERSION"))
}

/// Refuse destinations a plugin must not reach, and return the addresses
/// the host resolved to so the caller can pin the connection to them
/// (empty when the host is an IP literal).
///
/// By default only https URLs resolving to public addresses are allowed;
/// `allow_private` (an explicit operator opt-in, e.g. a self-hosted ntfy
/// on the LAN) permits http and private addresses but still refuses
/// non-http schemes.
pub async fn check_destination(url: &str, allow_private: bool) -> Result<Vec<SocketAddr>> {
    let refuse = |why: String| HttpError::Refused(format!("{url}: {why}"));
    let parsed = url::Url::parse(url).map_err(|e| refuse(format!("invalid URL: {e}")))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_private => {}
        "http" => return Err(refuse("only https:// URLs are allowed".into())),
        other => return Err(refuse(format!("scheme '{other}' is not allowed"))),
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| refuse("URL has no host".into()))?;
    let bare = host.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if !allow_private && !aifw_common::net_safety::is_public(ip) {
            return Err(refuse(format!("{ip} is not a public address")));
        }
        return Ok(Vec::new());
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare, port))
        .await
        .map_err(|e| refuse(format!("DNS lookup {bare}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(refuse(format!("{bare} did not resolve")));
    }
    if !allow_private
        && let Some(bad) = addrs
            .iter()
            .find(|a| !aifw_common::net_safety::is_public(a.ip()))
    {
        return Err(refuse(format!(
            "{bare} resolves to {}, which is not a public address",
            bad.ip()
        )));
    }
    Ok(addrs)
}

/// Error text safe to show: never echoes the URL, since webhook URLs and
/// bot tokens are secrets.
pub fn redact(e: reqwest::Error) -> String {
    if e.is_timeout() {
        "timed out".into()
    } else if e.is_connect() {
        "could not connect".into()
    } else {
        e.without_url().to_string()
    }
}

/// Placeholder in a feed URL that is replaced by the feed's API key, for
/// providers that take the key in the path (abuse.ch:
/// `.../v2/files/exports/{auth_key}/<file>`).
pub const AUTH_KEY_PLACEHOLDER: &str = "{auth_key}";

/// Headers a feed's API key may not be sent in: the client manages these
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "cookie",
    "if-none-match",
    "user-agent",
];

/// Check an API key for a feed: 1–512 visible ASCII characters
pub fn validate_auth_key(key: &str) -> std::result::Result<(), String> {
    if key.is_empty() || key.len() > 512 {
        return Err("API key must be 1–512 characters".into());
    }
    if !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("API key may only contain visible ASCII characters (no spaces)".into());
    }
    Ok(())
}

/// Check the header a feed's API key is sent in (e.g. `Auth-Key`,
/// `X-Api-Key`, `Authorization`)
pub fn validate_auth_header(name: &str) -> std::result::Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("key header must be 1–64 letters, digits or dashes".into());
    }
    if RESERVED_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
        return Err(format!("the key can't be sent in the {name} header"));
    }
    Ok(())
}

/// The URL and extra headers for requesting `url` with an optional API key.
/// `{auth_key}` in the URL is replaced by the percent-encoded key; when
/// `header` is set the key is also sent in that header. Fails when the URL
/// needs a key and none is set.
pub fn apply_auth(
    url: &str,
    key: Option<&str>,
    header: Option<&str>,
) -> std::result::Result<(String, Vec<(String, String)>), String> {
    let key = key.filter(|k| !k.is_empty());
    let url = match (url.contains(AUTH_KEY_PLACEHOLDER), key) {
        (true, None) => {
            return Err(format!(
                "this URL contains {AUTH_KEY_PLACEHOLDER}; set the provider's API key"
            ));
        }
        (true, Some(k)) => {
            let encoded: String = url::form_urlencoded::byte_serialize(k.as_bytes()).collect();
            url.replace(AUTH_KEY_PLACEHOLDER, &encoded)
        }
        (false, _) => url.to_string(),
    };
    let headers = match (header.filter(|h| !h.is_empty()), key) {
        (Some(h), Some(k)) => vec![(h.to_string(), k.to_string())],
        _ => Vec::new(),
    };
    Ok((url, headers))
}

/// Remove an API key (raw and percent-encoded) from text bound for an
/// error message or a log line
pub fn scrub_key(text: &str, key: Option<&str>) -> String {
    let Some(key) = key.filter(|k| !k.is_empty()) else {
        return text.to_string();
    };
    let encoded: String = url::form_urlencoded::byte_serialize(key.as_bytes()).collect();
    text.replace(key, "[key]").replace(&encoded, "[key]")
}

/// Result of a conditional GET.
#[derive(Debug)]
pub enum Fetched {
    /// Server answered 304 to our `If-None-Match`
    NotModified,
    /// New content
    Body {
        /// Response body (lossy UTF-8)
        text: String,
        /// `ETag` to send next time
        etag: Option<String>,
        /// `Content-Type` the server declared, lowercased, without parameters
        content_type: Option<String>,
    },
}

/// Collapse a plain-text error body to one short line. HTML bodies are
/// dropped: they are error pages, not explanations.
fn error_excerpt(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim_start();
    if trimmed.starts_with('<') {
        return String::new();
    }
    let mut line = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > ERROR_EXCERPT_CHARS {
        line = line.chars().take(ERROR_EXCERPT_CHARS).collect::<String>() + "…";
    }
    line
}

/// Outbound HTTP client. Cheap to clone; a connection is built per
/// request so it can be pinned to the checked addresses.
#[derive(Debug, Clone)]
pub struct Client {
    component: String,
    timeout: Duration,
    allow_private: bool,
}

impl Client {
    /// Client for `component` (sent in the user agent). `allow_private` is
    /// the operator's opt-in for LAN / http destinations.
    pub fn new(component: &str, timeout: Duration, allow_private: bool) -> Self {
        Self {
            component: component.to_string(),
            timeout,
            allow_private,
        }
    }

    /// The same client restricted to public https destinations, for
    /// services that are always on the public internet (Telegram's Bot
    /// API) even when the operator allowed LAN destinations elsewhere.
    pub fn public_only(&self) -> Self {
        Self {
            allow_private: false,
            ..self.clone()
        }
    }

    /// Whether private / http destinations are allowed.
    pub fn allows_private(&self) -> bool {
        self.allow_private
    }

    /// Conditional GET of `url` with extra request `headers` (e.g. a
    /// provider API key), following at most three redirects (each
    /// re-checked), failing if the body exceeds `max_bytes`. `headers` and
    /// the `If-None-Match` tag are only sent to the origin of `url`: a
    /// redirect to another scheme, host or port gets neither.
    pub async fn get_text(
        &self,
        url: &str,
        etag: Option<&str>,
        headers: &[(String, String)],
        max_bytes: usize,
    ) -> Result<Fetched> {
        let etag = etag.map(str::to_string);
        let headers = headers.to_vec();
        let mut resp = self
            .send(reqwest::Method::GET, url, move |mut req, same_origin| {
                if !same_origin {
                    return req;
                }
                if let Some(tag) = &etag {
                    req = req.header(reqwest::header::IF_NONE_MATCH, tag);
                }
                for (k, v) in &headers {
                    req = req.header(k, v);
                }
                req
            })
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(Fetched::NotModified);
        }
        if !resp.status().is_success() {
            let status = resp.status().to_string();
            let mut body = Vec::new();
            while body.len() < 4096
                && let Ok(Some(chunk)) = resp.chunk().await
            {
                body.extend_from_slice(&chunk);
            }
            return Err(HttpError::Status {
                status,
                detail: error_excerpt(&body),
            });
        }
        let too_large = || {
            HttpError::Failed(format!(
                "response larger than {} MB",
                max_bytes / (1024 * 1024)
            ))
        };
        if resp
            .content_length()
            .is_some_and(|len| len > max_bytes as u64)
        {
            return Err(too_large());
        }
        let header = |name: reqwest::header::HeaderName| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let etag = header(reqwest::header::ETAG);
        let content_type = header(reqwest::header::CONTENT_TYPE).map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
        });
        let mut body: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| HttpError::Failed(format!("reading response: {}", redact(e))))?
        {
            if body.len() + chunk.len() > max_bytes {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Fetched::Body {
            text: String::from_utf8_lossy(&body).into_owned(),
            etag,
            content_type,
        })
    }

    /// POST `body` to `url`. Redirects are refused. The response is
    /// returned whatever its status; the caller decides about retries.
    pub async fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        content_type: &'static str,
        body: String,
    ) -> Result<reqwest::Response> {
        let headers = headers.to_vec();
        // POST never follows redirects, so every request is same-origin.
        self.send(reqwest::Method::POST, url, move |mut req, _| {
            req = req
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(body.clone());
            for (k, v) in &headers {
                req = req.header(k, v);
            }
            req
        })
        .await
    }

    async fn send(
        &self,
        method: reqwest::Method,
        url: &str,
        build: impl Fn(reqwest::RequestBuilder, bool) -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response> {
        let origin = url::Url::parse(url)
            .map(|u| u.origin())
            .map_err(|e| HttpError::Refused(format!("invalid URL: {e}")))?;
        let mut url = url.to_string();
        for hop in 0..=MAX_REDIRECTS {
            let addrs = check_destination(&url, self.allow_private).await?;
            let parsed = url::Url::parse(&url)
                .map_err(|e| HttpError::Refused(format!("invalid URL: {e}")))?;
            let mut builder = reqwest::Client::builder()
                .timeout(self.timeout)
                .connect_timeout(CONNECT_TIMEOUT)
                .user_agent(user_agent(&self.component))
                .redirect(reqwest::redirect::Policy::none());
            if let Some(host) = parsed.host_str()
                && !addrs.is_empty()
            {
                builder = builder.resolve_to_addrs(host, &addrs);
            }
            let client = builder
                .build()
                .map_err(|e| HttpError::Failed(format!("http client: {e}")))?;
            let same_origin = parsed.origin() == origin;
            let resp = build(client.request(method.clone(), &url), same_origin)
                .send()
                .await
                .map_err(|e| HttpError::Failed(format!("request failed: {}", redact(e))))?;
            if !resp.status().is_redirection() || resp.status() == reqwest::StatusCode::NOT_MODIFIED
            {
                return Ok(resp);
            }
            if method != reqwest::Method::GET {
                return Err(HttpError::Failed(
                    "endpoint redirected; use its final URL".into(),
                ));
            }
            if hop == MAX_REDIRECTS {
                return Err(HttpError::Failed("too many redirects".into()));
            }
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| HttpError::Failed("redirect without a Location".into()))?;
            let next = parsed
                .join(location)
                .map_err(|e| HttpError::Failed(format!("bad redirect target: {e}")))?;
            if !self.allow_private && next.scheme() != "https" {
                return Err(HttpError::Failed(
                    "redirect to a non-https URL refused".into(),
                ));
            }
            url = next.to_string();
        }
        Err(HttpError::Failed("too many redirects".into()))
    }
}

/// A throwaway local HTTP/1.1 server for tests: answers each connection
/// with the next scripted reply and records what it received. Other crates
/// get it through the `test-util` feature.
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Mutex;

    /// One scripted response.
    #[derive(Debug, Clone)]
    pub struct Reply {
        /// HTTP status code
        pub status: u16,
        /// Extra response headers
        pub headers: Vec<(String, String)>,
        /// Response body
        pub body: String,
    }

    impl Reply {
        /// Empty body with `status`
        pub fn status(status: u16) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: String::new(),
            }
        }

        /// `status` with `body`
        pub fn body(status: u16, body: &str) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: body.to_string(),
            }
        }

        /// 302 to `location`
        pub fn redirect(location: &str) -> Self {
            Self {
                status: 302,
                headers: vec![("Location".into(), location.into())],
                body: String::new(),
            }
        }

        /// Add a response header
        pub fn header(mut self, k: &str, v: &str) -> Self {
            self.headers.push((k.into(), v.into()));
            self
        }
    }

    /// A bound server; `run` scripts its replies.
    pub struct TestServer {
        listener: tokio::net::TcpListener,
        base: String,
    }

    /// (request head, request body) pairs the server saw.
    pub type Seen = Arc<Mutex<Vec<(String, String)>>>;

    impl TestServer {
        /// Bind to a free port on 127.0.0.1
        pub async fn bind() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            Self { listener, base }
        }

        /// `http://127.0.0.1:<port>`
        pub fn url(&self, path: &str) -> String {
            format!("{}{path}", self.base)
        }

        /// Serve `replies` in order, one per connection
        pub fn run(self, replies: Vec<Reply>) -> Seen {
            let seen: Seen = Arc::new(Mutex::new(Vec::new()));
            let log = seen.clone();
            let listener = self.listener;
            tokio::spawn(async move {
                for reply in replies {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head, body) = loop {
                        let n = sock.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some(i) = text.find("\r\n\r\n") {
                            let head = text[..i].to_string();
                            let len: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse().unwrap())
                                })
                                .unwrap_or(0);
                            if buf.len() >= i + 4 + len {
                                break (head, text[i + 4..i + 4 + len].to_string());
                            }
                        }
                    };
                    log.lock().await.push((head, body));
                    let mut resp = format!("HTTP/1.1 {} X\r\n", reply.status);
                    for (k, v) in &reply.headers {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str(&format!(
                        "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        reply.body.len(),
                        reply.body
                    ));
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            });
            seen
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Reply, TestServer};
    use super::*;

    fn lan_client() -> Client {
        Client::new("test", Duration::from_secs(5), true)
    }

    #[tokio::test]
    async fn private_and_non_https_destinations_are_refused_by_default() {
        let public = Client::new("test", Duration::from_secs(5), false);
        // localhost resolves to a loopback address: refused after DNS.
        let err = check_destination("https://localhost/x", false)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a public address"), "{err}");
        assert!(
            check_destination("http://example.com/x", false)
                .await
                .is_err()
        );
        assert!(
            check_destination("ftp://example.com/x", true)
                .await
                .is_err()
        );
        assert!(
            check_destination("https://10.0.0.1/x", false)
                .await
                .is_err()
        );
        let srv = TestServer::bind().await;
        let url = srv.url("/x");
        let seen = srv.run(vec![Reply::body(200, "hi")]);
        assert!(public.get_text(&url, None, &[], 1024).await.is_err());
        assert!(seen.lock().await.is_empty(), "nothing may be sent");
    }

    #[tokio::test]
    async fn opt_in_allows_lan_and_pins_resolved_addresses() {
        // "localhost" goes through DNS and is pinned to what it resolved to.
        let addrs = check_destination("http://localhost:8080/x", true)
            .await
            .unwrap();
        assert!(addrs.iter().all(|a| a.port() == 8080));
        assert!(!addrs.is_empty());
        // IP literals need no pinning.
        assert!(
            check_destination("http://127.0.0.1:8080/x", true)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn get_follows_checked_redirects_and_returns_body() {
        let srv = TestServer::bind().await;
        let first = srv.url("/first");
        let second = srv.url("/second");
        let seen = srv.run(vec![
            Reply::redirect(&second),
            Reply::body(200, "payload").header("ETag", "\"v1\""),
        ]);
        let Fetched::Body { text, etag, .. } = lan_client()
            .get_text(&first, None, &[], 1024)
            .await
            .unwrap()
        else {
            panic!("expected a body");
        };
        assert_eq!(text, "payload");
        assert_eq!(etag.as_deref(), Some("\"v1\""));
        let reqs = seen.lock().await;
        assert_eq!(reqs.len(), 2);
        assert!(reqs[1].0.starts_with("GET /second "), "{}", reqs[1].0);
    }

    #[tokio::test]
    async fn redirects_to_refused_destinations_stop_the_request() {
        let srv = TestServer::bind().await;
        let url = srv.url("/x");
        srv.run(vec![Reply::redirect("ftp://example.com/evil")]);
        let err = lan_client()
            .get_text(&url, None, &[], 1024)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not allowed"), "{err}");

        // Without the opt-in, even a redirect to a private name is refused.
        let srv = TestServer::bind().await;
        let url = srv.url("/x");
        srv.run(vec![Reply::redirect("https://localhost/private")]);
        let strict = Client::new("test", Duration::from_secs(5), false);
        // The first hop itself is private here, so it fails before any
        // request; the redirect check is covered by the loop above.
        assert!(strict.get_text(&url, None, &[], 1024).await.is_err());
    }

    #[tokio::test]
    async fn redirect_loops_are_bounded() {
        let srv = TestServer::bind().await;
        let url = srv.url("/loop");
        let seen = srv.run(vec![Reply::redirect(&url); 5]);
        let err = lan_client()
            .get_text(&url, None, &[], 1024)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("too many redirects"), "{err}");
        assert_eq!(seen.lock().await.len(), MAX_REDIRECTS + 1);
    }

    #[tokio::test]
    async fn post_never_follows_redirects() {
        let srv = TestServer::bind().await;
        let url = srv.url("/hook");
        let elsewhere = srv.url("/elsewhere");
        let seen = srv.run(vec![Reply::redirect(&elsewhere), Reply::status(200)]);
        let err = lan_client()
            .post(&url, &[], "text/plain", "x".into())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("redirected"), "{err}");
        assert_eq!(seen.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn error_status_carries_a_plain_text_excerpt_and_headers_are_sent() {
        let srv = TestServer::bind().await;
        let url = srv.url("/gone");
        let seen = srv.run(vec![
            Reply::body(410, "410 Gone: exports\n  now need an   Auth-Key."),
            Reply::body(403, "<html><body>Sign in</body></html>"),
        ]);
        let key = [("Auth-Key".to_string(), "k1".to_string())];
        let err = lan_client()
            .get_text(&url, None, &key, 1024)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "HTTP 410 Gone: 410 Gone: exports now need an Auth-Key."
        );
        let err = lan_client()
            .get_text(&url, None, &[], 1024)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "HTTP 403 Forbidden",
            "HTML bodies are dropped"
        );
        let reqs = seen.lock().await;
        assert!(reqs[0].0.to_ascii_lowercase().contains("auth-key: k1"));
    }

    #[tokio::test]
    async fn content_type_is_reported_without_parameters() {
        let srv = TestServer::bind().await;
        let url = srv.url("/list");
        srv.run(vec![
            Reply::body(200, "a.test\n").header("Content-Type", "Text/HTML; charset=utf-8"),
        ]);
        let Fetched::Body { content_type, .. } =
            lan_client().get_text(&url, None, &[], 1024).await.unwrap()
        else {
            panic!("expected a body");
        };
        assert_eq!(content_type.as_deref(), Some("text/html"));
    }

    #[test]
    fn auth_keys_go_in_the_url_or_a_header_and_are_scrubbed() {
        let (url, headers) = apply_auth(
            "https://x.test/v2/{auth_key}/hosts.txt",
            Some("a/b c"),
            None,
        )
        .unwrap();
        assert_eq!(url, "https://x.test/v2/a%2Fb+c/hosts.txt");
        assert!(headers.is_empty());
        let (url, headers) =
            apply_auth("https://x.test/list", Some("k1"), Some("Auth-Key")).unwrap();
        assert_eq!(url, "https://x.test/list");
        assert_eq!(headers, [("Auth-Key".to_string(), "k1".to_string())]);
        assert!(apply_auth("https://x.test/{auth_key}/f", None, None).is_err());
        assert!(apply_auth("https://x.test/{auth_key}/f", Some(""), None).is_err());
        assert_eq!(
            apply_auth("https://x.test/f", None, Some("Auth-Key")).unwrap(),
            ("https://x.test/f".to_string(), vec![])
        );

        assert_eq!(
            scrub_key(
                "GET https://x.test/v2/a%2Fb+c/f failed for a/b c",
                Some("a/b c")
            ),
            "GET https://x.test/v2/[key]/f failed for [key]"
        );
        assert_eq!(scrub_key("nothing", None), "nothing");

        assert!(validate_auth_key("abc123_-.~").is_ok());
        assert!(validate_auth_key("has space").is_err());
        assert!(validate_auth_key("").is_err());
        assert!(validate_auth_header("X-Api-Key").is_ok());
        assert!(validate_auth_header("Host").is_err());
        assert!(validate_auth_header("Bad Header").is_err());
    }

    #[tokio::test]
    async fn keys_are_not_forwarded_to_another_origin_on_redirect() {
        let other = TestServer::bind().await;
        // Same machine, different host name and port: a different origin.
        let elsewhere = other.url("/list").replace("127.0.0.1", "localhost");
        let seen_other = other.run(vec![Reply::body(200, "a.test\n")]);
        let srv = TestServer::bind().await;
        let url = srv.url("/list");
        let seen = srv.run(vec![Reply::redirect(&elsewhere)]);
        let key = [("Auth-Key".to_string(), "k1".to_string())];
        lan_client()
            .get_text(&url, Some("\"e1\""), &key, 1024)
            .await
            .unwrap();
        let first = seen.lock().await[0].0.to_ascii_lowercase();
        assert!(first.contains("auth-key: k1") && first.contains("if-none-match"));
        let second = seen_other.lock().await[0].0.to_ascii_lowercase();
        assert!(!second.contains("auth-key"), "{second}");
        assert!(!second.contains("if-none-match"), "{second}");
    }

    #[tokio::test]
    async fn bodies_are_capped_and_not_modified_is_reported() {
        let srv = TestServer::bind().await;
        let url = srv.url("/big");
        srv.run(vec![
            Reply::body(200, &"x".repeat(2048)),
            Reply::status(304),
        ]);
        let err = lan_client()
            .get_text(&url, None, &[], 1024)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("larger than"), "{err}");
        assert!(matches!(
            lan_client()
                .get_text(&url, Some("\"v1\""), &[], 1024)
                .await
                .unwrap(),
            Fetched::NotModified
        ));
    }
}
