//! Guarded HTTP fetching.
//!
//! One function, [`fetch`], does every outbound request of the tool. Per hop it:
//! validates the URL, resolves and checks every address ([`crate::guard`]),
//! pins the connection to exactly those addresses, ignores proxy environment
//! variables (a proxy would bypass the address policy), applies connect and
//! total timeouts, and caps the body size. Redirects are followed manually so
//! each target goes through the same checks.

use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, LOCATION};
use reqwest::redirect::Policy;
use reqwest::Method;
use thiserror::Error;
use url::Url;

use crate::guard::resolve_checked;

/// Why a request could not be completed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FetchError {
    /// The URL is malformed or uses a disallowed scheme / credentials.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// The target resolves to an address the policy refuses.
    #[error(
        "refusing to contact {host} ({address}): {reason}; use --allow-local for local targets"
    )]
    Forbidden {
        /// Host as written in the URL.
        host: String,
        /// The offending resolved address.
        address: String,
        /// Which rule matched.
        reason: &'static str,
    },
    /// Name resolution failed.
    #[error("DNS resolution failed: {0}")]
    Dns(String),
    /// TCP/TLS connection failed.
    #[error("connection failed: {0}")]
    Connect(String),
    /// The total request time was exceeded.
    #[error("request timed out")]
    Timeout,
    /// More redirects than allowed.
    #[error("more than {0} redirects")]
    TooManyRedirects(u8),
    /// A redirect response without a usable `Location`.
    #[error("bad redirect: {0}")]
    BadRedirect(String),
    /// Any other transport failure.
    #[error("HTTP error: {0}")]
    Http(String),
}

/// Client limits and policy.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Permit loopback / private / link-local targets (development only).
    pub allow_local: bool,
    /// Total time allowed per hop.
    pub timeout: Duration,
    /// Connection establishment time allowed per hop.
    pub connect_timeout: Duration,
    /// Maximum response body bytes read; the rest is dropped.
    pub max_body: usize,
    /// Maximum redirects followed (0 returns the 3xx response itself).
    pub max_redirects: u8,
    /// `User-Agent` header.
    pub user_agent: String,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            allow_local: false,
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(5),
            max_body: 1024 * 1024,
            max_redirects: 5,
            user_agent: concat!("kite-x402-compat/", env!("CARGO_PKG_VERSION")).to_owned(),
        }
    }
}

/// An outbound request.
#[derive(Debug, Clone)]
pub struct Request {
    /// HTTP method.
    pub method: Method,
    /// Target URL.
    pub url: Url,
    /// Extra request headers.
    pub headers: Vec<(String, String)>,
    /// Request body.
    pub body: Option<Vec<u8>>,
}

impl Request {
    /// A GET request without body.
    pub fn get(url: Url) -> Self {
        Self {
            method: Method::GET,
            url,
            headers: Vec::new(),
            body: None,
        }
    }

    /// A request with an explicit method.
    pub fn new(method: Method, url: Url) -> Self {
        Self {
            method,
            url,
            headers: Vec::new(),
            body: None,
        }
    }

    /// Adds a header.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Sets the body.
    pub fn body(mut self, body: Vec<u8>) -> Self {
        self.body = Some(body);
        self
    }
}

/// A completed response.
#[derive(Debug, Clone)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Response headers.
    pub headers: HeaderMap,
    /// Body bytes read (at most `max_body`).
    pub body: Vec<u8>,
    /// Whether the body was cut at `max_body`.
    pub body_truncated: bool,
    /// URL of the final hop.
    pub final_url: Url,
    /// Redirect targets followed, in order.
    pub redirects: Vec<Url>,
    /// Total time including redirects.
    pub elapsed: Duration,
}

impl Response {
    /// First value of a header as text, if present and valid UTF-8.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// All values of a header as text.
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect()
    }
}

/// Computes the next request after a redirect response, applying the standard
/// method rules: 301/302/303 become `GET` without body (a `HEAD` stays `HEAD`),
/// 307/308 keep method and body. The `Location` may be relative.
pub fn next_hop(current: &Request, status: u16, location: &str) -> Result<Request, FetchError> {
    let url = current
        .url
        .join(location)
        .map_err(|e| FetchError::BadRedirect(format!("{location:?}: {e}")))?;
    let mut next = current.clone();
    next.url = url;
    if matches!(status, 301..=303) && current.method != Method::HEAD {
        next.method = Method::GET;
        next.body = None;
    }
    Ok(next)
}

fn classify(e: reqwest::Error) -> FetchError {
    if e.is_timeout() {
        FetchError::Timeout
    } else if e.is_connect() {
        FetchError::Connect(e.without_url().to_string())
    } else {
        FetchError::Http(e.without_url().to_string())
    }
}

async fn read_body(
    resp: &mut reqwest::Response,
    max: usize,
) -> Result<(Vec<u8>, bool), FetchError> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(classify)? {
        let room = max - body.len();
        if chunk.len() > room {
            body.extend_from_slice(&chunk[..room]);
            return Ok((body, true));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, false))
}

/// Performs `req` under the policy in `cfg`, following redirects.
pub async fn fetch(cfg: &ClientConfig, req: Request) -> Result<Response, FetchError> {
    let started = Instant::now();
    let mut current = req;
    let mut redirects: Vec<Url> = Vec::new();

    loop {
        let addrs = resolve_checked(&current.url, cfg.allow_local).await?;
        let mut builder = reqwest::Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .timeout(cfg.timeout)
            .connect_timeout(cfg.connect_timeout)
            .user_agent(&cfg.user_agent);
        if let Some(name) = current.url.host_str() {
            if current
                .url
                .host()
                .is_some_and(|h| matches!(h, url::Host::Domain(_)))
            {
                builder = builder.resolve_to_addrs(name, &addrs);
            }
        }
        let client = builder
            .build()
            .map_err(|e| FetchError::Http(e.to_string()))?;

        let mut rb = client.request(current.method.clone(), current.url.clone());
        for (k, v) in &current.headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| FetchError::Http(format!("bad header name {k:?}: {e}")))?;
            let value = HeaderValue::from_str(v)
                .map_err(|e| FetchError::Http(format!("bad header value for {k}: {e}")))?;
            rb = rb.header(name, value);
        }
        if let Some(b) = &current.body {
            rb = rb.body(b.clone());
        }
        let mut resp = rb.send().await.map_err(classify)?;
        let status = resp.status().as_u16();

        if (300..400).contains(&status) && status != 304 && cfg.max_redirects > 0 {
            if let Some(loc) = resp.headers().get(LOCATION) {
                if redirects.len() >= usize::from(cfg.max_redirects) {
                    return Err(FetchError::TooManyRedirects(cfg.max_redirects));
                }
                let loc = loc
                    .to_str()
                    .map_err(|_| FetchError::BadRedirect("Location is not valid text".into()))?
                    .to_owned();
                current = next_hop(&current, status, &loc)?;
                redirects.push(current.url.clone());
                continue;
            }
        }

        let headers = resp.headers().clone();
        let (body, truncated) = read_body(&mut resp, cfg.max_body).await?;
        return Ok(Response {
            status,
            headers,
            body,
            body_truncated: truncated,
            final_url: current.url,
            redirects,
            elapsed: started.elapsed(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{HeaderMap as AxHeaders, Method as AxMethod, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{any, get};
    use axum::Router;
    use std::net::SocketAddr;

    async fn serve(app: Router) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(l, app).await.unwrap();
        });
        addr
    }

    fn local() -> ClientConfig {
        ClientConfig {
            allow_local: true,
            ..ClientConfig::default()
        }
    }

    fn u(addr: SocketAddr, path: &str) -> Url {
        Url::parse(&format!("http://{addr}{path}")).unwrap()
    }

    #[test]
    fn next_hop_method_rules() {
        let post =
            Request::new(Method::POST, Url::parse("http://h/a/b").unwrap()).body(b"x".to_vec());
        for s in [301, 302, 303] {
            let n = next_hop(&post, s, "/c").unwrap();
            assert_eq!(
                (n.method.clone(), n.body.is_none()),
                (Method::GET, true),
                "{s}"
            );
            assert_eq!(n.url.as_str(), "http://h/c");
        }
        for s in [307, 308] {
            let n = next_hop(&post, s, "http://other/z").unwrap();
            assert_eq!(
                (n.method.clone(), n.body.clone()),
                (Method::POST, Some(b"x".to_vec())),
                "{s}"
            );
            assert_eq!(n.url.as_str(), "http://other/z");
        }
        let head = Request::new(Method::HEAD, Url::parse("http://h/").unwrap());
        assert_eq!(next_hop(&head, 302, "/x").unwrap().method, Method::HEAD);
        assert_eq!(
            next_hop(&post, 302, "rel").unwrap().url.as_str(),
            "http://h/a/rel"
        );
    }

    #[tokio::test]
    async fn local_targets_are_refused_by_default_before_any_connection() {
        let addr = serve(Router::new().route("/", get(|| async { "x" }))).await;
        let err = fetch(&ClientConfig::default(), Request::get(u(addr, "/")))
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::Forbidden { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn fetches_status_headers_and_body() {
        let app = Router::new().route(
            "/p",
            get(|| async {
                axum::response::Response::builder()
                    .status(StatusCode::PAYMENT_REQUIRED)
                    .header("x-test", "a")
                    .header("x-test", "b") // builder appends: two header lines
                    .body(Body::from("pay"))
                    .unwrap()
            }),
        );
        let addr = serve(app).await;
        let r = fetch(&local(), Request::get(u(addr, "/p"))).await.unwrap();
        assert_eq!(r.status, 402);
        assert_eq!(r.body, b"pay");
        assert!(!r.body_truncated);
        assert_eq!(r.header_all("x-test"), vec!["a", "b"]);
        assert!(r.redirects.is_empty());
    }

    #[tokio::test]
    async fn sends_method_headers_and_body() {
        let app = Router::new().route(
            "/echo",
            any(|m: AxMethod, h: AxHeaders, b: String| async move {
                format!(
                    "{m} {} {b}",
                    h.get("x-probe")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-")
                )
            }),
        );
        let addr = serve(app).await;
        let req = Request::new(Method::POST, u(addr, "/echo"))
            .header("X-Probe", "1")
            .body(b"hi".to_vec());
        let r = fetch(&local(), req).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&r.body), "POST 1 hi");
    }

    #[tokio::test]
    async fn follows_redirects_and_records_the_chain() {
        let app = Router::new()
            .route(
                "/a",
                get(|| async { (StatusCode::FOUND, [("location", "/b")]).into_response() }),
            )
            .route(
                "/b",
                get(|| async {
                    (StatusCode::PERMANENT_REDIRECT, [("location", "/c")]).into_response()
                }),
            )
            .route("/c", get(|| async { "done" }));
        let addr = serve(app).await;
        let r = fetch(&local(), Request::get(u(addr, "/a"))).await.unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"done"[..]));
        assert_eq!(
            r.redirects.iter().map(Url::path).collect::<Vec<_>>(),
            ["/b", "/c"]
        );
        assert_eq!(r.final_url.path(), "/c");
    }

    #[tokio::test]
    async fn redirect_limit_and_zero_means_return_the_3xx() {
        let app = Router::new().route(
            "/loop",
            get(|| async { (StatusCode::FOUND, [("location", "/loop")]).into_response() }),
        );
        let addr = serve(app).await;
        let cfg = ClientConfig {
            max_redirects: 3,
            ..local()
        };
        assert_eq!(
            fetch(&cfg, Request::get(u(addr, "/loop")))
                .await
                .unwrap_err(),
            FetchError::TooManyRedirects(3)
        );
        let cfg = ClientConfig {
            max_redirects: 0,
            ..local()
        };
        let r = fetch(&cfg, Request::get(u(addr, "/loop"))).await.unwrap();
        assert_eq!(r.status, 302);
    }

    #[tokio::test]
    async fn redirects_to_other_schemes_or_credentials_are_refused_even_with_allow_local() {
        for loc in [
            "file:///etc/passwd",
            "ftp://127.0.0.1/",
            "http://user:pw@127.0.0.1/",
        ] {
            let location = loc.to_owned();
            let app = Router::new().route(
                "/r",
                get(move || {
                    let l = location.clone();
                    async move { (StatusCode::FOUND, [("location", l)]).into_response() }
                }),
            );
            let addr = serve(app).await;
            let err = fetch(&local(), Request::get(u(addr, "/r")))
                .await
                .unwrap_err();
            assert!(matches!(err, FetchError::InvalidUrl(_)), "{loc}: {err:?}");
        }
    }

    #[tokio::test]
    async fn redirect_without_location_is_returned_as_is() {
        let app = Router::new().route("/r", get(|| async { StatusCode::FOUND }));
        let addr = serve(app).await;
        assert_eq!(
            fetch(&local(), Request::get(u(addr, "/r")))
                .await
                .unwrap()
                .status,
            302
        );
    }

    #[tokio::test]
    async fn body_is_truncated_at_the_cap() {
        let app = Router::new().route("/big", get(|| async { Body::from(vec![b'a'; 300_000]) }));
        let addr = serve(app).await;
        let cfg = ClientConfig {
            max_body: 1000,
            ..local()
        };
        let r = fetch(&cfg, Request::get(u(addr, "/big"))).await.unwrap();
        assert_eq!(r.body.len(), 1000);
        assert!(r.body_truncated);
        let r = fetch(&local(), Request::get(u(addr, "/big")))
            .await
            .unwrap();
        assert_eq!(r.body.len(), 300_000);
        assert!(!r.body_truncated);
    }

    #[tokio::test]
    async fn slow_servers_time_out_and_closed_ports_fail_to_connect() {
        let app = Router::new().route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "late"
            }),
        );
        let addr = serve(app).await;
        let cfg = ClientConfig {
            timeout: Duration::from_millis(200),
            ..local()
        };
        assert_eq!(
            fetch(&cfg, Request::get(u(addr, "/slow")))
                .await
                .unwrap_err(),
            FetchError::Timeout
        );

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = l.local_addr().unwrap();
        drop(l);
        let err = fetch(&local(), Request::get(u(dead, "/")))
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::Connect(_)), "{err:?}");
    }

    #[tokio::test]
    async fn invalid_header_names_are_reported_not_sent() {
        let addr = serve(Router::new().route("/", get(|| async { "x" }))).await;
        let err = fetch(
            &local(),
            Request::get(u(addr, "/")).header("bad header", "v"),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, FetchError::Http(m) if m.contains("bad header name")));
    }
}
