//! Black-box inspection of an x402 resource server.
//!
//! One unpaid request. Nothing is signed or paid; the server is asked for the
//! payment challenge it would give any anonymous client.

use reqwest::Method;
use serde_json::{json, Value};
use url::Url;
use x402_core::catalog::lookup;
use x402_core::codec::{decode_header_limited, HeaderError, DEFAULT_MAX_ENCODED_LEN};
use x402_core::finding::Finding;
use x402_report::{Status, TestResult};

use crate::client::{fetch, ClientConfig, FetchError, Request, Response};
use crate::payment_required::{payment_required_results, result, skipped, BODY_CHECKS};

/// Header size above which proxies commonly reject (HTTP-003).
pub const HEADER_SOFT_LIMIT: usize = 8 * 1024;

/// Options for [`inspect_resource`].
#[derive(Debug, Clone)]
pub struct ResourceOptions {
    /// Method of the unpaid request.
    pub method: Method,
    /// HTTP client policy.
    pub client: ClientConfig,
}

impl Default for ResourceOptions {
    fn default() -> Self {
        Self {
            method: Method::GET,
            client: ClientConfig::default(),
        }
    }
}

/// What an inspection produced.
#[derive(Debug, Clone)]
pub struct ResourceInspection {
    /// One result per resource-level check, in catalogue order.
    pub results: Vec<TestResult>,
    /// The decoded `PaymentRequired`, when the header decoded to an object.
    pub payment_required: Option<Value>,
    /// The raw response, when a response was received.
    pub response: Option<Response>,
}

/// Requests `url` without payment and checks the challenge.
pub async fn inspect_resource(url: &Url, opts: &ResourceOptions) -> ResourceInspection {
    let req = Request::new(opts.method.clone(), url.clone())
        .header("accept", "application/json, */*;q=0.5");
    match fetch(&opts.client, req).await {
        Ok(resp) => {
            let (results, payment_required) = analyze_challenge(&resp);
            ResourceInspection {
                results,
                payment_required,
                response: Some(resp),
            }
        }
        Err(e) => ResourceInspection {
            results: unreachable_results(&e),
            payment_required: None,
            response: None,
        },
    }
}

fn error_result(id: &str, e: &FetchError) -> TestResult {
    match lookup(id) {
        Some(meta) => TestResult::error(meta, e.to_string()),
        None => skipped(id, "unknown"),
    }
}

fn unreachable_results(e: &FetchError) -> Vec<TestResult> {
    let mut out = vec![error_result("HTTP-001", e)];
    for id in ["HTTP-002", "HTTP-003", "HDR-001", "HDR-002", "CACHE-001"] {
        out.push(skipped(id, "no response received"));
    }
    out.extend(skip_body_checks("no response received"));
    out
}

/// SKIP results for every check that needs a decoded `PaymentRequired`.
fn skip_body_checks(reason: &str) -> Vec<TestResult> {
    BODY_CHECKS.iter().map(|id| skipped(id, reason)).collect()
}

fn skip_from(out: &mut Vec<TestResult>, ids: &[&str], reason: &str) {
    out.extend(ids.iter().map(|id| skipped(id, reason)));
}

fn looks_like_v1(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("x402Version").and_then(Value::as_u64))
        == Some(1)
}

/// CACHE-001: findings when the 402 can be stored and reused by shared caches.
///
/// A cached challenge would show one client's resource info or price to
/// another. `no-store`, `private` and `no-cache` all prevent that; an explicit
/// `public`, or positive freshness (`s-maxage`, else `max-age`) without them,
/// does not. No `Cache-Control` at all is fine: a 402 is not cacheable by
/// default (RFC 9111 section 3).
pub fn analyze_cache(resp: &Response) -> Vec<Finding> {
    let lines = resp.header_all("cache-control");
    let directives: Vec<String> = lines
        .iter()
        .flat_map(|v| v.split(','))
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    let has = |name: &str| directives.iter().any(|d| d == name);
    let secs = |name: &str| {
        directives.iter().find_map(|d| {
            d.strip_prefix(name)
                .and_then(|r| r.strip_prefix('='))
                .and_then(|n| n.trim_matches('"').parse::<u64>().ok())
        })
    };
    if has("no-store") || has("private") || has("no-cache") {
        return vec![];
    }
    let freshness = secs("s-maxage").or_else(|| secs("max-age")).unwrap_or(0);
    if has("public") || freshness > 0 {
        return vec![Finding::error(
            "CACHE-001",
            "Cache-Control",
            format!(
                "{:?} lets shared caches store the 402; add `no-store` (or `private`)",
                lines.join(", ")
            ),
        )];
    }
    vec![]
}

/// Checks an already-received response. Pure: no I/O.
pub fn analyze_challenge(resp: &Response) -> (Vec<TestResult>, Option<Value>) {
    let mut out = Vec::new();
    let mut hint = Vec::new();
    if !resp.redirects.is_empty() {
        hint.push(format!(
            "followed {} redirect(s) to {}",
            resp.redirects.len(),
            resp.final_url
        ));
    }

    // HTTP-001
    let meta = lookup("HTTP-001");
    let ctx = json!({"status": resp.status, "final_url": resp.final_url.as_str()});
    if resp.status != 402 {
        let mut msg = format!("expected 402, got {}", resp.status);
        if (200..300).contains(&resp.status) {
            msg.push_str(
                " (the resource was served without payment; is this URL actually paywalled?)",
            );
        }
        if let Some(m) = meta {
            let mut r = TestResult::with_status(m, Status::Fail, msg).actual(&ctx);
            r.details.extend(hint);
            out.push(r);
        }
        skip_from(
            &mut out,
            &["HTTP-002", "HTTP-003", "HDR-001", "HDR-002", "CACHE-001"],
            "response is not 402",
        );
        out.extend(skip_body_checks("response is not 402"));
        return (out, None);
    }
    if let Some(m) = meta {
        let mut r = TestResult::pass(m, "402 Payment Required").actual(&ctx);
        r.details.extend(hint);
        out.push(r);
    }

    out.push(result(
        "CACHE-001",
        &analyze_cache(resp),
        "not marked shared-cacheable",
    ));

    // HTTP-002
    let lines = resp.headers.get_all("payment-required").iter().count();
    if lines != 1 {
        let (msg, detail) = if lines == 0 {
            let d = looks_like_v1(&resp.body)
                .then(|| "the body carries x402Version 1 requirements: this looks like a V1 server; V2 uses the PAYMENT-REQUIRED header".to_owned());
            ("PAYMENT-REQUIRED header is missing".to_owned(), d)
        } else {
            (
                format!("{lines} PAYMENT-REQUIRED header lines; exactly one is expected"),
                None,
            )
        };
        let f = vec![Finding::error("HTTP-002", "PAYMENT-REQUIRED", msg)];
        let mut r = result("HTTP-002", &f, "");
        r.details.extend(detail);
        out.push(r);
        skip_from(
            &mut out,
            &["HTTP-003", "HDR-001", "HDR-002"],
            "no PAYMENT-REQUIRED header to inspect",
        );
        out.extend(skip_body_checks("no PAYMENT-REQUIRED header to inspect"));
        return (out, None);
    }
    out.push(result("HTTP-002", &[], "header present"));

    let raw = resp.header("payment-required");

    // HTTP-003
    let size = resp
        .headers
        .get("payment-required")
        .map_or(0, |v| v.as_bytes().len());
    let f = if size > HEADER_SOFT_LIMIT {
        vec![Finding::error(
            "HTTP-003",
            "PAYMENT-REQUIRED",
            format!("header is {size} bytes; many proxies reject headers over {HEADER_SOFT_LIMIT}"),
        )]
    } else {
        vec![]
    };
    out.push(result("HTTP-003", &f, &format!("{size} bytes")));

    // HDR-001 / HDR-002
    let Some(raw) = raw else {
        let f = vec![Finding::error(
            "HDR-001",
            "PAYMENT-REQUIRED",
            "header value is not valid text",
        )];
        out.push(result("HDR-001", &f, ""));
        skip_from(&mut out, &["HDR-002"], "header could not be read");
        out.extend(skip_body_checks("header could not be read"));
        return (out, None);
    };
    match decode_header_limited(raw, DEFAULT_MAX_ENCODED_LEN) {
        Err(
            e @ (HeaderError::Empty | HeaderError::TooLarge { .. } | HeaderError::NotBase64 { .. }),
        ) => {
            out.push(result(
                "HDR-001",
                &[Finding::error("HDR-001", "PAYMENT-REQUIRED", e.to_string())],
                "",
            ));
            skip_from(&mut out, &["HDR-002"], "header is not base64");
            out.extend(skip_body_checks("header could not be decoded"));
            (out, None)
        }
        Err(e) => {
            out.push(result("HDR-001", &[], "valid standard base64"));
            out.push(result(
                "HDR-002",
                &[Finding::error("HDR-002", "PAYMENT-REQUIRED", e.to_string())],
                "",
            ));
            out.extend(skip_body_checks("header did not decode to a JSON object"));
            (out, None)
        }
        Ok(value) => {
            out.push(result("HDR-001", &[], "valid standard base64"));
            out.push(result("HDR-002", &[], "UTF-8 JSON object"));
            out.extend(payment_required_results(&value));
            (out, Some(value))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::Router;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use std::net::SocketAddr;

    const SPEC: &str = include_str!("../../../fixtures/valid/payment-required.spec-example.b64");

    async fn serve(app: Router) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        addr
    }

    fn challenge(status: u16, headers: Vec<(&'static str, String)>, body: &'static str) -> Router {
        Router::new().route(
            "/r",
            get(move || {
                let headers = headers.clone();
                async move {
                    let mut b = axum::response::Response::builder()
                        .status(StatusCode::from_u16(status).unwrap());
                    for (k, v) in headers {
                        b = b.header(k, v);
                    }
                    b.body(Body::from(body)).unwrap()
                }
            }),
        )
    }

    async fn run(app: Router) -> ResourceInspection {
        let addr = serve(app).await;
        let opts = ResourceOptions {
            client: ClientConfig {
                allow_local: true,
                ..ClientConfig::default()
            },
            ..Default::default()
        };
        inspect_resource(&Url::parse(&format!("http://{addr}/r")).unwrap(), &opts).await
    }

    fn st(i: &ResourceInspection, id: &str) -> Status {
        i.results
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("no {id}"))
            .status
    }

    fn bare(headers: &[(&str, &str)]) -> Response {
        let mut h = reqwest::header::HeaderMap::new();
        for (k, v) in headers {
            h.append(
                reqwest::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                reqwest::header::HeaderValue::from_str(v).unwrap(),
            );
        }
        Response {
            status: 402,
            headers: h,
            body: vec![],
            body_truncated: false,
            final_url: Url::parse("http://x/").unwrap(),
            redirects: vec![],
            elapsed: std::time::Duration::ZERO,
        }
    }

    #[test]
    fn cache_control_on_the_402() {
        for (cc, bad) in [
            (None, false),
            (Some("no-store"), false),
            (Some("private, max-age=60"), false),
            (Some("no-cache"), false),
            (Some("public, no-store"), false),
            (Some("max-age=0"), false),
            (Some("public, max-age=0, s-maxage=0"), true), // explicit opt-in to storing
            (Some("public"), true),
            (Some("max-age=60"), true),
            (Some("s-maxage=300"), true),
            (Some("max-age=60, s-maxage=0"), false),
            (Some("MAX-AGE=\"60\""), true),
        ] {
            let r = match cc {
                Some(v) => bare(&[("cache-control", v)]),
                None => bare(&[]),
            };
            assert_eq!(!analyze_cache(&r).is_empty(), bad, "{cc:?}");
        }
        let split = bare(&[
            ("cache-control", "max-age=10"),
            ("cache-control", "no-store"),
        ]);
        assert!(
            analyze_cache(&split).is_empty(),
            "directives across lines are combined"
        );
    }

    #[tokio::test]
    async fn a_shared_cacheable_402_only_warns() {
        let h = vec![
            ("payment-required", SPEC.trim().to_owned()),
            ("cache-control", "public, max-age=3600".to_owned()),
        ];
        let i = run(challenge(402, h, "")).await;
        assert_eq!(st(&i, "CACHE-001"), Status::Warn);
        assert_eq!(st(&i, "HTTP-001"), Status::Pass);
    }

    #[tokio::test]
    async fn a_correct_402_passes_every_applicable_check() {
        let i = run(challenge(
            402,
            vec![("payment-required", SPEC.trim().to_owned())],
            "",
        ))
        .await;
        assert!(i.payment_required.is_some());
        for r in &i.results {
            assert!(
                matches!(r.status, Status::Pass | Status::Skip),
                "{} {:?} {}",
                r.id,
                r.status,
                r.message
            );
        }
        assert_eq!(st(&i, "HTTP-001"), Status::Pass);
        assert_eq!(i.results.len(), 19);
    }

    #[tokio::test]
    async fn serving_the_resource_unpaid_fails_http_001_and_skips_the_rest() {
        let i = run(challenge(200, vec![], "free")).await;
        assert_eq!(st(&i, "HTTP-001"), Status::Fail);
        assert!(i.results[0].message.contains("served without payment"));
        assert!(i.results[1..].iter().all(|r| r.status == Status::Skip));
        assert_eq!(i.results.len(), 19);
    }

    #[tokio::test]
    async fn other_error_statuses_are_not_402_either() {
        for s in [401, 403, 404, 500] {
            let i = run(challenge(s, vec![], "")).await;
            assert_eq!(st(&i, "HTTP-001"), Status::Fail, "{s}");
        }
    }

    #[tokio::test]
    async fn missing_header_fails_and_a_v1_body_is_recognised() {
        let i = run(challenge(402, vec![], r#"{"x402Version":1,"accepts":[]}"#)).await;
        assert_eq!(st(&i, "HTTP-002"), Status::Fail);
        let r = i.results.iter().find(|r| r.id == "HTTP-002").unwrap();
        assert!(
            r.details.iter().any(|d| d.contains("V1")),
            "{:?}",
            r.details
        );
        assert_eq!(st(&i, "HDR-001"), Status::Skip);
        let plain = run(challenge(402, vec![], "nope")).await;
        assert!(plain
            .results
            .iter()
            .find(|r| r.id == "HTTP-002")
            .unwrap()
            .details
            .iter()
            .all(|d| !d.contains("V1")));
    }

    #[tokio::test]
    async fn two_header_lines_fail_http_002() {
        let h = vec![
            ("payment-required", SPEC.trim().to_owned()),
            ("payment-required", SPEC.trim().to_owned()),
        ];
        let i = run(challenge(402, h, "")).await;
        assert_eq!(st(&i, "HTTP-002"), Status::Fail);
    }

    #[tokio::test]
    async fn bad_base64_fails_hdr_001_and_skips_later_checks() {
        let i = run(challenge(
            402,
            vec![("payment-required", "not base64!".into())],
            "",
        ))
        .await;
        assert_eq!(st(&i, "HDR-001"), Status::Fail);
        assert_eq!(st(&i, "HDR-002"), Status::Skip);
        assert_eq!(st(&i, "SCH-001"), Status::Skip);
        assert!(i.payment_required.is_none());
    }

    #[tokio::test]
    async fn base64_of_a_non_object_passes_hdr_001_and_fails_hdr_002() {
        let i = run(challenge(
            402,
            vec![("payment-required", STANDARD.encode("[1,2]"))],
            "",
        ))
        .await;
        assert_eq!(st(&i, "HDR-001"), Status::Pass);
        assert_eq!(st(&i, "HDR-002"), Status::Fail);
        assert_eq!(st(&i, "SCH-003"), Status::Skip);
    }

    #[tokio::test]
    async fn semantic_errors_surface_through_the_schema_checks() {
        let mut v = x402_core::decode_header(SPEC.trim()).unwrap();
        v["x402Version"] = json!(1);
        v["accepts"][0]["amount"] = json!("0.01");
        let h = x402_core::encode_header(&v).unwrap();
        let i = run(challenge(402, vec![("payment-required", h)], "")).await;
        assert_eq!(st(&i, "SCH-001"), Status::Fail);
        assert_eq!(st(&i, "SCH-006"), Status::Fail);
        assert_eq!(st(&i, "SCH-004"), Status::Pass);
    }

    #[tokio::test]
    async fn an_oversized_header_only_warns() {
        let mut v = x402_core::decode_header(SPEC.trim()).unwrap();
        v["resource"]["description"] = json!("x".repeat(9000));
        let h = x402_core::encode_header(&v).unwrap();
        let i = run(challenge(402, vec![("payment-required", h)], "")).await;
        assert_eq!(st(&i, "HTTP-003"), Status::Warn);
        assert_eq!(st(&i, "SCH-002"), Status::Pass);
    }

    #[tokio::test]
    async fn an_unreachable_target_is_an_error_not_a_failure() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = l.local_addr().unwrap();
        drop(l);
        let opts = ResourceOptions {
            client: ClientConfig {
                allow_local: true,
                ..ClientConfig::default()
            },
            ..Default::default()
        };
        let i = inspect_resource(&Url::parse(&format!("http://{dead}/")).unwrap(), &opts).await;
        assert_eq!(st(&i, "HTTP-001"), Status::Error);
        assert!(i.results[1..].iter().all(|r| r.status == Status::Skip));
        assert!(i.response.is_none());
    }

    #[tokio::test]
    async fn the_default_policy_refuses_local_targets_as_an_error() {
        let addr = serve(challenge(402, vec![], "")).await;
        let i = inspect_resource(
            &Url::parse(&format!("http://{addr}/r")).unwrap(),
            &ResourceOptions::default(),
        )
        .await;
        assert_eq!(st(&i, "HTTP-001"), Status::Error);
        assert!(i.results[0].message.contains("--allow-local"));
    }
}
