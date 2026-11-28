//! Browser-access checks from the HTTP transport spec, section "Browser
//! clients" (CORS-001 ... CORS-006).
//!
//! All of them are SHOULDs for a server *intended to be reachable from a
//! browser*; the spec also allows a server to refuse browser origins. That is
//! why these checks run only on request (`--cors`) and are recommendations.
//!
//! Two requests are made: the unpaid request with an `Origin` header, and the
//! preflight `OPTIONS` a browser would send before a payment retry.

use reqwest::Method;
use url::Url;
use x402_core::catalog::lookup;
use x402_core::finding::Finding;
use x402_report::TestResult;

use crate::client::{fetch, ClientConfig, FetchError, Request, Response};
use crate::payment_required::{result, skipped};

/// Headers a payment retry with a JSON body makes the browser ask about.
const BASE_REQUEST_HEADERS: [&str; 2] = ["content-type", "payment-signature"];

/// `Access-Control-Max-Age` below this is considered trivial. The spec says
/// "non-trivial" without a number; browsers default to 5 s.
const MIN_MAX_AGE_SECS: u64 = 60;

/// All CORS check IDs, in catalogue order.
pub const CORS_CHECKS: [&str; 6] = [
    "CORS-001", "CORS-002", "CORS-003", "CORS-004", "CORS-005", "CORS-006",
];

/// Options for [`inspect_cors`].
#[derive(Debug, Clone)]
pub struct CorsOptions {
    /// The browser origin to impersonate, as `scheme://host[:port]`.
    pub origin: String,
    /// Method of the real request (what the preflight asks permission for).
    pub method: Method,
    /// Extra request-header names the client's SDK sends besides the protocol
    /// ones; the preflight must allow them too.
    pub extra_request_headers: Vec<String>,
}

/// Validates an origin given by the user and returns its canonical form.
pub fn normalize_origin(s: &str) -> Result<String, String> {
    let url = Url::parse(s).map_err(|e| format!("invalid origin {s:?}: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
        return Err(format!("origin {s:?} must look like https://host[:port]"));
    }
    if url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
    {
        return Err(format!(
            "origin {s:?} must not have a path, query or credentials"
        ));
    }
    Ok(url.origin().ascii_serialization())
}

/// SKIP results for every CORS check.
pub fn skipped_results(reason: &str) -> Vec<TestResult> {
    CORS_CHECKS.iter().map(|id| skipped(id, reason)).collect()
}

/// Header value tokens, lower-cased, across repeated header lines.
fn tokens(resp: &Response, name: &str) -> Vec<String> {
    resp.header_all(name)
        .iter()
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

fn credentialed(resp: &Response) -> bool {
    resp.header("access-control-allow-credentials")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

/// Whether a list header covers `name`: listed explicitly, or `*` on a
/// response that is not credentialed (on a credentialed one `*` is literal).
fn covers(list: &[String], name: &str, credentialed: bool) -> bool {
    list.iter().any(|t| t == name) || (!credentialed && list.iter().any(|t| t == "*"))
}

fn missing<'a>(list: &[String], wanted: &'a [String], credentialed: bool) -> Vec<&'a str> {
    wanted
        .iter()
        .filter(|w| !covers(list, w, credentialed))
        .map(String::as_str)
        .collect()
}

/// `Vary: Origin` is needed only when the allowed origin is reflected.
fn vary_findings(resp: &Response, label: &str, out: &mut Vec<Finding>) {
    let Some(acao) = resp.header("access-control-allow-origin") else {
        return;
    };
    if acao.trim() == "*" {
        return;
    }
    let vary = tokens(resp, "vary");
    if !vary.iter().any(|t| t == "origin" || t == "*") {
        out.push(Finding::error(
            "CORS-006",
            label,
            "the allowed origin is reflected but `Vary: Origin` is missing; a shared cache can serve one origin's answer to another",
        ));
    }
}

/// CORS-001, CORS-002 and CORS-006 on the actual (unpaid) response.
pub fn analyze_actual(origin: &str, resp: &Response) -> Vec<Finding> {
    let mut out = Vec::new();
    match resp.header("access-control-allow-origin").map(str::trim) {
        None => out.push(Finding::error(
            "CORS-001",
            "Access-Control-Allow-Origin",
            format!("missing on the {}: a browser page on {origin} cannot read it at all. A server may refuse browser origins on purpose; run --cors only for servers meant to be browser-reachable", resp.status),
        )),
        Some("*") => {
            if credentialed(resp) {
                out.push(Finding::error("CORS-001", "Access-Control-Allow-Origin", "`*` together with `Access-Control-Allow-Credentials: true` is rejected by browsers"));
            }
        }
        Some(v) if v == origin => {}
        Some(v) => out.push(Finding::error(
            "CORS-001",
            "Access-Control-Allow-Origin",
            format!("allows {v:?}, not the calling origin {origin:?}"),
        )),
    }

    let exposed = tokens(resp, "access-control-expose-headers");
    let wanted = ["payment-required".to_owned(), "payment-response".to_owned()];
    let lacking = missing(&exposed, &wanted, credentialed(resp));
    if !lacking.is_empty() {
        let note = if exposed.iter().any(|t| t == "*") && credentialed(resp) {
            " (`*` does not cover them on a credentialed request)"
        } else {
            ""
        };
        out.push(Finding::error(
            "CORS-002",
            "Access-Control-Expose-Headers",
            format!("does not expose {}{note}; the browser hides them from the page. PAYMENT-RESPONSE only appears on paid responses, so it can only be checked here by its presence in this list", lacking.join(", ").to_ascii_uppercase()),
        ));
    }
    vary_findings(resp, "402 response: Vary", &mut out);
    out
}

/// CORS-003, CORS-004, CORS-005 and CORS-006 on the preflight response.
pub fn analyze_preflight(origin: &str, wanted_headers: &[String], resp: &Response) -> Vec<Finding> {
    let mut out = Vec::new();
    if !(200..300).contains(&resp.status) {
        let why = if (300..400).contains(&resp.status) {
            "browsers refuse redirected preflights".to_owned()
        } else if resp.status == 402 {
            "the preflight must not require payment".to_owned()
        } else {
            "the preflight must succeed for the real request to be sent".to_owned()
        };
        out.push(Finding::error(
            "CORS-003",
            "OPTIONS",
            format!("answered {}; {why}", resp.status),
        ));
        return out; // the remaining preflight checks have nothing to inspect
    }

    let allowed = tokens(resp, "access-control-allow-headers");
    let lacking = missing(&allowed, wanted_headers, credentialed(resp));
    if !lacking.is_empty() {
        let note = if allowed.iter().any(|t| t == "*") && credentialed(resp) {
            " (`*` is a literal name on a credentialed request)"
        } else {
            ""
        };
        out.push(Finding::error(
            "CORS-004",
            "Access-Control-Allow-Headers",
            format!("does not allow {}{note}; the browser refuses the payment retry with a network error and no status", lacking.join(", ")),
        ));
    }
    if let Some(acao) = resp.header("access-control-allow-origin").map(str::trim) {
        if acao != "*" && acao != origin {
            out.push(Finding::error(
                "CORS-004",
                "Access-Control-Allow-Origin",
                format!("preflight allows {acao:?}, not {origin:?}"),
            ));
        }
    } else {
        out.push(Finding::error(
            "CORS-004",
            "Access-Control-Allow-Origin",
            "missing on the preflight response",
        ));
    }

    match resp.header("access-control-max-age").map(str::trim) {
        None => out.push(Finding::error("CORS-005", "Access-Control-Max-Age", "missing; every cross-origin call pays an extra preflight round trip")),
        Some(v) => match v.parse::<u64>() {
            Ok(n) if n >= MIN_MAX_AGE_SECS => {}
            Ok(n) => out.push(Finding::error("CORS-005", "Access-Control-Max-Age", format!("{n} s is trivial (browsers default to 5 s); this tool asks for at least {MIN_MAX_AGE_SECS} s"))),
            Err(_) => out.push(Finding::error("CORS-005", "Access-Control-Max-Age", format!("{v:?} is not a number of seconds"))),
        },
    }
    vary_findings(resp, "preflight: Vary", &mut out);
    out
}

fn err_result(id: &str, e: &FetchError) -> TestResult {
    match lookup(id) {
        Some(m) => TestResult::error(m, e.to_string()),
        None => skipped(id, "unknown"),
    }
}

/// Builds the six CORS results from the two outcomes. Pure.
pub fn cors_results(
    origin: &str,
    wanted_headers: &[String],
    actual: &Result<Response, FetchError>,
    preflight: &Result<Response, FetchError>,
) -> Vec<TestResult> {
    let mut out = Vec::new();
    match actual {
        Err(e) => {
            out.push(err_result("CORS-001", e));
            out.push(err_result("CORS-002", e));
        }
        Ok(r) if r.status != 402 => {
            let why = format!("the response is {}, not 402; see HTTP-001", r.status);
            out.push(skipped("CORS-001", &why));
            out.push(skipped("CORS-002", &why));
        }
        Ok(r) => {
            let f = analyze_actual(origin, r);
            out.push(result("CORS-001", &f, "the calling origin is allowed"));
            out.push(result(
                "CORS-002",
                &f,
                "PAYMENT-REQUIRED and PAYMENT-RESPONSE are exposed",
            ));
        }
    }
    let mut vary: Vec<Finding> = Vec::new();
    match preflight {
        Err(e) => {
            for id in ["CORS-003", "CORS-004", "CORS-005"] {
                out.push(err_result(id, e));
            }
        }
        Ok(r) => {
            let f = analyze_preflight(origin, wanted_headers, r);
            out.push(result(
                "CORS-003",
                &f,
                &format!("preflight answered {}", r.status),
            ));
            if (200..300).contains(&r.status) {
                out.push(result("CORS-004", &f, "payment headers are allowed"));
                out.push(result("CORS-005", &f, "Max-Age is set"));
            } else {
                out.push(skipped("CORS-004", "the preflight did not succeed"));
                out.push(skipped("CORS-005", "the preflight did not succeed"));
            }
            vary.extend(f.into_iter().filter(|x| x.check == "CORS-006"));
        }
    }
    if let Ok(r) = actual {
        if r.status == 402 {
            vary.extend(
                analyze_actual(origin, r)
                    .into_iter()
                    .filter(|x| x.check == "CORS-006"),
            );
        }
    }
    let both_missing = actual.is_err() && preflight.is_err();
    if both_missing {
        out.push(skipped("CORS-006", "no response received"));
    } else {
        out.push(result(
            "CORS-006",
            &vary,
            "origin-dependent responses are marked Vary: Origin",
        ));
    }
    out
}

/// The header names the preflight will ask about.
pub fn requested_headers(opts: &CorsOptions) -> Vec<String> {
    let mut v: Vec<String> = BASE_REQUEST_HEADERS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    v.extend(
        opts.extra_request_headers
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty()),
    );
    v.sort();
    v.dedup();
    v
}

/// Makes the two requests and returns the CORS results.
pub async fn inspect_cors(url: &Url, client: &ClientConfig, opts: &CorsOptions) -> Vec<TestResult> {
    let wanted = requested_headers(opts);
    let actual = fetch(
        client,
        Request::new(opts.method.clone(), url.clone()).header("origin", &opts.origin),
    )
    .await;
    let preflight_client = ClientConfig {
        max_redirects: 0,
        ..client.clone()
    };
    let preflight_req = Request::new(Method::OPTIONS, url.clone())
        .header("origin", &opts.origin)
        .header("access-control-request-method", opts.method.as_str())
        .header("access-control-request-headers", &wanted.join(","));
    let preflight = fetch(&preflight_client, preflight_req).await;
    cors_results(&opts.origin, &wanted, &actual, &preflight)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
    use std::time::Duration;
    use x402_report::Status;

    const ORIGIN: &str = "https://app.example";

    fn resp(status: u16, headers: &[(&str, &str)]) -> Response {
        let mut h = HeaderMap::new();
        for (k, v) in headers {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        Response {
            status,
            headers: h,
            body: vec![],
            body_truncated: false,
            final_url: Url::parse("http://x/").unwrap(),
            redirects: vec![],
            elapsed: Duration::ZERO,
        }
    }

    fn good_402() -> Response {
        resp(
            402,
            &[
                ("access-control-allow-origin", ORIGIN),
                (
                    "access-control-expose-headers",
                    "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
                ),
                ("vary", "Origin"),
            ],
        )
    }

    fn good_preflight() -> Response {
        resp(
            204,
            &[
                ("access-control-allow-origin", ORIGIN),
                (
                    "access-control-allow-headers",
                    "Content-Type, PAYMENT-SIGNATURE",
                ),
                ("access-control-max-age", "600"),
                ("vary", "Origin"),
            ],
        )
    }

    fn wanted() -> Vec<String> {
        requested_headers(&CorsOptions {
            origin: ORIGIN.into(),
            method: Method::GET,
            extra_request_headers: vec![],
        })
    }

    fn ids(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|x| x.check).collect()
    }

    #[test]
    fn a_fully_configured_server_has_no_findings() {
        assert!(analyze_actual(ORIGIN, &good_402()).is_empty());
        assert!(analyze_preflight(ORIGIN, &wanted(), &good_preflight()).is_empty());
    }

    #[test]
    fn allow_origin_must_name_the_caller_or_be_a_wildcard() {
        let mut h = vec![(
            "access-control-expose-headers",
            "payment-required, payment-response",
        )];
        assert_eq!(ids(&analyze_actual(ORIGIN, &resp(402, &h))), ["CORS-001"]);
        h.push(("access-control-allow-origin", "https://other.example"));
        let f = analyze_actual(ORIGIN, &resp(402, &h));
        assert_eq!(ids(&f), ["CORS-001", "CORS-006"]); // reflected-looking value, no Vary
        let wild = resp(
            402,
            &[
                ("access-control-allow-origin", "*"),
                (
                    "access-control-expose-headers",
                    "payment-required,payment-response",
                ),
            ],
        );
        assert!(
            analyze_actual(ORIGIN, &wild).is_empty(),
            "wildcard needs no Vary"
        );
    }

    #[test]
    fn wildcard_with_credentials_is_invalid_and_does_not_cover_exposed_names() {
        let r = resp(
            402,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", "true"),
                ("access-control-expose-headers", "*"),
            ],
        );
        let f = analyze_actual(ORIGIN, &r);
        assert_eq!(ids(&f), ["CORS-001", "CORS-002"]);
        assert!(f[1].message.contains("credentialed"));
    }

    #[test]
    fn expose_headers_must_list_both_names_wildcard_ok_without_credentials() {
        let only_one = resp(
            402,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-expose-headers", "payment-required"),
            ],
        );
        let f = analyze_actual(ORIGIN, &only_one);
        assert_eq!(ids(&f), ["CORS-002"]);
        assert!(
            f[0].message.contains("PAYMENT-RESPONSE")
                && !f[0].message.contains("PAYMENT-REQUIRED,")
        );
        let star = resp(
            402,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-expose-headers", "*"),
            ],
        );
        assert!(analyze_actual(ORIGIN, &star).is_empty());
        // merged with an existing value, split across lines, any case
        let merged = resp(
            402,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-expose-headers", "X-Request-Id"),
                (
                    "access-control-expose-headers",
                    "Payment-Required , PAYMENT-RESPONSE",
                ),
            ],
        );
        assert!(analyze_actual(ORIGIN, &merged).is_empty());
    }

    #[test]
    fn preflight_must_succeed_without_payment() {
        for (status, needle) in [
            (402, "must not require payment"),
            (404, "must succeed"),
            (405, "must succeed"),
            (302, "redirected"),
        ] {
            let f = analyze_preflight(ORIGIN, &wanted(), &resp(status, &[]));
            assert_eq!(ids(&f), ["CORS-003"], "{status}");
            assert!(f[0].message.contains(needle), "{status}: {}", f[0].message);
        }
        assert!(analyze_preflight(
            ORIGIN,
            &wanted(),
            &resp(
                200,
                &[
                    ("access-control-allow-origin", "*"),
                    ("access-control-allow-headers", "*"),
                    ("access-control-max-age", "86400")
                ]
            )
        )
        .is_empty());
    }

    #[test]
    fn allow_headers_must_cover_every_requested_header() {
        let r = resp(
            204,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-allow-headers", "payment-signature"),
                ("access-control-max-age", "600"),
            ],
        );
        let f = analyze_preflight(ORIGIN, &wanted(), &r);
        assert_eq!(ids(&f), ["CORS-004"]);
        assert!(
            f[0].message.contains("content-type") && !f[0].message.contains("payment-signature")
        );
    }

    #[test]
    fn an_sdk_header_the_allow_list_misses_is_caught_via_extra_headers() {
        let opts = CorsOptions {
            origin: ORIGIN.into(),
            method: Method::GET,
            extra_request_headers: vec![
                "Access-Control-Expose-Headers".into(),
                "  ".into(),
                "payment-signature".into(),
            ],
        };
        let w = requested_headers(&opts);
        assert_eq!(
            w,
            [
                "access-control-expose-headers",
                "content-type",
                "payment-signature"
            ]
        );
        let f = analyze_preflight(ORIGIN, &w, &good_preflight());
        assert_eq!(ids(&f), ["CORS-004"]);
        assert!(f[0].message.contains("access-control-expose-headers"));
    }

    #[test]
    fn credentialed_wildcard_allow_headers_is_a_literal_name() {
        let r = resp(
            204,
            &[
                ("access-control-allow-origin", ORIGIN),
                ("access-control-allow-credentials", "true"),
                ("access-control-allow-headers", "*"),
                ("access-control-max-age", "600"),
                ("vary", "origin"),
            ],
        );
        let f = analyze_preflight(ORIGIN, &wanted(), &r);
        assert_eq!(ids(&f), ["CORS-004"]);
        assert!(f[0].message.contains("literal"));
    }

    #[test]
    fn preflight_allow_origin_missing_or_wrong_is_reported() {
        let r = resp(
            204,
            &[
                (
                    "access-control-allow-headers",
                    "content-type, payment-signature",
                ),
                ("access-control-max-age", "600"),
            ],
        );
        assert_eq!(ids(&analyze_preflight(ORIGIN, &wanted(), &r)), ["CORS-004"]);
        let r = resp(
            204,
            &[
                ("access-control-allow-origin", "https://x.example"),
                (
                    "access-control-allow-headers",
                    "content-type, payment-signature",
                ),
                ("access-control-max-age", "600"),
                ("vary", "Origin"),
            ],
        );
        assert_eq!(ids(&analyze_preflight(ORIGIN, &wanted(), &r)), ["CORS-004"]);
    }

    #[test]
    fn max_age_missing_trivial_or_malformed() {
        let base = |age: Option<&'static str>| {
            let mut h = vec![
                ("access-control-allow-origin", "*"),
                (
                    "access-control-allow-headers",
                    "content-type, payment-signature",
                ),
            ];
            if let Some(a) = age {
                h.push(("access-control-max-age", a));
            }
            resp(204, &h)
        };
        assert_eq!(
            ids(&analyze_preflight(ORIGIN, &wanted(), &base(None))),
            ["CORS-005"]
        );
        assert_eq!(
            ids(&analyze_preflight(ORIGIN, &wanted(), &base(Some("5")))),
            ["CORS-005"]
        );
        assert_eq!(
            ids(&analyze_preflight(ORIGIN, &wanted(), &base(Some("soon")))),
            ["CORS-005"]
        );
        assert!(analyze_preflight(ORIGIN, &wanted(), &base(Some("60"))).is_empty());
        assert!(analyze_preflight(ORIGIN, &wanted(), &base(Some("-1")))
            .iter()
            .any(|f| f.check == "CORS-005"));
    }

    #[test]
    fn vary_origin_is_required_only_when_the_origin_is_reflected() {
        let reflected = resp(
            204,
            &[
                ("access-control-allow-origin", ORIGIN),
                (
                    "access-control-allow-headers",
                    "content-type, payment-signature",
                ),
                ("access-control-max-age", "600"),
            ],
        );
        assert_eq!(
            ids(&analyze_preflight(ORIGIN, &wanted(), &reflected)),
            ["CORS-006"]
        );
        let with_vary = resp(
            204,
            &[
                ("access-control-allow-origin", ORIGIN),
                (
                    "access-control-allow-headers",
                    "content-type, payment-signature",
                ),
                ("access-control-max-age", "600"),
                ("vary", "Accept-Encoding, Origin"),
            ],
        );
        assert!(analyze_preflight(ORIGIN, &wanted(), &with_vary).is_empty());
    }

    fn status_of(rs: &[TestResult], id: &str) -> Status {
        rs.iter().find(|r| r.id == id).unwrap().status
    }

    #[test]
    fn results_combine_both_responses_and_cover_all_six_checks() {
        let ok = cors_results(ORIGIN, &wanted(), &Ok(good_402()), &Ok(good_preflight()));
        assert_eq!(
            ok.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            CORS_CHECKS
        );
        assert!(ok.iter().all(|r| r.status == Status::Pass), "{ok:?}");

        let bad = cors_results(ORIGIN, &wanted(), &Ok(resp(402, &[])), &Ok(resp(402, &[])));
        assert_eq!(status_of(&bad, "CORS-001"), Status::Warn); // recommended level: WARN
        assert_eq!(status_of(&bad, "CORS-003"), Status::Warn);
        assert_eq!(status_of(&bad, "CORS-004"), Status::Skip);
        assert_eq!(status_of(&bad, "CORS-005"), Status::Skip);
        assert_eq!(status_of(&bad, "CORS-006"), Status::Pass); // nothing reflected
    }

    #[test]
    fn a_non_402_actual_response_skips_001_and_002() {
        let rs = cors_results(
            ORIGIN,
            &wanted(),
            &Ok(resp(200, &[])),
            &Ok(good_preflight()),
        );
        assert_eq!(status_of(&rs, "CORS-001"), Status::Skip);
        assert_eq!(status_of(&rs, "CORS-002"), Status::Skip);
        assert_eq!(status_of(&rs, "CORS-003"), Status::Pass);
    }

    #[test]
    fn transport_errors_are_errors_not_findings() {
        let e = FetchError::Timeout;
        let rs = cors_results(ORIGIN, &wanted(), &Err(e.clone()), &Err(e));
        for id in ["CORS-001", "CORS-002", "CORS-003", "CORS-004", "CORS-005"] {
            assert_eq!(status_of(&rs, id), Status::Error, "{id}");
        }
        assert_eq!(status_of(&rs, "CORS-006"), Status::Skip);
    }

    #[test]
    fn origin_normalisation() {
        assert_eq!(
            normalize_origin("https://App.Example").unwrap(),
            "https://app.example"
        );
        assert_eq!(
            normalize_origin("http://localhost:5173/").unwrap(),
            "http://localhost:5173"
        );
        assert_eq!(
            normalize_origin("https://app.example:443").unwrap(),
            "https://app.example"
        );
        for bad in [
            "app.example",
            "https://app.example/path",
            "https://app.example?x=1",
            "ftp://app.example",
            "https://u:p@app.example",
            "",
        ] {
            assert!(normalize_origin(bad).is_err(), "{bad}");
        }
    }

    mod live {
        use super::*;
        use axum::body::Body;
        use axum::http::{Method as AxMethod, StatusCode};
        use axum::routing::any;
        use axum::Router;

        async fn serve(app: Router) -> std::net::SocketAddr {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            addr
        }

        fn server(cors: bool) -> Router {
            Router::new().route(
                "/r",
                any(move |m: AxMethod| async move {
                    let mut b = axum::response::Response::builder();
                    if m == AxMethod::OPTIONS {
                        if cors {
                            b = b
                                .status(StatusCode::NO_CONTENT)
                                .header("access-control-allow-origin", ORIGIN)
                                .header(
                                    "access-control-allow-headers",
                                    "content-type, payment-signature",
                                )
                                .header("access-control-max-age", "600")
                                .header("vary", "origin");
                        } else {
                            b = b.status(StatusCode::PAYMENT_REQUIRED);
                        }
                    } else {
                        b = b.status(StatusCode::PAYMENT_REQUIRED);
                        if cors {
                            b = b
                                .header("access-control-allow-origin", ORIGIN)
                                .header(
                                    "access-control-expose-headers",
                                    "payment-required, payment-response",
                                )
                                .header("vary", "origin");
                        }
                    }
                    b.body(Body::empty()).unwrap()
                }),
            )
        }

        fn opts() -> CorsOptions {
            CorsOptions {
                origin: ORIGIN.into(),
                method: Method::GET,
                extra_request_headers: vec![],
            }
        }

        fn local() -> ClientConfig {
            ClientConfig {
                allow_local: true,
                ..ClientConfig::default()
            }
        }

        #[tokio::test]
        async fn a_browser_ready_server_passes_all_six_over_real_http() {
            let addr = serve(server(true)).await;
            let rs = inspect_cors(
                &Url::parse(&format!("http://{addr}/r")).unwrap(),
                &local(),
                &opts(),
            )
            .await;
            assert_eq!(rs.len(), 6);
            assert!(rs.iter().all(|r| r.status == Status::Pass), "{rs:?}");
        }

        #[tokio::test]
        async fn a_server_without_cors_is_flagged_and_does_not_fail_the_run() {
            let addr = serve(server(false)).await;
            let rs = inspect_cors(
                &Url::parse(&format!("http://{addr}/r")).unwrap(),
                &local(),
                &opts(),
            )
            .await;
            assert_eq!(status_of(&rs, "CORS-001"), Status::Warn);
            assert_eq!(status_of(&rs, "CORS-002"), Status::Warn);
            assert_eq!(status_of(&rs, "CORS-003"), Status::Warn);
            assert!(
                rs.iter().all(|r| r.status != Status::Fail),
                "recommendations never fail"
            );
        }

        #[tokio::test]
        async fn the_preflight_is_not_redirect_followed() {
            let app = Router::new().route(
                "/r",
                any(|m: AxMethod| async move {
                    let mut b = axum::response::Response::builder();
                    b = if m == AxMethod::OPTIONS {
                        b.status(StatusCode::FOUND).header("location", "/elsewhere")
                    } else {
                        b.status(StatusCode::PAYMENT_REQUIRED)
                    };
                    b.body(Body::empty()).unwrap()
                }),
            );
            let addr = serve(app).await;
            let rs = inspect_cors(
                &Url::parse(&format!("http://{addr}/r")).unwrap(),
                &local(),
                &opts(),
            )
            .await;
            let r = rs.iter().find(|r| r.id == "CORS-003").unwrap();
            assert_eq!(r.status, Status::Warn);
            assert!(r.message.contains("redirected"), "{}", r.message);
        }
    }
}
