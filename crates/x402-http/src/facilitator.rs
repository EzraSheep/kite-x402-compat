//! Black-box inspection of an x402 facilitator.
//!
//! Only `GET /supported` is called: it is read-only and needs no payload.
//! `POST /verify` and `POST /settle` are not exercised against a facilitator
//! here (that needs signed payloads; see docs/PROTOCOL-COVERAGE.md).

use serde_json::{json, Value};
use url::Url;
use x402_core::catalog::lookup;
use x402_core::finding::Finding;
use x402_core::validate::validate_supported;
use x402_report::{Status, TestResult};

use crate::client::{fetch, ClientConfig, FetchError, Request, Response};
use crate::payment_required::{result, skipped};

const CHECKS: [&str; 5] = ["FAC-001", "FAC-002", "FAC-003", "FAC-004", "FAC-005"];

/// What an inspection produced.
#[derive(Debug, Clone)]
pub struct FacilitatorInspection {
    /// One result per facilitator check, in catalogue order.
    pub results: Vec<TestResult>,
    /// The parsed `/supported` body, when it was a JSON object.
    pub supported: Option<Value>,
}

/// The `/supported` URL for a facilitator base URL. The base path is kept
/// (`https://h/v2` -> `https://h/v2/supported`); query and fragment are dropped.
pub fn supported_url(base: &Url) -> Url {
    let mut u = base.clone();
    u.set_query(None);
    u.set_fragment(None);
    let path = u.path().trim_end_matches('/').to_owned();
    u.set_path(&format!("{path}/supported"));
    u
}

fn skip_all(from: usize, reason: &str) -> Vec<TestResult> {
    CHECKS[from..]
        .iter()
        .map(|id| skipped(id, reason))
        .collect()
}

/// Checks a received `/supported` response. Pure: no I/O.
pub fn analyze_supported(resp: &Response) -> (Vec<TestResult>, Option<Value>) {
    let Some(meta) = lookup("FAC-001") else {
        return (vec![], None);
    };
    let actual = json!({"status": resp.status, "final_url": resp.final_url.as_str()});
    let fail = |msg: String| TestResult::with_status(meta, Status::Fail, msg).actual(&actual);

    if resp.status != 200 {
        let mut msg = format!("expected 200, got {}", resp.status);
        if resp.status == 404 {
            msg.push_str(" (is the base URL right? it should be the prefix that serves /supported, for example https://host/v2)");
        }
        let mut out = vec![fail(msg)];
        out.extend(skip_all(1, "GET /supported did not return 200"));
        return (out, None);
    }
    let parsed: Result<Value, _> = serde_json::from_slice(&resp.body);
    let value = match parsed {
        Ok(v) if v.is_object() => v,
        Ok(_) => {
            let mut out = vec![fail("body is JSON but not an object".to_owned())];
            out.extend(skip_all(1, "body is not a JSON object"));
            return (out, None);
        }
        Err(e) => {
            let note = if resp.body_truncated {
                " (the body was cut at the size limit)"
            } else {
                ""
            };
            let mut out = vec![fail(format!("body is not valid JSON: {e}{note}"))];
            out.extend(skip_all(1, "body is not JSON"));
            return (out, None);
        }
    };

    let mut findings: Vec<Finding> = Vec::new();
    let content_type = resp.header("content-type").unwrap_or("");
    if !content_type.to_ascii_lowercase().contains("json") {
        findings.push(Finding::warn(
            "FAC-001",
            "Content-Type",
            format!("{content_type:?} is not a JSON media type"),
        ));
    }
    findings.extend(validate_supported(&value));

    let kinds = value
        .get("kinds")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let mut out =
        vec![result("FAC-001", &findings, &format!("200 with {kinds} kind(s)")).actual(&actual)];
    for id in &CHECKS[1..] {
        out.push(result(id, &findings, "ok"));
    }
    (out, Some(value))
}

/// Requests `GET <base>/supported` and checks it.
pub async fn inspect_facilitator(base: &Url, client: &ClientConfig) -> FacilitatorInspection {
    let url = supported_url(base);
    let req = Request::get(url).header("accept", "application/json");
    match fetch(client, req).await {
        Ok(resp) => {
            let (results, supported) = analyze_supported(&resp);
            FacilitatorInspection { results, supported }
        }
        Err(e) => FacilitatorInspection {
            results: unreachable(&e),
            supported: None,
        },
    }
}

fn unreachable(e: &FetchError) -> Vec<TestResult> {
    let mut out = Vec::new();
    if let Some(m) = lookup("FAC-001") {
        out.push(TestResult::error(m, e.to_string()));
    }
    out.extend(skip_all(1, "no response received"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::Router;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn supported_url_keeps_the_base_path() {
        for (base, want) in [
            ("http://h", "http://h/supported"),
            ("http://h/", "http://h/supported"),
            ("https://h/v2", "https://h/v2/supported"),
            ("https://h/v2/", "https://h/v2/supported"),
            ("https://h/v2//", "https://h/v2/supported"),
            (
                "https://h:8443/api/x402?key=1#f",
                "https://h:8443/api/x402/supported",
            ),
        ] {
            assert_eq!(supported_url(&u(base)).as_str(), want, "{base}");
        }
    }

    const GOOD: &str = r#"{"kinds":[{"x402Version":2,"scheme":"exact","network":"eip155:2368"}],"extensions":[],"signers":{"eip155:*":["0xabc"]}}"#;

    async fn run(
        status: u16,
        content_type: &'static str,
        body: &'static str,
    ) -> FacilitatorInspection {
        let app = Router::new().route(
            "/v2/supported",
            get(move || async move {
                axum::response::Response::builder()
                    .status(StatusCode::from_u16(status).unwrap())
                    .header("content-type", content_type)
                    .body(Body::from(body))
                    .unwrap()
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let cfg = ClientConfig {
            allow_local: true,
            ..ClientConfig::default()
        };
        inspect_facilitator(&u(&format!("http://{addr}/v2")), &cfg).await
    }

    fn st(i: &FacilitatorInspection, id: &str) -> Status {
        i.results.iter().find(|r| r.id == id).unwrap().status
    }

    #[tokio::test]
    async fn a_conforming_facilitator_passes_all_five() {
        let i = run(200, "application/json", GOOD).await;
        assert_eq!(i.results.len(), 5);
        assert!(
            i.results.iter().all(|r| r.status == Status::Pass),
            "{:?}",
            i.results
        );
        assert!(i.supported.is_some());
        assert!(i.results[0].message.contains("1 kind"));
    }

    #[tokio::test]
    async fn non_200_fails_and_a_404_hints_at_the_base_url() {
        let i = run(404, "text/plain", "nope").await;
        assert_eq!(st(&i, "FAC-001"), Status::Fail);
        assert!(i.results[0].message.contains("base URL"));
        assert!(i.results[1..].iter().all(|r| r.status == Status::Skip));
        assert_eq!(
            st(&run(500, "application/json", "{}").await, "FAC-001"),
            Status::Fail
        );
    }

    #[tokio::test]
    async fn non_json_and_non_object_bodies_fail_fac_001() {
        for body in ["<html>", "", "[1]", "\"x\"", "null"] {
            let i = run(200, "application/json", body).await;
            assert_eq!(st(&i, "FAC-001"), Status::Fail, "{body:?}");
            assert_eq!(st(&i, "FAC-002"), Status::Skip, "{body:?}");
            assert!(i.supported.is_none());
        }
    }

    #[tokio::test]
    async fn a_wrong_content_type_only_warns() {
        let i = run(200, "text/html", GOOD).await;
        assert_eq!(st(&i, "FAC-001"), Status::Warn);
        assert_eq!(st(&i, "FAC-002"), Status::Pass);
    }

    #[tokio::test]
    async fn a_v1_only_facilitator_is_explained() {
        let i = run(
            200,
            "application/json",
            r#"{"kinds":[{"x402Version":1,"scheme":"exact","network":"base"}]}"#,
        )
        .await;
        assert_eq!(st(&i, "FAC-002"), Status::Fail); // extensions + signers missing
        assert_eq!(st(&i, "FAC-003"), Status::Fail); // `base` is not CAIP-2
        assert_eq!(st(&i, "FAC-005"), Status::Warn); // no V2 kind
    }

    #[tokio::test]
    async fn unreachable_is_error_and_default_policy_refuses_local() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = l.local_addr().unwrap();
        drop(l);
        let cfg = ClientConfig {
            allow_local: true,
            ..ClientConfig::default()
        };
        let i = inspect_facilitator(&u(&format!("http://{dead}")), &cfg).await;
        assert_eq!(st(&i, "FAC-001"), Status::Error);
        assert!(i.results[1..].iter().all(|r| r.status == Status::Skip));
        let i = inspect_facilitator(&u(&format!("http://{dead}")), &ClientConfig::default()).await;
        assert!(i.results[0].message.contains("--allow-local"));
    }
}
