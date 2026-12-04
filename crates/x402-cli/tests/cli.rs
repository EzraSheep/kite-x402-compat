//! End-to-end tests: the real binary against fixtures and a loopback server.

// Test helpers (not `#[test]` functions) unwrap freely: a failure should abort the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::process::{Command, Output};

use axum::body::Body;
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use x402_report::{Report, Status};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kite-x402-compat"))
}

fn fixture(name: &str) -> String {
    format!(
        "{}/../../fixtures/valid/{name}.spec-example.b64",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

async fn serve(app: Router) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

async fn run(mut c: Command) -> Output {
    tokio::task::spawn_blocking(move || c.output().expect("run binary"))
        .await
        .unwrap()
}

fn paywall(header: Option<String>, status: u16) -> Router {
    Router::new().route(
        "/r",
        get(move || {
            let header = header.clone();
            async move {
                let mut b = axum::response::Response::builder()
                    .status(StatusCode::from_u16(status).unwrap());
                if let Some(h) = header {
                    b = b.header("payment-required", h);
                }
                b.body(Body::empty()).unwrap()
            }
        }),
    )
}

#[test]
fn version_flag_prints_package_version() {
    let out = bin().arg("--version").output().expect("run binary");
    assert!(out.status.success());
    assert!(stdout(&out).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn unknown_argument_and_missing_command_are_usage_errors() {
    assert_eq!(
        bin().arg("--no-such-flag").output().unwrap().status.code(),
        Some(2)
    );
    assert_eq!(bin().output().unwrap().status.code(), Some(2));
}

#[test]
fn inspect_accepts_the_spec_example_with_exit_0() {
    let out = bin()
        .args(["inspect", &fixture("payment-required")])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let text = stdout(&out);
    assert!(text.contains("PASS  SCH-003"), "{text}");
    assert!(text.contains("0 failed"));
}

#[test]
fn inspect_json_round_trips_and_marks_failures_with_exit_1() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, r#"{"x402Version":1,"resource":{"url":"u"},"accepts":[{"scheme":"exact","network":"base","amount":"1.5","asset":"a","payTo":"p","maxTimeoutSeconds":0}]}"#).unwrap();
    let out = bin()
        .args(["inspect", bad.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report = Report::from_json(&stdout(&out)).unwrap();
    let failed: Vec<_> = report
        .results
        .iter()
        .filter(|r| r.status == Status::Fail)
        .map(|r| r.id.as_str())
        .collect();
    for id in ["SCH-001", "SCH-005", "SCH-006", "SCH-007"] {
        assert!(failed.contains(&id), "{id} not in {failed:?}");
    }
}

#[test]
fn inspect_reads_stdin_and_can_write_a_file() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let report_path = dir.path().join("r.md");
    let mut child = bin()
        .args([
            "inspect",
            "-",
            "--format",
            "markdown",
            "--output",
            report_path.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let value = std::fs::read_to_string(fixture("payment-response-success")).unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(value.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty(), "report must go to the file");
    assert!(String::from_utf8_lossy(&out.stderr).contains("report written to"));
    assert!(std::fs::read_to_string(report_path)
        .unwrap()
        .contains("| PASS | PAY-007 |"));
}

#[test]
fn inspect_input_errors_exit_2() {
    let out = bin().args(["inspect", "/no/such/file"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot open"));
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big");
    std::fs::write(&big, vec![b'a'; 1024 * 1024 + 10]).unwrap();
    let out = bin()
        .args(["inspect", big.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn strict_turns_warnings_into_a_failing_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("dup.json");
    let opt = r#"{"scheme":"exact","network":"solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1","amount":"1","asset":"a","payTo":"p","maxTimeoutSeconds":60}"#;
    std::fs::write(
        &f,
        format!(r#"{{"x402Version":2,"resource":{{"url":"u"}},"accepts":[{opt},{opt}]}}"#),
    )
    .unwrap();
    assert_eq!(
        bin()
            .args(["inspect", f.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        bin()
            .args(["inspect", f.to_str().unwrap(), "--strict"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn resource_compliant_server_exits_0() {
    let header = std::fs::read_to_string(fixture("payment-required"))
        .unwrap()
        .trim()
        .to_owned();
    let addr = serve(paywall(Some(header), 402)).await;
    let mut c = bin();
    c.args(["resource", &format!("http://{addr}/r"), "--allow-local"]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(stdout(&out).contains("PASS  HTTP-001"));
}

#[tokio::test(flavor = "multi_thread")]
async fn resource_unpaid_200_exits_1() {
    let addr = serve(paywall(None, 200)).await;
    let mut c = bin();
    c.args(["resource", &format!("http://{addr}/r"), "--allow-local"]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("served without payment"));
}

#[tokio::test(flavor = "multi_thread")]
async fn resource_local_target_without_allow_local_is_a_tool_error_exit_3() {
    let addr = serve(paywall(None, 402)).await;
    let mut c = bin();
    c.args(["resource", &format!("http://{addr}/r")]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(3), "{}", stdout(&out));
    assert!(stdout(&out).contains("--allow-local"));
}

#[test]
fn resource_bad_url_or_method_exit_2() {
    assert_eq!(
        bin()
            .args(["resource", "not a url"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        bin()
            .args(["resource", "http://x/", "--method", "BAD METHOD"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        bin()
            .args(["resource", "ftp://example.com/"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        bin()
            .args(["resource", "http://x/", "--timeout", "0"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

/// A 402 server with (optionally) complete CORS configuration.
fn browser_server(cors: bool, allow_extra: bool) -> Router {
    use axum::http::Method as M;
    let header = std::fs::read_to_string(fixture("payment-required"))
        .unwrap()
        .trim()
        .to_owned();
    Router::new().route(
        "/r",
        axum::routing::any(move |m: M| {
            let header = header.clone();
            async move {
                let o = "https://app.example";
                let mut b = axum::response::Response::builder();
                if m == M::OPTIONS {
                    b = b.status(StatusCode::NO_CONTENT);
                    if cors {
                        let allow = if allow_extra {
                            "content-type, payment-signature, x-sdk-trace"
                        } else {
                            "content-type, payment-signature"
                        };
                        b = b
                            .header("access-control-allow-origin", o)
                            .header("access-control-allow-headers", allow)
                            .header("access-control-max-age", "600")
                            .header("vary", "origin");
                    }
                } else {
                    b = b
                        .status(StatusCode::PAYMENT_REQUIRED)
                        .header("payment-required", header);
                    if cors {
                        b = b
                            .header("access-control-allow-origin", o)
                            .header(
                                "access-control-expose-headers",
                                "payment-required, payment-response",
                            )
                            .header("vary", "origin");
                    }
                }
                b.body(Body::empty()).unwrap()
            }
        }),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn without_cors_flag_browser_checks_are_skipped_not_run() {
    let addr = serve(browser_server(false, false)).await;
    let mut c = bin();
    c.args(["resource", &format!("http://{addr}/r"), "--allow-local"]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("SKIP  CORS-001"), "{}", stdout(&out));
}

#[tokio::test(flavor = "multi_thread")]
async fn cors_flag_passes_a_browser_ready_server() {
    let addr = serve(browser_server(true, false)).await;
    let mut c = bin();
    c.args([
        "resource",
        &format!("http://{addr}/r"),
        "--allow-local",
        "--cors",
        "--origin",
        "https://app.example",
        "--format",
        "json",
    ]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let report = Report::from_json(&stdout(&out)).unwrap();
    for id in [
        "CORS-001",
        "CORS-002",
        "CORS-003",
        "CORS-004",
        "CORS-005",
        "CORS-006",
        "CACHE-001",
    ] {
        assert_eq!(
            report.results.iter().find(|r| r.id == id).unwrap().status,
            Status::Pass,
            "{id}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cors_flag_warns_without_failing_and_strict_fails() {
    let addr = serve(browser_server(false, false)).await;
    let url = format!("http://{addr}/r");
    let mut c = bin();
    c.args(["resource", &url, "--allow-local", "--cors"]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("WARN  CORS-001"));
    let mut c = bin();
    c.args(["resource", &url, "--allow-local", "--cors", "--strict"]);
    assert_eq!(run(c).await.status.code(), Some(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn preflight_header_catches_an_sdk_header_the_server_does_not_allow() {
    let addr = serve(browser_server(true, false)).await;
    let url = format!("http://{addr}/r");
    let mut c = bin();
    c.args([
        "resource",
        &url,
        "--allow-local",
        "--cors",
        "--preflight-header",
        "x-sdk-trace",
    ]);
    let out = run(c).await;
    assert!(stdout(&out).contains("WARN  CORS-004"), "{}", stdout(&out));
    let addr = serve(browser_server(true, true)).await;
    let mut c = bin();
    c.args([
        "resource",
        &format!("http://{addr}/r"),
        "--allow-local",
        "--cors",
        "--preflight-header",
        "x-sdk-trace",
        "--strict",
    ]);
    assert_eq!(run(c).await.status.code(), Some(0));
}

#[test]
fn cors_option_errors_exit_2() {
    for args in [
        vec![
            "resource",
            "http://x/",
            "--cors",
            "--origin",
            "not-an-origin",
        ],
        vec![
            "resource",
            "http://x/",
            "--cors",
            "--origin",
            "https://a.example/path",
        ],
        vec!["resource", "http://x/", "--origin", "https://a.example"], // needs --cors
        vec!["resource", "http://x/", "--preflight-header", "x-a"],     // needs --cors
    ] {
        assert_eq!(
            bin().args(&args).output().unwrap().status.code(),
            Some(2),
            "{args:?}"
        );
    }
}

fn supported_server(body: &'static str, status: u16) -> Router {
    Router::new().route(
        "/v2/supported",
        get(move || async move {
            axum::response::Response::builder()
                .status(StatusCode::from_u16(status).unwrap())
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        }),
    )
}

const GOOD_SUPPORTED: &str = r#"{"kinds":[{"x402Version":2,"scheme":"exact","network":"eip155:2368"}],"extensions":[],"signers":{"eip155:*":["0xabc"]}}"#;

#[tokio::test(flavor = "multi_thread")]
async fn facilitator_command_exit_codes() {
    let good = serve(supported_server(GOOD_SUPPORTED, 200)).await;
    let mut c = bin();
    c.args(["facilitator", &format!("http://{good}/v2"), "--allow-local"]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(stdout(&out).contains("PASS  FAC-005"));

    let v1 = serve(supported_server(
        r#"{"kinds":[{"x402Version":1,"scheme":"exact","network":"base"}]}"#,
        200,
    ))
    .await;
    let mut c = bin();
    c.args(["facilitator", &format!("http://{v1}/v2"), "--allow-local"]);
    assert_eq!(run(c).await.status.code(), Some(1));

    let mut c = bin();
    c.args(["facilitator", &format!("http://{good}/v2")]); // local without --allow-local
    assert_eq!(run(c).await.status.code(), Some(3));

    assert_eq!(
        bin()
            .args(["facilitator", "not a url"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        bin()
            .args(["facilitator", "file:///etc/passwd"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}
