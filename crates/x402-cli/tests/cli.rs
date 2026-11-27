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
