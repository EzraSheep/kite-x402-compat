//! End-to-end tests of `--profile`, `--check-rpc` and the facilitator default URL.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::process::{Command, Output};

use axum::body::Body;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use x402_core::encode_header;
use x402_report::{Report, Status};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kite-x402-compat"))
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

fn testnet_option() -> Value {
    json!({
        "scheme": "exact", "network": "eip155:2368", "amount": "1000000000000000",
        "asset": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
        "payTo": "0x1111111111111111111111111111111111111111",
        "maxTimeoutSeconds": 60, "extra": {"name": "pieUSD", "version": "1"}
    })
}

fn paywall(option: Value) -> Router {
    let header = encode_header(
        &json!({"x402Version": 2, "resource": {"url": "http://x/r"}, "accepts": [option]}),
    )
    .unwrap();
    Router::new().route(
        "/r",
        get(move || {
            let header = header.clone();
            async move {
                axum::response::Response::builder()
                    .status(StatusCode::PAYMENT_REQUIRED)
                    .header("payment-required", header)
                    .body(Body::empty())
                    .unwrap()
            }
        }),
    )
}

fn report(o: &Output) -> Report {
    Report::from_json(&String::from_utf8_lossy(&o.stdout))
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&o.stdout)))
}

fn status_of(r: &Report, id: &str) -> Status {
    r.results
        .iter()
        .find(|x| x.id == id)
        .unwrap_or_else(|| panic!("no {id}"))
        .status
}

async fn resource_report(option: Value, extra: &[&str]) -> (Output, Report) {
    let addr = serve(paywall(option)).await;
    let mut c = bin();
    c.args([
        "resource",
        &format!("http://{addr}/r"),
        "--allow-local",
        "--format",
        "json",
    ])
    .args(extra);
    let out = run(c).await;
    let r = report(&out);
    (out, r)
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_profile_the_kite_checks_are_skipped_not_hidden() {
    let (out, r) = resource_report(testnet_option(), &[]).await;
    assert_eq!(out.status.code(), Some(0));
    for id in [
        "KITE-001", "KITE-002", "KITE-003", "KITE-004", "KITE-005", "KITE-006", "KITE-008",
        "KITE-009", "KITE-010", "KITE-011",
    ] {
        assert_eq!(status_of(&r, id), Status::Skip, "{id}");
    }
    assert!(r.profile.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_correct_kite_testnet_challenge_passes_the_profile_checks() {
    let (out, r) = resource_report(testnet_option(), &["--profile", "kite-testnet"]).await;
    assert_eq!(out.status.code(), Some(0), "{r:?}");
    assert_eq!(r.profile.as_deref(), Some("kite-testnet"));
    for id in [
        "KITE-001", "KITE-002", "KITE-003", "KITE-004", "KITE-005", "KITE-006",
    ] {
        assert_eq!(status_of(&r, id), Status::Pass, "{id}");
    }
    assert_eq!(status_of(&r, "KITE-008"), Status::Skip);
    assert!(r
        .results
        .iter()
        .find(|x| x.id == "KITE-001")
        .unwrap()
        .details
        .iter()
        .any(|d| d.contains("not verified on chain")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_eip712_domain_fails_with_exit_1() {
    let mut o = testnet_option();
    o["extra"]["name"] = json!("USDC");
    let (out, r) = resource_report(o, &["--profile", "kite-testnet"]).await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(status_of(&r, "KITE-005"), Status::Fail);
    assert_eq!(status_of(&r, "KITE-003"), Status::Pass);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_six_decimal_price_on_the_eighteen_decimal_token_warns_and_strict_fails() {
    let mut o = testnet_option();
    o["amount"] = json!("1000"); // 0.001 written for a 6-decimal asset
    let (out, r) = resource_report(o.clone(), &["--profile", "kite-testnet"]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(status_of(&r, "KITE-006"), Status::Warn);
    assert!(r
        .results
        .iter()
        .find(|x| x.id == "KITE-006")
        .unwrap()
        .message
        .contains("0.000000000000001 pieUSD"));
    let (out, _) = resource_report(o, &["--profile", "kite-testnet", "--strict"]).await;
    assert_eq!(out.status.code(), Some(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_challenge_on_another_network_fails_002_and_skips_the_per_option_checks() {
    let mut o = testnet_option();
    o["network"] = json!("eip155:2366"); // mainnet network against the testnet profile
    let (out, r) = resource_report(o, &["--profile", "kite-testnet"]).await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(status_of(&r, "KITE-002"), Status::Fail);
    assert_eq!(status_of(&r, "KITE-005"), Status::Skip);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_profile_file_works_and_a_bad_one_is_a_usage_error() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("mine.toml");
    std::fs::write(
        &good,
        include_str!("../../../profiles/kite-testnet.toml")
            .replace("name = \"kite-testnet\"", "name = \"my-profile\""),
    )
    .unwrap();
    let (out, r) = resource_report(testnet_option(), &["--profile", good.to_str().unwrap()]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(r.profile.as_deref(), Some("my-profile"));

    let bad = dir.path().join("bad.toml");
    std::fs::write(&bad, "name = \"x\"\nnetworks = []\n").unwrap();
    for arg in [bad.to_str().unwrap(), "no-such-profile"] {
        let out = bin()
            .args(["resource", "http://127.0.0.1:1/", "--profile", arg])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{arg}");
    }
    let out = bin()
        .args(["resource", "http://127.0.0.1:1/", "--profile", "nope"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("kite-testnet"),
        "the built-in names are listed"
    );
}

/// ABI-encoded `string`, as a node returns it (hand-written layout, not a captured response).
fn abi_string(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = format!("0x{:064x}{:064x}", 32, b.len());
    for byte in b {
        out.push_str(&format!("{byte:02x}"));
    }
    out.push_str(&"00".repeat(b.len().div_ceil(32) * 32 - b.len()));
    out
}

#[derive(Clone)]
struct Node {
    chain_id: &'static str,
    code: &'static str,
    decimals: u64,
}

async fn rpc(chain_id: &'static str, code: &'static str) -> SocketAddr {
    rpc_node(Node {
        chain_id,
        code,
        decimals: 18,
    })
    .await
}

async fn rpc_node(node: Node) -> SocketAddr {
    async fn handler(
        axum::extract::State(n): axum::extract::State<Node>,
        Json(req): Json<Value>,
    ) -> Json<Value> {
        let result = match req["method"].as_str() {
            Some("eth_chainId") => json!(n.chain_id),
            Some("eth_getCode") => json!(n.code),
            _ => match req["params"][0]["data"].as_str() {
                Some("0x313ce567") => json!(format!("0x{:064x}", n.decimals)),
                Some("0x06fdde03") => json!(abi_string("pieUSD")),
                Some("0x54fd4d50") => json!(abi_string("1")),
                _ => {
                    return Json(
                        json!({"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": "execution reverted"}}),
                    )
                }
            },
        };
        Json(json!({"jsonrpc": "2.0", "id": 1, "result": result}))
    }
    serve(Router::new().route("/", post(handler)).with_state(node)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn check_rpc_confirms_chain_id_contract_code_decimals_and_domain() {
    let node = rpc("0x940", "0x6080").await;
    let (out, r) = resource_report(
        testnet_option(),
        &[
            "--profile",
            "kite-testnet",
            "--check-rpc",
            "--rpc-url",
            &format!("eip155:2368=http://{node}/"),
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{r:?}");
    for id in ["KITE-008", "KITE-009", "KITE-010", "KITE-011"] {
        assert_eq!(status_of(&r, id), Status::Pass, "{id}");
    }

    let wrong = rpc("0x93e", "0x").await; // chain 2366 and no contract
    let (out, r) = resource_report(
        testnet_option(),
        &[
            "--profile",
            "kite-testnet",
            "--check-rpc",
            "--rpc-url",
            &format!("eip155:2368=http://{wrong}/"),
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(status_of(&r, "KITE-008"), Status::Fail);
    assert_eq!(status_of(&r, "KITE-009"), Status::Fail);
    // nothing to ask a token that is not there
    assert_eq!(status_of(&r, "KITE-010"), Status::Skip);
    assert_eq!(status_of(&r, "KITE-011"), Status::Skip);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_with_the_wrong_decimals_fails_kite_010_with_exit_1() {
    // a 6-decimal token where the testnet profile expects 18
    let node = rpc_node(Node {
        chain_id: "0x940",
        code: "0x6080",
        decimals: 6,
    })
    .await;
    let (out, r) = resource_report(
        testnet_option(),
        &[
            "--profile",
            "kite-testnet",
            "--check-rpc",
            "--rpc-url",
            &format!("eip155:2368=http://{node}/"),
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(status_of(&r, "KITE-010"), Status::Fail);
    let m = &r
        .results
        .iter()
        .find(|x| x.id == "KITE-010")
        .unwrap()
        .message;
    assert!(m.contains("decimals() is 6") && m.contains("18"), "{m}");
    assert_eq!(status_of(&r, "KITE-008"), Status::Pass);
}

#[test]
fn rpc_flags_are_validated_before_any_network_use() {
    for args in [
        vec!["resource", "http://x/", "--check-rpc"], // needs --profile
        vec![
            "resource",
            "http://x/",
            "--profile",
            "kite-testnet",
            "--rpc-url",
            "eip155:2368=http://x",
        ], // needs --check-rpc
        vec![
            "resource",
            "http://x/",
            "--profile",
            "kite-testnet",
            "--check-rpc",
            "--rpc-url",
            "eip155:1=http://x",
        ],
        vec![
            "resource",
            "http://x/",
            "--profile",
            "kite-testnet",
            "--check-rpc",
            "--rpc-url",
            "no-equals-sign",
        ],
    ] {
        assert_eq!(
            bin().args(&args).output().unwrap().status.code(),
            Some(2),
            "{args:?}"
        );
    }
}

fn supported_router(kinds: Value) -> Router {
    Router::new().route(
        "/v2/supported",
        get(move || {
            let kinds = kinds.clone();
            async move {
                Json(json!({"kinds": kinds, "extensions": [], "signers": {"eip155:*": ["0xabc"]}}))
            }
        }),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn facilitator_with_a_profile_checks_that_it_lists_the_network() {
    let good = serve(supported_router(
        json!([{"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}]),
    ))
    .await;
    let mut c = bin();
    c.args([
        "facilitator",
        &format!("http://{good}/v2"),
        "--allow-local",
        "--profile",
        "kite-testnet",
        "--format",
        "json",
    ]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(0));
    let r = report(&out);
    assert_eq!(status_of(&r, "KITE-007"), Status::Pass);
    assert_eq!(status_of(&r, "KITE-001"), Status::Pass);

    let other = serve(supported_router(
        json!([{"x402Version": 2, "scheme": "exact", "network": "eip155:2366"}]),
    ))
    .await;
    let mut c = bin();
    c.args([
        "facilitator",
        &format!("http://{other}/v2"),
        "--allow-local",
        "--profile",
        "kite-testnet",
        "--format",
        "json",
    ]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(status_of(&report(&out), "KITE-007"), Status::Fail);
}

#[tokio::test(flavor = "multi_thread")]
async fn facilitator_url_defaults_to_the_profiles_and_is_required_otherwise() {
    let node = serve(supported_router(
        json!([{"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}]),
    ))
    .await;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("local.toml");
    std::fs::write(
        &p,
        include_str!("../../../profiles/kite-testnet.toml").replace(
            "https://facilitator.pieverse.io/v2",
            &format!("http://{node}/v2"),
        ),
    )
    .unwrap();
    let mut c = bin();
    c.args([
        "facilitator",
        "--allow-local",
        "--profile",
        p.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let out = run(c).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(report(&out).target.url.ends_with("/v2"));

    let out = bin().args(["facilitator"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("facilitator URL is required"));
}

#[tokio::test(flavor = "multi_thread")]
async fn facilitator_without_a_profile_skips_the_kite_checks() {
    let good = serve(supported_router(
        json!([{"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}]),
    ))
    .await;
    let mut c = bin();
    c.args([
        "facilitator",
        &format!("http://{good}/v2"),
        "--allow-local",
        "--format",
        "json",
    ]);
    let r = report(&run(c).await);
    for id in [
        "KITE-001", "KITE-007", "KITE-008", "KITE-009", "KITE-010", "KITE-011",
    ] {
        assert_eq!(status_of(&r, id), Status::Skip, "{id}");
    }
}
