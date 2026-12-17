//! Kite profile results (KITE-001 ... KITE-009) for the CLI.
//!
//! The pure comparisons live in `x402_core::kite`; this module turns them into
//! catalogue results, and adds the two opt-in read-only JSON-RPC checks. The RPC
//! checks send `eth_chainId` and `eth_getCode` only: nothing is signed, no
//! transaction is sent, no key is involved.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use url::Url;
use x402_core::catalog::lookup;
use x402_core::finding::Finding;
use x402_core::kite::{check_options, check_supported};
use x402_core::Profile;
use x402_report::TestResult;

use crate::client::{fetch, ClientConfig, Request};
use crate::payment_required::{result, skipped};

/// KITE checks that run on a resource's challenge.
pub const RESOURCE_CHECKS: [&str; 5] = ["KITE-002", "KITE-003", "KITE-004", "KITE-005", "KITE-006"];

/// SKIP results for `ids` with one reason.
pub fn skipped_results(ids: &[&str], reason: &str) -> Vec<TestResult> {
    ids.iter().map(|id| skipped(id, reason)).collect()
}

/// KITE-001: the profile loaded. Says plainly when its values are unverified.
pub fn profile_loaded_result(profile: &Profile) -> TestResult {
    let mut r = result("KITE-001", &[], &format!("profile {} loaded", profile.name));
    if !profile.provenance.is_empty() {
        r.details.push(format!("source: {}", profile.provenance));
    }
    if !profile.verified_on_chain {
        r.details.push("the values are not verified on chain; use --check-rpc for the chain id and the asset's contract code".to_owned());
    }
    r
}

/// KITE-002 ... KITE-006 for a decoded `PaymentRequired`.
pub fn resource_results(profile: &Profile, payment_required: Option<&Value>) -> Vec<TestResult> {
    let Some(pr) = payment_required else {
        return skipped_results(
            &RESOURCE_CHECKS,
            "no decoded challenge to compare (see the HTTP, HDR and SCH checks)",
        );
    };
    let options: Vec<Value> = pr
        .get("accepts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let checked = check_options(profile, &options);
    RESOURCE_CHECKS
        .iter()
        .map(|id| {
            if checked.targeted == 0 && *id != "KITE-002" {
                skipped(
                    id,
                    "no advertised option targets the profile (see KITE-002)",
                )
            } else {
                let pass = match *id {
                    "KITE-002" => format!("{} option(s) target the profile", checked.targeted),
                    "KITE-003" => "the asset is the profile's token".to_owned(),
                    "KITE-004" => "the scheme is one the profile offers".to_owned(),
                    "KITE-005" => "the EIP-712 domain matches the token".to_owned(),
                    _ => "the amount is plausible for the asset's decimals".to_owned(),
                };
                result(id, &checked.findings, &pass)
            }
        })
        .collect()
}

/// KITE-007 for a decoded `/supported` body.
pub fn facilitator_results(profile: &Profile, supported: Option<&Value>) -> Vec<TestResult> {
    let Some(s) = supported else {
        return skipped_results(
            &["KITE-007"],
            "no /supported body to compare (see the FAC checks)",
        );
    };
    let f = check_supported(profile, s);
    vec![result(
        "KITE-007",
        &f,
        "the facilitator lists every network and scheme of the profile",
    )]
}

async fn rpc_call(
    client: &ClientConfig,
    url: &Url,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let req = Request::new(crate::Method::POST, url.clone())
        .header("content-type", "application/json")
        .body(body.into_bytes());
    let resp = fetch(client, req).await.map_err(|e| e.to_string())?;
    if resp.status != 200 {
        return Err(format!("{method}: HTTP {}", resp.status));
    }
    let v: Value =
        serde_json::from_slice(&resp.body).map_err(|e| format!("{method}: not JSON ({e})"))?;
    if let Some(err) = v.get("error") {
        return Err(format!("{method}: RPC error {err}"));
    }
    v.get("result")
        .cloned()
        .ok_or_else(|| format!("{method}: no `result` in the answer"))
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

/// What an RPC check concluded for the whole profile.
#[derive(Default)]
struct RpcTally {
    findings: Vec<Finding>,
    errors: Vec<String>,
    ran: bool,
    missing_url: Vec<String>,
}

fn rpc_result(id: &'static str, t: &RpcTally, pass: &str) -> TestResult {
    let Some(meta) = lookup(id) else {
        return skipped(id, "unknown");
    };
    if !t.findings.is_empty() {
        return TestResult::from_findings(meta, &t.findings, pass);
    }
    if !t.errors.is_empty() {
        return TestResult::error(meta, t.errors.join("; "));
    }
    if !t.ran {
        return TestResult::skip(
            meta,
            format!(
                "no RPC URL for {} (the profile has none; pass --rpc-url NETWORK=URL)",
                t.missing_url.join(", ")
            ),
        );
    }
    TestResult::pass(meta, pass)
}

/// KITE-008 and KITE-009: read-only JSON-RPC checks, opt-in (`--check-rpc`).
///
/// `overrides` maps a CAIP-2 network to an RPC URL that replaces the profile's.
pub async fn rpc_results(
    profile: &Profile,
    client: &ClientConfig,
    overrides: &BTreeMap<String, String>,
) -> Vec<TestResult> {
    let mut chain = RpcTally::default();
    let mut code = RpcTally::default();
    for net in &profile.networks {
        let Some(chain_id) = net.evm_chain_id() else {
            continue;
        };
        let url_text = overrides
            .get(&net.id)
            .cloned()
            .or_else(|| net.rpc_url.clone());
        let Some(url_text) = url_text else {
            chain.missing_url.push(net.id.clone());
            code.missing_url.push(net.id.clone());
            continue;
        };
        let Ok(url) = Url::parse(&url_text) else {
            let e = format!("{}: {url_text:?} is not a URL", net.id);
            chain.errors.push(e.clone());
            code.errors.push(e);
            continue;
        };
        chain.ran = true;
        match rpc_call(client, &url, "eth_chainId", json!([])).await {
            Err(e) => chain.errors.push(format!("{}: {e}", net.id)),
            Ok(v) => match v.as_str().and_then(parse_hex_u64) {
                Some(got) if got == chain_id => {}
                Some(got) => chain.findings.push(Finding::error(
                    "KITE-008",
                    net.id.clone(),
                    format!("{url_text} reports chain id {got}, the profile expects {chain_id}"),
                )),
                None => chain.errors.push(format!(
                    "{}: eth_chainId answered {v}, not a hex quantity",
                    net.id
                )),
            },
        }
        code.ran = true;
        match rpc_call(
            client,
            &url,
            "eth_getCode",
            json!([net.asset.address, "latest"]),
        )
        .await
        {
            Err(e) => code.errors.push(format!("{}: {e}", net.id)),
            Ok(v) => match v.as_str() {
                Some(c)
                    if c.len() > 2 && c.starts_with("0x") && c[2..].bytes().any(|b| b != b'0') => {}
                Some(_) => code.findings.push(Finding::error(
                    "KITE-009",
                    net.id.clone(),
                    format!(
                        "no contract code at {} ({}) on {url_text}",
                        net.asset.address, net.asset.symbol
                    ),
                )),
                None => code.errors.push(format!(
                    "{}: eth_getCode answered {v}, not a hex string",
                    net.id
                )),
            },
        }
    }
    vec![
        rpc_result("KITE-008", &chain, "the RPC reports the profile's chain id"),
        rpc_result("KITE-009", &code, "the asset address has contract code"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::Arc;
    use x402_report::Status;

    fn testnet() -> Profile {
        Profile::builtin("kite-testnet").unwrap()
    }

    fn challenge(opt: Value) -> Value {
        json!({"x402Version": 2, "resource": {"url": "u"}, "accepts": [opt]})
    }

    fn good_option() -> Value {
        json!({"scheme": "exact", "network": "eip155:2368", "amount": "1000000000000000",
               "asset": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A", "payTo": "0x1", "maxTimeoutSeconds": 60,
               "extra": {"name": "pieUSD", "version": "1"}})
    }

    fn st(rs: &[TestResult], id: &str) -> Status {
        rs.iter().find(|r| r.id == id).unwrap().status
    }

    #[test]
    fn profile_loaded_says_the_values_are_unverified() {
        let r = profile_loaded_result(&testnet());
        assert_eq!(r.status, Status::Pass);
        assert!(r.details.iter().any(|d| d.contains("kite-x402-services")));
        assert!(r
            .details
            .iter()
            .any(|d| d.contains("not verified on chain")));
    }

    #[test]
    fn a_correct_challenge_passes_all_five_resource_checks() {
        let rs = resource_results(&testnet(), Some(&challenge(good_option())));
        assert_eq!(rs.len(), 5);
        assert!(rs.iter().all(|r| r.status == Status::Pass), "{rs:?}");
    }

    #[test]
    fn profile_violations_fail_and_decimal_dust_only_warns() {
        let mut o = good_option();
        o["extra"]["name"] = json!("wrong");
        assert_eq!(
            st(
                &resource_results(&testnet(), Some(&challenge(o))),
                "KITE-005"
            ),
            Status::Fail
        );
        let mut o = good_option();
        o["amount"] = json!("1000");
        let rs = resource_results(&testnet(), Some(&challenge(o)));
        assert_eq!(st(&rs, "KITE-006"), Status::Warn);
        assert_eq!(st(&rs, "KITE-005"), Status::Pass);
    }

    #[test]
    fn nothing_on_the_profile_network_fails_002_and_skips_the_rest() {
        let mut o = good_option();
        o["network"] = json!("eip155:84532");
        let rs = resource_results(&testnet(), Some(&challenge(o)));
        assert_eq!(st(&rs, "KITE-002"), Status::Fail);
        for id in ["KITE-003", "KITE-004", "KITE-005", "KITE-006"] {
            assert_eq!(st(&rs, id), Status::Skip, "{id}");
        }
    }

    #[test]
    fn without_a_decoded_challenge_everything_is_skipped() {
        let rs = resource_results(&testnet(), None);
        assert!(rs.iter().all(|r| r.status == Status::Skip));
        assert_eq!(rs.len(), 5);
    }

    #[test]
    fn facilitator_results() {
        let good =
            json!({"kinds": [{"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}]});
        assert_eq!(
            st(
                &super::facilitator_results(&testnet(), Some(&good)),
                "KITE-007"
            ),
            Status::Pass
        );
        assert_eq!(
            st(
                &super::facilitator_results(&testnet(), Some(&json!({"kinds": []}))),
                "KITE-007"
            ),
            Status::Fail
        );
        assert_eq!(
            st(&super::facilitator_results(&testnet(), None), "KITE-007"),
            Status::Skip
        );
    }

    // ---- JSON-RPC ----

    #[derive(Clone)]
    struct Rpc {
        chain_id: &'static str,
        code: &'static str,
        status: u16,
    }

    async fn serve_rpc(rpc: Rpc) -> std::net::SocketAddr {
        async fn handler(
            State(rpc): State<Arc<Rpc>>,
            Json(req): Json<Value>,
        ) -> axum::response::Response {
            use axum::response::IntoResponse;
            if rpc.status != 200 {
                return axum::http::StatusCode::from_u16(rpc.status)
                    .unwrap()
                    .into_response();
            }
            let method = req["method"].as_str().unwrap_or("");
            let result = match method {
                "eth_chainId" => json!(rpc.chain_id),
                "eth_getCode" => json!(rpc.code),
                _ => return Json(json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "no such method"}})).into_response(),
            };
            Json(json!({"jsonrpc": "2.0", "id": 1, "result": result})).into_response()
        }
        let app = Router::new()
            .route("/", post(handler))
            .with_state(Arc::new(rpc));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        addr
    }

    fn local() -> ClientConfig {
        ClientConfig {
            allow_local: true,
            ..ClientConfig::default()
        }
    }

    fn overrides(addr: std::net::SocketAddr) -> BTreeMap<String, String> {
        BTreeMap::from([("eip155:2368".to_owned(), format!("http://{addr}/"))])
    }

    #[tokio::test]
    async fn a_matching_rpc_passes_both_checks() {
        let addr = serve_rpc(Rpc {
            chain_id: "0x940",
            code: "0x6080604052",
            status: 200,
        })
        .await;
        let rs = rpc_results(&testnet(), &local(), &overrides(addr)).await;
        assert_eq!(rs.len(), 2);
        assert!(rs.iter().all(|r| r.status == Status::Pass), "{rs:?}");
        assert_eq!(0x940, 2368);
    }

    #[tokio::test]
    async fn a_wrong_chain_id_and_a_missing_contract_fail() {
        let addr = serve_rpc(Rpc {
            chain_id: "0x93e",
            code: "0x",
            status: 200,
        })
        .await; // 2366, no code
        let rs = rpc_results(&testnet(), &local(), &overrides(addr)).await;
        assert_eq!(st(&rs, "KITE-008"), Status::Fail);
        assert!(
            rs[0].message.contains("2366") && rs[0].message.contains("2368"),
            "{}",
            rs[0].message
        );
        assert_eq!(st(&rs, "KITE-009"), Status::Fail);
        let addr = serve_rpc(Rpc {
            chain_id: "0x940",
            code: "0x0000",
            status: 200,
        })
        .await;
        assert_eq!(
            st(
                &rpc_results(&testnet(), &local(), &overrides(addr)).await,
                "KITE-009"
            ),
            Status::Fail,
            "all-zero code is no code"
        );
    }

    #[tokio::test]
    async fn rpc_failures_are_errors_not_verdicts() {
        let addr = serve_rpc(Rpc {
            chain_id: "0x940",
            code: "0x6080",
            status: 503,
        })
        .await;
        let rs = rpc_results(&testnet(), &local(), &overrides(addr)).await;
        assert!(rs.iter().all(|r| r.status == Status::Error), "{rs:?}");
        assert!(rs[0].message.contains("HTTP 503"));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = l.local_addr().unwrap();
        drop(l);
        let rs = rpc_results(&testnet(), &local(), &overrides(dead)).await;
        assert!(rs.iter().all(|r| r.status == Status::Error));
        let bad = BTreeMap::from([("eip155:2368".to_owned(), "not a url".to_owned())]);
        assert!(rpc_results(&testnet(), &local(), &bad)
            .await
            .iter()
            .all(|r| r.status == Status::Error));
    }

    #[tokio::test]
    async fn json_rpc_error_objects_and_odd_answers_are_errors() {
        let addr = serve_rpc(Rpc {
            chain_id: "nonsense",
            code: "0x6080",
            status: 200,
        })
        .await;
        let rs = rpc_results(&testnet(), &local(), &overrides(addr)).await;
        assert_eq!(st(&rs, "KITE-008"), Status::Error);
        assert_eq!(st(&rs, "KITE-009"), Status::Pass);
    }

    #[tokio::test]
    async fn a_profile_without_rpc_url_skips_and_says_how_to_fix_it() {
        let p = Profile::from_toml(
            &include_str!("../../../profiles/kite-testnet.toml")
                .replace("rpc_url = \"https://rpc-testnet.gokite.ai\"\n", ""),
        )
        .unwrap();
        let rs = rpc_results(&p, &local(), &BTreeMap::new()).await;
        assert!(
            rs.iter()
                .all(|r| r.status == Status::Skip && r.message.contains("--rpc-url")),
            "{rs:?}"
        );
    }

    #[tokio::test]
    async fn the_default_policy_still_refuses_a_local_rpc_url() {
        let addr = serve_rpc(Rpc {
            chain_id: "0x940",
            code: "0x6080",
            status: 200,
        })
        .await;
        let rs = rpc_results(&testnet(), &ClientConfig::default(), &overrides(addr)).await;
        assert!(
            rs.iter()
                .all(|r| r.status == Status::Error && r.message.contains("--allow-local")),
            "{rs:?}"
        );
    }
}
