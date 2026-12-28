//! Kite profile results (KITE-001 ... KITE-011) for the CLI.
//!
//! The pure comparisons live in `x402_core::kite`; this module turns them into
//! catalogue results, and adds the four opt-in read-only JSON-RPC checks. They send
//! `eth_chainId`, `eth_getCode` and `eth_call` of three view functions (`decimals()`,
//! `name()`, `version()`): nothing is signed, no transaction is sent, no key is involved.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use url::Url;
use x402_core::catalog::lookup;
use x402_core::finding::Finding;
use x402_core::kite::{check_options, check_supported};
use x402_core::Profile;
use x402_report::TestResult;

use crate::abi;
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
    notes: Vec<String>,
    ran: bool,
    missing_url: Vec<String>,
    /// Networks this check had nothing to look at, with the reason.
    not_applicable: Vec<String>,
}

fn rpc_result(id: &'static str, t: &RpcTally, pass: &str) -> TestResult {
    let Some(meta) = lookup(id) else {
        return skipped(id, "unknown");
    };
    let mut r = if !t.findings.is_empty() {
        TestResult::from_findings(meta, &t.findings, pass)
    } else if !t.errors.is_empty() {
        TestResult::error(meta, t.errors.join("; "))
    } else if !t.ran {
        let why = if t.missing_url.is_empty() {
            t.not_applicable.join("; ")
        } else {
            format!(
                "no RPC URL for {} (the profile has none; pass --rpc-url NETWORK=URL)",
                t.missing_url.join(", ")
            )
        };
        TestResult::skip(meta, why)
    } else {
        TestResult::pass(meta, pass)
    };
    r.details.extend(t.notes.iter().cloned());
    r
}

/// `eth_call` with a four-byte selector and no arguments; the raw hex result.
async fn call_selector(
    client: &ClientConfig,
    url: &Url,
    to: &str,
    (label, selector): (&str, &str),
) -> Result<String, String> {
    let v = rpc_call(
        client,
        url,
        "eth_call",
        json!([{"to": to, "data": selector}, "latest"]),
    )
    .await
    .map_err(|e| format!("{label}: {e}"))?;
    v.as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("{label}: answered {v}, not a hex string"))
}

/// `name()`, `decimals()` and `version()` of ERC-20 / EIP-3009 tokens: label and selector.
const NAME: (&str, &str) = ("name()", "0x06fdde03");
const DECIMALS: (&str, &str) = ("decimals()", "0x313ce567");
const VERSION: (&str, &str) = ("version()", "0x54fd4d50");

/// KITE-008 .. KITE-011: read-only JSON-RPC checks, opt-in (`--check-rpc`).
///
/// Only `eth_chainId`, `eth_getCode` and `eth_call` of three view functions are sent.
/// `overrides` maps a CAIP-2 network to an RPC URL that replaces the profile's.
pub async fn rpc_results(
    profile: &Profile,
    client: &ClientConfig,
    overrides: &BTreeMap<String, String>,
) -> Vec<TestResult> {
    let mut chain = RpcTally::default();
    let mut code = RpcTally::default();
    let mut dec = RpcTally::default();
    let mut dom = RpcTally::default();
    for net in &profile.networks {
        let Some(chain_id) = net.evm_chain_id() else {
            continue;
        };
        let url_text = overrides
            .get(&net.id)
            .cloned()
            .or_else(|| net.rpc_url.clone());
        let Some(url_text) = url_text else {
            for t in [&mut chain, &mut code, &mut dec, &mut dom] {
                t.missing_url.push(net.id.clone());
            }
            continue;
        };
        let Ok(url) = Url::parse(&url_text) else {
            let e = format!("{}: {url_text:?} is not a URL", net.id);
            for t in [&mut chain, &mut code, &mut dec, &mut dom] {
                t.errors.push(e.clone());
            }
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
        let has_code = match rpc_call(
            client,
            &url,
            "eth_getCode",
            json!([net.asset.address, "latest"]),
        )
        .await
        {
            Err(e) => {
                let e = format!("{}: {e}", net.id);
                code.errors.push(e.clone());
                // the token calls below need to know there is a contract to ask
                dec.errors
                    .push(format!("could not read the asset's code first ({e})"));
                dom.errors
                    .push(format!("could not read the asset's code first ({e})"));
                continue;
            }
            Ok(v) => match v.as_str() {
                Some(c)
                    if c.len() > 2 && c.starts_with("0x") && c[2..].bytes().any(|b| b != b'0') =>
                {
                    true
                }
                Some(_) => {
                    code.findings.push(Finding::error(
                        "KITE-009",
                        net.id.clone(),
                        format!(
                            "no contract code at {} ({}) on {url_text}",
                            net.asset.address, net.asset.symbol
                        ),
                    ));
                    false
                }
                None => {
                    let e = format!("{}: eth_getCode answered {v}, not a hex string", net.id);
                    code.errors.push(e.clone());
                    dec.errors
                        .push(format!("could not read the asset's code first ({e})"));
                    dom.errors
                        .push(format!("could not read the asset's code first ({e})"));
                    continue;
                }
            },
        };
        if !has_code {
            let why = format!(
                "{}: there is no contract at the asset address (see KITE-009)",
                net.id
            );
            dec.not_applicable.push(why.clone());
            dom.not_applicable.push(why);
            continue;
        }

        // KITE-010: decimals() is authoritative for the token's unit.
        dec.ran = true;
        match call_selector(client, &url, &net.asset.address, DECIMALS)
            .await
            .and_then(|r| abi::decode_uint(&r).map_err(|e| format!("decimals(): {e}")))
        {
            Err(e) => dec.errors.push(format!("{}: {e}", net.id)),
            Ok(d) if d == u64::from(net.asset.decimals) => {}
            Ok(d) => dec.findings.push(Finding::error(
                "KITE-010",
                net.id.clone(),
                format!(
                    "decimals() is {d} but the profile says {} for {}; every amount the profile and KITE-006 compute rests on that",
                    net.asset.decimals, net.asset.symbol
                ),
            )),
        }

        // KITE-011: name() / version() against the EIP-712 domain. NOT conclusive:
        // the domain name is usually name() but a token may sign with another one.
        if net.asset.eip712_name.is_none() && net.asset.eip712_version.is_none() {
            dom.not_applicable.push(format!(
                "{}: the profile gives no EIP-712 domain to compare",
                net.id
            ));
            continue;
        }
        dom.ran = true;
        if let Some(want) = &net.asset.eip712_name {
            match call_selector(client, &url, &net.asset.address, NAME)
                .await
                .and_then(|r| abi::decode_string(&r).map_err(|e| format!("name(): {e}")))
            {
                Err(e) => dom.errors.push(format!("{}: {e}", net.id)),
                Ok(got) if &got == want => {}
                Ok(got) => dom.findings.push(Finding::error(
                    "KITE-011",
                    net.id.clone(),
                    format!(
                        "name() is {got:?} but the profile's EIP-712 name is {want:?}. This is not conclusive (a token can sign with a different domain name than name()); compare DOMAIN_SEPARATOR()"
                    ),
                )),
            }
        }
        if let Some(want) = &net.asset.eip712_version {
            match call_selector(client, &url, &net.asset.address, VERSION)
                .await
                .and_then(|r| abi::decode_string(&r).map_err(|e| e.to_string()))
            {
                Err(e) => dom.notes.push(format!(
                    "{}: version() is not available ({e}); the EIP-712 version {want:?} cannot be confirmed this way",
                    net.id
                )),
                Ok(got) if &got == want => {}
                Ok(got) => dom.findings.push(Finding::error(
                    "KITE-011",
                    net.id.clone(),
                    format!(
                        "version() is {got:?} but the profile's EIP-712 version is {want:?}; not conclusive, compare DOMAIN_SEPARATOR()"
                    ),
                )),
            }
        }
    }
    vec![
        rpc_result("KITE-008", &chain, "the RPC reports the profile's chain id"),
        rpc_result("KITE-009", &code, "the asset address has contract code"),
        rpc_result("KITE-010", &dec, "decimals() equals the profile's decimals"),
        rpc_result(
            "KITE-011",
            &dom,
            "name() and version() equal the profile's EIP-712 domain (not conclusive by itself)",
        ),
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

    /// A JSON-RPC node double. `name` / `version` are complete `eth_call` results; an empty
    /// string makes that call revert (a JSON-RPC error), as a contract without the function does.
    #[derive(Clone)]
    struct Rpc {
        chain_id: &'static str,
        code: &'static str,
        status: u16,
        decimals: &'static str,
        name: String,
        version: String,
    }

    impl Rpc {
        fn kite_testnet() -> Rpc {
            Rpc {
                chain_id: "0x940",
                code: "0x6080604052",
                status: 200,
                decimals: "0x0000000000000000000000000000000000000000000000000000000000000012",
                name: enc_string("pieUSD"),
                version: enc_string("1"),
            }
        }
    }

    /// ABI-encodes a `string` as a node returns it (hand-written layout, not a captured response).
    fn enc_string(s: &str) -> String {
        use std::fmt::Write as _;
        let b = s.as_bytes();
        let padded = b.len().div_ceil(32) * 32;
        let mut out = format!("0x{:064x}{:064x}", 32, b.len());
        for byte in b {
            let _ = write!(out, "{byte:02x}");
        }
        out.push_str(&"00".repeat(padded - b.len()));
        out
    }

    async fn serve_rpc(rpc: Rpc) -> std::net::SocketAddr {
        async fn handler(
            State(rpc): State<Arc<Rpc>>,
            Json(req): Json<Value>,
        ) -> axum::response::Response {
            use axum::response::IntoResponse;
            let err = |m: &str| {
                Json(json!({"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": m}}))
                    .into_response()
            };
            if rpc.status != 200 {
                return axum::http::StatusCode::from_u16(rpc.status)
                    .unwrap()
                    .into_response();
            }
            let result = match req["method"].as_str().unwrap_or("") {
                "eth_chainId" => json!(rpc.chain_id),
                "eth_getCode" => json!(rpc.code),
                "eth_call" => {
                    let data = req["params"][0]["data"].as_str().unwrap_or("");
                    let answer = match data {
                        "0x313ce567" => rpc.decimals.to_owned(),
                        "0x06fdde03" => rpc.name.clone(),
                        "0x54fd4d50" => rpc.version.clone(),
                        _ => String::new(),
                    };
                    if answer.is_empty() {
                        return err("execution reverted");
                    }
                    json!(answer)
                }
                _ => return err("no such method"),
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

    async fn run(rpc: Rpc) -> Vec<TestResult> {
        let addr = serve_rpc(rpc).await;
        rpc_results(&testnet(), &local(), &overrides(addr)).await
    }

    #[tokio::test]
    async fn a_matching_node_passes_all_four_checks() {
        let rs = run(Rpc::kite_testnet()).await;
        assert_eq!(
            rs.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["KITE-008", "KITE-009", "KITE-010", "KITE-011"]
        );
        assert!(rs.iter().all(|r| r.status == Status::Pass), "{rs:?}");
        assert_eq!(0x940, 2368);
        assert!(
            rs[3].message.contains("not conclusive"),
            "{}",
            rs[3].message
        );
    }

    #[tokio::test]
    async fn a_wrong_chain_id_and_a_missing_contract_fail_and_the_token_checks_say_why_they_stopped(
    ) {
        let rs = run(Rpc {
            chain_id: "0x93e",
            code: "0x",
            ..Rpc::kite_testnet()
        })
        .await; // 2366, no code
        assert_eq!(st(&rs, "KITE-008"), Status::Fail);
        assert!(
            rs[0].message.contains("2366") && rs[0].message.contains("2368"),
            "{}",
            rs[0].message
        );
        assert_eq!(st(&rs, "KITE-009"), Status::Fail);
        for id in ["KITE-010", "KITE-011"] {
            assert_eq!(st(&rs, id), Status::Skip, "{id}");
            assert!(rs
                .iter()
                .find(|r| r.id == id)
                .unwrap()
                .message
                .contains("KITE-009"));
        }
        let rs = run(Rpc {
            code: "0x0000",
            ..Rpc::kite_testnet()
        })
        .await;
        assert_eq!(
            st(&rs, "KITE-009"),
            Status::Fail,
            "all-zero code is no code"
        );
    }

    #[tokio::test]
    async fn decimals_must_equal_the_profiles_and_a_mismatch_fails() {
        let six = "0x0000000000000000000000000000000000000000000000000000000000000006";
        let rs = run(Rpc {
            decimals: six,
            ..Rpc::kite_testnet()
        })
        .await;
        assert_eq!(st(&rs, "KITE-010"), Status::Fail);
        let m = &rs.iter().find(|r| r.id == "KITE-010").unwrap().message;
        assert!(
            m.contains("decimals() is 6") && m.contains("profile says 18"),
            "{m}"
        );
        assert_eq!(
            st(&rs, "KITE-011"),
            Status::Pass,
            "an unrelated check is unaffected"
        );
    }

    #[tokio::test]
    async fn a_name_or_version_mismatch_only_warns_and_says_it_is_not_conclusive() {
        let rs = run(Rpc {
            name: enc_string("PieUSD"),
            ..Rpc::kite_testnet()
        })
        .await;
        assert_eq!(st(&rs, "KITE-011"), Status::Warn);
        let m = &rs.iter().find(|r| r.id == "KITE-011").unwrap().message;
        assert!(
            m.contains("\"PieUSD\"")
                && m.contains("not conclusive")
                && m.contains("DOMAIN_SEPARATOR"),
            "{m}"
        );
        let rs = run(Rpc {
            version: enc_string("2"),
            ..Rpc::kite_testnet()
        })
        .await;
        assert_eq!(st(&rs, "KITE-011"), Status::Warn);
        assert_eq!(st(&rs, "KITE-010"), Status::Pass);
    }

    #[tokio::test]
    async fn a_token_without_version_is_noted_not_failed() {
        let rs = run(Rpc {
            version: String::new(),
            ..Rpc::kite_testnet()
        })
        .await;
        let r = rs.iter().find(|r| r.id == "KITE-011").unwrap();
        assert_eq!(r.status, Status::Pass);
        assert!(
            r.details
                .iter()
                .any(|d| d.contains("version() is not available") && d.contains("\"1\"")),
            "{:?}",
            r.details
        );
    }

    #[tokio::test]
    async fn a_bytes32_style_name_is_understood() {
        let mut b32 = String::new();
        for byte in "pieUSD".bytes() {
            b32.push_str(&format!("{byte:02x}"));
        }
        b32.push_str(&"00".repeat(32 - 6));
        let rs = run(Rpc {
            name: format!("0x{b32}"),
            ..Rpc::kite_testnet()
        })
        .await;
        assert_eq!(st(&rs, "KITE-011"), Status::Pass);
    }

    #[tokio::test]
    async fn unreadable_token_answers_are_errors_not_verdicts() {
        for rpc in [
            Rpc {
                decimals: "0x12",
                ..Rpc::kite_testnet()
            },
            Rpc {
                decimals: "0x",
                ..Rpc::kite_testnet()
            },
            Rpc {
                decimals: "0x01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                ..Rpc::kite_testnet()
            },
        ] {
            let rs = run(rpc.clone()).await;
            assert_eq!(st(&rs, "KITE-010"), Status::Error, "{:?}", rpc.decimals);
            assert_eq!(st(&rs, "KITE-009"), Status::Pass);
        }
        let rs = run(Rpc {
            name: "0xnothex".to_owned(),
            ..Rpc::kite_testnet()
        })
        .await;
        assert_eq!(st(&rs, "KITE-011"), Status::Error);
        let rs = run(Rpc {
            name: String::new(),
            ..Rpc::kite_testnet()
        })
        .await; // name() reverts
        assert_eq!(st(&rs, "KITE-011"), Status::Error);
        assert!(rs
            .iter()
            .find(|r| r.id == "KITE-011")
            .unwrap()
            .message
            .contains("name()"));
    }

    #[tokio::test]
    async fn a_profile_without_an_eip712_domain_skips_011_only() {
        let toml = include_str!("../../../profiles/kite-testnet.toml")
            .replace("eip712_name = \"pieUSD\"\n", "")
            .replace("eip712_version = \"1\"\n", "");
        let p = Profile::from_toml(&toml).unwrap();
        let addr = serve_rpc(Rpc::kite_testnet()).await;
        let rs = rpc_results(&p, &local(), &overrides(addr)).await;
        assert_eq!(st(&rs, "KITE-010"), Status::Pass);
        assert_eq!(st(&rs, "KITE-011"), Status::Skip);
        assert!(
            rs[3].message.contains("no EIP-712 domain"),
            "{}",
            rs[3].message
        );
    }

    #[tokio::test]
    async fn rpc_failures_are_errors_not_verdicts() {
        let rs = run(Rpc {
            status: 503,
            ..Rpc::kite_testnet()
        })
        .await;
        assert_eq!(rs.len(), 4);
        assert!(rs.iter().all(|r| r.status == Status::Error), "{rs:?}");
        assert!(rs[0].message.contains("HTTP 503"));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = l.local_addr().unwrap();
        drop(l);
        let rs = rpc_results(&testnet(), &local(), &overrides(dead)).await;
        assert!(rs.iter().all(|r| r.status == Status::Error));
        let bad = BTreeMap::from([("eip155:2368".to_owned(), "not a url".to_owned())]);
        let rs = rpc_results(&testnet(), &local(), &bad).await;
        assert!(rs.len() == 4 && rs.iter().all(|r| r.status == Status::Error));
    }

    #[tokio::test]
    async fn odd_chain_ids_are_errors() {
        let rs = run(Rpc {
            chain_id: "nonsense",
            ..Rpc::kite_testnet()
        })
        .await;
        assert_eq!(st(&rs, "KITE-008"), Status::Error);
        assert_eq!(st(&rs, "KITE-009"), Status::Pass);
    }

    #[tokio::test]
    async fn a_profile_without_rpc_url_skips_all_four_and_says_how_to_fix_it() {
        let p = Profile::from_toml(
            &include_str!("../../../profiles/kite-testnet.toml")
                .replace("rpc_url = \"https://rpc-testnet.gokite.ai\"\n", ""),
        )
        .unwrap();
        let rs = rpc_results(&p, &local(), &BTreeMap::new()).await;
        assert_eq!(rs.len(), 4);
        assert!(
            rs.iter()
                .all(|r| r.status == Status::Skip && r.message.contains("--rpc-url")),
            "{rs:?}"
        );
    }

    #[tokio::test]
    async fn the_default_policy_still_refuses_a_local_rpc_url() {
        let addr = serve_rpc(Rpc::kite_testnet()).await;
        let rs = rpc_results(&testnet(), &ClientConfig::default(), &overrides(addr)).await;
        assert!(
            rs.iter()
                .all(|r| r.status == Status::Error && r.message.contains("--allow-local")),
            "{rs:?}"
        );
    }
}
