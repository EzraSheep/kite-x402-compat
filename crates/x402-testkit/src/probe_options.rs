//! Active option-matching probe (OPT-010 ... OPT-018).
//!
//! The spec does not define how a server matches `PaymentPayload.accepted`
//! against its `accepts`; the expectations here are the reference-server rule
//! from `x402_core::matching` (see docs/RESEARCH.md). For each advertised option
//! the probe sends a synthetic payment, first unchanged (it must be served) and
//! then with one field changed at a time (it must not be).
//!
//! The probe is only meaningful when the target uses the loopback mock
//! facilitator. It sends synthetic payloads only; nothing is signed.

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};
use x402_core::catalog::lookup;
use x402_core::finding::Finding;
use x402_core::matching::{
    find_matching, match_accepted, mutate, Expectation, MatchConfig, MatchResult, Mutation,
};
use x402_core::{decode_header, validate::validate_payment_required};
use x402_http::{fetch, ClientConfig, FetchError, Method, Request, Url};
use x402_report::TestResult;

use crate::mock_facilitator::{supported_for_options, Endpoint, MockFacilitator};
use crate::payload::synthetic_header_with_nonce;

/// IDs produced by this probe, in catalogue order.
pub const OPTION_PROBE_CHECKS: [&str; 9] = [
    "OPT-010", "OPT-011", "OPT-012", "OPT-013", "OPT-014", "OPT-015", "OPT-016", "OPT-017",
    "OPT-018",
];

/// More options than this are sampled (first, middle, last) instead of all tried.
const MAX_OPTIONS_TRIED: usize = 6;

static NONCE: AtomicU64 = AtomicU64::new(0x1000);

fn next_nonce() -> u64 {
    NONCE.fetch_add(1, Ordering::SeqCst)
}

/// Inputs of the probe.
#[derive(Debug)]
pub struct OptionProbe<'a> {
    /// The protected resource.
    pub resource: Url,
    /// Method used for the requests.
    pub method: Method,
    /// HTTP client policy (the timeout must exceed the target's facilitator timeout).
    pub client: ClientConfig,
    /// The double the target is configured to use.
    pub facilitator: &'a MockFacilitator,
    /// Matching configuration (dynamic `extra` keys).
    pub match_cfg: MatchConfig,
}

/// What the probe found.
#[derive(Debug, Clone)]
pub struct OptionProbeOutcome {
    /// One result per check in [`OPTION_PROBE_CHECKS`].
    pub results: Vec<TestResult>,
    /// The advertised options, when the challenge could be read.
    pub options: Vec<Value>,
}

/// SKIP results for every check of this probe.
pub fn skipped_results(reason: &str) -> Vec<TestResult> {
    OPTION_PROBE_CHECKS
        .iter()
        .filter_map(|id| lookup(id).map(|m| TestResult::skip(m, reason)))
        .collect()
}

/// A result for an ID missing from the catalogue. The IDs used here are
/// constants that a test checks, so this only exists to avoid a panic path.
fn internal_error(id: &str) -> TestResult {
    TestResult {
        id: id.to_owned(),
        name: "unknown check".to_owned(),
        category: String::new(),
        level: "normative".to_owned(),
        status: x402_report::Status::Error,
        message: format!("internal error: {id} is not in the catalogue"),
        details: Vec::new(),
        expected: None,
        actual: None,
        spec_ref: String::new(),
    }
}

fn skip_from(results: &mut Vec<TestResult>, ids: &[&str], reason: &str) {
    for id in ids {
        results
            .push(lookup(id).map_or_else(|| internal_error(id), |m| TestResult::skip(m, reason)));
    }
}

#[derive(Debug)]
struct Attempt {
    status: u16,
    facilitator_calls: Vec<Endpoint>,
}

impl Attempt {
    fn served(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

async fn send(p: &OptionProbe<'_>, accepted: &Value) -> Result<Attempt, FetchError> {
    p.facilitator.reset_behavior();
    p.facilitator.clear_calls();
    let header = synthetic_header_with_nonce(accepted, p.resource.as_str(), next_nonce());
    let req =
        Request::new(p.method.clone(), p.resource.clone()).header("payment-signature", &header);
    let resp = fetch(&p.client, req).await?;
    let calls = p
        .facilitator
        .payment_calls()
        .iter()
        .map(|c| c.endpoint)
        .collect();
    Ok(Attempt {
        status: resp.status,
        facilitator_calls: calls,
    })
}

async fn read_options(p: &OptionProbe<'_>) -> Result<Vec<Value>, String> {
    let resp = fetch(
        &p.client,
        Request::new(p.method.clone(), p.resource.clone()),
    )
    .await
    .map_err(|e| e.to_string())?;
    if resp.status != 402 {
        return Err(format!(
            "the unpaid request answered {} instead of 402 (see HTTP-001)",
            resp.status
        ));
    }
    let raw = resp
        .header("payment-required")
        .ok_or("no PAYMENT-REQUIRED header (see HTTP-002)")?;
    let v = decode_header(raw).map_err(|e| format!("PAYMENT-REQUIRED is unreadable: {e}"))?;
    if !validate_payment_required(&v)
        .iter()
        .all(|f| f.severity == x402_core::Severity::Warning)
    {
        return Err(
            "the challenge does not validate (see the SCH checks); probing it would prove nothing"
                .into(),
        );
    }
    let options = v
        .get("accepts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if options.is_empty() {
        return Err("the challenge has no options".into());
    }
    Ok(options)
}

fn tried_indexes(n: usize) -> Vec<usize> {
    if n <= MAX_OPTIONS_TRIED {
        (0..n).collect()
    } else {
        let mut v = vec![0, n / 2, n - 1];
        v.dedup();
        v
    }
}

fn result_from(id: &'static str, findings: &[Finding], pass: &str) -> TestResult {
    match lookup(id) {
        Some(m) => TestResult::from_findings(m, findings, pass),
        None => internal_error(id),
    }
}

fn error_result(id: &str, e: &FetchError) -> TestResult {
    match lookup(id) {
        Some(m) => TestResult::error(m, e.to_string()),
        None => internal_error(id),
    }
}

fn diff_summary(base: &Value, mutated: &Value, cfg: &MatchConfig) -> String {
    match match_accepted(base, mutated, cfg) {
        MatchResult::Match => "no difference".to_owned(),
        MatchResult::Mismatch(d) => d
            .iter()
            .map(|x| x.path.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// Runs the probe.
pub async fn probe_options(p: &OptionProbe<'_>) -> OptionProbeOutcome {
    let options = match read_options(p).await {
        Ok(o) => o,
        Err(msg) => {
            return OptionProbeOutcome {
                results: skipped_results(&msg),
                options: vec![],
            }
        }
    };
    p.facilitator.set_supported(supported_for_options(&options));

    let mut results = Vec::new();

    // OPT-010: every advertised option, echoed exactly, is accepted.
    let mut accepted_idx: Vec<usize> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    for i in tried_indexes(options.len()) {
        match send(p, &options[i]).await {
            Err(e) => {
                let mut r = vec![error_result("OPT-010", &e)];
                skip_from(&mut r, &OPTION_PROBE_CHECKS[1..], "the baseline payment could not be sent");
                return OptionProbeOutcome { results: r, options };
            }
            Ok(a) if a.served() => accepted_idx.push(i),
            Ok(a) => findings.push(Finding::error(
                "OPT-010",
                format!("accepts[{i}]"),
                format!("the advertised option, sent unchanged, was answered {} (calls to the facilitator: {:?})", a.status, a.facilitator_calls),
            )),
        }
    }
    let n = tried_indexes(options.len()).len();
    let mut r010 = result_from(
        "OPT-010",
        &findings,
        &format!(
            "{} of {} tried option(s) accepted unchanged",
            accepted_idx.len(),
            n
        ),
    );
    r010.actual = Some(json!({"tried": n, "accepted": accepted_idx}));
    results.push(r010);

    // Without a working baseline the rejection checks would pass vacuously.
    let Some(&base_idx) = accepted_idx.first() else {
        skip_from(&mut results, &OPTION_PROBE_CHECKS[1..], "no advertised option could be paid with a synthetic payload (OPT-010), so rejections would prove nothing");
        return OptionProbeOutcome { results, options };
    };
    let base = &options[base_idx];

    for m in Mutation::ALL {
        let id = m.check_id();
        let Some(mutated) = mutate(base, &m, &p.match_cfg) else {
            skip_from(
                &mut results,
                &[id],
                "this mutation does not apply to the advertised option",
            );
            continue;
        };
        let hit = find_matching(&options, &mutated, &p.match_cfg);
        let expect = m.expectation();
        if (expect == Expectation::Reject && hit.is_some())
            || (expect == Expectation::Accept && hit != Some(base_idx))
        {
            skip_from(&mut results, &[id], "the changed option coincides with another advertised option, so no verdict is possible");
            continue;
        }
        let attempt = match send(p, &mutated).await {
            Ok(a) => a,
            Err(e) => {
                results.push(error_result(id, &e));
                continue;
            }
        };
        let changed = diff_summary(base, &mutated, &p.match_cfg);
        let mut findings = Vec::new();
        match expect {
            Expectation::Reject if attempt.served() => findings.push(Finding::error(
                id,
                format!("accepted: {changed}"),
                format!(
                    "the server served a payment whose `accepted` differs from every advertised option in `{changed}` (status {}, facilitator calls {:?}); it should have been refused",
                    attempt.status, attempt.facilitator_calls
                ),
            )),
            Expectation::Accept if !attempt.served() => findings.push(Finding::error(
                id,
                "accepted.extra",
                format!("the server refused an `accepted` that only adds extra keys (status {}); the reference server accepts additive metadata", attempt.status),
            )),
            _ => {}
        }
        let pass = match expect {
            Expectation::Reject => format!("changed `{changed}`: refused with {}", attempt.status),
            Expectation::Accept => format!("added extra key: accepted with {}", attempt.status),
        };
        let mut res = result_from(id, &findings, &pass);
        res.actual = Some(
            json!({"status": attempt.status, "changed": changed, "facilitator_calls": attempt.facilitator_calls.iter().map(|c| format!("{c:?}")).collect::<Vec<_>>()}),
        );
        results.push(res);
    }
    OptionProbeOutcome { results, options }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refserver::{Fault, RefConfig, RefServer};
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::any;
    use axum::Router;
    use std::time::Duration;
    use x402_core::encode_header;
    use x402_report::Status;

    fn kite_option() -> Value {
        json!({
            "scheme": "exact", "network": "eip155:2368", "amount": "1000",
            "asset": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
            "payTo": "0x1111111111111111111111111111111111111111",
            "maxTimeoutSeconds": 60, "extra": {"name": "pieUSD", "version": "1"}
        })
    }

    fn solana_option() -> Value {
        json!({"scheme": "exact", "network": "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1", "amount": "1000",
               "asset": "So11111111111111111111111111111111111111112",
               "payTo": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin", "maxTimeoutSeconds": 60})
    }

    fn client() -> ClientConfig {
        ClientConfig {
            allow_local: true,
            timeout: Duration::from_secs(5),
            ..ClientConfig::default()
        }
    }

    async fn run_with(
        options: Vec<Value>,
        tweak: impl FnOnce(RefConfig) -> RefConfig,
    ) -> OptionProbeOutcome {
        let fac =
            MockFacilitator::start_ephemeral(json!({"kinds": [], "extensions": [], "signers": {}}))
                .await
                .unwrap();
        let mut cfg = RefConfig::new(options, fac.url());
        cfg.facilitator_timeout = Duration::from_millis(400);
        let srv = RefServer::start(tweak(cfg)).await.unwrap();
        let probe = OptionProbe {
            resource: srv.resource_url(),
            method: Method::GET,
            client: client(),
            facilitator: &fac,
            match_cfg: MatchConfig::default(),
        };
        probe_options(&probe).await
    }

    fn non_pass(o: &OptionProbeOutcome) -> Vec<(String, Status)> {
        o.results
            .iter()
            .filter(|r| r.status != Status::Pass)
            .map(|r| (r.id.clone(), r.status))
            .collect()
    }

    fn st(o: &OptionProbeOutcome, id: &str) -> Status {
        o.results.iter().find(|r| r.id == id).unwrap().status
    }

    #[test]
    fn probe_ids_are_catalogued_in_catalogue_order() {
        let ids: Vec<&str> = x402_core::CATALOG
            .iter()
            .map(|c| c.id)
            .filter(|id| id.starts_with("OPT-01"))
            .collect();
        assert_eq!(ids, OPTION_PROBE_CHECKS);
        assert_eq!(skipped_results("x").len(), 9);
    }

    #[tokio::test]
    async fn the_control_passes_all_nine_checks() {
        let o = run_with(vec![kite_option()], |c| c).await;
        assert_eq!(o.results.len(), 9);
        assert!(non_pass(&o).is_empty(), "{:?}", o.results);
        assert_eq!(o.options.len(), 1);
        assert_eq!(
            o.results[0].message,
            "1 of 1 tried option(s) accepted unchanged"
        );
    }

    #[tokio::test]
    async fn every_advertised_option_is_tried_and_long_lists_are_sampled() {
        let mut opts = vec![];
        for i in 0..3 {
            let mut o = kite_option();
            o["network"] = json!(format!("eip155:{}", 2366 + i));
            opts.push(o);
        }
        let o = run_with(opts, |c| c).await;
        assert_eq!(
            o.results[0].message,
            "3 of 3 tried option(s) accepted unchanged"
        );

        let mut many = vec![];
        for i in 0..8 {
            let mut o = kite_option();
            o["network"] = json!(format!("eip155:{}", 3000 + i));
            many.push(o);
        }
        let o = run_with(many, |c| c).await;
        assert_eq!(
            o.results[0].actual.as_ref().unwrap()["tried"],
            3,
            "first, middle and last"
        );
        assert!(non_pass(&o).is_empty());
    }

    #[tokio::test]
    async fn each_matching_fault_fails_exactly_its_own_check() {
        for (fault, id, status) in [
            (Fault::IgnoreMatchField("network"), "OPT-011", Status::Fail),
            (Fault::IgnoreMatchField("asset"), "OPT-012", Status::Fail),
            (Fault::IgnoreMatchField("scheme"), "OPT-013", Status::Fail),
            (Fault::IgnoreMatchField("amount"), "OPT-014", Status::Fail),
            (Fault::IgnoreMatchField("payTo"), "OPT-015", Status::Fail),
            (
                Fault::IgnoreMatchField("maxTimeoutSeconds"),
                "OPT-016",
                Status::Warn,
            ),
            (Fault::IgnoreExtra, "OPT-017", Status::Warn),
            (Fault::StrictExtra, "OPT-018", Status::Warn),
        ] {
            let o = run_with(vec![kite_option()], |c| c.with_fault(fault.clone())).await;
            assert_eq!(non_pass(&o), vec![(id.to_owned(), status)], "{fault:?}");
        }
    }

    #[tokio::test]
    async fn a_server_that_matches_nothing_fails_every_rejection_check() {
        let o = run_with(vec![kite_option()], |c| {
            c.with_fault(Fault::NoOptionMatching)
        })
        .await;
        let mut got = non_pass(&o);
        got.sort_by(|a, b| a.0.cmp(&b.0));
        let want: Vec<(String, Status)> = [
            ("OPT-011", Status::Fail),
            ("OPT-012", Status::Fail),
            ("OPT-013", Status::Fail),
            ("OPT-014", Status::Fail),
            ("OPT-015", Status::Fail),
            ("OPT-016", Status::Warn),
            ("OPT-017", Status::Warn),
        ]
        .into_iter()
        .map(|(i, s)| (i.to_owned(), s))
        .collect();
        assert_eq!(got, want);
        let r = o.results.iter().find(|r| r.id == "OPT-014").unwrap();
        assert!(r.message.contains("`amount`"), "{}", r.message);
        assert!(
            r.message.contains("Verify"),
            "the message shows the facilitator was asked: {}",
            r.message
        );
    }

    #[tokio::test]
    async fn the_failure_message_names_the_changed_field_and_redacts_nothing_sensitive() {
        let o = run_with(vec![kite_option()], |c| {
            c.with_fault(Fault::IgnoreMatchField("payTo"))
        })
        .await;
        let r = o.results.iter().find(|r| r.id == "OPT-015").unwrap();
        assert_eq!(r.status, Status::Fail);
        assert!(r.message.contains("`payTo`"));
        assert!(!serde_json::to_string(r).unwrap().contains("SYNTHETIC"));
    }

    #[tokio::test]
    async fn options_without_extra_skip_only_the_extra_mutation() {
        let o = run_with(vec![solana_option()], |c| c).await;
        assert_eq!(non_pass(&o), vec![("OPT-017".to_owned(), Status::Skip)]);
    }

    #[tokio::test]
    async fn a_mutation_that_equals_another_advertised_option_gives_no_verdict() {
        let mut cheaper = kite_option();
        cheaper["amount"] = json!("1");
        let o = run_with(vec![kite_option(), cheaper], |c| c).await;
        assert_eq!(st(&o, "OPT-014"), Status::Skip);
        assert!(o
            .results
            .iter()
            .find(|r| r.id == "OPT-014")
            .unwrap()
            .message
            .contains("coincides"));
    }

    fn static_server(status: u16, header: Option<String>) -> Router {
        Router::new().route(
            "/paid",
            any(move || {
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

    async fn probe_static(app: Router) -> OptionProbeOutcome {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let fac = MockFacilitator::start_ephemeral(json!({})).await.unwrap();
        let probe = OptionProbe {
            resource: Url::parse(&format!("http://{addr}/paid")).unwrap(),
            method: Method::GET,
            client: client(),
            facilitator: &fac,
            match_cfg: MatchConfig::default(),
        };
        probe_options(&probe).await
    }

    fn challenge_header(options: Vec<Value>) -> String {
        encode_header(
            &json!({"x402Version": 2, "resource": {"url": "http://x/paid"}, "accepts": options}),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_server_that_refuses_everything_does_not_get_vacuous_passes() {
        let o = probe_static(static_server(
            402,
            Some(challenge_header(vec![kite_option()])),
        ))
        .await;
        assert_eq!(st(&o, "OPT-010"), Status::Fail);
        for r in &o.results[1..] {
            assert_eq!(r.status, Status::Skip, "{}", r.id);
            assert!(r.message.contains("OPT-010"));
        }
    }

    #[tokio::test]
    async fn an_unusable_challenge_skips_everything_with_the_reason() {
        for (app, needle) in [
            (static_server(200, None), "instead of 402"),
            (static_server(402, None), "PAYMENT-REQUIRED"),
            (static_server(402, Some("%%%".into())), "unreadable"),
            (
                static_server(402, Some(challenge_header(vec![]))),
                "does not validate",
            ),
        ] {
            let o = probe_static(app).await;
            assert_eq!(o.results.len(), 9);
            assert!(
                o.results
                    .iter()
                    .all(|r| r.status == Status::Skip && r.message.contains(needle)),
                "{needle}: {:?}",
                o.results[0]
            );
            assert!(o.options.is_empty());
        }
    }

    #[tokio::test]
    async fn an_unreachable_target_is_skipped_not_failed() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = l.local_addr().unwrap();
        drop(l);
        let fac = MockFacilitator::start_ephemeral(json!({})).await.unwrap();
        let probe = OptionProbe {
            resource: Url::parse(&format!("http://{dead}/paid")).unwrap(),
            method: Method::GET,
            client: client(),
            facilitator: &fac,
            match_cfg: MatchConfig::default(),
        };
        let o = probe_options(&probe).await;
        assert!(o.results.iter().all(|r| r.status == Status::Skip));
    }
}
