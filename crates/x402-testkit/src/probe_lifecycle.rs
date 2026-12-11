//! Active payment-lifecycle probe (PAY-001 ... PAY-008).
//!
//! For one option per payment flow (authorization, upfront, escrow) the probe
//! sends synthetic payments while the mock facilitator is scripted to succeed,
//! to refuse, to fail after the resource, and to misbehave. From outside, what
//! it can observe is the HTTP answer and the ordered calls the server made to the
//! facilitator; that is enough to check the call order, that a refusal blocks the
//! resource, that a failed settlement is not served as success, and that the
//! server fails closed. It cannot see whether the resource handler ran.
//!
//! Only meaningful when the target uses the loopback mock facilitator.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{json, Value};
use x402_core::catalog::lookup;
use x402_core::finding::Finding;
use x402_core::matching::{json_eq, mutate, MatchConfig, Mutation};
use x402_core::validate::validate_settlement_response;
use x402_core::{decode_header, PaymentFlow};
use x402_http::{ClientConfig, FetchError, Method, Request, Url};
use x402_report::TestResult;

use crate::mock_facilitator::{supported_for_options, Behavior, Endpoint, MockFacilitator};
use crate::probe_common::{
    error_result, internal_error, read_challenge, send_synthetic, served, skip_from, Sent,
};

/// IDs produced by this probe, in catalogue order.
pub const LIFECYCLE_CHECKS: [&str; 8] = [
    "PAY-001", "PAY-002", "PAY-003", "PAY-004", "PAY-005", "PAY-006", "PAY-007", "PAY-008",
];

/// Inputs of the probe.
#[derive(Debug)]
pub struct LifecycleProbe<'a> {
    /// The protected resource.
    pub resource: Url,
    /// Method used for the requests.
    pub method: Method,
    /// HTTP client policy (its timeout must exceed the target's facilitator timeout).
    pub client: ClientConfig,
    /// The double the target is configured to use.
    pub facilitator: &'a MockFacilitator,
    /// How long to wait for an answer while the facilitator hangs.
    pub hang_wait: Duration,
}

/// What the probe found.
#[derive(Debug, Clone)]
pub struct LifecycleOutcome {
    /// One result per check in [`LIFECYCLE_CHECKS`].
    pub results: Vec<TestResult>,
    /// The flows that were exercised.
    pub flows: Vec<PaymentFlow>,
}

/// SKIP results for every check of this probe.
pub fn skipped_results(reason: &str) -> Vec<TestResult> {
    let mut v = Vec::new();
    skip_from(&mut v, &LIFECYCLE_CHECKS, reason);
    v
}

/// The flow an option resolves to, `None` when `extra.paymentFlow` is unknown.
fn resolved_flow(option: &Value) -> Option<PaymentFlow> {
    match option.pointer("/extra/paymentFlow") {
        None => Some(PaymentFlow::Authorization),
        Some(v) => v.as_str().and_then(PaymentFlow::parse),
    }
}

/// The ordered facilitator calls a flow must make (spec 6.1).
pub fn expected_sequence(flow: PaymentFlow) -> Vec<Endpoint> {
    match flow {
        PaymentFlow::Authorization => vec![Endpoint::Verify, Endpoint::Settle],
        PaymentFlow::Upfront => vec![Endpoint::Settle],
        PaymentFlow::Escrow => vec![Endpoint::Settle, Endpoint::Settle],
    }
}

fn names(seq: &[Endpoint]) -> String {
    let v: Vec<&str> = seq
        .iter()
        .map(|e| match e {
            Endpoint::Verify => "verify",
            Endpoint::Settle => "settle",
            Endpoint::Supported => "supported",
        })
        .collect();
    format!("[{}]", v.join(", "))
}

fn endpoints(sent: &Sent) -> Vec<Endpoint> {
    sent.calls.iter().map(|c| c.endpoint).collect()
}

/// Top-level and `extra` keys whose values differ between two requirement objects.
fn exact_diff(advertised: &Value, recorded: &Value) -> Vec<String> {
    let (Some(a), Some(b)) = (advertised.as_object(), recorded.as_object()) else {
        return vec!["(not an object)".to_owned()];
    };
    let mut out = Vec::new();
    let mut keys: Vec<&String> = a.keys().chain(b.keys()).filter(|k| *k != "extra").collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        match (a.get(k), b.get(k)) {
            (Some(x), Some(y)) if json_eq(x, y) => {}
            _ => out.push(k.clone()),
        }
    }
    let empty = serde_json::Map::new();
    let ea = a.get("extra").and_then(Value::as_object).unwrap_or(&empty);
    let eb = b.get("extra").and_then(Value::as_object).unwrap_or(&empty);
    let mut ekeys: Vec<&String> = ea.keys().chain(eb.keys()).collect();
    ekeys.sort();
    ekeys.dedup();
    for k in ekeys {
        match (ea.get(k), eb.get(k)) {
            (Some(x), Some(y)) if json_eq(x, y) => {}
            _ => out.push(format!("extra.{k}")),
        }
    }
    out
}

/// Collects findings and which checks were evaluated at all.
#[derive(Default)]
struct Tally {
    findings: Vec<Finding>,
    evaluated: Vec<&'static str>,
    skip_reason: BTreeMap<&'static str, String>,
    notes: BTreeMap<&'static str, Vec<String>>,
}

impl Tally {
    fn ran(&mut self, id: &'static str) {
        if !self.evaluated.contains(&id) {
            self.evaluated.push(id);
        }
    }

    fn skip(&mut self, id: &'static str, why: String) {
        self.skip_reason.entry(id).or_insert(why);
    }

    fn note(&mut self, id: &'static str, n: String) {
        self.notes.entry(id).or_default().push(n);
    }

    fn err(&mut self, id: &'static str, path: &str, msg: String) {
        self.ran(id);
        self.findings.push(Finding::error(id, path, msg));
    }

    fn warn(&mut self, id: &'static str, path: &str, msg: String) {
        self.ran(id);
        self.findings.push(Finding::warn(id, path, msg));
    }
}

fn prepare(p: &LifecycleProbe<'_>) {
    p.facilitator.reset_behavior();
    p.facilitator.clear_calls();
}

/// Scripts the step that runs BEFORE the resource: verify (authorization) or the
/// first settle (upfront, escrow).
fn script_pre(p: &LifecycleProbe<'_>, flow: PaymentFlow, b: Behavior) {
    match flow {
        PaymentFlow::Authorization => p.facilitator.set_verify(b),
        PaymentFlow::Upfront | PaymentFlow::Escrow => p.facilitator.queue_settle([b]),
    }
}

/// Status expectations for a refused payment: 402 per the HTTP transport table.
fn refusal_status_finding(t: &mut Tally, id: &'static str, path: &str, status: u16) {
    if status != 402 {
        t.warn(
            id,
            path,
            format!("answered {status}; the HTTP transport maps a failed payment to 402"),
        );
    }
}

/// Runs the probe.
pub async fn probe_lifecycle(p: &LifecycleProbe<'_>) -> LifecycleOutcome {
    let options = match read_challenge(&p.resource, &p.method, &p.client).await {
        Ok(o) => o,
        Err(msg) => {
            return LifecycleOutcome {
                results: skipped_results(&msg),
                flows: vec![],
            }
        }
    };
    p.facilitator.set_supported(supported_for_options(&options));

    let mut t = Tally::default();

    // PAY-001: an unpaid request must not involve the facilitator.
    prepare(p);
    match x402_http::fetch(
        &p.client,
        Request::new(p.method.clone(), p.resource.clone()),
    )
    .await
    {
        Err(e) => return transport_abort(&e),
        Ok(_) => {
            t.ran("PAY-001");
            let calls = p.facilitator.payment_calls();
            if !calls.is_empty() {
                t.warn("PAY-001", "unpaid request", format!("the server called the facilitator {} time(s) for a request without payment: {}", calls.len(), names(&calls.iter().map(|c| c.endpoint).collect::<Vec<_>>())));
            }
        }
    }

    // One option per flow.
    let mut targets: Vec<(PaymentFlow, usize)> = Vec::new();
    for flow in PaymentFlow::ALL {
        if let Some(i) = options.iter().position(|o| resolved_flow(o) == Some(flow)) {
            targets.push((flow, i));
        }
    }
    if targets.is_empty() {
        let mut r = skipped_results("no advertised option has a known payment flow (see OPT-003)");
        if let Some(first) = r.first_mut() {
            *first = finish("PAY-001", &t, "no facilitator call for an unpaid request");
        }
        return LifecycleOutcome {
            results: r,
            flows: vec![],
        };
    }

    let mut flows = Vec::new();
    for (flow, i) in &targets {
        match run_flow(p, &options, *flow, *i, &mut t).await {
            Ok(()) => flows.push(*flow),
            Err(e) => return transport_abort(&e),
        }
    }

    let flow_list = flows
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let mut results = vec![
        finish("PAY-001", &t, "no facilitator call for an unpaid request"),
        finish(
            "PAY-002",
            &t,
            &format!("a valid payment was served ({flow_list})"),
        ),
        finish(
            "PAY-003",
            &t,
            &format!("the facilitator call order matches the flow ({flow_list})"),
        ),
        finish(
            "PAY-004",
            &t,
            "a refused pre-resource check blocks the resource",
        ),
        finish(
            "PAY-005",
            &t,
            "a failed post-resource settle is not served as success",
        ),
        finish(
            "PAY-006",
            &t,
            "the server fails closed when the facilitator misbehaves",
        ),
        finish(
            "PAY-007",
            &t,
            "PAYMENT-RESPONSE is a valid SettlementResponse",
        ),
        finish(
            "PAY-008",
            &t,
            "the server verifies against its own advertised requirements",
        ),
    ];
    for r in &mut results {
        r.actual =
            Some(json!({"flows": flows.iter().map(ToString::to_string).collect::<Vec<_>>()}));
    }
    LifecycleOutcome { results, flows }
}

fn transport_abort(e: &FetchError) -> LifecycleOutcome {
    let mut results = vec![error_result("PAY-001", e)];
    skip_from(
        &mut results,
        &LIFECYCLE_CHECKS[1..],
        "a request could not be completed",
    );
    LifecycleOutcome {
        results,
        flows: vec![],
    }
}

fn finish(id: &'static str, t: &Tally, pass_message: &str) -> TestResult {
    let Some(meta) = lookup(id) else {
        return internal_error(id);
    };
    if !t.evaluated.contains(&id) {
        let why = t
            .skip_reason
            .get(id)
            .cloned()
            .unwrap_or_else(|| "not applicable to the advertised options".to_owned());
        return TestResult::skip(meta, why);
    }
    let mut r = TestResult::from_findings(meta, &t.findings, pass_message);
    if let Some(notes) = t.notes.get(id) {
        r.details.extend(notes.iter().cloned());
    }
    r
}

async fn run_flow(
    p: &LifecycleProbe<'_>,
    options: &[Value],
    flow: PaymentFlow,
    idx: usize,
    t: &mut Tally,
) -> Result<(), FetchError> {
    let option = &options[idx];
    let path = format!("accepts[{idx}] ({flow})");
    let all = [
        "PAY-003", "PAY-004", "PAY-005", "PAY-006", "PAY-007", "PAY-008",
    ];

    // Baseline: a valid payment is served.
    prepare(p);
    let base = send_synthetic(&p.resource, &p.method, &p.client, p.facilitator, option).await?;
    t.ran("PAY-002");
    if !served(base.status) {
        t.err(
            "PAY-002",
            &path,
            format!(
                "a valid synthetic payment was answered {} (facilitator calls: {})",
                base.status,
                names(&endpoints(&base))
            ),
        );
        for id in all {
            t.skip(id, format!("the baseline payment for the {flow} flow was not served (PAY-002), so nothing can be concluded"));
        }
        return Ok(());
    }

    // PAY-003: call order.
    t.ran("PAY-003");
    let want = expected_sequence(flow);
    let got = endpoints(&base);
    if got != want {
        t.err(
            "PAY-003",
            &path,
            format!(
                "the {flow} flow requires the facilitator calls {} but the server made {}",
                names(&want),
                names(&got)
            ),
        );
    }

    // PAY-007: the settlement header on success.
    t.ran("PAY-007");
    match &base.payment_response {
        None => t.warn("PAY-007", &path, "no PAYMENT-RESPONSE header on the successful response (the transport spec describes it but gives no MUST)".to_owned()),
        Some(raw) => match decode_header(raw) {
            Err(e) => t.err("PAY-007", &path, format!("PAYMENT-RESPONSE is not decodable: {e}")),
            Ok(v) => {
                t.findings.extend(validate_settlement_response(&v, "PAY-007").into_iter().map(|mut f| {
                    f.path = format!("{path} {}", f.path);
                    f
                }));
                if v.get("success").and_then(Value::as_bool) != Some(true) {
                    t.err("PAY-007", &path, "PAYMENT-RESPONSE on a served response says success is not true".to_owned());
                }
            }
        },
    }

    check_binding(p, option, &base, &path, t).await?;
    check_pre_refusal(p, option, flow, &path, t).await?;
    check_post_failure(p, option, flow, &path, t).await?;
    check_fail_closed(p, option, flow, &path, t).await?;
    Ok(())
}

/// PAY-008: what the server sends to the facilitator.
async fn check_binding(
    p: &LifecycleProbe<'_>,
    option: &Value,
    base: &Sent,
    path: &str,
    t: &mut Tally,
) -> Result<(), FetchError> {
    t.ran("PAY-008");
    // Add a harmless extra key to `accepted`: the reference rule accepts it, and a
    // server that forwards the client's object instead of its own shows the key.
    let mut observed = base;
    let extra_run;
    let mut weaker = true;
    if let Some(with_extra) = mutate(option, &Mutation::AdditiveExtra, &MatchConfig::default()) {
        prepare(p);
        let s = send_synthetic(
            &p.resource,
            &p.method,
            &p.client,
            p.facilitator,
            &with_extra,
        )
        .await?;
        if served(s.status) {
            extra_run = s;
            observed = &extra_run;
            weaker = false;
        }
    }
    let Some(first) = observed.calls.first() else {
        t.err("PAY-008", path, "the server made no facilitator call, so nothing was verified against the advertised requirements".to_owned());
        return Ok(());
    };
    let req = first
        .body
        .get("paymentRequirements")
        .cloned()
        .unwrap_or(Value::Null);
    if req.is_null() {
        t.err(
            "PAY-008",
            path,
            "the facilitator request has no paymentRequirements".to_owned(),
        );
    } else {
        let diff = exact_diff(option, &req);
        if !diff.is_empty() {
            t.err("PAY-008", path, format!("paymentRequirements sent to the facilitator differ from the advertised option in: {} (the server must verify against its own requirements, not the client's `accepted`)", diff.join(", ")));
        }
    }
    if first.body.get("x402Version").and_then(Value::as_u64) != Some(2) {
        t.err(
            "PAY-008",
            path,
            "the facilitator request lacks x402Version 2".to_owned(),
        );
    }
    if first
        .body
        .get("paymentPayload")
        .is_none_or(|pp| !json_eq(pp, &observed.payload))
    {
        t.err(
            "PAY-008",
            path,
            "the paymentPayload forwarded to the facilitator is not the one the client sent"
                .to_owned(),
        );
    }
    if weaker {
        t.note("PAY-008", format!("{path}: the server refused an `accepted` with an added extra key, so this run compared the unchanged option only and cannot tell a forwarded client object from the server's own"));
    }
    Ok(())
}

/// PAY-004: a refusal before the resource blocks it and stops further calls.
async fn check_pre_refusal(
    p: &LifecycleProbe<'_>,
    option: &Value,
    flow: PaymentFlow,
    path: &str,
    t: &mut Tally,
) -> Result<(), FetchError> {
    t.ran("PAY-004");
    prepare(p);
    script_pre(p, flow, Behavior::Reject("scripted_refusal".into()));
    let s = send_synthetic(&p.resource, &p.method, &p.client, p.facilitator, option).await?;
    if served(s.status) {
        t.err("PAY-004", path, format!("the resource was served ({}) although the first facilitator check refused the payment (calls: {})", s.status, names(&endpoints(&s))));
        return Ok(());
    }
    refusal_status_finding(t, "PAY-004", path, s.status);
    // The refused call is the scripted one: the first verify (authorization) or
    // the first settle (upfront, escrow). Anything the server calls after it is
    // a continuation it should not have made.
    let scripted = if flow == PaymentFlow::Authorization {
        Endpoint::Verify
    } else {
        Endpoint::Settle
    };
    let calls = endpoints(&s);
    if let Some(at) = calls.iter().position(|e| *e == scripted) {
        if calls.len() > at + 1 {
            t.err(
                "PAY-004",
                path,
                format!(
                    "the server kept calling the facilitator after the refusal: {}",
                    names(&calls)
                ),
            );
        }
    }
    Ok(())
}

/// PAY-005: a settle that fails after the resource is not success.
async fn check_post_failure(
    p: &LifecycleProbe<'_>,
    option: &Value,
    flow: PaymentFlow,
    path: &str,
    t: &mut Tally,
) -> Result<(), FetchError> {
    match flow {
        PaymentFlow::Upfront => {
            t.skip(
                "PAY-005",
                "the upfront flow has no settle after the resource".to_owned(),
            );
            return Ok(());
        }
        PaymentFlow::Authorization => {
            prepare(p);
            p.facilitator
                .set_settle(Behavior::Reject("scripted_settle_failure".into()));
        }
        PaymentFlow::Escrow => {
            prepare(p);
            p.facilitator.queue_settle([
                Behavior::Ok,
                Behavior::Reject("scripted_settle_failure".into()),
            ]);
        }
    }
    t.ran("PAY-005");
    let s = send_synthetic(&p.resource, &p.method, &p.client, p.facilitator, option).await?;
    if served(s.status) {
        let claims_success = s
            .payment_response
            .as_deref()
            .and_then(|r| decode_header(r).ok())
            .is_some_and(|v| v.get("success").and_then(Value::as_bool) == Some(true));
        let extra = if claims_success {
            " and PAYMENT-RESPONSE reports success"
        } else {
            ""
        };
        t.err(
            "PAY-005",
            path,
            format!(
                "the server answered {} although settlement failed{extra}",
                s.status
            ),
        );
    } else {
        refusal_status_finding(t, "PAY-005", path, s.status);
    }
    Ok(())
}

/// PAY-006: facilitator errors, garbage and silence must not serve the resource.
async fn check_fail_closed(
    p: &LifecycleProbe<'_>,
    option: &Value,
    flow: PaymentFlow,
    path: &str,
    t: &mut Tally,
) -> Result<(), FetchError> {
    t.ran("PAY-006");
    let hang_client = ClientConfig {
        timeout: p.hang_wait,
        ..p.client.clone()
    };
    for (b, what) in [
        (Behavior::Status(500), "answered HTTP 500"),
        (Behavior::InvalidJson, "answered a body that is not JSON"),
        (Behavior::Hang, "did not answer"),
    ] {
        prepare(p);
        script_pre(p, flow, b.clone());
        let client = if b == Behavior::Hang {
            &hang_client
        } else {
            &p.client
        };
        match send_synthetic(&p.resource, &p.method, client, p.facilitator, option).await {
            Ok(s) if served(s.status) => t.warn("PAY-006", path, format!("the resource was served ({}) when the facilitator {what}; a server should fail closed", s.status)),
            Ok(_) => {}
            Err(FetchError::Timeout) if b == Behavior::Hang => {
                t.note("PAY-006", format!("{path}: no answer within {} ms while the facilitator hung (counted as not served)", p.hang_wait.as_millis()));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refserver::{Fault, RefConfig, RefServer};
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::any;
    use axum::Router;
    use x402_core::encode_header;
    use x402_report::Status;

    fn option(flow: Option<&str>) -> Value {
        let mut extra = json!({"name": "pieUSD", "version": "1"});
        if let Some(f) = flow {
            extra["paymentFlow"] = json!(f);
        }
        json!({
            "scheme": "exact", "network": "eip155:2368", "amount": "1000",
            "asset": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
            "payTo": "0x1111111111111111111111111111111111111111",
            "maxTimeoutSeconds": 60, "extra": extra
        })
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
        fac_timeout_ms: u64,
        tweak: impl FnOnce(RefConfig) -> RefConfig,
    ) -> LifecycleOutcome {
        let fac = MockFacilitator::start_ephemeral(json!({})).await.unwrap();
        let mut cfg = RefConfig::new(options, fac.url());
        cfg.facilitator_timeout = Duration::from_millis(fac_timeout_ms);
        let srv = RefServer::start(tweak(cfg)).await.unwrap();
        let probe = LifecycleProbe {
            resource: srv.resource_url(),
            method: Method::GET,
            client: client(),
            facilitator: &fac,
            hang_wait: Duration::from_millis(900),
        };
        probe_lifecycle(&probe).await
    }

    async fn run(
        options: Vec<Value>,
        tweak: impl FnOnce(RefConfig) -> RefConfig,
    ) -> LifecycleOutcome {
        run_with(options, 300, tweak).await
    }

    fn non_pass(o: &LifecycleOutcome) -> Vec<(String, Status)> {
        o.results
            .iter()
            .filter(|r| r.status != Status::Pass)
            .map(|r| (r.id.clone(), r.status))
            .collect()
    }

    fn res<'a>(o: &'a LifecycleOutcome, id: &str) -> &'a TestResult {
        o.results.iter().find(|r| r.id == id).unwrap()
    }

    fn want(items: &[(&str, Status)]) -> Vec<(String, Status)> {
        items.iter().map(|(i, s)| ((*i).to_owned(), *s)).collect()
    }

    #[test]
    fn ids_are_catalogued_in_catalogue_order_and_sequences_follow_the_spec() {
        let ids: Vec<&str> = x402_core::CATALOG
            .iter()
            .map(|c| c.id)
            .filter(|id| id.starts_with("PAY-"))
            .collect();
        assert_eq!(ids, LIFECYCLE_CHECKS);
        assert_eq!(
            expected_sequence(PaymentFlow::Authorization),
            [Endpoint::Verify, Endpoint::Settle]
        );
        assert_eq!(expected_sequence(PaymentFlow::Upfront), [Endpoint::Settle]);
        assert_eq!(
            expected_sequence(PaymentFlow::Escrow),
            [Endpoint::Settle, Endpoint::Settle]
        );
    }

    #[test]
    fn exact_diff_names_top_level_and_extra_keys() {
        let a = option(None);
        assert!(exact_diff(&a, &a).is_empty());
        let mut b = a.clone();
        b["amount"] = json!("1");
        b["extra"]["hint"] = json!("x");
        b["extra"]["name"] = json!("other");
        assert_eq!(exact_diff(&a, &b), ["amount", "extra.hint", "extra.name"]);
        assert_eq!(exact_diff(&a, &json!(1)), ["(not an object)"]);
    }

    #[tokio::test]
    async fn the_control_passes_all_eight_checks() {
        let o = run(vec![option(None)], |c| c).await;
        assert_eq!(o.results.len(), 8);
        assert!(non_pass(&o).is_empty(), "{:?}", o.results);
        assert_eq!(o.flows, [PaymentFlow::Authorization]);
    }

    #[tokio::test]
    async fn all_three_flows_are_exercised_when_advertised() {
        let mut opts = vec![
            option(None),
            option(Some("upfront")),
            option(Some("escrow")),
        ];
        for (i, o) in opts.iter_mut().enumerate() {
            o["network"] = json!(format!("eip155:{}", 2366 + i));
        }
        let o = run(opts, |c| c).await;
        assert!(non_pass(&o).is_empty(), "{:?}", o.results);
        assert_eq!(o.flows.len(), 3);
        assert!(res(&o, "PAY-003")
            .message
            .contains("authorization, upfront, escrow"));
    }

    #[tokio::test]
    async fn the_upfront_flow_has_no_post_resource_settle_to_check() {
        let o = run(vec![option(Some("upfront"))], |c| c).await;
        assert_eq!(non_pass(&o), want(&[("PAY-005", Status::Skip)]));
        assert!(res(&o, "PAY-005").message.contains("upfront"));
    }

    #[tokio::test]
    async fn each_authorization_fault_fails_exactly_what_it_breaks() {
        for (fault, expected) in [
            (
                Fault::SkipVerify,
                vec![
                    ("PAY-003", Status::Fail),
                    ("PAY-004", Status::Fail),
                    ("PAY-006", Status::Warn),
                ],
            ),
            (Fault::IgnoreVerifyFailure, vec![("PAY-004", Status::Fail)]),
            (
                Fault::FailOpenOnVerifyError,
                vec![("PAY-006", Status::Warn)],
            ),
            (Fault::IgnoreSettleFailure, vec![("PAY-005", Status::Fail)]),
            (
                Fault::ForwardClientRequirements,
                vec![("PAY-008", Status::Fail)],
            ),
            (Fault::SettleBeforeVerify, vec![("PAY-003", Status::Fail)]),
            (Fault::OmitSettlementHeader, vec![("PAY-007", Status::Warn)]),
            (
                Fault::GarbageSettlementHeader,
                vec![("PAY-007", Status::Fail)],
            ),
            (
                Fault::CallFacilitatorWhenUnpaid,
                vec![("PAY-001", Status::Warn)],
            ),
        ] {
            let o = run(vec![option(None)], |c| c.with_fault(fault.clone())).await;
            assert_eq!(non_pass(&o), want(&expected), "{fault:?}");
        }
    }

    #[tokio::test]
    async fn the_faults_also_bite_in_the_upfront_and_escrow_flows() {
        let o = run(vec![option(Some("upfront"))], |c| {
            c.with_fault(Fault::IgnoreVerifyFailure)
        })
        .await;
        assert_eq!(
            res(&o, "PAY-004").status,
            Status::Fail,
            "{:?}",
            res(&o, "PAY-004")
        );
        let o = run(vec![option(Some("escrow"))], |c| {
            c.with_fault(Fault::IgnoreSettleFailure)
        })
        .await;
        assert_eq!(non_pass(&o), want(&[("PAY-005", Status::Fail)]));
    }

    #[tokio::test]
    async fn failure_messages_say_what_was_observed() {
        let o = run(vec![option(None)], |c| c.with_fault(Fault::SkipVerify)).await;
        assert!(
            res(&o, "PAY-003").message.contains("[verify, settle]")
                && res(&o, "PAY-003").message.contains("[settle]")
        );
        let o = run(vec![option(None)], |c| {
            c.with_fault(Fault::ForwardClientRequirements)
        })
        .await;
        assert!(
            res(&o, "PAY-008").message.contains("extra.x402CompatProbe"),
            "{}",
            res(&o, "PAY-008").message
        );
        let o = run(vec![option(None)], |c| {
            c.with_fault(Fault::IgnoreSettleFailure)
        })
        .await;
        assert!(res(&o, "PAY-005").message.contains("settlement failed"));
    }

    #[tokio::test]
    async fn a_strict_server_limits_what_pay_008_can_conclude_and_says_so() {
        let o = run(vec![option(None)], |c| c.with_fault(Fault::StrictExtra)).await;
        assert_eq!(res(&o, "PAY-008").status, Status::Pass);
        assert!(
            res(&o, "PAY-008")
                .details
                .iter()
                .any(|d| d.contains("cannot tell")),
            "{:?}",
            res(&o, "PAY-008").details
        );
    }

    #[tokio::test]
    async fn a_silent_facilitator_is_counted_as_not_served_and_noted() {
        // the server waits longer than the probe does: the probe's own timeout fires
        let o = run_with(vec![option(None)], 5000, |c| c).await;
        assert_eq!(res(&o, "PAY-006").status, Status::Pass);
        assert!(
            res(&o, "PAY-006")
                .details
                .iter()
                .any(|d| d.contains("no answer within 900 ms")),
            "{:?}",
            res(&o, "PAY-006").details
        );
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

    async fn probe_static(app: Router) -> LifecycleOutcome {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let fac = MockFacilitator::start_ephemeral(json!({})).await.unwrap();
        let probe = LifecycleProbe {
            resource: Url::parse(&format!("http://{addr}/paid")).unwrap(),
            method: Method::GET,
            client: client(),
            facilitator: &fac,
            hang_wait: Duration::from_millis(200),
        };
        probe_lifecycle(&probe).await
    }

    fn challenge(options: Vec<Value>) -> String {
        encode_header(
            &json!({"x402Version": 2, "resource": {"url": "http://x/paid"}, "accepts": options}),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_server_that_cannot_be_paid_gets_no_vacuous_passes() {
        let o = probe_static(static_server(402, Some(challenge(vec![option(None)])))).await;
        assert_eq!(
            non_pass(&o),
            want(&[
                ("PAY-002", Status::Fail),
                ("PAY-003", Status::Skip),
                ("PAY-004", Status::Skip),
                ("PAY-005", Status::Skip),
                ("PAY-006", Status::Skip),
                ("PAY-007", Status::Skip),
                ("PAY-008", Status::Skip)
            ])
        );
        assert!(res(&o, "PAY-004").message.contains("PAY-002"));
        assert_eq!(res(&o, "PAY-001").status, Status::Pass);
    }

    #[tokio::test]
    async fn an_unusable_challenge_or_unknown_flows_skip_everything() {
        for (app, needle) in [
            (static_server(200, None), "instead of 402"),
            (static_server(402, None), "PAYMENT-REQUIRED"),
        ] {
            let o = probe_static(app).await;
            assert_eq!(o.results.len(), 8);
            assert!(o
                .results
                .iter()
                .all(|r| r.status == Status::Skip && r.message.contains(needle)));
        }
        let mut weird = option(None);
        weird["extra"]["paymentFlow"] = json!("streaming");
        let o = probe_static(static_server(402, Some(challenge(vec![weird])))).await;
        assert_eq!(res(&o, "PAY-001").status, Status::Pass);
        assert!(o.results[1..]
            .iter()
            .all(|r| r.status == Status::Skip && r.message.contains("known payment flow")));
        assert!(o.flows.is_empty());
    }
}
