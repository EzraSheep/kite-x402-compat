//! The self-test matrix: proof that the active checks can fail.
//!
//! Every case starts a reference server (with zero or one injected fault) and
//! the mock facilitator, runs the option and lifecycle probes against them, and
//! compares the set of non-PASS results with what the case promises. The
//! controls must come out clean; each fault must produce exactly the failure it
//! was built to cause. A check that cannot fail on a server built to fail it is
//! worthless, so a regression in a probe shows up here.
//!
//! Limit: the reference server encodes the same matching rule as the oracle
//! (`x402_core::matching`), so the controls demonstrate consistency with that
//! rule, not that the rule matches every real server.

use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};
use tokio::task::JoinSet;
use x402_core::matching::MatchConfig;
use x402_http::{ClientConfig, Method};
use x402_report::Status;

use crate::mock_facilitator::MockFacilitator;
use crate::probe_lifecycle::{probe_lifecycle, LifecycleProbe};
use crate::probe_options::{probe_options, OptionProbe};
use crate::refserver::{Fault, RefConfig, RefServer};

/// Outcome of one case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaseResult {
    /// What was built (for example `fault IgnoreMatchField("amount")`).
    pub name: String,
    /// The non-PASS results the case promises, as `ID STATUS`.
    pub expected: Vec<String>,
    /// The non-PASS results observed.
    pub observed: Vec<String>,
    /// Whether they are equal.
    pub ok: bool,
}

struct Def {
    name: String,
    options: Vec<Value>,
    faults: Vec<Fault>,
    expect: Vec<(&'static str, Status)>,
}

fn option(flow: Option<&str>, network: &str) -> Value {
    let mut extra = json!({"name": "pieUSD", "version": "1"});
    if let Some(f) = flow {
        extra["paymentFlow"] = json!(f);
    }
    json!({
        "scheme": "exact", "network": network, "amount": "1000",
        "asset": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
        "payTo": "0x1111111111111111111111111111111111111111",
        "maxTimeoutSeconds": 60, "extra": extra
    })
}

fn auth() -> Vec<Value> {
    vec![option(None, "eip155:2368")]
}

fn defs() -> Vec<Def> {
    use Status::{Fail, Skip, Warn};
    let d = |name: &str,
             options: Vec<Value>,
             faults: Vec<Fault>,
             expect: Vec<(&'static str, Status)>| Def {
        name: name.to_owned(),
        options,
        faults,
        expect,
    };
    vec![
        d("control: authorization flow", auth(), vec![], vec![]),
        d(
            "control: upfront flow",
            vec![option(Some("upfront"), "eip155:2368")],
            vec![],
            vec![("PAY-005", Skip)],
        ),
        d(
            "control: escrow flow",
            vec![option(Some("escrow"), "eip155:2368")],
            vec![],
            vec![],
        ),
        d(
            "control: three flows in one challenge",
            vec![
                option(None, "eip155:2366"),
                option(Some("upfront"), "eip155:2367"),
                option(Some("escrow"), "eip155:2368"),
            ],
            vec![],
            vec![],
        ),
        d(
            "fault: ignores `network` when matching",
            auth(),
            vec![Fault::IgnoreMatchField("network")],
            vec![("OPT-011", Fail)],
        ),
        d(
            "fault: ignores `asset` when matching",
            auth(),
            vec![Fault::IgnoreMatchField("asset")],
            vec![("OPT-012", Fail)],
        ),
        d(
            "fault: ignores `scheme` when matching",
            auth(),
            vec![Fault::IgnoreMatchField("scheme")],
            vec![("OPT-013", Fail)],
        ),
        d(
            "fault: ignores `amount` when matching",
            auth(),
            vec![Fault::IgnoreMatchField("amount")],
            vec![("OPT-014", Fail)],
        ),
        d(
            "fault: ignores `payTo` when matching",
            auth(),
            vec![Fault::IgnoreMatchField("payTo")],
            vec![("OPT-015", Fail)],
        ),
        d(
            "fault: ignores `maxTimeoutSeconds` when matching",
            auth(),
            vec![Fault::IgnoreMatchField("maxTimeoutSeconds")],
            vec![("OPT-016", Warn)],
        ),
        d(
            "fault: ignores `extra` when matching",
            auth(),
            vec![Fault::IgnoreExtra],
            vec![("OPT-017", Warn)],
        ),
        d(
            "fault: refuses additive `extra` keys",
            auth(),
            vec![Fault::StrictExtra],
            vec![("OPT-018", Warn)],
        ),
        d(
            "fault: matches nothing (always the first option)",
            auth(),
            vec![Fault::NoOptionMatching],
            vec![
                ("OPT-011", Fail),
                ("OPT-012", Fail),
                ("OPT-013", Fail),
                ("OPT-014", Fail),
                ("OPT-015", Fail),
                ("OPT-016", Warn),
                ("OPT-017", Warn),
            ],
        ),
        d(
            "fault: skips verify",
            auth(),
            vec![Fault::SkipVerify],
            vec![("PAY-003", Fail), ("PAY-004", Fail), ("PAY-006", Warn)],
        ),
        d(
            "fault: serves despite a refused verification",
            auth(),
            vec![Fault::IgnoreVerifyFailure],
            vec![("PAY-004", Fail)],
        ),
        d(
            "fault: fails open on facilitator errors",
            auth(),
            vec![Fault::FailOpenOnVerifyError],
            vec![("PAY-006", Warn)],
        ),
        d(
            "fault: serves despite a failed settlement",
            auth(),
            vec![Fault::IgnoreSettleFailure],
            vec![("PAY-005", Fail)],
        ),
        d(
            "fault: forwards the client's requirements",
            auth(),
            vec![Fault::ForwardClientRequirements],
            vec![("PAY-008", Fail)],
        ),
        d(
            "fault: settles before verifying",
            auth(),
            vec![Fault::SettleBeforeVerify],
            vec![("PAY-003", Fail)],
        ),
        d(
            "fault: omits PAYMENT-RESPONSE",
            auth(),
            vec![Fault::OmitSettlementHeader],
            vec![("PAY-007", Warn)],
        ),
        d(
            "fault: sends a garbage PAYMENT-RESPONSE",
            auth(),
            vec![Fault::GarbageSettlementHeader],
            vec![("PAY-007", Fail)],
        ),
        d(
            "fault: calls the facilitator for unpaid requests",
            auth(),
            vec![Fault::CallFacilitatorWhenUnpaid],
            vec![("PAY-001", Warn)],
        ),
        d(
            "fault: refuses every payment",
            auth(),
            vec![Fault::RefuseAllPayments],
            vec![
                ("OPT-010", Fail),
                ("OPT-011", Skip),
                ("OPT-012", Skip),
                ("OPT-013", Skip),
                ("OPT-014", Skip),
                ("OPT-015", Skip),
                ("OPT-016", Skip),
                ("OPT-017", Skip),
                ("OPT-018", Skip),
                ("PAY-002", Fail),
                ("PAY-003", Skip),
                ("PAY-004", Skip),
                ("PAY-005", Skip),
                ("PAY-006", Skip),
                ("PAY-007", Skip),
                ("PAY-008", Skip),
            ],
        ),
        d(
            "fault: refuses payment for the last of three options",
            vec![
                option(None, "eip155:2366"),
                option(None, "eip155:2367"),
                option(None, "eip155:2368"),
            ],
            vec![Fault::RefuseNetwork("eip155:2368")],
            vec![("OPT-010", Fail)],
        ),
        d(
            "fault (upfront): serves despite a refused settle",
            vec![option(Some("upfront"), "eip155:2368")],
            vec![Fault::IgnoreVerifyFailure],
            vec![("PAY-004", Fail), ("PAY-005", Skip)],
        ),
        d(
            "fault (escrow): serves despite a failed second settle",
            vec![option(Some("escrow"), "eip155:2368")],
            vec![Fault::IgnoreSettleFailure],
            vec![("PAY-005", Fail)],
        ),
    ]
}

fn label(id: &str, s: Status) -> String {
    format!("{id} {}", s.as_str())
}

async fn run_case(def: Def) -> CaseResult {
    let mut expected: Vec<String> = def.expect.iter().map(|(i, s)| label(i, *s)).collect();
    expected.sort();
    let fail = |why: String| CaseResult {
        name: def.name.clone(),
        expected: expected.clone(),
        observed: vec![why],
        ok: false,
    };

    let Ok(fac) = MockFacilitator::start_ephemeral(json!({})).await else {
        return fail("could not start the mock facilitator".into());
    };
    let mut cfg = RefConfig::new(def.options.clone(), fac.url());
    cfg.facilitator_timeout = Duration::from_millis(300);
    cfg.faults = def.faults.clone();
    let Ok(srv) = RefServer::start(cfg).await else {
        return fail("could not start the reference server".into());
    };
    let client = ClientConfig {
        allow_local: true,
        timeout: Duration::from_secs(5),
        ..ClientConfig::default()
    };
    let opt = probe_options(&OptionProbe {
        resource: srv.resource_url(),
        method: Method::GET,
        client: client.clone(),
        facilitator: &fac,
        match_cfg: MatchConfig::default(),
    })
    .await;
    let life = probe_lifecycle(&LifecycleProbe {
        resource: srv.resource_url(),
        method: Method::GET,
        client,
        facilitator: &fac,
        hang_wait: Duration::from_millis(900),
    })
    .await;
    let mut observed: Vec<String> = opt
        .results
        .iter()
        .chain(life.results.iter())
        .filter(|r| r.status != Status::Pass)
        .map(|r| label(&r.id, r.status))
        .collect();
    observed.sort();
    let ok = observed == expected;
    CaseResult {
        name: def.name,
        expected,
        observed,
        ok,
    }
}

/// Runs every case (concurrently) and returns the results in definition order.
pub async fn run_self_test() -> Vec<CaseResult> {
    let defs = defs();
    let names: Vec<String> = defs.iter().map(|d| d.name.clone()).collect();
    let mut set = JoinSet::new();
    for (i, d) in defs.into_iter().enumerate() {
        set.spawn(async move { (i, run_case(d).await) });
    }
    let mut slots: Vec<Option<CaseResult>> = names.iter().map(|_| None).collect();
    while let Some(joined) = set.join_next().await {
        if let Ok((i, r)) = joined {
            slots[i] = Some(r);
        }
    }
    slots
        .into_iter()
        .zip(names)
        .map(|(r, name)| {
            r.unwrap_or(CaseResult {
                name,
                expected: vec![],
                observed: vec!["the case panicked".to_owned()],
                ok: false,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn every_control_is_clean_and_every_fault_fails_exactly_its_check() {
        let results = run_self_test().await;
        assert_eq!(results.len(), 26);
        let bad: Vec<_> = results.iter().filter(|r| !r.ok).collect();
        assert!(bad.is_empty(), "{bad:#?}");
    }

    #[tokio::test]
    async fn a_wrong_promise_is_reported_as_a_failed_case() {
        let r = run_case(Def {
            name: "bogus".into(),
            options: auth(),
            faults: vec![],
            expect: vec![("OPT-014", Status::Fail)],
        })
        .await;
        assert!(!r.ok);
        assert_eq!(r.expected, ["OPT-014 FAIL"]);
        assert!(r.observed.is_empty());
    }

    #[test]
    fn case_names_are_unique_and_every_catalogued_probe_check_has_a_fault_that_fails_it() {
        let defs = defs();
        let mut names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), defs.len());
        let covered: std::collections::BTreeSet<&str> = defs
            .iter()
            .flat_map(|d| {
                d.expect
                    .iter()
                    .filter(|(_, s)| matches!(s, Status::Fail | Status::Warn))
                    .map(|(i, _)| *i)
            })
            .collect();
        for id in crate::OPTION_PROBE_CHECKS
            .iter()
            .chain(crate::LIFECYCLE_CHECKS.iter())
        {
            assert!(covered.contains(id), "no self-test case makes {id} fail");
        }
    }
}
