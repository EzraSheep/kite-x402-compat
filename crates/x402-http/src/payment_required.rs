//! Checks on a decoded `PaymentRequired` object, shared by the live resource
//! inspector and the offline `inspect` command.

use serde_json::Value;
use x402_core::catalog::lookup;
use x402_core::finding::Finding;
use x402_core::options::analyze_accepts;
use x402_core::validate::validate_payment_required;
use x402_report::TestResult;

/// Builds the result for check `id` from `findings` (PASS when none).
pub(crate) fn result(id: &str, findings: &[Finding], pass_message: &str) -> TestResult {
    match lookup(id) {
        Some(meta) => TestResult::from_findings(meta, findings, pass_message),
        // An unknown ID is a programming error; surface it instead of panicking.
        None => unreachable_check(id),
    }
}

fn unreachable_check(id: &str) -> TestResult {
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

/// A SKIP result for check `id`.
pub(crate) fn skipped(id: &str, reason: &str) -> TestResult {
    match lookup(id) {
        Some(meta) => TestResult::skip(meta, reason),
        None => unreachable_check(id),
    }
}

/// Checks that depend on a decodable `PaymentRequired` body.
pub(crate) const BODY_CHECKS: &[&str] = &[
    "SCH-001", "SCH-002", "SCH-003", "SCH-004", "SCH-005", "SCH-006", "SCH-007", "SCH-008",
    "SCH-009", "SCH-010", "OPT-001", "OPT-002", "OPT-003",
];

fn has_evm_exact(v: &Value) -> bool {
    v.get("accepts").and_then(Value::as_array).is_some_and(|a| {
        a.iter().any(|o| {
            o.get("scheme").and_then(Value::as_str) == Some("exact")
                && o.get("network")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.starts_with("eip155:"))
        })
    })
}

/// Runs the schema (SCH-001..010) and option-list (OPT-001..003) checks.
pub fn payment_required_results(v: &Value) -> Vec<TestResult> {
    let mut findings = validate_payment_required(v);
    let options: Vec<Value> = v
        .get("accepts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    findings.extend(analyze_accepts(&options));

    let mut out = Vec::new();
    for id in BODY_CHECKS {
        let r = match *id {
            "SCH-009" if v.get("extensions").is_none() => skipped(id, "no extensions advertised"),
            "SCH-010" if !has_evm_exact(v) => skipped(id, "no EVM exact option advertised"),
            "SCH-003" => {
                let n = options.len();
                result(
                    id,
                    &findings,
                    &format!("{n} payment option{}", if n == 1 { "" } else { "s" }),
                )
            }
            _ => result(id, &findings, "ok"),
        };
        out.push(r);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use x402_core::decode_header;
    use x402_report::Status;

    fn spec() -> Value {
        decode_header(
            include_str!("../../../fixtures/valid/payment-required.spec-example.b64").trim(),
        )
        .unwrap()
    }

    fn status<'a>(rs: &'a [TestResult], id: &str) -> &'a Status {
        &rs.iter().find(|r| r.id == id).unwrap().status
    }

    #[test]
    fn spec_example_passes_everything_applicable() {
        let rs = payment_required_results(&spec());
        assert_eq!(rs.len(), BODY_CHECKS.len());
        for r in &rs {
            assert!(
                matches!(r.status, Status::Pass | Status::Skip),
                "{} {:?} {}",
                r.id,
                r.status,
                r.message
            );
        }
        assert_eq!(status(&rs, "SCH-009"), &Status::Skip);
        assert_eq!(status(&rs, "SCH-010"), &Status::Pass);
        assert_eq!(
            rs.iter().find(|r| r.id == "SCH-003").unwrap().message,
            "1 payment option"
        );
    }

    #[test]
    fn violations_map_to_the_right_checks_and_levels() {
        let mut v = spec();
        v["accepts"][0]["network"] = json!("base");
        let dup = v["accepts"][0].clone();
        v["accepts"].as_array_mut().unwrap().push(dup);
        let rs = payment_required_results(&v);
        assert_eq!(status(&rs, "SCH-005"), &Status::Fail);
        assert_eq!(status(&rs, "OPT-001"), &Status::Warn); // recommended: warns
        assert_eq!(status(&rs, "SCH-001"), &Status::Pass);
    }

    #[test]
    fn skipped_for_non_evm_exact_and_extensions_present() {
        let mut v = spec();
        v["accepts"][0]["network"] = json!("solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1");
        v["extensions"] = json!({"x": {"info": {}, "schema": {}}});
        let rs = payment_required_results(&v);
        assert_eq!(status(&rs, "SCH-010"), &Status::Skip);
        assert_eq!(status(&rs, "SCH-009"), &Status::Pass);
    }

    #[test]
    fn non_object_input_fails_without_panicking() {
        let rs = payment_required_results(&json!([1]));
        assert_eq!(status(&rs, "SCH-001"), &Status::Fail);
    }
}
