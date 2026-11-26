//! Offline inspection of saved x402 objects: no network, no server.
//!
//! Useful for a header copied from `curl -i`, a payload from a log, or a JSON
//! body from a facilitator.

use serde_json::Value;
use x402_core::catalog::lookup;
use x402_core::codec::{decode_header, HeaderError};
use x402_core::finding::Finding;
use x402_core::validate::{
    validate_payment_payload, validate_settlement_response, validate_supported,
};
use x402_report::{Status, TestResult};

use crate::payment_required::{payment_required_results, result, skipped};

/// What kind of object a saved value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `PaymentRequired` (`PAYMENT-REQUIRED` header or 402 body).
    PaymentRequired,
    /// `PaymentPayload` (`PAYMENT-SIGNATURE` header).
    PaymentPayload,
    /// `SettlementResponse` (`PAYMENT-RESPONSE` header).
    Settlement,
    /// Facilitator `GET /supported` body.
    Supported,
}

impl Kind {
    /// Guesses the kind from the fields present.
    pub fn detect(v: &Value) -> Option<Kind> {
        let o = v.as_object()?;
        if o.contains_key("accepts") {
            Some(Kind::PaymentRequired)
        } else if o.contains_key("accepted") {
            Some(Kind::PaymentPayload)
        } else if o.contains_key("kinds") {
            Some(Kind::Supported)
        } else if o.contains_key("success") || o.contains_key("transaction") {
            Some(Kind::Settlement)
        } else {
            None
        }
    }
}

const HEADER_NAMES: [&str; 3] = ["payment-required", "payment-signature", "payment-response"];

/// Extracts the value from raw file contents: a bare base64 header value, a
/// `Header-Name: value` line, or already-decoded JSON. Returns the JSON object
/// and, when it came through base64, nothing else to report.
pub fn load(raw: &str) -> Result<(Value, bool), HeaderError> {
    let text = raw.trim();
    if text.starts_with('{') {
        return serde_json::from_str::<Value>(text)
            .map(|v| (v, false))
            .map_err(|e| HeaderError::NotJson(e.to_string()));
    }
    let mut value = text;
    if let Some((name, rest)) = text.split_once(':') {
        if HEADER_NAMES
            .iter()
            .any(|h| name.trim().eq_ignore_ascii_case(h))
        {
            value = rest.trim();
        }
    }
    decode_header(value).map(|v| (v, true))
}

fn from_findings(ids: &[&str], findings: &[Finding]) -> Vec<TestResult> {
    ids.iter().map(|id| result(id, findings, "ok")).collect()
}

/// Inspects `raw` file contents. `kind` overrides detection.
pub fn inspect(raw: &str, kind: Option<Kind>) -> Vec<TestResult> {
    let (value, was_header) = match load(raw) {
        Ok(x) => x,
        Err(e) => {
            let id = match e {
                HeaderError::NotJson(_) | HeaderError::NotUtf8 | HeaderError::NotObject(_) => {
                    "HDR-002"
                }
                _ => "HDR-001",
            };
            let mut out = Vec::new();
            if let Some(m) = lookup(id) {
                out.push(TestResult::with_status(m, Status::Fail, e.to_string()));
            }
            return out;
        }
    };
    let mut out = Vec::new();
    if was_header {
        out.push(result("HDR-001", &[], "valid standard base64"));
        out.push(result("HDR-002", &[], "UTF-8 JSON object"));
    }
    let Some(kind) = kind.or_else(|| Kind::detect(&value)) else {
        out.push(skipped(
            "SCH-001",
            "cannot tell what this object is; pass --kind",
        ));
        return out;
    };
    match kind {
        Kind::PaymentRequired => out.extend(payment_required_results(&value)),
        Kind::PaymentPayload => {
            let f = validate_payment_payload(&value);
            out.extend(from_findings(
                &[
                    "SCH-001", "SCH-004", "SCH-005", "SCH-006", "SCH-007", "SCH-008", "SCH-010",
                ],
                &f,
            ));
        }
        Kind::Settlement => out.extend(from_findings(
            &["PAY-007"],
            &validate_settlement_response(&value, "PAY-007"),
        )),
        Kind::Supported => out.extend(from_findings(
            &["FAC-002", "FAC-003", "FAC-004", "FAC-005"],
            &validate_supported(&value),
        )),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use x402_core::encode_header;

    fn fixture(name: &str) -> String {
        let p = format!(
            "{}/../../fixtures/valid/{name}.spec-example.b64",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read_to_string(p).unwrap()
    }

    fn all_ok(rs: &[TestResult]) -> bool {
        rs.iter()
            .all(|r| matches!(r.status, Status::Pass | Status::Skip))
    }

    fn status(rs: &[TestResult], id: &str) -> Status {
        rs.iter().find(|r| r.id == id).unwrap().status
    }

    #[test]
    fn every_spec_example_header_is_clean() {
        for (name, ids) in [
            ("payment-required", vec!["HDR-001", "SCH-003"]),
            ("payment-signature", vec!["HDR-001", "SCH-004"]),
            ("payment-response-success", vec!["PAY-007"]),
            ("payment-response-failure", vec!["PAY-007"]),
        ] {
            let rs = inspect(&fixture(name), None);
            assert!(all_ok(&rs), "{name}: {rs:?}");
            for id in ids {
                assert!(rs.iter().any(|r| r.id == id), "{name} lacks {id}");
            }
        }
    }

    #[test]
    fn accepts_a_curl_header_line_and_plain_json() {
        let line = format!("PAYMENT-REQUIRED: {}", fixture("payment-required"));
        assert!(all_ok(&inspect(&line, None)));
        let json_text = serde_json::to_string(
            &x402_core::decode_header(fixture("payment-required").trim()).unwrap(),
        )
        .unwrap();
        let rs = inspect(&json_text, None);
        assert!(all_ok(&rs));
        assert!(
            rs.iter().all(|r| r.id != "HDR-001"),
            "no base64 checks for plain JSON"
        );
    }

    #[test]
    fn supported_bodies_are_detected_and_checked() {
        let body = json!({"kinds": [{"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}], "extensions": [], "signers": {"eip155:*": ["0x1"]}});
        assert!(all_ok(&inspect(&body.to_string(), None)));
        let bad = json!({"kinds": [], "extensions": [], "signers": {}});
        assert_eq!(
            status(&inspect(&bad.to_string(), None), "FAC-005"),
            Status::Warn
        );
    }

    #[test]
    fn explicit_kind_overrides_detection() {
        let v = json!({"success": true, "transaction": "0x1", "network": "eip155:2368"});
        let b64 = encode_header(&v).unwrap();
        assert!(all_ok(&inspect(&b64, Some(Kind::Settlement))));
        assert_eq!(
            status(&inspect(&b64, Some(Kind::Supported)), "FAC-002"),
            Status::Fail
        );
    }

    #[test]
    fn unreadable_and_unknown_inputs_are_reported() {
        assert_eq!(status(&inspect("%%%", None), "HDR-001"), Status::Fail);
        assert_eq!(status(&inspect("", None), "HDR-001"), Status::Fail);
        assert_eq!(status(&inspect("{not json", None), "HDR-002"), Status::Fail);
        let unknown = encode_header(&json!({"hello": 1})).unwrap();
        let rs = inspect(&unknown, None);
        assert_eq!(status(&rs, "SCH-001"), Status::Skip);
        assert!(rs.last().unwrap().message.contains("--kind"));
    }

    #[test]
    fn detection_order_and_non_objects() {
        assert_eq!(
            Kind::detect(&json!({"accepts": []})),
            Some(Kind::PaymentRequired)
        );
        assert_eq!(
            Kind::detect(&json!({"accepted": {}})),
            Some(Kind::PaymentPayload)
        );
        assert_eq!(Kind::detect(&json!({"kinds": []})), Some(Kind::Supported));
        assert_eq!(
            Kind::detect(&json!({"success": false})),
            Some(Kind::Settlement)
        );
        assert_eq!(Kind::detect(&json!([1])), None);
    }
}
