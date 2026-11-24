//! Black-box validators for untrusted x402 objects.
//!
//! Every function works on [`serde_json::Value`] and returns [`Finding`]s with
//! a precise path; none of them stops at the first problem. "Valid JSON" is
//! never taken as "valid x402".
//!
//! Unknown fields are ignored (forward compatibility, spec 5): only fields the
//! spec defines are checked. Rules that depend on a scheme or network are
//! applied only to the scheme/network they are defined for (EVM `exact`).

use serde_json::{Map, Value};

use crate::amount::AtomicAmount;
use crate::caip2;
use crate::finding::Finding;
use crate::types::PROTOCOL_VERSION;

/// Hard upper bound above which `maxTimeoutSeconds` is reported as suspicious.
const MAX_REASONABLE_TIMEOUT_SECS: u64 = 86_400;

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

fn join(base: &str, key: &str) -> String {
    if base.is_empty() {
        key.to_owned()
    } else {
        format!("{base}.{key}")
    }
}

/// Reads a required string field; records SCH-style errors under `check`.
fn req_str<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    path: &str,
    check: &'static str,
    out: &mut Vec<Finding>,
) -> Option<&'a str> {
    match obj.get(key) {
        None => {
            out.push(Finding::error(
                check,
                join(path, key),
                "required field is missing",
            ));
            None
        }
        Some(Value::String(s)) if s.is_empty() => {
            out.push(Finding::error(check, join(path, key), "must not be empty"));
            None
        }
        Some(Value::String(s)) => Some(s),
        Some(other) => {
            out.push(Finding::error(
                check,
                join(path, key),
                format!("must be a string, found {}", kind(other)),
            ));
            None
        }
    }
}

fn namespace_of(network: &str) -> Option<&str> {
    network.split_once(':').map(|(ns, _)| ns)
}

/// Validates a decoded `PaymentRequired` object (SCH-001 ... SCH-010).
pub fn validate_payment_required(v: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(obj) = v.as_object() else {
        out.push(Finding::error(
            "SCH-001",
            "",
            format!("PaymentRequired must be an object, found {}", kind(v)),
        ));
        return out;
    };
    check_version(obj, "", &mut out);

    match obj.get("resource") {
        None => out.push(Finding::error(
            "SCH-002",
            "resource",
            "required field is missing",
        )),
        Some(r) => out.extend(validate_resource_info(r, "resource")),
    }

    match obj.get("accepts") {
        None => out.push(Finding::error(
            "SCH-003",
            "accepts",
            "required field is missing",
        )),
        Some(Value::Array(a)) if a.is_empty() => out.push(Finding::error(
            "SCH-003",
            "accepts",
            "must contain at least one payment option",
        )),
        Some(Value::Array(a)) => {
            for (i, opt) in a.iter().enumerate() {
                out.extend(validate_requirements(opt, &format!("accepts[{i}]")));
            }
        }
        Some(other) => out.push(Finding::error(
            "SCH-003",
            "accepts",
            format!("must be an array, found {}", kind(other)),
        )),
    }

    if let Some(ext) = obj.get("extensions") {
        out.extend(validate_extensions(ext, "extensions"));
    }
    out
}

fn check_version(obj: &Map<String, Value>, path: &str, out: &mut Vec<Finding>) {
    let p = join(path, "x402Version");
    match obj.get("x402Version") {
        None => out.push(Finding::error("SCH-001", p, "required field is missing")),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(x) if x == u64::from(PROTOCOL_VERSION) => {}
            Some(x) => out.push(Finding::error(
                "SCH-001",
                p,
                format!("unsupported protocol version {x}; this tool tests version {PROTOCOL_VERSION} only"),
            )),
            None => out.push(Finding::error("SCH-001", p, "must be a non-negative integer")),
        },
        Some(other) => out.push(Finding::error(
            "SCH-001",
            p,
            format!("must be a number, found {}", kind(other)),
        )),
    }
}

fn is_printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Validates `ResourceInfo` (SCH-002).
pub fn validate_resource_info(v: &Value, path: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(obj) = v.as_object() else {
        out.push(Finding::error(
            "SCH-002",
            path,
            format!("must be an object, found {}", kind(v)),
        ));
        return out;
    };
    req_str(obj, "url", path, "SCH-002", &mut out);
    for key in ["description", "mimeType"] {
        if let Some(x) = obj.get(key) {
            if !x.is_string() {
                out.push(Finding::error(
                    "SCH-002",
                    join(path, key),
                    format!("must be a string, found {}", kind(x)),
                ));
            }
        }
    }
    if let Some(x) = obj.get("serviceName") {
        match x.as_str() {
            None => out.push(Finding::error(
                "SCH-002",
                join(path, "serviceName"),
                "must be a string",
            )),
            Some(s) if s.chars().count() > 32 || !is_printable_ascii(s) => {
                out.push(Finding::error(
                    "SCH-002",
                    join(path, "serviceName"),
                    "must be printable ASCII, at most 32 characters",
                ))
            }
            Some(_) => {}
        }
    }
    if let Some(x) = obj.get("tags") {
        match x.as_array() {
            None => out.push(Finding::error(
                "SCH-002",
                join(path, "tags"),
                "must be an array of strings",
            )),
            Some(tags) => {
                if tags.len() > 5 {
                    out.push(Finding::error(
                        "SCH-002",
                        join(path, "tags"),
                        "at most 5 entries are allowed",
                    ));
                }
                for (i, t) in tags.iter().enumerate() {
                    match t.as_str() {
                        Some(s) if s.chars().count() <= 32 && is_printable_ascii(s) => {}
                        _ => out.push(Finding::error(
                            "SCH-002",
                            format!("{}[{i}]", join(path, "tags")),
                            "must be printable ASCII, at most 32 characters",
                        )),
                    }
                }
            }
        }
    }
    if let Some(x) = obj.get("iconUrl") {
        match x.as_str() {
            Some(s)
                if s.len() <= 2048 && (s.starts_with("https://") || s.starts_with("http://")) => {}
            _ => out.push(Finding::error(
                "SCH-002",
                join(path, "iconUrl"),
                "must be an absolute http(s) URL of at most 2048 characters",
            )),
        }
    }
    out
}

/// Validates the `extensions` map (SCH-009).
pub fn validate_extensions(v: &Value, path: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(map) = v.as_object() else {
        out.push(Finding::error(
            "SCH-009",
            path,
            format!("must be an object, found {}", kind(v)),
        ));
        return out;
    };
    for (name, ext) in map {
        let p = join(path, name);
        match ext.as_object() {
            None => out.push(Finding::error(
                "SCH-009",
                p,
                "extension must be an object with `info` and `schema`",
            )),
            Some(o) => {
                for key in ["info", "schema"] {
                    match o.get(key) {
                        Some(Value::Object(_)) => {}
                        Some(other) => out.push(Finding::error(
                            "SCH-009",
                            join(&p, key),
                            format!("must be an object, found {}", kind(other)),
                        )),
                        None => out.push(Finding::error(
                            "SCH-009",
                            join(&p, key),
                            "required field is missing",
                        )),
                    }
                }
            }
        }
    }
    out
}

/// Validates one `PaymentRequirements` object (SCH-004 ... SCH-008, SCH-010).
pub fn validate_requirements(v: &Value, path: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(obj) = v.as_object() else {
        out.push(Finding::error(
            "SCH-004",
            path,
            format!("must be an object, found {}", kind(v)),
        ));
        return out;
    };
    let scheme = req_str(obj, "scheme", path, "SCH-004", &mut out);
    let network = req_str(obj, "network", path, "SCH-004", &mut out);
    let amount = req_str(obj, "amount", path, "SCH-004", &mut out);
    req_str(obj, "asset", path, "SCH-004", &mut out);
    req_str(obj, "payTo", path, "SCH-004", &mut out);

    if let Some(n) = network {
        if let Err(e) = caip2::parse(n) {
            out.push(Finding::error(
                "SCH-005",
                join(path, "network"),
                format!("{n:?} is not CAIP-2: {e}"),
            ));
        }
    }

    if let Some(a) = amount {
        match AtomicAmount::parse(a) {
            Err(e) => out.push(Finding::error(
                "SCH-006",
                join(path, "amount"),
                format!("{a:?} is not an atomic-unit integer string: {e}"),
            )),
            Ok(amt) => {
                if amt.is_zero() {
                    out.push(Finding::warn(
                        "SCH-006",
                        join(path, "amount"),
                        "amount is zero",
                    ));
                }
                if network.and_then(namespace_of) == Some("eip155") && amt.exceeds_uint256() {
                    out.push(Finding::error(
                        "SCH-006",
                        join(path, "amount"),
                        "amount does not fit an EVM uint256",
                    ));
                }
            }
        }
    }

    match obj.get("maxTimeoutSeconds") {
        None => out.push(Finding::error(
            "SCH-004",
            join(path, "maxTimeoutSeconds"),
            "required field is missing",
        )),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(0) | None => out.push(Finding::error(
                "SCH-007",
                join(path, "maxTimeoutSeconds"),
                format!("must be a positive integer, found {n}"),
            )),
            Some(secs) if secs > MAX_REASONABLE_TIMEOUT_SECS => out.push(Finding::warn(
                "SCH-007",
                join(path, "maxTimeoutSeconds"),
                format!("{secs}s is longer than 24 hours"),
            )),
            Some(_) => {}
        },
        Some(other) => out.push(Finding::error(
            "SCH-004",
            join(path, "maxTimeoutSeconds"),
            format!("must be a number, found {}", kind(other)),
        )),
    }

    let mut extra_malformed = false;
    let extra = match obj.get("extra") {
        None => None,
        Some(Value::Object(m)) => Some(m),
        Some(other) => {
            extra_malformed = true;
            out.push(Finding::error(
                "SCH-008",
                join(path, "extra"),
                format!("must be an object, found {}", kind(other)),
            ));
            None
        }
    };
    if let Some(extra) = extra {
        for key in ["paymentFlow", "assetTransferMethod"] {
            if let Some(x) = extra.get(key) {
                if !x.is_string() {
                    out.push(Finding::error(
                        "SCH-008",
                        join(&join(path, "extra"), key),
                        format!("reserved key must be a string, found {}", kind(x)),
                    ));
                }
            }
        }
    }

    // EVM exact via EIP-3009 (the default transfer method) needs the token's
    // EIP-712 domain in `extra` (schemes/exact/scheme_exact_evm.md).
    // (skipped when `extra` has the wrong type: that is already SCH-008)
    if !extra_malformed
        && scheme == Some("exact")
        && network.and_then(namespace_of) == Some("eip155")
    {
        let method = extra
            .and_then(|e| e.get("assetTransferMethod"))
            .and_then(Value::as_str);
        if matches!(method, None | Some("eip3009")) {
            for key in ["name", "version"] {
                let present = extra
                    .and_then(|e| e.get(key))
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                if !present {
                    out.push(Finding::error(
                        "SCH-010",
                        join(&join(path, "extra"), key),
                        "EVM exact (eip3009) requires the token's EIP-712 domain in extra",
                    ));
                }
            }
        }
    }
    out
}

/// Validates a decoded `PaymentPayload` (the `accepted` option is checked with
/// the same rules as advertised options; payload fields are reported under
/// SCH-004 because the catalogue has no separate payload check).
pub fn validate_payment_payload(v: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(obj) = v.as_object() else {
        out.push(Finding::error(
            "SCH-004",
            "",
            format!("PaymentPayload must be an object, found {}", kind(v)),
        ));
        return out;
    };
    check_version(obj, "", &mut out);
    match obj.get("accepted") {
        None => out.push(Finding::error(
            "SCH-004",
            "accepted",
            "required field is missing",
        )),
        Some(a) => out.extend(validate_requirements(a, "accepted")),
    }
    match obj.get("payload") {
        None => out.push(Finding::error(
            "SCH-004",
            "payload",
            "required field is missing",
        )),
        Some(Value::Object(_)) => {}
        Some(other) => out.push(Finding::error(
            "SCH-004",
            "payload",
            format!("must be an object, found {}", kind(other)),
        )),
    }
    if let Some(r) = obj.get("resource") {
        out.extend(validate_resource_info(r, "resource"));
    }
    if let Some(e) = obj.get("extensions") {
        out.extend(validate_extensions(e, "extensions"));
    }
    out
}

/// Validates a decoded `SettlementResponse` (spec 5.3, 9). Findings are filed
/// under `check` so the same rules serve `PAY-007` and offline inspection.
pub fn validate_settlement_response(v: &Value, check: &'static str) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(obj) = v.as_object() else {
        out.push(Finding::error(
            check,
            "",
            format!("SettlementResponse must be an object, found {}", kind(v)),
        ));
        return out;
    };
    let success = match obj.get("success") {
        Some(Value::Bool(b)) => Some(*b),
        Some(other) => {
            out.push(Finding::error(
                check,
                "success",
                format!("must be a boolean, found {}", kind(other)),
            ));
            None
        }
        None => {
            out.push(Finding::error(
                check,
                "success",
                "required field is missing",
            ));
            None
        }
    };
    // `transaction` is required but may be the empty string.
    let tx = match obj.get("transaction") {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(other) => {
            out.push(Finding::error(
                check,
                "transaction",
                format!("must be a string, found {}", kind(other)),
            ));
            None
        }
        None => {
            out.push(Finding::error(
                check,
                "transaction",
                "required field is missing",
            ));
            None
        }
    };
    if let Some(n) = req_str(obj, "network", "", check, &mut out) {
        if let Err(e) = caip2::parse(n) {
            out.push(Finding::error(
                check,
                "network",
                format!("{n:?} is not CAIP-2: {e}"),
            ));
        }
    }
    for key in ["payer", "errorMessage", "errorReason"] {
        if let Some(x) = obj.get(key) {
            if !x.is_string() {
                out.push(Finding::error(
                    check,
                    key,
                    format!("must be a string, found {}", kind(x)),
                ));
            }
        }
    }
    if let Some(a) = obj.get("amount") {
        match a.as_str().map(AtomicAmount::parse) {
            Some(Ok(_)) => {}
            _ => out.push(Finding::error(
                check,
                "amount",
                "must be an atomic-unit integer string",
            )),
        }
    }
    let reason = obj.get("errorReason").and_then(Value::as_str);
    if reason == Some("settlement_pending") && tx.is_some_and(str::is_empty) {
        out.push(Finding::error(
            check,
            "transaction",
            "settlement_pending MUST carry the broadcast transaction hash",
        ));
    }
    match success {
        Some(true) => {
            if reason.is_some() {
                out.push(Finding::warn(
                    check,
                    "errorReason",
                    "errorReason should be omitted on success",
                ));
            }
            if tx.is_some_and(str::is_empty) {
                out.push(Finding::warn(
                    check,
                    "transaction",
                    "success with an empty transaction hash",
                ));
            }
        }
        Some(false) if reason.is_none() => {
            out.push(Finding::warn(
                check,
                "errorReason",
                "a failed settlement should carry an errorReason",
            ));
        }
        _ => {}
    }
    out
}

/// Validates a decoded `GET /supported` body (FAC-002 ... FAC-005).
pub fn validate_supported(v: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(obj) = v.as_object() else {
        out.push(Finding::error(
            "FAC-002",
            "",
            format!("body must be an object, found {}", kind(v)),
        ));
        return out;
    };

    match obj.get("kinds") {
        None => out.push(Finding::error(
            "FAC-002",
            "kinds",
            "required field is missing (a V1-only facilitator defines only `kinds`)",
        )),
        Some(Value::Array(kinds)) => {
            let mut any_v2 = false;
            for (i, k) in kinds.iter().enumerate() {
                let p = format!("kinds[{i}]");
                let Some(ko) = k.as_object() else {
                    out.push(Finding::error("FAC-003", p, "must be an object"));
                    continue;
                };
                match ko.get("x402Version").and_then(Value::as_u64) {
                    Some(2) => any_v2 = true,
                    Some(_) => {}
                    None => out.push(Finding::error(
                        "FAC-003",
                        join(&p, "x402Version"),
                        "must be a non-negative integer",
                    )),
                }
                req_str(ko, "scheme", &p, "FAC-003", &mut out);
                if let Some(n) = req_str(ko, "network", &p, "FAC-003", &mut out) {
                    if let Err(e) = caip2::parse(n) {
                        out.push(Finding::error(
                            "FAC-003",
                            join(&p, "network"),
                            format!("{n:?} is not CAIP-2: {e}"),
                        ));
                    }
                }
                if let Some(x) = ko.get("extra") {
                    if !x.is_object() {
                        out.push(Finding::error(
                            "FAC-003",
                            join(&p, "extra"),
                            "must be an object",
                        ));
                    }
                }
            }
            if !any_v2 {
                out.push(Finding::error(
                    "FAC-005",
                    "kinds",
                    "no kind with x402Version 2 is advertised",
                ));
            }
        }
        Some(other) => out.push(Finding::error(
            "FAC-002",
            "kinds",
            format!("must be an array, found {}", kind(other)),
        )),
    }

    match obj.get("extensions") {
        None => out.push(Finding::error(
            "FAC-002",
            "extensions",
            "required field is missing",
        )),
        Some(Value::Array(a)) => {
            for (i, e) in a.iter().enumerate() {
                if !e.is_string() {
                    out.push(Finding::error(
                        "FAC-002",
                        format!("extensions[{i}]"),
                        "must be a string",
                    ));
                }
            }
        }
        Some(other) => out.push(Finding::error(
            "FAC-002",
            "extensions",
            format!("must be an array, found {}", kind(other)),
        )),
    }

    match obj.get("signers") {
        None => out.push(Finding::error(
            "FAC-002",
            "signers",
            "required field is missing",
        )),
        Some(Value::Object(m)) => {
            for (pattern, addrs) in m {
                let p = join("signers", pattern);
                if !caip2::is_valid_pattern(pattern) {
                    out.push(Finding::error(
                        "FAC-004",
                        p.clone(),
                        "key is not a CAIP-2 identifier or `namespace:*` pattern",
                    ));
                }
                match addrs.as_array() {
                    Some(a) if a.iter().all(Value::is_string) => {}
                    _ => out.push(Finding::error("FAC-004", p, "must be an array of strings")),
                }
            }
        }
        Some(other) => out.push(Finding::error(
            "FAC-002",
            "signers",
            format!("must be an object, found {}", kind(other)),
        )),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::lookup;
    use crate::codec::decode_header;
    use crate::finding::{for_check, outcome, Outcome};
    use serde_json::json;

    fn spec_required() -> Value {
        decode_header(
            include_str!("../../../fixtures/valid/payment-required.spec-example.b64").trim(),
        )
        .unwrap()
    }

    fn checks(findings: &[Finding]) -> Vec<&'static str> {
        let mut c: Vec<_> = findings.iter().map(|f| f.check).collect();
        c.dedup();
        c
    }

    fn status(findings: &[Finding], id: &str) -> Outcome {
        let level = lookup(id).unwrap().level;
        outcome(level, &for_check(findings, id))
    }

    #[test]
    fn the_spec_example_is_clean() {
        let f = validate_payment_required(&spec_required());
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn spec_payload_and_settlement_examples_are_clean() {
        let p = decode_header(
            include_str!("../../../fixtures/valid/payment-signature.spec-example.b64").trim(),
        )
        .unwrap();
        assert!(validate_payment_payload(&p).is_empty());
        for f in ["payment-response-success", "payment-response-failure"] {
            let path = format!(
                "{}/../../fixtures/valid/{f}.spec-example.b64",
                env!("CARGO_MANIFEST_DIR")
            );
            let raw = std::fs::read_to_string(path).unwrap();
            let v = decode_header(raw.trim()).unwrap();
            assert!(
                validate_settlement_response(&v, "PAY-007").is_empty(),
                "{f}"
            );
        }
    }

    #[test]
    fn version_must_be_two_and_unsupported_versions_are_named() {
        let mut v = spec_required();
        v["x402Version"] = json!(1);
        let f = validate_payment_required(&v);
        assert!(
            f[0].message.contains("unsupported protocol version 1"),
            "{f:?}"
        );
        assert_eq!(status(&f, "SCH-001"), Outcome::Fail);
        v["x402Version"] = json!("2");
        assert_eq!(checks(&validate_payment_required(&v)), vec!["SCH-001"]);
        v.as_object_mut().unwrap().remove("x402Version");
        assert_eq!(checks(&validate_payment_required(&v)), vec!["SCH-001"]);
    }

    #[test]
    fn accepts_must_be_a_non_empty_array() {
        for bad in [json!([]), json!({}), json!("x"), Value::Null] {
            let mut v = spec_required();
            v["accepts"] = bad;
            assert_eq!(checks(&validate_payment_required(&v)), vec!["SCH-003"]);
        }
        let mut v = spec_required();
        v.as_object_mut().unwrap().remove("accepts");
        assert_eq!(checks(&validate_payment_required(&v)), vec!["SCH-003"]);
    }

    #[test]
    fn resource_is_required_and_its_limits_are_enforced() {
        let mut v = spec_required();
        v.as_object_mut().unwrap().remove("resource");
        assert_eq!(checks(&validate_payment_required(&v)), vec!["SCH-002"]);

        let mut v = spec_required();
        v["resource"]["url"] = json!("");
        assert_eq!(checks(&validate_payment_required(&v)), vec!["SCH-002"]);

        let mut v = spec_required();
        v["resource"]["serviceName"] = json!("x".repeat(33));
        v["resource"]["tags"] = json!(["a", "b", "c", "d", "e", "f"]);
        v["resource"]["iconUrl"] = json!("ftp://x/i.png");
        assert_eq!(validate_payment_required(&v).len(), 3);

        let mut v = spec_required();
        v["resource"]["serviceName"] = json!("ok name 32");
        v["resource"]["tags"] = json!(["market-data"]);
        v["resource"]["iconUrl"] = json!("https://x/i.png");
        assert!(validate_payment_required(&v).is_empty());
    }

    #[test]
    fn each_required_option_field_is_reported_with_its_path() {
        for key in [
            "scheme",
            "network",
            "amount",
            "asset",
            "payTo",
            "maxTimeoutSeconds",
        ] {
            let mut v = spec_required();
            v["accepts"][0].as_object_mut().unwrap().remove(key);
            let f = validate_payment_required(&v);
            assert!(
                f.iter()
                    .any(|x| x.check == "SCH-004" && x.path == format!("accepts[0].{key}")),
                "{key}: {f:?}"
            );
        }
    }

    #[test]
    fn wrong_json_types_are_reported_as_such() {
        let mut v = spec_required();
        v["accepts"][0]["amount"] = json!(10000);
        let f = validate_payment_required(&v);
        assert_eq!(checks(&f), vec!["SCH-004"]);
        assert!(f[0].message.contains("must be a string, found a number"));
    }

    #[test]
    fn network_must_be_caip2() {
        let mut v = spec_required();
        v["accepts"][0]["network"] = json!("base-sepolia");
        let f = validate_payment_required(&v);
        assert!(f.iter().any(|x| x.check == "SCH-005"), "{f:?}");
        assert_eq!(status(&f, "SCH-005"), Outcome::Fail);
    }

    #[test]
    fn amount_must_be_atomic_integer_string_never_a_decimal() {
        for bad in ["0.01", "1e6", "-5", "010", " 5", "$1"] {
            let mut v = spec_required();
            v["accepts"][0]["amount"] = json!(bad);
            let f = validate_payment_required(&v);
            assert!(
                f.iter()
                    .any(|x| x.check == "SCH-006" && x.severity == crate::Severity::Error),
                "{bad}: {f:?}"
            );
        }
    }

    #[test]
    fn zero_amount_is_a_warning_and_uint256_overflow_an_error() {
        let mut v = spec_required();
        v["accepts"][0]["amount"] = json!("0");
        let f = validate_payment_required(&v);
        assert_eq!(status(&f, "SCH-006"), Outcome::Warn);

        v["accepts"][0]["amount"] =
            json!("115792089237316195423570985008687907853269984665640564039457584007913129639936");
        assert_eq!(
            status(&validate_payment_required(&v), "SCH-006"),
            Outcome::Fail
        );

        // the same number on a non-EVM network is not a uint256 problem
        v["accepts"][0]["network"] = json!("solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1");
        assert!(validate_payment_required(&v)
            .iter()
            .all(|x| x.check != "SCH-006"));
    }

    #[test]
    fn timeout_must_be_a_positive_integer() {
        for bad in [json!(0), json!(-1), json!(1.5)] {
            let mut v = spec_required();
            v["accepts"][0]["maxTimeoutSeconds"] = bad;
            assert_eq!(
                status(&validate_payment_required(&v), "SCH-007"),
                Outcome::Fail
            );
        }
        let mut v = spec_required();
        v["accepts"][0]["maxTimeoutSeconds"] = json!("60");
        assert_eq!(checks(&validate_payment_required(&v)), vec!["SCH-004"]);
        v["accepts"][0]["maxTimeoutSeconds"] = json!(86_401);
        assert_eq!(
            status(&validate_payment_required(&v), "SCH-007"),
            Outcome::Warn
        );
        v["accepts"][0]["maxTimeoutSeconds"] = json!(86_400);
        assert!(validate_payment_required(&v).is_empty());
    }

    #[test]
    fn extra_must_be_an_object_with_typed_reserved_keys() {
        let mut v = spec_required();
        v["accepts"][0]["extra"] = json!("x");
        assert_eq!(checks(&validate_payment_required(&v)), vec!["SCH-008"]);
        v["accepts"][0]["extra"] = Value::Null;
        assert_eq!(checks(&validate_payment_required(&v)), vec!["SCH-008"]);
        v["accepts"][0]["extra"] = json!({"name": "USDC", "version": "2", "paymentFlow": 1});
        assert_eq!(checks(&validate_payment_required(&v)), vec!["SCH-008"]);
    }

    #[test]
    fn evm_exact_requires_the_eip712_domain_only_where_the_spec_says() {
        let mut v = spec_required();
        v["accepts"][0].as_object_mut().unwrap().remove("extra");
        let f = validate_payment_required(&v);
        assert_eq!(f.iter().filter(|x| x.check == "SCH-010").count(), 2);

        // permit2 is conditional on EIP-2612 support: not flagged
        v["accepts"][0]["extra"] = json!({"assetTransferMethod": "permit2"});
        assert!(validate_payment_required(&v).is_empty());
        // non-EVM exact: not flagged
        v["accepts"][0]["extra"] = Value::Null;
        v["accepts"][0].as_object_mut().unwrap().remove("extra");
        v["accepts"][0]["network"] = json!("solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1");
        assert!(validate_payment_required(&v)
            .iter()
            .all(|x| x.check != "SCH-010"));
        // other scheme on EVM: not flagged
        v["accepts"][0]["network"] = json!("eip155:84532");
        v["accepts"][0]["scheme"] = json!("upto");
        assert!(validate_payment_required(&v)
            .iter()
            .all(|x| x.check != "SCH-010"));
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let mut v = spec_required();
        v["futureTop"] = json!({"a": 1});
        v["accepts"][0]["futureOption"] = json!([1, 2]);
        assert!(validate_payment_required(&v).is_empty());
    }

    #[test]
    fn extensions_need_info_and_schema() {
        let mut v = spec_required();
        v["extensions"] = json!({"bazaar": {"info": {}, "schema": {}}});
        assert!(validate_payment_required(&v).is_empty());
        v["extensions"] = json!({"bazaar": {"info": {}}, "other": 3});
        let f = validate_payment_required(&v);
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|x| x.check == "SCH-009"));
    }

    #[test]
    fn payload_requires_accepted_and_object_payload() {
        let f = validate_payment_payload(&json!({"x402Version": 2}));
        assert_eq!(f.len(), 2);
        let f = validate_payment_payload(&json!(["x"]));
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn settlement_pending_must_carry_a_transaction() {
        let base = json!({"success": false, "errorReason": "settlement_pending", "transaction": "", "network": "eip155:2368"});
        let f = validate_settlement_response(&base, "PAY-007");
        assert_eq!(f.len(), 1);
        assert!(f[0].message.contains("settlement_pending"));
        let mut ok = base.clone();
        ok["transaction"] = json!("0xabc");
        assert!(validate_settlement_response(&ok, "PAY-007").is_empty());
    }

    #[test]
    fn settlement_response_field_rules() {
        let f = validate_settlement_response(&json!({}), "PAY-007");
        assert_eq!(f.len(), 3); // success, transaction, network
        let f = validate_settlement_response(
            &json!({"success": "yes", "transaction": 1, "network": "x"}),
            "PAY-007",
        );
        assert_eq!(f.len(), 3);
        // success with an empty hash / failure without a reason are warnings only
        let f = validate_settlement_response(
            &json!({"success": true, "transaction": "", "network": "eip155:1"}),
            "PAY-007",
        );
        assert!(f.iter().all(|x| x.severity == crate::Severity::Warning) && f.len() == 1);
        let f = validate_settlement_response(
            &json!({"success": false, "transaction": "", "network": "eip155:1"}),
            "PAY-007",
        );
        assert!(f.iter().all(|x| x.severity == crate::Severity::Warning) && f.len() == 1);
    }

    fn supported_ok() -> Value {
        json!({
            "kinds": [{"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}],
            "extensions": [],
            "signers": {"eip155:*": ["0xabc"]}
        })
    }

    #[test]
    fn supported_spec_shape_is_clean() {
        assert!(validate_supported(&supported_ok()).is_empty());
    }

    #[test]
    fn supported_required_fields_and_types() {
        for key in ["kinds", "extensions", "signers"] {
            let mut v = supported_ok();
            v.as_object_mut().unwrap().remove(key);
            assert_eq!(checks(&validate_supported(&v)), vec!["FAC-002"], "{key}");
        }
        let mut v = supported_ok();
        v["extensions"] = json!([1]);
        assert_eq!(checks(&validate_supported(&v)), vec!["FAC-002"]);
    }

    #[test]
    fn supported_kinds_are_checked_individually() {
        let mut v = supported_ok();
        v["kinds"] = json!([
            {"x402Version": 2, "scheme": "exact", "network": "solana-devnet"},
            {"x402Version": "2", "scheme": "", "network": "eip155:1"},
            7
        ]);
        let f = validate_supported(&v);
        assert!(
            f.iter()
                .all(|x| x.check == "FAC-003" || x.check == "FAC-005"),
            "{f:?}"
        );
        assert!(f.iter().any(|x| x.path == "kinds[0].network"));
        assert!(f.iter().any(|x| x.path == "kinds[1].scheme"));
        assert!(f.iter().any(|x| x.path == "kinds[2]"));
    }

    #[test]
    fn supported_without_a_v2_kind_is_flagged_but_it_is_a_recommendation() {
        let mut v = supported_ok();
        v["kinds"] = json!([{"x402Version": 1, "scheme": "exact", "network": "eip155:1"}]);
        let f = validate_supported(&v);
        assert_eq!(checks(&f), vec!["FAC-005"]);
        assert_eq!(status(&f, "FAC-005"), Outcome::Warn);
    }

    #[test]
    fn signers_keys_and_values() {
        let mut v = supported_ok();
        v["signers"] = json!({"*": ["a"], "eip155:*": "0xabc", "solana:*": ["a", 1]});
        let f = validate_supported(&v);
        assert_eq!(f.len(), 3);
        assert!(f.iter().all(|x| x.check == "FAC-004"));
    }
}
