//! Static analysis of the `accepts` list itself (OPT-001 ... OPT-003).
//!
//! These rules are not in the spec: they flag lists that make option
//! selection ambiguous. They are recommendations, so the catalogue levels them
//! `recommended` and the findings only ever warn.

use serde_json::Value;

use crate::finding::Finding;
use crate::matching::json_eq;
use crate::types::PaymentFlow;

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// Analyses the options of a `PaymentRequired`. Entries that are not objects
/// are skipped (they are reported by the schema validators).
pub fn analyze_accepts(accepts: &[Value]) -> Vec<Finding> {
    let mut out = Vec::new();

    for j in 0..accepts.len() {
        for i in 0..j {
            let (a, b) = (&accepts[i], &accepts[j]);
            if !a.is_object() || !b.is_object() {
                continue;
            }
            if json_eq(a, b) {
                out.push(Finding::error(
                    "OPT-001",
                    format!("accepts[{j}]"),
                    format!("identical to accepts[{i}]"),
                ));
                continue;
            }
            let same_slot = ["scheme", "network", "asset", "payTo"]
                .iter()
                .all(|k| text(a, k).is_some() && text(a, k) == text(b, k));
            if same_slot && text(a, "amount") != text(b, "amount") {
                out.push(Finding::error(
                    "OPT-002",
                    format!("accepts[{j}]"),
                    format!(
                        "same scheme/network/asset/payTo as accepts[{i}] but amount {} vs {}; \
                         a server that picks the first match makes the price depend on order",
                        text(b, "amount").unwrap_or("?"),
                        text(a, "amount").unwrap_or("?")
                    ),
                ));
            }
        }
    }

    for (i, opt) in accepts.iter().enumerate() {
        if let Some(flow) = opt
            .get("extra")
            .and_then(|e| e.get("paymentFlow"))
            .and_then(Value::as_str)
        {
            if PaymentFlow::parse(flow).is_none() {
                out.push(Finding::error(
                    "OPT-003",
                    format!("accepts[{i}].extra.paymentFlow"),
                    format!("unknown payment flow {flow:?}; clients must skip options they do not understand"),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn o(network: &str, amount: &str) -> Value {
        json!({"scheme": "exact", "network": network, "amount": amount,
               "asset": "0xabc", "payTo": "0xdef", "maxTimeoutSeconds": 60})
    }

    #[test]
    fn distinct_options_are_clean() {
        let l = vec![
            o("eip155:2368", "1000"),
            o("eip155:2366", "1000"),
            o("eip155:2368", "5"),
        ];
        // third has the same slot as the first with a different amount -> OPT-002
        let f = analyze_accepts(&l);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].check, "OPT-002");
        assert!(analyze_accepts(&l[..2]).is_empty());
        assert!(analyze_accepts(&[]).is_empty());
        assert!(analyze_accepts(&l[..1]).is_empty());
    }

    #[test]
    fn exact_duplicates_are_reported_once_per_pair_and_not_as_ambiguous() {
        let l = vec![
            o("eip155:2368", "1000"),
            o("eip155:2368", "1000"),
            o("eip155:2368", "1000"),
        ];
        let f = analyze_accepts(&l);
        assert_eq!(f.len(), 3); // (0,1) (0,2) (1,2)
        assert!(f.iter().all(|x| x.check == "OPT-001"));
        assert_eq!(f[0].path, "accepts[1]");
    }

    #[test]
    fn duplicates_ignore_key_order_and_number_representation() {
        let a = o("eip155:2368", "1");
        let mut b = a.clone();
        b["maxTimeoutSeconds"] = json!(60.0);
        assert_eq!(analyze_accepts(&[a, b])[0].check, "OPT-001");
    }

    #[test]
    fn different_payto_or_asset_is_a_different_slot() {
        let a = o("eip155:2368", "1");
        let mut b = a.clone();
        b["payTo"] = json!("0xother");
        let mut c = a.clone();
        c["asset"] = json!("0xtoken2");
        c["amount"] = json!("9");
        assert!(analyze_accepts(&[a, b, c]).is_empty());
    }

    #[test]
    fn unknown_payment_flow_is_flagged_known_ones_are_not() {
        let mut known = o("eip155:2368", "1");
        known["extra"] = json!({"paymentFlow": "upfront"});
        let mut unknown = o("eip155:2366", "1");
        unknown["extra"] = json!({"paymentFlow": "streaming"});
        let f = analyze_accepts(&[known, unknown]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].check, "OPT-003");
        assert_eq!(f[0].path, "accepts[1].extra.paymentFlow");
    }

    #[test]
    fn non_object_entries_are_skipped_without_panicking() {
        let l = vec![json!("x"), json!(null), o("eip155:2368", "1"), json!([1])];
        assert!(analyze_accepts(&l).is_empty());
    }
}
