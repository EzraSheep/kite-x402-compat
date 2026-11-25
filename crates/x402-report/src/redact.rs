use serde_json::Value;

/// Keys whose values are never written to a report (compared case-insensitively).
const SENSITIVE_KEYS: &[&str] = &[
    "signature",
    "authorization",
    "privatekey",
    "private_key",
    "secret",
    "apikey",
    "api_key",
    "mnemonic",
    "seed",
];

const MASK: &str = "[redacted]";

/// Returns a copy of `value` with the values of sensitive keys masked at any
/// depth. Structure and non-sensitive values are preserved.
pub fn redact(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let hide = SENSITIVE_KEYS.iter().any(|s| k.eq_ignore_ascii_case(s));
                    (
                        k.clone(),
                        if hide {
                            Value::String(MASK.into())
                        } else {
                            redact(v)
                        },
                    )
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(redact).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_sensitive_keys_at_any_depth_case_insensitively() {
        let v = json!({
            "payload": {"signature": "0xdeadbeef", "authorization": {"nonce": "1"}},
            "list": [{"PrivateKey": "k"}, {"ok": 1}],
            "amount": "10"
        });
        let r = redact(&v);
        assert_eq!(r["payload"]["signature"], MASK);
        assert_eq!(r["payload"]["authorization"], MASK);
        assert_eq!(r["list"][0]["PrivateKey"], MASK);
        assert_eq!(r["list"][1]["ok"], 1);
        assert_eq!(r["amount"], "10");
        assert!(!r.to_string().contains("deadbeef"));
    }

    #[test]
    fn leaves_scalars_and_unrelated_values_alone() {
        assert_eq!(redact(&json!("signature")), json!("signature"));
        assert_eq!(redact(&json!(null)), json!(null));
    }
}
