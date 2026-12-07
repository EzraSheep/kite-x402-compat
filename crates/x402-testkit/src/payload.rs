//! Synthetic payment payloads for the probes.
//!
//! Nothing here is signed or can move funds: the "signature" is a fixed
//! placeholder and the addresses are the all-zero-ish test addresses. They
//! only have to be well-formed enough for a server to parse and forward to the
//! mock facilitator, which accepts or rejects as scripted.

use serde_json::{json, Value};
use x402_core::encode_header;

/// Placeholder payer used in synthetic payloads.
pub const SYNTHETIC_PAYER: &str = "0x0000000000000000000000000000000000000001";

/// Builds a `PaymentPayload` choosing `accepted`.
pub fn synthetic_payload(accepted: &Value, resource_url: &str) -> Value {
    json!({
        "x402Version": 2,
        "resource": {"url": resource_url},
        "accepted": accepted,
        "payload": {
            "signature": "0xSYNTHETIC-NOT-A-REAL-SIGNATURE",
            "authorization": {
                "from": SYNTHETIC_PAYER,
                "to": accepted.get("payTo").cloned().unwrap_or(Value::Null),
                "value": accepted.get("amount").cloned().unwrap_or(Value::Null),
                "validAfter": "0",
                "validBefore": "4102444800",
                "nonce": "0x0000000000000000000000000000000000000000000000000000000000000001"
            }
        }
    })
}

/// The `PAYMENT-SIGNATURE` header value for [`synthetic_payload`].
pub fn synthetic_header(accepted: &Value, resource_url: &str) -> String {
    // Encoding a serde_json::Value cannot fail.
    encode_header(&synthetic_payload(accepted, resource_url)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use x402_core::{decode_header, validate::validate_payment_payload};

    #[test]
    fn synthetic_payload_is_a_valid_payment_payload_and_round_trips() {
        let accepted = json!({
            "scheme": "exact", "network": "eip155:2368", "amount": "1000",
            "asset": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
            "payTo": "0x1111111111111111111111111111111111111111",
            "maxTimeoutSeconds": 60,
            "extra": {"name": "pieUSD", "version": "1"}
        });
        let v = decode_header(&synthetic_header(&accepted, "http://x/paid")).unwrap();
        assert!(validate_payment_payload(&v).is_empty());
        assert_eq!(v["accepted"], accepted);
        assert_eq!(v["payload"]["authorization"]["value"], "1000");
    }

    #[test]
    fn it_is_unmistakably_synthetic() {
        let s = synthetic_payload(&json!({}), "u").to_string();
        assert!(s.contains("NOT-A-REAL-SIGNATURE"));
    }
}
