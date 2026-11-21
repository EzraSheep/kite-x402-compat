//! x402 V2 wire types (spec section 5 and 7).
//!
//! These types describe *well-formed* objects. Black-box validation of
//! untrusted input is done on `serde_json::Value` in [`crate::validate`] so
//! that every problem can be reported with a precise path; these structs are
//! used afterwards, for building fixtures and for typed access.
//!
//! Unknown fields are ignored on input (forward compatibility), so a typed
//! round trip may drop them. Code that must compare what a server advertised
//! keeps the raw [`serde_json::Value`] instead.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The only protocol version this crate understands.
pub const PROTOCOL_VERSION: u32 = 2;

/// Free-form JSON object used for `extra` and `extensions`.
pub type JsonMap = Map<String, Value>;

/// `ResourceInfo` (spec 5.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInfo {
    /// URL of the protected resource.
    pub url: String,
    /// Human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// MIME type of the expected response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Human-readable service name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Topical tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Icon URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
}

/// `PaymentRequirements` (spec 5.1.2): one way to pay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequirements {
    /// Payment scheme identifier, e.g. `exact`.
    pub scheme: String,
    /// CAIP-2 network identifier.
    pub network: String,
    /// Amount in atomic token units, as a decimal string.
    pub amount: String,
    /// Token contract address or fiat currency code.
    pub asset: String,
    /// Recipient address or role constant.
    pub pay_to: String,
    /// Maximum time allowed for payment completion.
    pub max_timeout_seconds: u64,
    /// Scheme-specific data; `assetTransferMethod` and `paymentFlow` are
    /// reserved by the protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<JsonMap>,
}

/// `PaymentRequired` (spec 5.1): the body of the payment challenge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequired {
    /// Protocol version (must be 2).
    pub x402_version: u32,
    /// Human-readable reason payment is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The protected resource.
    pub resource: ResourceInfo,
    /// Acceptable ways to pay.
    pub accepts: Vec<PaymentRequirements>,
    /// Protocol extensions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<JsonMap>,
}

/// `PaymentPayload` (spec 5.2): what the client sends back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentPayload {
    /// Protocol version.
    pub x402_version: u32,
    /// The resource being accessed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceInfo>,
    /// The option the client chose from `accepts`.
    pub accepted: PaymentRequirements,
    /// Scheme-specific payment data (opaque to this crate).
    pub payload: Value,
    /// Protocol extensions echoed back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<JsonMap>,
}

/// `SettleResponse` (spec 5.3) carried in `PAYMENT-RESPONSE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettlementResponse {
    /// Whether settlement succeeded.
    pub success: bool,
    /// Machine-readable failure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
    /// Human-readable failure explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Payer address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    /// Transaction hash; empty if nothing was broadcast.
    pub transaction: String,
    /// CAIP-2 network.
    pub network: String,
    /// Amount actually settled, in atomic units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// Protocol extensions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<JsonMap>,
}

/// `VerifyResponse` (spec 5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    /// Whether the authorization is valid.
    pub is_valid: bool,
    /// Machine-readable reason for invalidity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
    /// Human-readable explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_message: Option<String>,
    /// Payer address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
}

/// Request body of facilitator `POST /verify` and `POST /settle` (spec 7.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FacilitatorRequest {
    /// Protocol version.
    pub x402_version: u32,
    /// The client's payment payload.
    pub payment_payload: PaymentPayload,
    /// The requirements the payment must satisfy.
    pub payment_requirements: PaymentRequirements,
}

/// One entry of `GET /supported` `kinds` (spec 7.3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupportedKind {
    /// Protocol version of this kind.
    pub x402_version: u32,
    /// Scheme identifier.
    pub scheme: String,
    /// CAIP-2 network.
    pub network: String,
    /// Scheme-specific configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<JsonMap>,
}

/// `GET /supported` response (spec 7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportedResponse {
    /// Supported (version, scheme, network) triples.
    pub kinds: Vec<SupportedKind>,
    /// Implemented extension identifiers.
    pub extensions: Vec<String>,
    /// CAIP-2 pattern -> signer addresses.
    pub signers: BTreeMap<String, Vec<String>>,
}

/// Payment flow models (spec 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PaymentFlow {
    /// verify -> resource -> settle -> respond (the default).
    Authorization,
    /// settle -> resource -> respond.
    Upfront,
    /// settle -> resource -> settle -> respond.
    Escrow,
}

impl PaymentFlow {
    /// All flows defined by spec 6.1.
    pub const ALL: [PaymentFlow; 3] = [Self::Authorization, Self::Upfront, Self::Escrow];

    /// Parses the value of `extra.paymentFlow`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "authorization" => Some(Self::Authorization),
            "upfront" => Some(Self::Upfront),
            "escrow" => Some(Self::Escrow),
            _ => None,
        }
    }

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::Upfront => "upfront",
            Self::Escrow => "escrow",
        }
    }
}

impl fmt::Display for PaymentFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requirements_round_trip_uses_camel_case() {
        let r = PaymentRequirements {
            scheme: "exact".into(),
            network: "eip155:84532".into(),
            amount: "10000".into(),
            asset: "0xabc".into(),
            pay_to: "0xdef".into(),
            max_timeout_seconds: 60,
            extra: None,
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["payTo"], "0xdef");
        assert_eq!(v["maxTimeoutSeconds"], 60);
        assert!(v.get("extra").is_none());
        assert_eq!(serde_json::from_value::<PaymentRequirements>(v).unwrap(), r);
    }

    #[test]
    fn version_field_is_spelled_x402_version() {
        let v = json!({
            "x402Version": 2,
            "resource": {"url": "https://x"},
            "accepts": []
        });
        let pr: PaymentRequired = serde_json::from_value(v).unwrap();
        assert_eq!(pr.x402_version, 2);
        assert!(serde_json::to_value(&pr)
            .unwrap()
            .get("x402Version")
            .is_some());
    }

    #[test]
    fn unknown_fields_are_tolerated() {
        let v = json!({
            "scheme": "exact", "network": "eip155:1", "amount": "1", "asset": "a",
            "payTo": "b", "maxTimeoutSeconds": 5, "futureField": {"x": 1}
        });
        assert!(serde_json::from_value::<PaymentRequirements>(v).is_ok());
    }

    #[test]
    fn flow_parse_is_case_sensitive_and_total_over_known_values() {
        for f in PaymentFlow::ALL {
            assert_eq!(PaymentFlow::parse(f.as_str()), Some(f));
        }
        assert_eq!(PaymentFlow::parse("Authorization"), None);
        assert_eq!(PaymentFlow::parse(""), None);
    }
}
