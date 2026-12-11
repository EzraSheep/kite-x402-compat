//! Plumbing shared by the active probes.

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use x402_core::catalog::lookup;
use x402_core::validate::validate_payment_required;
use x402_core::{decode_header, encode_header};
use x402_http::{fetch, ClientConfig, FetchError, Method, Request, Url};
use x402_report::{Status, TestResult};

use crate::mock_facilitator::{Call, MockFacilitator};
use crate::payload::synthetic_payload_with_nonce;

static NONCE: AtomicU64 = AtomicU64::new(0x1000);

/// A nonce no earlier probe request used in this process.
pub(crate) fn next_nonce() -> u64 {
    NONCE.fetch_add(1, Ordering::SeqCst)
}

/// Whether a status means "the resource was served".
pub(crate) fn served(status: u16) -> bool {
    (200..300).contains(&status)
}

/// What came back for one synthetic payment.
#[derive(Debug)]
pub(crate) struct Sent {
    pub status: u16,
    /// Raw `PAYMENT-RESPONSE` header value, if any.
    pub payment_response: Option<String>,
    /// The `PaymentPayload` that was sent.
    pub payload: Value,
    /// Facilitator `/verify` and `/settle` calls made while handling it.
    pub calls: Vec<Call>,
}

/// Sends one synthetic payment choosing `accepted`. The caller prepares the
/// double (reset, clear, script) beforehand; this only sends and reads.
pub(crate) async fn send_synthetic(
    resource: &Url,
    method: &Method,
    client: &ClientConfig,
    fac: &MockFacilitator,
    accepted: &Value,
) -> Result<Sent, FetchError> {
    let payload = synthetic_payload_with_nonce(accepted, resource.as_str(), next_nonce());
    let header = encode_header(&payload).unwrap_or_default();
    let req = Request::new(method.clone(), resource.clone()).header("payment-signature", &header);
    let resp = fetch(client, req).await?;
    Ok(Sent {
        status: resp.status,
        payment_response: resp.header("payment-response").map(str::to_owned),
        payload,
        calls: fac.payment_calls(),
    })
}

/// Reads the advertised options of an unpaid request. Refuses a challenge that
/// does not validate: probing a broken challenge would prove nothing.
pub(crate) async fn read_challenge(
    resource: &Url,
    method: &Method,
    client: &ClientConfig,
) -> Result<Vec<Value>, String> {
    let resp = fetch(client, Request::new(method.clone(), resource.clone()))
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

/// A result for an ID missing from the catalogue. The IDs used by the probes
/// are constants that tests check, so this exists only to avoid a panic path.
pub(crate) fn internal_error(id: &str) -> TestResult {
    TestResult {
        id: id.to_owned(),
        name: "unknown check".to_owned(),
        category: String::new(),
        level: "normative".to_owned(),
        status: Status::Error,
        message: format!("internal error: {id} is not in the catalogue"),
        details: Vec::new(),
        expected: None,
        actual: None,
        spec_ref: String::new(),
    }
}

/// Appends a SKIP result with `reason` for each of `ids`.
pub(crate) fn skip_from(results: &mut Vec<TestResult>, ids: &[&str], reason: &str) {
    for id in ids {
        results
            .push(lookup(id).map_or_else(|| internal_error(id), |m| TestResult::skip(m, reason)));
    }
}

/// An ERROR result carrying a transport failure.
pub(crate) fn error_result(id: &str, e: &FetchError) -> TestResult {
    lookup(id).map_or_else(
        || internal_error(id),
        |m| TestResult::error(m, e.to_string()),
    )
}
