//! A small x402 V2 resource server with injectable faults.
//!
//! It plays two roles. With no faults it is a conforming implementation of the
//! authorization / upfront / escrow flows, used as the *control* the probes must
//! pass. Each [`Fault`] breaks exactly one behaviour, so a probe can be shown to
//! fail when (and only when) the behaviour is broken: a check that cannot fail
//! proves nothing.
//!
//! The matching rule is the reference-server rule implemented in
//! `x402_core::matching`; the control is therefore a statement of that rule, not
//! independent evidence for it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use serde_json::{json, Map, Value};
use tokio::task::JoinHandle;
use x402_core::matching::{find_matching, MatchConfig};
use x402_core::{decode_header, encode_header, PaymentFlow};
use x402_http::{fetch, ClientConfig, Request, Url};

/// Marker in the paid body, so a probe can tell whether content leaked.
pub const PAID_MARKER: &str = "REFERENCE-PAID-CONTENT";

/// One deliberately broken behaviour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// Ignore the chosen option entirely: always use the first advertised one.
    NoOptionMatching,
    /// Do not compare this top-level field (`scheme`, `network`, `asset`,
    /// `amount`, `payTo`, `maxTimeoutSeconds`).
    IgnoreMatchField(&'static str),
    /// Do not compare `extra` at all.
    IgnoreExtra,
    /// Refuse `accepted` objects that carry extra keys the server did not declare.
    StrictExtra,
    /// Skip the pre-resource facilitator call of the authorization flow.
    SkipVerify,
    /// Serve the resource even when the pre-resource check says no.
    IgnoreVerifyFailure,
    /// Serve the resource when the facilitator errors or answers garbage.
    FailOpenOnVerifyError,
    /// Answer 200 even when the post-resource settle failed.
    IgnoreSettleFailure,
    /// Send the client's `accepted` to the facilitator instead of the server's own option.
    ForwardClientRequirements,
    /// Call settle before verify in the authorization flow.
    SettleBeforeVerify,
    /// Omit `PAYMENT-RESPONSE` on success.
    OmitSettlementHeader,
    /// Send an unparseable `PAYMENT-RESPONSE`.
    GarbageSettlementHeader,
    /// Call the facilitator even for an unpaid request.
    CallFacilitatorWhenUnpaid,
    /// Mark the 402 as publicly cacheable.
    PublicCache,
    /// Refuse every payment with a 402, however valid.
    RefuseAllPayments,
    /// Refuse payments for the advertised option on this network, accept others.
    RefuseNetwork(&'static str),
}

/// Browser-access configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorsMode {
    /// Full configuration (reflected origin, exposed headers, preflight).
    Full,
    /// No CORS headers; the paywall also answers the preflight with 402.
    None,
}

/// Server configuration.
#[derive(Debug, Clone)]
pub struct RefConfig {
    /// Advertised options (raw JSON). `extra.paymentFlow` selects the flow.
    pub options: Vec<Value>,
    /// Base URL of the facilitator the server talks to.
    pub facilitator: Url,
    /// Browser-access behaviour.
    pub cors: CorsMode,
    /// Injected faults.
    pub faults: Vec<Fault>,
    /// How long the server waits for the facilitator.
    pub facilitator_timeout: Duration,
}

impl RefConfig {
    /// A conforming server for `options` using `facilitator`.
    pub fn new(options: Vec<Value>, facilitator: Url) -> Self {
        Self {
            options,
            facilitator,
            cors: CorsMode::Full,
            faults: Vec::new(),
            facilitator_timeout: Duration::from_secs(2),
        }
    }

    /// Adds a fault.
    pub fn with_fault(mut self, f: Fault) -> Self {
        self.faults.push(f);
        self
    }

    /// Sets the CORS mode.
    pub fn with_cors(mut self, m: CorsMode) -> Self {
        self.cors = m;
        self
    }
}

struct Shared {
    cfg: RefConfig,
    resource_url: String,
}

impl Shared {
    fn has(&self, f: &Fault) -> bool {
        self.cfg.faults.contains(f)
    }
}

/// The running server. Dropping it stops it.
#[derive(Debug)]
pub struct RefServer {
    addr: SocketAddr,
    url: Url,
    task: JoinHandle<()>,
}

impl RefServer {
    /// Starts the server on a free loopback port.
    pub async fn start(cfg: RefConfig) -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let url = Url::parse(&format!("http://{addr}/paid")).map_err(std::io::Error::other)?;
        let state = Arc::new(Shared {
            cfg,
            resource_url: url.to_string(),
        });
        let app = Router::new().route("/paid", any(handle)).with_state(state);
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self { addr, url, task })
    }

    /// URL of the protected resource.
    pub fn resource_url(&self) -> Url {
        self.url.clone()
    }

    /// Socket address in use.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for RefServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Why the step before the resource did not clear.
enum Pre {
    /// The facilitator answered and said no.
    Refused(String),
    /// The facilitator could not be asked (transport, HTTP status, bad JSON).
    Facilitator(String),
}

fn flow_of(option: &Value) -> PaymentFlow {
    option
        .pointer("/extra/paymentFlow")
        .and_then(Value::as_str)
        .and_then(PaymentFlow::parse)
        .unwrap_or(PaymentFlow::Authorization)
}

fn set(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        headers.append(HeaderName::from_static(name), v);
    }
}

fn cors_headers(st: &Shared, req: &HeaderMap, preflight: bool, out: &mut HeaderMap) {
    if st.cfg.cors != CorsMode::Full {
        return;
    }
    if let Some(origin) = req.get("origin").and_then(|v| v.to_str().ok()) {
        set(out, "access-control-allow-origin", origin);
        set(out, "vary", "Origin");
    }
    set(
        out,
        "access-control-expose-headers",
        "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
    );
    if preflight {
        set(out, "access-control-allow-methods", "GET, OPTIONS");
        set(
            out,
            "access-control-allow-headers",
            "Content-Type, PAYMENT-SIGNATURE",
        );
        set(out, "access-control-max-age", "600");
    }
}

fn payment_required(st: &Shared, error: &str) -> Value {
    json!({
        "x402Version": 2,
        "error": error,
        "resource": {"url": st.resource_url, "description": "reference resource", "mimeType": "application/json"},
        "accepts": st.cfg.options,
    })
}

fn challenge(st: &Shared, req: &HeaderMap, error: &str, settlement: Option<&Value>) -> Response {
    let mut r = Response::new(axum::body::Body::from(json!({"error": error}).to_string()));
    *r.status_mut() = StatusCode::PAYMENT_REQUIRED;
    let h = r.headers_mut();
    set(h, "content-type", "application/json");
    set(
        h,
        "payment-required",
        &encode_header(&payment_required(st, error)).unwrap_or_default(),
    );
    if let Some(s) = settlement {
        set(h, "payment-response", &encode_header(s).unwrap_or_default());
    }
    if st.has(&Fault::PublicCache) {
        set(h, "cache-control", "public, max-age=3600");
    }
    cors_headers(st, req, false, h);
    r
}

fn plain(status: StatusCode, body: Value, st: &Shared, req: &HeaderMap) -> Response {
    let mut r = Response::new(axum::body::Body::from(body.to_string()));
    *r.status_mut() = status;
    set(r.headers_mut(), "content-type", "application/json");
    cors_headers(st, req, false, r.headers_mut());
    r
}

async fn call_facilitator(st: &Shared, endpoint: &str, body: &Value) -> Result<Value, String> {
    let cfg = ClientConfig {
        allow_local: true,
        timeout: st.cfg.facilitator_timeout,
        max_redirects: 0,
        ..ClientConfig::default()
    };
    let url = st
        .cfg
        .facilitator
        .join(endpoint)
        .map_err(|e| e.to_string())?;
    let req = Request::new(Method::POST, url)
        .header("content-type", "application/json")
        .body(body.to_string().into_bytes());
    let resp = fetch(&cfg, req).await.map_err(|e| e.to_string())?;
    if resp.status != 200 {
        return Err(format!("facilitator answered HTTP {}", resp.status));
    }
    serde_json::from_slice(&resp.body)
        .map_err(|e| format!("facilitator answered invalid JSON: {e}"))
}

fn matches_with_faults(st: &Shared, accepted: &Value) -> Option<usize> {
    if st.has(&Fault::NoOptionMatching) {
        return if st.cfg.options.is_empty() {
            None
        } else {
            Some(0)
        };
    }
    let mut options = st.cfg.options.clone();
    let mut accepted = accepted.clone();
    let strip = |v: &mut Value, key: &str| {
        if let Some(o) = v.as_object_mut() {
            o.remove(key);
        }
    };
    for f in &st.cfg.faults {
        match f {
            Fault::IgnoreMatchField(k) => {
                options.iter_mut().for_each(|o| strip(o, k));
                strip(&mut accepted, k);
            }
            Fault::IgnoreExtra => {
                options.iter_mut().for_each(|o| strip(o, "extra"));
                strip(&mut accepted, "extra");
            }
            _ => {}
        }
    }
    let idx = find_matching(&options, &accepted, &MatchConfig::default())?;
    if st.has(&Fault::StrictExtra) {
        let declared: Map<String, Value> = st.cfg.options[idx]
            .get("extra")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let given = accepted.get("extra").and_then(Value::as_object);
        if given.is_some_and(|g| g.keys().any(|k| !declared.contains_key(k))) {
            return None;
        }
    }
    Some(idx)
}

fn paid_response(st: &Shared, req: &HeaderMap, settlement: Option<&Value>) -> Response {
    let mut r = Response::new(axum::body::Body::from(
        json!({"data": PAID_MARKER}).to_string(),
    ));
    let h = r.headers_mut();
    set(h, "content-type", "application/json");
    if let Some(s) = settlement {
        if st.has(&Fault::GarbageSettlementHeader) {
            set(h, "payment-response", "this is not base64!");
        } else if !st.has(&Fault::OmitSettlementHeader) {
            set(h, "payment-response", &encode_header(s).unwrap_or_default());
        }
    }
    cors_headers(st, req, false, h);
    r
}

async fn handle(State(st): State<Arc<Shared>>, method: Method, headers: HeaderMap) -> Response {
    if method == Method::OPTIONS {
        if st.cfg.cors == CorsMode::Full {
            let mut r = Response::new(axum::body::Body::empty());
            *r.status_mut() = StatusCode::NO_CONTENT;
            cors_headers(&st, &headers, true, r.headers_mut());
            return r;
        }
        return challenge(&st, &headers, "payment required", None);
    }

    let Some(raw) = headers
        .get("payment-signature")
        .and_then(|v| v.to_str().ok())
    else {
        if st.has(&Fault::CallFacilitatorWhenUnpaid) {
            let _ = call_facilitator(&st, "verify", &json!({})).await;
        }
        return challenge(&st, &headers, "payment required", None);
    };
    let payload = match decode_header(raw) {
        Ok(p) => p,
        Err(e) => {
            return plain(
                StatusCode::BAD_REQUEST,
                json!({"error": format!("invalid PAYMENT-SIGNATURE: {e}")}),
                &st,
                &headers,
            )
        }
    };
    if st.has(&Fault::RefuseAllPayments) {
        return challenge(&st, &headers, "payments are disabled", None);
    }
    let Some(accepted) = payload.get("accepted") else {
        return plain(
            StatusCode::BAD_REQUEST,
            json!({"error": "PaymentPayload has no `accepted`"}),
            &st,
            &headers,
        );
    };
    let Some(idx) = matches_with_faults(&st, accepted) else {
        return challenge(&st, &headers, "no matching payment requirements", None);
    };
    let own = st.cfg.options[idx].clone();
    if st.cfg.faults.iter().any(|f| matches!(f, Fault::RefuseNetwork(n) if own.get("network").and_then(Value::as_str) == Some(*n))) {
        return challenge(&st, &headers, "payments for this option are disabled", None);
    }
    let requirements = if st.has(&Fault::ForwardClientRequirements) {
        accepted.clone()
    } else {
        own.clone()
    };
    let body =
        json!({"x402Version": 2, "paymentPayload": payload, "paymentRequirements": requirements});
    let flow = flow_of(&own);

    // Step before the resource runs.
    let pre: Result<(), Pre> = match flow {
        PaymentFlow::Authorization if st.has(&Fault::SettleBeforeVerify) => {
            let _ = call_facilitator(&st, "settle", &body).await;
            check_verify(call_facilitator(&st, "verify", &body).await)
        }
        PaymentFlow::Authorization if st.has(&Fault::SkipVerify) => Ok(()),
        PaymentFlow::Authorization => check_verify(call_facilitator(&st, "verify", &body).await),
        PaymentFlow::Upfront | PaymentFlow::Escrow => {
            match call_facilitator(&st, "settle", &body).await {
                Ok(v) if v.get("success").and_then(Value::as_bool) == Some(true) => Ok(()),
                Ok(v) => Err(Pre::Refused(format!(
                    "settle refused: {}",
                    reason(&v, "errorReason")
                ))),
                Err(e) => Err(Pre::Facilitator(e)),
            }
        }
    };
    match pre {
        Ok(()) => {}
        Err(Pre::Refused(_)) if st.has(&Fault::IgnoreVerifyFailure) => {}
        Err(Pre::Facilitator(_)) if st.has(&Fault::FailOpenOnVerifyError) => {}
        Err(Pre::Refused(msg)) => return challenge(&st, &headers, &msg, None),
        Err(Pre::Facilitator(msg)) => {
            return plain(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": msg}),
                &st,
                &headers,
            )
        }
    }

    // The resource runs here (nothing to compute in the reference server).
    // Step after the resource.
    let settlement = match flow {
        PaymentFlow::Upfront => Ok(
            json!({"success": true, "transaction": "0xUPFRONT", "network": own.get("network").cloned().unwrap_or(Value::Null)}),
        ),
        _ => call_facilitator(&st, "settle", &body).await,
    };
    match settlement {
        Ok(v) if v.get("success").and_then(Value::as_bool) == Some(true) => {
            paid_response(&st, &headers, Some(&v))
        }
        Ok(_) if st.has(&Fault::IgnoreSettleFailure) => paid_response(&st, &headers, None),
        Ok(v) => challenge(&st, &headers, "settlement failed", Some(&v)),
        Err(_) if st.has(&Fault::IgnoreSettleFailure) => paid_response(&st, &headers, None),
        Err(e) => plain(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": e}),
            &st,
            &headers,
        ),
    }
}

fn reason(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned()
}

fn check_verify(r: Result<Value, String>) -> Result<(), Pre> {
    match r {
        Ok(v) if v.get("isValid").and_then(Value::as_bool) == Some(true) => Ok(()),
        Ok(v) => Err(Pre::Refused(format!(
            "verification failed: {}",
            reason(&v, "invalidReason")
        ))),
        Err(e) => Err(Pre::Facilitator(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_facilitator::{supported_for_options, Behavior, Endpoint, MockFacilitator};
    use crate::payload::synthetic_header;
    use x402_core::matching::json_eq;
    use x402_http::Response;
    use x402_report::Status;

    fn opt(flow: Option<&str>) -> Value {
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

    struct Rig {
        fac: MockFacilitator,
        srv: RefServer,
        options: Vec<Value>,
    }

    async fn rig(options: Vec<Value>, tweak: impl FnOnce(RefConfig) -> RefConfig) -> Rig {
        let fac = MockFacilitator::start_ephemeral(supported_for_options(&options))
            .await
            .unwrap();
        let mut cfg = RefConfig::new(options.clone(), fac.url());
        cfg.facilitator_timeout = Duration::from_millis(400);
        let srv = RefServer::start(tweak(cfg)).await.unwrap();
        Rig { fac, srv, options }
    }

    fn client() -> ClientConfig {
        ClientConfig {
            allow_local: true,
            timeout: Duration::from_secs(5),
            ..ClientConfig::default()
        }
    }

    async fn unpaid(r: &Rig) -> Response {
        fetch(&client(), Request::get(r.srv.resource_url()))
            .await
            .unwrap()
    }

    async fn pay(r: &Rig, accepted: &Value) -> Response {
        let h = synthetic_header(accepted, r.srv.resource_url().as_str());
        fetch(
            &client(),
            Request::get(r.srv.resource_url()).header("payment-signature", &h),
        )
        .await
        .unwrap()
    }

    fn served(r: &Response) -> bool {
        r.status == 200 && String::from_utf8_lossy(&r.body).contains(PAID_MARKER)
    }

    fn sequence(r: &Rig) -> Vec<Endpoint> {
        r.fac.payment_calls().iter().map(|c| c.endpoint).collect()
    }

    #[tokio::test]
    async fn the_control_passes_the_resource_cors_and_cache_checks() {
        let r = rig(vec![opt(None)], |c| c).await;
        let opts = x402_http::ResourceOptions {
            client: client(),
            ..Default::default()
        };
        let i = x402_http::inspect_resource(&r.srv.resource_url(), &opts).await;
        for res in &i.results {
            assert!(
                matches!(res.status, Status::Pass | Status::Skip),
                "{} {:?} {}",
                res.id,
                res.status,
                res.message
            );
        }
        let origin = "https://app.example";
        let copts = x402_http::cors::CorsOptions {
            origin: origin.into(),
            method: x402_http::Method::GET,
            extra_request_headers: vec![],
        };
        let cors = x402_http::cors::inspect_cors(&r.srv.resource_url(), &client(), &copts).await;
        assert!(cors.iter().all(|c| c.status == Status::Pass), "{cors:?}");
    }

    #[tokio::test]
    async fn authorization_flow_verifies_then_settles_with_its_own_requirements() {
        let r = rig(vec![opt(None)], |c| c).await;
        let resp = pay(&r, &r.options[0]).await;
        assert!(served(&resp));
        assert_eq!(sequence(&r), [Endpoint::Verify, Endpoint::Settle]);
        let verify = &r.fac.payment_calls()[0].body;
        assert!(json_eq(&verify["paymentRequirements"], &r.options[0]));
        let settlement =
            x402_core::decode_header(resp.header("payment-response").unwrap()).unwrap();
        assert!(
            x402_core::validate::validate_settlement_response(&settlement, "PAY-007").is_empty()
        );
        assert_eq!(settlement["success"], true);
    }

    #[tokio::test]
    async fn upfront_settles_once_and_escrow_settles_around_the_resource() {
        let r = rig(vec![opt(Some("upfront"))], |c| c).await;
        assert!(served(&pay(&r, &r.options[0]).await));
        assert_eq!(sequence(&r), [Endpoint::Settle]);
        let r = rig(vec![opt(Some("escrow"))], |c| c).await;
        assert!(served(&pay(&r, &r.options[0]).await));
        assert_eq!(sequence(&r), [Endpoint::Settle, Endpoint::Settle]);
    }

    #[tokio::test]
    async fn a_refused_verification_blocks_the_resource_and_never_settles() {
        let r = rig(vec![opt(None)], |c| c).await;
        r.fac
            .set_verify(Behavior::Reject("invalid_signature".into()));
        let resp = pay(&r, &r.options[0]).await;
        assert_eq!(resp.status, 402);
        assert!(!String::from_utf8_lossy(&resp.body).contains(PAID_MARKER));
        assert_eq!(sequence(&r), [Endpoint::Verify]);
    }

    #[tokio::test]
    async fn a_failed_settle_is_a_402_with_a_failure_settlement_header() {
        let r = rig(vec![opt(None)], |c| c).await;
        r.fac
            .set_settle(Behavior::Reject("insufficient_funds".into()));
        let resp = pay(&r, &r.options[0]).await;
        assert_eq!(resp.status, 402);
        assert!(!String::from_utf8_lossy(&resp.body).contains(PAID_MARKER));
        let s = x402_core::decode_header(resp.header("payment-response").unwrap()).unwrap();
        assert_eq!(
            (s["success"].clone(), s["errorReason"].clone()),
            (json!(false), json!("insufficient_funds"))
        );
    }

    #[tokio::test]
    async fn facilitator_errors_and_hangs_fail_closed_with_500() {
        for b in [Behavior::Status(503), Behavior::InvalidJson, Behavior::Hang] {
            let r = rig(vec![opt(None)], |c| c).await;
            r.fac.set_verify(b.clone());
            let resp = pay(&r, &r.options[0]).await;
            assert_eq!(resp.status, 500, "{b:?}");
            assert!(
                !String::from_utf8_lossy(&resp.body).contains(PAID_MARKER),
                "{b:?}"
            );
            assert_eq!(sequence(&r), [Endpoint::Verify]);
        }
    }

    #[tokio::test]
    async fn a_mutated_accepted_is_refused_before_the_facilitator_is_asked() {
        let r = rig(vec![opt(None)], |c| c).await;
        let mut lower = r.options[0].clone();
        lower["amount"] = json!("1");
        assert_eq!(pay(&r, &lower).await.status, 402);
        assert!(r.fac.payment_calls().is_empty());
        let mut additive = r.options[0].clone();
        additive["extra"]["hint"] = json!("x");
        assert!(
            served(&pay(&r, &additive).await),
            "additive extra keys are accepted (reference rule)"
        );
    }

    #[tokio::test]
    async fn malformed_signature_headers_are_400() {
        let r = rig(vec![opt(None)], |c| c).await;
        let resp = fetch(
            &client(),
            Request::get(r.srv.resource_url()).header("payment-signature", "!!!"),
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 400);
    }

    #[tokio::test]
    async fn the_server_picks_the_matching_option_among_several() {
        let mut second = opt(None);
        second["network"] = json!("eip155:2366");
        second["amount"] = json!("5");
        let r = rig(vec![opt(None), second.clone()], |c| c).await;
        assert!(served(&pay(&r, &second).await));
        let verify = &r.fac.payment_calls()[0].body;
        assert!(json_eq(&verify["paymentRequirements"], &second));
    }

    #[tokio::test]
    async fn without_cors_the_preflight_hits_the_paywall() {
        let r = rig(vec![opt(None)], |c| c.with_cors(CorsMode::None)).await;
        let resp = fetch(
            &client(),
            Request::new(Method::OPTIONS, r.srv.resource_url())
                .header("origin", "https://a.example"),
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 402);
        assert!(resp.header("access-control-allow-origin").is_none());
    }

    // ---- each fault breaks exactly the behaviour it names ----

    async fn faulty(f: Fault) -> Rig {
        rig(vec![opt(None)], |c| c.with_fault(f)).await
    }

    #[tokio::test]
    async fn matching_faults_let_exactly_their_mutation_through() {
        let r = faulty(Fault::NoOptionMatching).await;
        let mut m = r.options[0].clone();
        m["network"] = json!("eip155:999999999");
        assert!(served(&pay(&r, &m).await));

        let r = faulty(Fault::IgnoreMatchField("amount")).await;
        let mut m = r.options[0].clone();
        m["amount"] = json!("1");
        assert!(served(&pay(&r, &m).await));
        let mut other = r.options[0].clone();
        other["payTo"] = json!("0x2222222222222222222222222222222222222222");
        assert_eq!(
            pay(&r, &other).await.status,
            402,
            "only the named field is ignored"
        );

        let r = faulty(Fault::IgnoreExtra).await;
        let mut m = r.options[0].clone();
        m["extra"]["name"] = json!("changed");
        assert!(served(&pay(&r, &m).await));

        let r = faulty(Fault::StrictExtra).await;
        let mut m = r.options[0].clone();
        m["extra"]["hint"] = json!("x");
        assert_eq!(pay(&r, &m).await.status, 402);
        assert!(served(&pay(&r, &r.options[0]).await));
    }

    #[tokio::test]
    async fn lifecycle_faults_break_only_their_step() {
        let r = faulty(Fault::SkipVerify).await;
        assert!(served(&pay(&r, &r.options[0]).await));
        assert_eq!(sequence(&r), [Endpoint::Settle]);

        let r = faulty(Fault::IgnoreVerifyFailure).await;
        r.fac.set_verify(Behavior::Reject("x".into()));
        assert!(served(&pay(&r, &r.options[0]).await));

        let r = faulty(Fault::FailOpenOnVerifyError).await;
        r.fac.set_verify(Behavior::Status(500));
        assert!(served(&pay(&r, &r.options[0]).await));
        r.fac.set_verify(Behavior::Reject("x".into()));
        assert_eq!(
            pay(&r, &r.options[0]).await.status,
            402,
            "a refusal still blocks"
        );

        let r = faulty(Fault::IgnoreSettleFailure).await;
        r.fac.set_settle(Behavior::Reject("x".into()));
        assert!(served(&pay(&r, &r.options[0]).await));

        let r = faulty(Fault::SettleBeforeVerify).await;
        assert!(served(&pay(&r, &r.options[0]).await));
        assert_eq!(
            sequence(&r),
            [Endpoint::Settle, Endpoint::Verify, Endpoint::Settle]
        );
    }

    #[tokio::test]
    async fn refusal_faults_block_payment_for_everything_or_one_option() {
        let r = faulty(Fault::RefuseAllPayments).await;
        assert_eq!(pay(&r, &r.options[0]).await.status, 402);
        assert!(r.fac.payment_calls().is_empty());

        let mut second = opt(None);
        second["network"] = json!("eip155:2366");
        let r = rig(vec![opt(None), second.clone()], |c| {
            c.with_fault(Fault::RefuseNetwork("eip155:2366"))
        })
        .await;
        assert!(served(&pay(&r, &r.options[0]).await));
        assert_eq!(pay(&r, &second).await.status, 402);
    }

    #[tokio::test]
    async fn forwarding_the_clients_requirements_is_observable_at_the_facilitator() {
        let r = faulty(Fault::ForwardClientRequirements).await;
        let mut accepted = r.options[0].clone();
        accepted["extra"]["hint"] = json!("client-added");
        assert!(served(&pay(&r, &accepted).await));
        let forwarded = &r.fac.payment_calls()[0].body["paymentRequirements"];
        assert!(json_eq(forwarded, &accepted) && !json_eq(forwarded, &r.options[0]));
    }

    #[tokio::test]
    async fn response_header_and_cache_and_unpaid_faults() {
        let r = faulty(Fault::OmitSettlementHeader).await;
        assert!(pay(&r, &r.options[0])
            .await
            .header("payment-response")
            .is_none());

        let r = faulty(Fault::GarbageSettlementHeader).await;
        let resp = pay(&r, &r.options[0]).await;
        assert!(x402_core::decode_header(resp.header("payment-response").unwrap()).is_err());

        let r = faulty(Fault::PublicCache).await;
        assert!(unpaid(&r)
            .await
            .header("cache-control")
            .unwrap()
            .contains("public"));

        let r = faulty(Fault::CallFacilitatorWhenUnpaid).await;
        unpaid(&r).await;
        assert_eq!(sequence(&r), [Endpoint::Verify]);
    }
}
