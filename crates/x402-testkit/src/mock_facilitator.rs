//! A scriptable facilitator double on a loopback port.
//!
//! The resource server under test is pointed at this instead of a real
//! facilitator, so the probes can control what `/verify` and `/settle` answer
//! and observe the order and content of the calls the server makes. It never
//! touches a chain and signs nothing.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};
use tokio::task::JoinHandle;
use x402_http::Url;

/// Which facilitator endpoint was called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    /// `GET /supported`.
    Supported,
    /// `POST /verify`.
    Verify,
    /// `POST /settle`.
    Settle,
}

/// One recorded request.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    /// Position in the global call order, starting at 1.
    pub seq: u64,
    /// Endpoint called.
    pub endpoint: Endpoint,
    /// Parsed request body (`Null` for `GET` or an unparseable body).
    pub body: Value,
}

/// What the double answers for `/verify` or `/settle`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Behavior {
    /// Success (`isValid: true` / `success: true`).
    Ok,
    /// A well-formed refusal with this reason (HTTP 200, as the spec defines).
    Reject(String),
    /// `/settle` only: `success: false, errorReason: settlement_pending` with a
    /// transaction hash.
    SettlementPending,
    /// A bare HTTP error status with a small JSON body.
    Status(u16),
    /// HTTP 200 with a body that is not JSON.
    InvalidJson,
    /// Wait, then answer as `Ok`.
    Delay(Duration),
    /// Never answer (the connection stays open).
    Hang,
}

#[derive(Debug)]
struct Script {
    default: Behavior,
    queue: VecDeque<Behavior>,
}

impl Script {
    fn new() -> Self {
        Self {
            default: Behavior::Ok,
            queue: VecDeque::new(),
        }
    }

    fn next(&mut self) -> Behavior {
        self.queue
            .pop_front()
            .unwrap_or_else(|| self.default.clone())
    }
}

#[derive(Debug)]
struct Inner {
    calls: Vec<Call>,
    verify: Script,
    settle: Script,
    supported: Value,
}

#[derive(Debug)]
struct Shared {
    inner: Mutex<Inner>,
    seq: AtomicU64,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A poisoned lock only means another test thread panicked; the data is still usable.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn record(&self, endpoint: Endpoint, body: Value) {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.lock().calls.push(Call {
            seq,
            endpoint,
            body,
        });
    }
}

/// The running double. Dropping it stops the server.
#[derive(Debug)]
pub struct MockFacilitator {
    addr: SocketAddr,
    url: Url,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

/// Builds a `/supported` body advertising every (scheme, network) in
/// `options`, so the target accepts whatever it itself advertised.
pub fn supported_for_options(options: &[Value]) -> Value {
    let mut kinds: Vec<Value> = Vec::new();
    let mut namespaces: Vec<String> = Vec::new();
    for o in options {
        let (Some(scheme), Some(network)) = (
            o.get("scheme").and_then(Value::as_str),
            o.get("network").and_then(Value::as_str),
        ) else {
            continue;
        };
        let kind = json!({"x402Version": 2, "scheme": scheme, "network": network});
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
        if let Some((ns, _)) = network.split_once(':') {
            if !namespaces.iter().any(|n| n == ns) {
                namespaces.push(ns.to_owned());
            }
        }
    }
    let signers: serde_json::Map<String, Value> = namespaces
        .into_iter()
        .map(|ns| (format!("{ns}:*"), json!(["0xMOCKSIGNER"])))
        .collect();
    json!({"kinds": kinds, "extensions": [], "signers": signers})
}

fn body_json(bytes: &Bytes) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

fn json_response(status: StatusCode, v: &Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        v.to_string(),
    )
        .into_response()
}

async fn answer_verify(sh: &Shared, req: &Value) -> Response {
    let b = sh.lock().verify.next();
    let payer = req
        .pointer("/paymentPayload/payload/authorization/from")
        .cloned()
        .unwrap_or_else(|| json!("0xMOCKPAYER"));
    match b {
        Behavior::Ok => json_response(StatusCode::OK, &json!({"isValid": true, "payer": payer})),
        Behavior::Delay(d) => {
            tokio::time::sleep(d).await;
            json_response(StatusCode::OK, &json!({"isValid": true, "payer": payer}))
        }
        Behavior::Reject(r) => json_response(
            StatusCode::OK,
            &json!({"isValid": false, "invalidReason": r, "invalidMessage": "rejected by the scripted facilitator"}),
        ),
        other => generic(other).await,
    }
}

async fn answer_settle(sh: &Shared, req: &Value) -> Response {
    let b = sh.lock().settle.next();
    let network = req
        .pointer("/paymentRequirements/network")
        .cloned()
        .unwrap_or_else(|| json!("eip155:1"));
    let payer = json!("0xMOCKPAYER");
    let ok = |_: ()| json!({"success": true, "transaction": "0xMOCKTX", "network": network, "payer": payer});
    match b {
        Behavior::Ok => json_response(StatusCode::OK, &ok(())),
        Behavior::Delay(d) => {
            tokio::time::sleep(d).await;
            json_response(StatusCode::OK, &ok(()))
        }
        Behavior::Reject(r) => json_response(
            StatusCode::OK,
            &json!({"success": false, "errorReason": r, "transaction": "", "network": network, "payer": payer}),
        ),
        Behavior::SettlementPending => json_response(
            StatusCode::OK,
            &json!({"success": false, "errorReason": "settlement_pending", "transaction": "0xMOCKPENDINGTX", "network": network, "payer": payer}),
        ),
        other => generic(other).await,
    }
}

/// Behaviours that do not depend on the endpoint.
async fn generic(b: Behavior) -> Response {
    match b {
        Behavior::Status(code) => json_response(
            StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            &json!({"error": "scripted failure"}),
        ),
        Behavior::InvalidJson => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            "this is not json",
        )
            .into_response(),
        Behavior::Hang => {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            StatusCode::GATEWAY_TIMEOUT.into_response()
        }
        // Ok / Delay / Reject / SettlementPending are handled by the callers.
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn supported(State(sh): State<Arc<Shared>>) -> Response {
    sh.record(Endpoint::Supported, Value::Null);
    let v = sh.lock().supported.clone();
    json_response(StatusCode::OK, &v)
}

async fn verify(State(sh): State<Arc<Shared>>, body: Bytes) -> Response {
    let req = body_json(&body);
    sh.record(Endpoint::Verify, req.clone());
    answer_verify(&sh, &req).await
}

async fn settle(State(sh): State<Arc<Shared>>, body: Bytes) -> Response {
    let req = body_json(&body);
    sh.record(Endpoint::Settle, req.clone());
    answer_settle(&sh, &req).await
}

impl MockFacilitator {
    /// Starts the double on `bind`, which must be a loopback address: the
    /// double accepts anything and must not be reachable from other hosts.
    pub async fn start(bind: SocketAddr, supported: Value) -> std::io::Result<Self> {
        if !bind.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to bind the mock facilitator to {}: loopback addresses only",
                    bind.ip()
                ),
            ));
        }
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                calls: Vec::new(),
                verify: Script::new(),
                settle: Script::new(),
                supported,
            }),
            seq: AtomicU64::new(0),
        });
        let routes = Router::new()
            .route("/supported", get(supported_handler))
            .route("/verify", post(verify))
            .route("/settle", post(settle));
        let app = Router::new()
            .merge(routes.clone())
            .nest("/v2", routes)
            .with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let url = Url::parse(&format!("http://{addr}")).map_err(std::io::Error::other)?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self {
            addr,
            url,
            shared,
            task,
        })
    }

    /// Starts on `127.0.0.1` with a free port.
    pub async fn start_ephemeral(supported: Value) -> std::io::Result<Self> {
        Self::start(SocketAddr::from(([127, 0, 0, 1], 0)), supported).await
    }

    /// The socket address in use.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base URL to give the server under test.
    pub fn url(&self) -> Url {
        self.url.clone()
    }

    /// All recorded calls, oldest first.
    pub fn calls(&self) -> Vec<Call> {
        self.shared.lock().calls.clone()
    }

    /// Forgets the recorded calls (the sequence counter keeps counting).
    pub fn clear_calls(&self) {
        self.shared.lock().calls.clear();
    }

    /// Calls to `/verify` and `/settle` only, in order.
    pub fn payment_calls(&self) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|c| c.endpoint != Endpoint::Supported)
            .collect()
    }

    /// Sets the answer to every future `/verify` (until changed).
    pub fn set_verify(&self, b: Behavior) {
        self.shared.lock().verify.default = b;
    }

    /// Sets the answer to every future `/settle` (until changed).
    pub fn set_settle(&self, b: Behavior) {
        self.shared.lock().settle.default = b;
    }

    /// Queues one-shot answers for the next `/verify` calls, before the default applies.
    pub fn queue_verify(&self, bs: impl IntoIterator<Item = Behavior>) {
        self.shared.lock().verify.queue.extend(bs);
    }

    /// Queues one-shot answers for the next `/settle` calls, before the default applies.
    pub fn queue_settle(&self, bs: impl IntoIterator<Item = Behavior>) {
        self.shared.lock().settle.queue.extend(bs);
    }

    /// Replaces the `/supported` body, for when the options to advertise are
    /// only known after the target has been asked for its payment challenge.
    pub fn set_supported(&self, supported: Value) {
        self.shared.lock().supported = supported;
    }

    /// Restores both endpoints to `Ok` and drops queued answers.
    pub fn reset_behavior(&self) {
        let mut g = self.shared.lock();
        g.verify = Script::new();
        g.settle = Script::new();
    }
}

async fn supported_handler(state: State<Arc<Shared>>) -> Response {
    supported(state).await
}

impl Drop for MockFacilitator {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x402_http::{fetch, ClientConfig, Method, Request};

    fn cfg() -> ClientConfig {
        ClientConfig {
            allow_local: true,
            timeout: Duration::from_secs(2),
            ..ClientConfig::default()
        }
    }

    async fn post_to(
        m: &MockFacilitator,
        path: &str,
        body: &Value,
    ) -> Result<x402_http::Response, x402_http::FetchError> {
        let url = m.url().join(path).unwrap();
        fetch(
            &cfg(),
            Request::new(Method::POST, url)
                .header("content-type", "application/json")
                .body(body.to_string().into_bytes()),
        )
        .await
    }

    fn req() -> Value {
        json!({"x402Version": 2,
               "paymentPayload": {"payload": {"authorization": {"from": "0xPAYER1"}}},
               "paymentRequirements": {"network": "eip155:2368", "amount": "1"}})
    }

    fn json_of(r: &x402_http::Response) -> Value {
        serde_json::from_slice(&r.body).unwrap()
    }

    async fn start() -> MockFacilitator {
        MockFacilitator::start_ephemeral(supported_for_options(&[
            json!({"scheme": "exact", "network": "eip155:2368"}),
        ]))
        .await
        .unwrap()
    }

    #[test]
    fn supported_for_options_dedups_and_groups_signers_by_namespace() {
        let v = supported_for_options(&[
            json!({"scheme": "exact", "network": "eip155:2368"}),
            json!({"scheme": "exact", "network": "eip155:2368"}),
            json!({"scheme": "exact", "network": "eip155:2366"}),
            json!({"scheme": "exact", "network": "solana:abc"}),
            json!({"no": "scheme"}),
        ]);
        assert_eq!(v["kinds"].as_array().unwrap().len(), 3);
        assert_eq!(v["signers"].as_object().unwrap().len(), 2);
        assert!(
            x402_core::validate::validate_supported(&v).is_empty(),
            "the double's own /supported must be valid"
        );
    }

    #[tokio::test]
    async fn serves_supported_on_both_prefixes_and_it_validates() {
        let m = start().await;
        for path in ["/supported", "/v2/supported"] {
            let r = fetch(&cfg(), Request::get(m.url().join(path).unwrap()))
                .await
                .unwrap();
            assert_eq!(r.status, 200, "{path}");
            assert!(x402_core::validate::validate_supported(&json_of(&r)).is_empty());
        }
    }

    #[tokio::test]
    async fn verify_and_settle_succeed_by_default_and_echo_context() {
        let m = start().await;
        let v = json_of(&post_to(&m, "/verify", &req()).await.unwrap());
        assert_eq!(
            (v["isValid"].clone(), v["payer"].clone()),
            (json!(true), json!("0xPAYER1"))
        );
        let s = json_of(&post_to(&m, "/v2/settle", &req()).await.unwrap());
        assert_eq!(s["success"], true);
        assert_eq!(s["network"], "eip155:2368");
        assert!(x402_core::validate::validate_settlement_response(&s, "PAY-007").is_empty());
    }

    #[tokio::test]
    async fn calls_are_recorded_in_order_with_bodies() {
        let m = start().await;
        post_to(&m, "/verify", &req()).await.unwrap();
        post_to(&m, "/settle", &json!({"n": 2})).await.unwrap();
        fetch(&cfg(), Request::get(m.url().join("/supported").unwrap()))
            .await
            .unwrap();
        let calls = m.calls();
        assert_eq!(
            calls
                .iter()
                .map(|c| (c.seq, c.endpoint))
                .collect::<Vec<_>>(),
            [
                (1, Endpoint::Verify),
                (2, Endpoint::Settle),
                (3, Endpoint::Supported)
            ]
        );
        assert_eq!(calls[0].body, req());
        assert_eq!(calls[1].body, json!({"n": 2}));
        assert_eq!(m.payment_calls().len(), 2);
        m.clear_calls();
        assert!(m.calls().is_empty());
        post_to(&m, "/verify", &req()).await.unwrap();
        assert_eq!(m.calls()[0].seq, 4, "sequence keeps counting after clear");
    }

    #[tokio::test]
    async fn reject_is_a_well_formed_200_and_pending_carries_a_transaction() {
        let m = start().await;
        m.set_verify(Behavior::Reject("invalid_signature".into()));
        let v = json_of(&post_to(&m, "/verify", &req()).await.unwrap());
        assert_eq!(
            (v["isValid"].clone(), v["invalidReason"].clone()),
            (json!(false), json!("invalid_signature"))
        );
        m.set_settle(Behavior::Reject("insufficient_funds".into()));
        let s = json_of(&post_to(&m, "/settle", &req()).await.unwrap());
        assert_eq!(
            (s["success"].clone(), s["transaction"].clone()),
            (json!(false), json!(""))
        );
        m.set_settle(Behavior::SettlementPending);
        let s = json_of(&post_to(&m, "/settle", &req()).await.unwrap());
        assert!(
            x402_core::validate::validate_settlement_response(&s, "PAY-007").is_empty(),
            "pending must be a valid response"
        );
        assert_eq!(s["errorReason"], "settlement_pending");
    }

    #[tokio::test]
    async fn queued_answers_apply_once_then_the_default_returns() {
        let m = start().await;
        m.queue_settle([Behavior::Ok, Behavior::Reject("x".into())]);
        let ok = |r: Result<x402_http::Response, _>| json_of(&r.unwrap())["success"].clone();
        assert_eq!(ok(post_to(&m, "/settle", &req()).await), json!(true));
        assert_eq!(ok(post_to(&m, "/settle", &req()).await), json!(false));
        assert_eq!(ok(post_to(&m, "/settle", &req()).await), json!(true));
        m.set_verify(Behavior::Status(503));
        m.reset_behavior();
        assert_eq!(
            json_of(&post_to(&m, "/verify", &req()).await.unwrap())["isValid"],
            true
        );
    }

    #[tokio::test]
    async fn http_errors_and_invalid_json_are_available_on_both_endpoints() {
        let m = start().await;
        m.set_verify(Behavior::Status(500));
        assert_eq!(post_to(&m, "/verify", &req()).await.unwrap().status, 500);
        m.set_settle(Behavior::Status(502));
        assert_eq!(post_to(&m, "/settle", &req()).await.unwrap().status, 502);
        m.set_verify(Behavior::InvalidJson);
        let r = post_to(&m, "/verify", &req()).await.unwrap();
        assert_eq!(r.status, 200);
        assert!(serde_json::from_slice::<Value>(&r.body).is_err());
    }

    #[tokio::test]
    async fn delay_waits_then_answers_and_hang_never_answers() {
        let m = start().await;
        m.set_verify(Behavior::Delay(Duration::from_millis(300)));
        let t = std::time::Instant::now();
        let r = post_to(&m, "/verify", &req()).await.unwrap();
        assert!(t.elapsed() >= Duration::from_millis(300));
        assert_eq!(json_of(&r)["isValid"], true);
        m.set_verify(Behavior::Hang);
        let url = m.url().join("/verify").unwrap();
        let short = ClientConfig {
            timeout: Duration::from_millis(300),
            ..cfg()
        };
        let err = fetch(&short, Request::new(Method::POST, url).body(b"{}".to_vec()))
            .await
            .unwrap_err();
        assert_eq!(err, x402_http::FetchError::Timeout);
        assert_eq!(m.payment_calls().len(), 2, "a hung call is still recorded");
    }

    #[tokio::test]
    async fn unparseable_bodies_are_recorded_as_null() {
        let m = start().await;
        let url = m.url().join("/verify").unwrap();
        fetch(
            &cfg(),
            Request::new(Method::POST, url).body(b"garbage".to_vec()),
        )
        .await
        .unwrap();
        assert_eq!(m.calls()[0].body, Value::Null);
    }

    #[tokio::test]
    async fn supported_can_be_replaced_after_start() {
        let m = start().await;
        m.set_supported(supported_for_options(&[
            json!({"scheme": "exact", "network": "solana:abc"}),
        ]));
        let r = fetch(&cfg(), Request::get(m.url().join("/supported").unwrap()))
            .await
            .unwrap();
        assert_eq!(json_of(&r)["kinds"][0]["network"], "solana:abc");
    }

    #[tokio::test]
    async fn only_loopback_addresses_can_be_bound() {
        for ip in ["0.0.0.0:0", "192.168.1.10:0", "[::]:0"] {
            let err = MockFacilitator::start(ip.parse().unwrap(), json!({}))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{ip}");
        }
        let ok = MockFacilitator::start("127.0.0.1:0".parse().unwrap(), json!({}))
            .await
            .unwrap();
        assert!(ok.addr().ip().is_loopback() && ok.addr().port() != 0);
    }

    #[tokio::test]
    async fn dropping_the_double_stops_the_server() {
        let m = start().await;
        let url = m.url().join("/supported").unwrap();
        assert!(fetch(&cfg(), Request::get(url.clone())).await.is_ok());
        drop(m);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(
            fetch(&cfg(), Request::get(url)).await,
            Err(x402_http::FetchError::Connect(_))
        ));
    }
}
