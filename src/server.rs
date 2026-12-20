use crate::transaction::{self, TransactionObservation};
use axum::extract::ConnectInfo;
use axum::{
    body::{to_bytes, Body},
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    middleware::{from_fn, from_fn_with_state, Next},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use reqwest::Client;
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{
    collections::HashMap,
    env,
    error::Error,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
use tracing::warn;
use uuid::Uuid;

/// The only network accepted until privacy, compliance and security gates are satisfied.
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const MAX_RPC_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_IN_FLIGHT_RPC: usize = 16;

const DEFAULT_RPC_READS_PER_MINUTE: u32 = 60;
const MAX_RPC_READS_PER_MINUTE: u32 = 120;
const MAX_RATE_LIMIT_BUCKETS: usize = 1024;
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Fixed one-minute buckets keyed ONLY by a trusted direct socket peer.
/// Never trust user-submitted forwarding headers as an identity source.
/// Vercel Functions lack a socket peer; fall back to one shared per-instance
/// anonymous bucket. Deploy a trusted edge limiter for globally fair quotas.
struct RateWindow {
    started: Instant,
    count: u32,
}
impl RateWindow {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            count: 0,
        }
    }
    fn take(&mut self, now: Instant, maximum: u32) -> bool {
        if now.duration_since(self.started) >= RATE_WINDOW {
            self.started = now;
            self.count = 0;
        }
        if self.count >= maximum {
            return false;
        }
        self.count += 1;
        true
    }
}
struct PublicReadLimiter {
    maximum: u32,
    peers: HashMap<IpAddr, RateWindow>,
    anonymous: RateWindow,
}
impl PublicReadLimiter {
    fn new(maximum: u32) -> Self {
        Self {
            maximum,
            peers: HashMap::new(),
            anonymous: RateWindow::new(Instant::now()),
        }
    }
    fn admit(&mut self, client: Option<IpAddr>, now: Instant) -> bool {
        if let Some(ip) = client {
            if !self.peers.contains_key(&ip) && self.peers.len() >= MAX_RATE_LIMIT_BUCKETS {
                self.peers
                    .retain(|_, bucket| now.duration_since(bucket.started) < RATE_WINDOW);
                if self.peers.len() >= MAX_RATE_LIMIT_BUCKETS {
                    // Bounded memory, never bypass the quota on table exhaustion.
                    return self.anonymous.take(now, self.maximum);
                }
            }
            return self
                .peers
                .entry(ip)
                .or_insert_with(|| RateWindow::new(now))
                .take(now, self.maximum);
        }
        self.anonymous.take(now, self.maximum)
    }
}
fn configured_read_limit() -> Result<u32, Box<dyn Error>> {
    let configured = env::var("STEALTHBRIDGE_RPC_READS_PER_MINUTE")
        .unwrap_or_else(|_| DEFAULT_RPC_READS_PER_MINUTE.to_string());
    let value: u32 = configured
        .parse()
        .map_err(|_| "STEALTHBRIDGE_RPC_READS_PER_MINUTE must be an integer from 1 through 120")?;
    if !(1..=MAX_RPC_READS_PER_MINUTE).contains(&value) {
        return Err("STEALTHBRIDGE_RPC_READS_PER_MINUTE must be between 1 and 120".into());
    }
    Ok(value)
}
async fn limit_public_rpc_reads(
    State(state): State<Arc<AppState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let costly = (path == "/v1/wallet/smart-account-kit"
        || path == "/v1/account/instructions"
        || path == "/v1/corridors/batch"
        || path == "/v1/corridors/batch/preflight")
        || (path.starts_with("/v1/corridors/") && path.ends_with("/preflight"))
        || path == "/v1/diagnostics"
        || path == "/v1/diagnostics/features"
        || path == "/v1/governance/snapshot"
        || path == "/v1/governance/admin"
        || path == "/v1/governance/code"
        || path == "/v1/governance/release"
        || path == "/v1/network"
        || path == crate::private_relay::STATUS_PATH
        || (path.starts_with("/v1/wallet/contracts/")
            || path.starts_with("/v1/wallet/recipient/")
            || path.starts_with("/v1/wallet/classic-recipient/"))
        || path.starts_with("/v1/transactions/")
        || path.starts_with("/v1/business/reviews/");
    if !costly || request.method() != axum::http::Method::GET {
        return next.run(request).await;
    }
    // Do not parse X-Forwarded-For, CF-Connecting-IP or caller-supplied keys.
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|value| value.0.ip());
    let permitted = {
        let mut guard = state
            .rpc_rate_limit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.admit(peer, Instant::now())
    };
    if !permitted {
        let mut response = StatusCode::TOO_MANY_REQUESTS.into_response();
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return response;
    }
    next.run(request).await
}

/// Refuse accidental plaintext PostgreSQL credentials over remote networks.
/// Loopback Postgres remains available for isolated local CI and development.
fn validate_database_transport(database_url: &str) -> Result<(), Box<dyn Error>> {
    let url = reqwest::Url::parse(database_url)
        .map_err(|_| "DATABASE_URL must be a valid PostgreSQL URL")?;
    if !["postgres", "postgresql"].contains(&url.scheme())
        || url.username().is_empty()
        || url.password().is_none()
    {
        return Err("DATABASE_URL must be a PostgreSQL connection URL with credentials".into());
    }
    let host = url
        .host_str()
        .ok_or("DATABASE_URL must include a database host")?;
    let local = ["localhost", "127.0.0.1", "[::1]", "::1"].contains(&host);
    if !local {
        let modes: Vec<String> = url
            .query_pairs()
            .filter(|(key, _)| key == "sslmode")
            .map(|(_, value)| value.into_owned())
            .collect();
        if modes.len() != 1 || !["require", "verify-ca", "verify-full"].contains(&modes[0].as_str())
        {
            return Err("Remote PostgreSQL requires exactly one secure sslmode".into());
        }
    }
    Ok(())
}

/// Outbound RPC requests must never follow redirects: the configured
/// provider is the only permitted upstream, and its path may contain a key.
fn rpc_http_client() -> Result<Client, reqwest::Error> {
    Client::builder()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}
/// At most this many endpoints in `STELLAR_RPC_URL`.
const MAX_RPC_ENDPOINTS: usize = 5;
const ENDPOINT_UNCHECKED: u8 = 0;
const ENDPOINT_VERIFIED: u8 = 1;
const ENDPOINT_WRONG_NETWORK: u8 = 2;

/// The configured Stellar RPC endpoints, in order of preference. A call tries
/// the last endpoint that answered first, then the others, on network errors,
/// 5xx and 429 only. With more than one endpoint each is asked for its
/// network passphrase before first use; one that is not an allowed network is
/// never used, so a failover can never cross to another network.
struct RpcEndpoints {
    urls: Vec<String>,
    active: AtomicUsize,
    state: Vec<AtomicU8>,
}

impl RpcEndpoints {
    fn new(urls: Vec<String>) -> Self {
        let state = urls
            .iter()
            .map(|_| AtomicU8::new(ENDPOINT_UNCHECKED))
            .collect();
        Self {
            urls,
            active: AtomicUsize::new(0),
            state,
        }
    }
}

/// Why one endpoint did not give an answer.
enum EndpointError {
    /// Network error, timeout, 5xx or 429: try the next endpoint.
    Transient,
    /// The endpoint answered, just not usefully: no other endpoint is asked.
    Definite,
}

fn validate_rpc_url(raw: &str) -> Result<(), Box<dyn Error>> {
    let url = reqwest::Url::parse(raw)?;
    // Plain HTTP only for an explicitly enabled local quickstart network.
    let local_http = url.scheme() == "http"
        && matches!(url.host_str(), Some("localhost" | "127.0.0.1"))
        && crate::relayer::local_network_allowed();
    if (url.scheme() != "https" && !local_http)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("STELLAR_RPC_URL must be HTTPS with no credentials, query or fragment".into());
    }
    Ok(())
}

/// `STELLAR_RPC_URL` is one URL or a comma-separated list, in order of preference.
fn parse_rpc_urls(value: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let urls: Vec<String> = value
        .split(',')
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_owned)
        .collect();
    if urls.is_empty() || urls.len() > MAX_RPC_ENDPOINTS {
        return Err(format!("STELLAR_RPC_URL needs 1 to {MAX_RPC_ENDPOINTS} URLs").into());
    }
    for u in &urls {
        validate_rpc_url(u)?;
    }
    Ok(urls)
}

#[derive(Clone)]
pub struct AppState {
    http: Client,
    rpc: Arc<RpcEndpoints>,
    pub(crate) db: Option<PgPool>,
    rpc_permits: Arc<Semaphore>,
    rpc_rate_limit: Arc<Mutex<PublicReadLimiter>>,
    metrics_token: Option<String>,
    pub(crate) account_bridge_secret: Option<Arc<Vec<u8>>>,
    metrics: Arc<ReadinessMetrics>,
}

struct ReadinessMetrics {
    rpc_probes_total: AtomicU64,
    rpc_probe_errors_total: AtomicU64,
    rpc_probe_latency_ms_sum: AtomicU64,
    ledger_age_seconds: AtomicU64,
    database_configured: AtomicBool,
    database_available: AtomicBool,
}
impl Default for ReadinessMetrics {
    fn default() -> Self {
        Self {
            rpc_probes_total: AtomicU64::new(0),
            rpc_probe_errors_total: AtomicU64::new(0),
            rpc_probe_latency_ms_sum: AtomicU64::new(0),
            ledger_age_seconds: AtomicU64::new(u64::MAX),
            database_configured: AtomicBool::new(false),
            database_available: AtomicBool::new(false),
        }
    }
}

impl AppState {
    /// Database pool for long-lived workers (None without DATABASE_URL).
    pub fn database(&self) -> Option<PgPool> {
        self.db.clone()
    }

    pub async fn from_env() -> Result<Self, Box<dyn Error>> {
        let rpc_urls = parse_rpc_urls(
            &env::var("STELLAR_RPC_URL")
                .unwrap_or_else(|_| "https://soroban-testnet.stellar.org".to_owned()),
        )?;
        let http = rpc_http_client()?;
        let db = match env::var("DATABASE_URL") {
            Ok(database_url) if !database_url.is_empty() => {
                // Do not automatically apply migrations in the application process.
                // Keep liveness independent from database reachability; /ready
                // reports failed connections with a bounded query timeout.
                validate_database_transport(&database_url)?;
                Some(
                    PgPoolOptions::new()
                        // Vercel may start multiple function instances: bound each pool to
                        // avoid exhausting a managed PostgreSQL connection budget.
                        .min_connections(0)
                        .max_connections(2)
                        .acquire_timeout(Duration::from_secs(3))
                        .idle_timeout(Duration::from_secs(60))
                        .connect_lazy(&database_url)?,
                )
            }
            _ => None,
        };
        let metrics_token = env::var("STEALTHBRIDGE_METRICS_TOKEN")
            .ok()
            .filter(|value| !value.is_empty());
        let account_bridge_secret = env::var("STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET")
            .ok()
            .filter(|s| !s.is_empty());
        if account_bridge_secret.as_ref().is_some_and(|s| s.len() < 32) {
            return Err("STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET must be >=32 bytes".into());
        }
        Ok(Self {
            http,
            rpc: Arc::new(RpcEndpoints::new(rpc_urls)),
            db,
            rpc_permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT_RPC)),
            rpc_rate_limit: Arc::new(Mutex::new(PublicReadLimiter::new(configured_read_limit()?))),
            metrics_token,
            account_bridge_secret: account_bridge_secret.map(|s| Arc::new(s.into_bytes())),
            metrics: Arc::new(ReadinessMetrics::default()),
        })
    }

    #[cfg(test)]
    pub fn without_db() -> Self {
        Self {
            http: rpc_http_client().expect("create bounded no-redirect Testnet HTTP client"),
            rpc: Arc::new(RpcEndpoints::new(vec![
                "https://soroban-testnet.stellar.org".to_owned(),
            ])),
            db: None,
            rpc_permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT_RPC)),
            rpc_rate_limit: Arc::new(Mutex::new(PublicReadLimiter::new(
                DEFAULT_RPC_READS_PER_MINUTE,
            ))),
            metrics_token: None,
            account_bridge_secret: None,
            metrics: Arc::new(ReadinessMetrics::default()),
        }
    }

    pub(crate) fn http(&self) -> &Client {
        &self.http
    }

    pub(crate) async fn rpc(&self, method: &str) -> Result<Value, ()> {
        self.rpc_with_params(method, None).await
    }

    pub(crate) async fn rpc_with_params(
        &self,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, ()> {
        // Backpressure is bounded: no unbounded simultaneous Stellar RPC calls.
        // Permit release is automatic, including after timeout/cancellation.
        let _permit = self.rpc_permits.try_acquire().map_err(|_| ())?;
        let rpc = &self.rpc;
        let n = rpc.urls.len();
        let start = rpc.active.load(Ordering::Relaxed) % n;
        for offset in 0..n {
            let i = (start + offset) % n;
            if n > 1 {
                match rpc.state[i].load(Ordering::Relaxed) {
                    ENDPOINT_WRONG_NETWORK => continue,
                    ENDPOINT_UNCHECKED => match self.endpoint_network(i).await {
                        Ok(true) => rpc.state[i].store(ENDPOINT_VERIFIED, Ordering::Relaxed),
                        Ok(false) => {
                            warn!(event = "rpc.endpoint_wrong_network", "A configured Stellar RPC endpoint is on another network; it will not be used");
                            rpc.state[i].store(ENDPOINT_WRONG_NETWORK, Ordering::Relaxed);
                            continue;
                        }
                        Err(_) => continue,
                    },
                    _ => {}
                }
            }
            match self
                .call_endpoint(&rpc.urls[i], method, params.clone())
                .await
            {
                Ok(v) => {
                    rpc.active.store(i, Ordering::Relaxed);
                    return Ok(v);
                }
                Err(EndpointError::Definite) => return Err(()),
                Err(EndpointError::Transient) => continue,
            }
        }
        Err(())
    }

    /// Whether endpoint `i` reports an allowed network.
    async fn endpoint_network(&self, i: usize) -> Result<bool, EndpointError> {
        let reply = self
            .call_endpoint(&self.rpc.urls[i], "getNetwork", None)
            .await?;
        Ok(reply
            .get("passphrase")
            .and_then(Value::as_str)
            .is_some_and(crate::relayer::allowed_network))
    }

    async fn call_endpoint(
        &self,
        url: &str,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, EndpointError> {
        let mut response = self.http.post(url)
            .json(&json!({"jsonrpc":"2.0","id":"stealthbridge-observer","method":method,"params":params.unwrap_or(json!({}))}))
            .send().await.map_err(|_| EndpointError::Transient)?;
        let status = response.status();
        if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            return Err(EndpointError::Transient);
        }
        if !status.is_success() {
            return Err(EndpointError::Definite);
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RPC_BODY_BYTES as u64)
        {
            return Err(EndpointError::Definite);
        }
        // Do not use response.json(): a broken RPC could return arbitrarily
        // large, untrusted XDR/event payloads before parsing even starts.
        let mut body = Vec::with_capacity(4096);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| EndpointError::Transient)?
        {
            if chunk.len() > MAX_RPC_BODY_BYTES - body.len() {
                return Err(EndpointError::Definite);
            }
            body.extend_from_slice(&chunk);
        }
        let payload: Value = serde_json::from_slice(&body).map_err(|_| EndpointError::Definite)?;
        Self::checked_rpc_envelope(&payload).map_err(|_| EndpointError::Definite)
    }

    #[cfg(test)]
    fn with_rpc_urls(mut self, urls: Vec<String>) -> Self {
        self.rpc = Arc::new(RpcEndpoints::new(urls));
        self
    }

    fn checked_rpc_envelope(payload: &Value) -> Result<Value, ()> {
        if payload.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || payload.get("id").and_then(Value::as_str) != Some("stealthbridge-observer")
            || payload.get("error").is_some_and(|value| !value.is_null())
        {
            return Err(());
        }
        payload
            .get("result")
            .filter(|value| !value.is_null())
            .cloned()
            .ok_or(())
    }

    async fn network(&self) -> Result<NetworkStatus, ()> {
        let network = self.rpc("getNetwork").await?;
        let latest = self.rpc("getLatestLedger").await?;
        verified_network_status(&network, &latest)
    }
}

/// Validate both JSON-RPC observations before publishing network state.
/// Readiness separately determines whether a structurally valid head is fresh.
fn verified_network_status(network: &Value, latest: &Value) -> Result<NetworkStatus, ()> {
    let passphrase = network
        .get("passphrase")
        .and_then(Value::as_str)
        .ok_or(())?;
    if passphrase != TESTNET_PASSPHRASE {
        warn!(
            event = "rpc.not_testnet",
            "Configured Stellar RPC did not identify as Testnet"
        );
        return Err(());
    }
    let protocol_version = latest
        .get("protocolVersion")
        .and_then(Value::as_u64)
        .ok_or(())?;
    let ledger_sequence = latest.get("sequence").and_then(Value::as_u64).ok_or(())?;
    if protocol_version == 0 || ledger_sequence == 0 {
        return Err(());
    }
    let closed = latest.get("closeTime").and_then(Value::as_str).ok_or(())?;
    if closed.is_empty()
        || closed.len() > 20
        || !closed.bytes().all(|b| b.is_ascii_digit())
        || closed
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .is_none()
    {
        return Err(());
    }
    let hash = latest.get("id").and_then(Value::as_str).ok_or(())?;
    if !transaction::valid_hash(hash) {
        return Err(());
    }
    Ok(NetworkStatus {
        network: "testnet",
        passphrase: passphrase.to_owned(),
        protocol_version,
        ledger_sequence,
        ledger_closed_at_unix: closed.to_owned(),
        ledger_hash: hash.to_ascii_lowercase(),
        source: "stellar-rpc",
    })
}
#[derive(Serialize)]
pub struct NetworkStatus {
    network: &'static str,
    passphrase: String,
    protocol_version: u64,
    ledger_sequence: u64,
    ledger_closed_at_unix: String,
    ledger_hash: String,
    source: &'static str,
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
    service: &'static str,
}

/// Stable, bounded service directory. No internal routes, tenant records or secrets.
fn public_api_directory() -> Value {
    json!({
        "service":"stealthbridge-backend",
        "network":"testnet",
        "api_version":"v1",
        "public_data":"read-only",
        "payment_execution_enabled":false,
        "routes":{
            "process_health":"/health",
            "dependency_readiness":"/ready",
            "dependency_diagnostics":"/v1/diagnostics",
            "feature_readiness":"/v1/diagnostics/features",
            "network":"/v1/network",
            "transaction":"/v1/transactions/{hash}",
            "api_directory":"/v1"
        },
        "notice":"Private payments are proven and submitted on the customer's device. This API never receives keys, notes, witnesses or proofs, and liveness is not payment readiness."
    })
}

/// Browsers receive a self-contained landing page; API clients receive JSON.
/// Content negotiation uses a fixed response, never reflects user input.
async fn api_home(headers: HeaderMap) -> Response {
    if headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| {
            accept
                .split(',')
                .any(|part| part.trim().starts_with("text/html"))
        })
    {
        let mut response = axum::response::Html(include_str!("api-landing.html")).into_response();
        response.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        );
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        return response;
    }
    (
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(public_api_directory()),
    )
        .into_response()
}

async fn api_directory() -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(public_api_directory()),
    )
}

/// This endpoint is not evidence of chain connectivity; /v1/network verifies live RPC.
async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        service: "stealthbridge-backend",
    })
}
async fn network(State(state): State<Arc<AppState>>) -> Result<Json<NetworkStatus>, StatusCode> {
    state
        .network()
        .await
        .map(Json)
        .map_err(|_| StatusCode::BAD_GATEWAY)
}

async fn public_transaction(
    Path(hash): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<Json<TransactionObservation>, StatusCode> {
    if !transaction::valid_hash(&hash) {
        return Err(StatusCode::BAD_REQUEST);
    }
    // Fail closed against accidentally pointing a deployment at another network.
    let network = state
        .rpc("getNetwork")
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if network.get("passphrase").and_then(Value::as_str) != Some(TESTNET_PASSPHRASE) {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let result = state
        .rpc_with_params(
            "getTransaction",
            Some(json!({"hash":hash.to_ascii_lowercase()})),
        )
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    transaction::parse_result(&hash, &result)
        .map_err(|_| StatusCode::BAD_GATEWAY)?
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

/// Customer-only public G/M-account presence (resolves M... to its underlying G-account). No balances, mux ID routing, or signer data returned.
fn checked_horizon_account(payload: &Value, expected: &str) -> Result<bool, ()> {
    if crate::wallet::decode_account_address(expected).is_none() {
        return Err(());
    }
    if payload.get("id").and_then(Value::as_str) != Some(expected) {
        return Err(());
    }
    if payload.get("account_id").and_then(Value::as_str) != Some(expected) {
        return Err(());
    }
    Ok(true)
}
async fn public_classic_recipient_presence(
    State(state): State<Arc<AppState>>,
    Path(address): Path<String>,
) -> Result<([(header::HeaderName, HeaderValue); 1], Json<Value>), StatusCode> {
    let Some(lookup_account) = crate::wallet::resolve_classic_recipient_account(&address) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let head = state.network().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .as_secs();
    if !ledger_is_fresh(&head.ledger_closed_at_unix, now, 180) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    // Strictly pinned Testnet Horizon host. No caller-controlled host/path/query.
    let url = format!("https://horizon-testnet.stellar.org/accounts/{lookup_account}");
    let mut response = state
        .http
        .get(&url)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let found = if response.status() == StatusCode::NOT_FOUND {
        false
    } else {
        if response.status() != StatusCode::OK {
            return Err(StatusCode::BAD_GATEWAY);
        }
        const MAX_HORIZON_ACCOUNT_BYTES: usize = 65536;
        if response
            .content_length()
            .is_some_and(|len| len > MAX_HORIZON_ACCOUNT_BYTES as u64)
        {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?
        {
            if chunk.len() > MAX_HORIZON_ACCOUNT_BYTES.saturating_sub(bytes.len()) {
                return Err(StatusCode::BAD_GATEWAY);
            }
            bytes.extend_from_slice(&chunk);
        }
        let data: Value = serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_GATEWAY)?;
        checked_horizon_account(&data, &lookup_account).map_err(|_| StatusCode::BAD_GATEWAY)?
    };
    Ok((
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(json!({
         "schema_version":1,"network":"testnet","source":"stellar-horizon/account-presence",
         "address":address,"observed_at_unix":now,
         "classic_account_found":found,"ownership_verified":false,
         "asset_acceptance_verified":false,"payment_execution_enabled":false
        })),
    ))
}

/// Consent-initiated recipient lookup (C or CAP-84 W underlying contract): client receives only
/// whether a current contract instance exists, never its executable digest or administrator data.
/// Ledger key of a contract's persistent instance entry, as base64 XDR.
fn contract_instance_key(contract_address: &str) -> Option<String> {
    use stellar_xdr::{
        ContractDataDurability, ContractId, Hash, LedgerKey, LedgerKeyContractData, Limits,
        ScAddress, ScVal, WriteXdr,
    };
    let contract = crate::relayer::contract_hash(contract_address)?;
    let key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: ScAddress::Contract(ContractId(Hash(contract))),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    });
    Some(crate::relayer::b64(&key.to_xdr(Limits::none()).ok()?))
}

/// Whether a contract instance is live at a fresh ledger. Returns the RPC's
/// ledger and presence only; never a code hash or an authority claim.
async fn contract_instance_live(
    state: &AppState,
    contract_address: &str,
) -> Result<(u64, bool), StatusCode> {
    let key = contract_instance_key(contract_address).ok_or(StatusCode::BAD_REQUEST)?;
    let head = state.network().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StatusCode::BAD_GATEWAY)?
        .as_secs();
    if !ledger_is_fresh(&head.ledger_closed_at_unix, now, 180) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let reply = state
        .rpc_with_params(
            "getLedgerEntries",
            Some(json!({"keys":[key.clone()],"xdrFormat":"base64"})),
        )
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let ledger = reply["latestLedger"]
        .as_u64()
        .ok_or(StatusCode::BAD_GATEWAY)?;
    if ledger == 0 || ledger.abs_diff(head.ledger_sequence) > 15 {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let entries = reply["entries"].as_array().ok_or(StatusCode::BAD_GATEWAY)?;
    match entries.as_slice() {
        [] => Ok((ledger, false)),
        [entry] if entry["key"] == key.as_str() => {
            let live_until = entry["liveUntilLedgerSeq"]
                .as_u64()
                .ok_or(StatusCode::BAD_GATEWAY)?;
            Ok((ledger, live_until >= ledger))
        }
        _ => Err(StatusCode::BAD_GATEWAY),
    }
}

async fn public_recipient_presence(
    State(state): State<Arc<AppState>>,
    Path(address): Path<String>,
) -> Result<([(header::HeaderName, HeaderValue); 1], Json<Value>), StatusCode> {
    let contract_address =
        crate::wallet::resolve_contract_recipient(&address).ok_or(StatusCode::BAD_REQUEST)?;
    let (current, found) = contract_instance_live(&state, &contract_address).await?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .as_secs();
    Ok((
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(json!({
         "schema_version":1,"network":"testnet",
         "source":"stellar-rpc/recipient-presence",
         "address":address,
         "observed_at_unix":now,
         "observed_ledger_sequence":current,
         "contract_instance_found":found,
         "smart_account_verified":false,
         "signer_authority_verified":false,
         "recipient_asset_eligibility_verified":false,
         "privacy_verified":false,
         "payment_execution_enabled":false
        })),
    ))
}

/// Every migration in `migrations/`, embedded at compile time. Readiness
/// requires all of them, so a deployment whose database is behind its code
/// reports it instead of a false "ready" (regression: readiness used a
/// hand-written list of 12 while the repository held 22; audit 2026-11-30).
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

fn required_schema_versions() -> Vec<i64> {
    MIGRATOR.iter().map(|m| m.version).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemaState {
    Current,
    Behind,
    Unavailable,
}

async fn database_schema_state(pool: &PgPool) -> SchemaState {
    // No implicit migrations or sensitive reads: SQLx markers for every
    // embedded migration and the core relations the running code needs.
    const QUERY: &str = "SELECT (SELECT COUNT(*) FROM _sqlx_migrations \
             WHERE success = TRUE AND version = ANY($1::bigint[])) = $2 \
         AND to_regclass('organizations') IS NOT NULL \
         AND to_regclass('organization_members') IS NOT NULL \
         AND to_regclass('organization_invitations') IS NOT NULL \
         AND to_regclass('organization_login_challenges') IS NOT NULL \
         AND to_regclass('customer_profiles') IS NOT NULL \
         AND to_regclass('customer_profile_update_receipts') IS NOT NULL";
    let versions = required_schema_versions();
    match tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query_scalar::<_, bool>(QUERY)
            .bind(versions.as_slice())
            .bind(versions.len() as i64)
            .fetch_one(pool),
    )
    .await
    {
        Ok(Ok(true)) => SchemaState::Current,
        Ok(Ok(false)) => SchemaState::Behind,
        _ => SchemaState::Unavailable,
    }
}
/// Public, non-custodial live preflight. Unlike /ready, this distinguishes
/// broken database transport from missing/unapplied SQLx schema without
/// exposing connection strings, relation names, or internal SQL errors.
#[derive(Serialize)]
struct DependencyDiagnostic {
    schema_version: u8,
    network: &'static str,
    source: &'static str,
    observed_at_unix: u64,
    rpc: &'static str,
    database: &'static str,
    read_only_ready: bool,
    payment_execution_enabled: bool,
    privacy_verified: bool,
    fiat_payouts_enabled: bool,
}
fn dependency_diagnostic(rpc: bool, db: &'static str, now: u64) -> DependencyDiagnostic {
    DependencyDiagnostic {
        schema_version: 1,
        network: "testnet",
        source: "live-backend-probes",
        observed_at_unix: now,
        rpc: if rpc { "connected" } else { "unavailable" },
        database: db,
        read_only_ready: rpc && db == "ready",
        payment_execution_enabled: false,
        privacy_verified: false,
        fiat_payouts_enabled: false,
    }
}
async fn diagnostic_database(pool: Option<&PgPool>) -> &'static str {
    let Some(pool) = pool else {
        return "not-configured";
    };
    let connected = tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(pool),
    )
    .await;
    if !matches!(connected, Ok(Ok(1))) {
        return "unreachable";
    }
    match database_schema_state(pool).await {
        SchemaState::Current => "ready",
        SchemaState::Behind => "schema-incomplete",
        SchemaState::Unavailable => "unreachable",
    }
}
async fn dependency_diagnostics(
    State(state): State<Arc<AppState>>,
) -> (
    [(header::HeaderName, HeaderValue); 1],
    Json<DependencyDiagnostic>,
) {
    let (network, db) = tokio::join!(state.network(), diagnostic_database(state.db.as_ref()));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0);
    let rpc = network.is_ok_and(|head| ledger_is_fresh(&head.ledger_closed_at_unix, now, 180));
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(dependency_diagnostic(rpc, db, now)),
    )
}

/// Ledger heads are freshness-bound independently of RPC HTTP liveness.
/// A small future-clock allowance tolerates upstream timestamp/clock skew.
fn ledger_is_fresh(closed_at_unix: &str, now: u64, max_age_secs: u64) -> bool {
    closed_at_unix.parse::<u64>().is_ok_and(|closed_at| {
        closed_at <= now.saturating_add(30) && now.saturating_sub(closed_at) <= max_age_secs
    })
}

#[derive(Serialize)]
struct Readiness {
    status: &'static str,
    stellar_rpc: &'static str,
    database: &'static str,
    payments: &'static str,
}
fn readiness_projection(chain: bool, db: Option<SchemaState>) -> Readiness {
    let database = match db {
        None => "not-configured",
        Some(SchemaState::Current) => "connected",
        Some(SchemaState::Behind) => "schema-behind",
        Some(SchemaState::Unavailable) => "unavailable",
    };
    let ready = chain && database == "connected";
    Readiness {
        status: if ready { "ready" } else { "degraded" },
        stellar_rpc: if chain { "connected" } else { "unavailable" },
        database,
        payments: "disabled",
    }
}
/// Non-custodial readiness observation: healthy process != usable payment rail.
async fn readiness(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Readiness>) {
    // Parallel bounded checks reduce the load balancer's worst-case wait.
    let rpc_probe = async {
        let started = Instant::now();
        let result = state.network().await;
        (result, started.elapsed())
    };
    let ((chain_result, rpc_latency), db_result) = tokio::join!(rpc_probe, async {
        match &state.db {
            Some(pool) => Some(database_schema_state(pool).await),
            None => None,
        }
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    // A responsive RPC with an old ledger is not a healthy observer.
    let ledger_age = chain_result
        .as_ref()
        .ok()
        .and_then(|head| head.ledger_closed_at_unix.parse::<u64>().ok())
        .filter(|closed_at| *closed_at <= now.saturating_add(30))
        .map(|closed_at| now.saturating_sub(closed_at));
    let chain =
        chain_result.is_ok_and(|head| ledger_is_fresh(&head.ledger_closed_at_unix, now, 180));
    let db_configured = state.db.is_some();
    state
        .metrics
        .rpc_probes_total
        .fetch_add(1, Ordering::Relaxed);
    if !chain {
        state
            .metrics
            .rpc_probe_errors_total
            .fetch_add(1, Ordering::Relaxed);
    }
    state.metrics.rpc_probe_latency_ms_sum.fetch_add(
        rpc_latency.as_millis().min(u64::MAX as u128) as u64,
        Ordering::Relaxed,
    );
    state
        .metrics
        .ledger_age_seconds
        .store(ledger_age.unwrap_or(u64::MAX), Ordering::Relaxed);
    state
        .metrics
        .database_configured
        .store(db_configured, Ordering::Relaxed);
    state.metrics.database_available.store(
        db_result.is_some_and(|d| d != SchemaState::Unavailable),
        Ordering::Relaxed,
    );
    let result = readiness_projection(chain, db_result);
    let status = if result.status == "ready" {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(result))
}

fn safe_error(status: StatusCode) -> (&'static str, &'static str) {
    match status {
        StatusCode::BAD_REQUEST => ("INVALID_REQUEST", "The request parameters are invalid."),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            ("UNAUTHORIZED", "The request is not authorized.")
        }
        StatusCode::NOT_FOUND => ("NOT_FOUND", "The requested resource was not found."),
        StatusCode::TOO_MANY_REQUESTS => (
            "RATE_LIMITED",
            "Too many requests. Retry after a short delay.",
        ),
        StatusCode::BAD_GATEWAY => (
            "UPSTREAM_UNAVAILABLE",
            "The upstream service returned an invalid or unavailable response.",
        ),
        StatusCode::SERVICE_UNAVAILABLE => (
            "DEPENDENCY_UNAVAILABLE",
            "A required service is unavailable or not configured.",
        ),
        StatusCode::NOT_IMPLEMENTED => (
            "FEATURE_DISABLED",
            "This operation is not enabled. No transaction was submitted.",
        ),
        _ => ("REQUEST_FAILED", "The request could not be completed."),
    }
}
#[derive(Serialize)]
struct ErrorDetails {
    code: &'static str,
    message: &'static str,
}
#[derive(Serialize)]
struct ErrorEnvelope {
    error: ErrorDetails,
    trace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<Value>,
}

/// Public, read-only status endpoints the app's /status page reads from the
/// browser (another origin). Only these GETs get a wildcard CORS header: they
/// carry no credentials and no per-user data.
const PUBLIC_STATUS_PATHS: [&str; 4] = [
    "/health",
    "/ready",
    "/v1/diagnostics/features",
    crate::private_relay::STATUS_PATH,
];

async fn public_status_cors(request: Request<Body>, next: Next) -> Response {
    let allow = request.method() == axum::http::Method::GET
        && PUBLIC_STATUS_PATHS.contains(&request.uri().path());
    let mut response = next.run(request).await;
    if allow {
        response.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    }
    response
}

/// A relay refusal is `{"error": "<CODE>"}` with a fixed code the SDK acts on
/// (spent token, busy, refused). Anything else is not passed on.
fn relay_refusal(body: &[u8]) -> Option<serde_json::Value> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let code = value.get("error")?.as_str()?;
    let fixed = (1..=48).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    fixed.then(|| serde_json::json!({ "success": false, "error": code, "errorCode": code }))
}

async fn diagnostic_responses(request: Request<Body>, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let response = next.run(request).await;
    let trace_id = Uuid::new_v4().to_string();
    let status = response.status();
    let (mut parts, body) = response.into_parts();
    let response = if status.is_client_error() || status.is_server_error() {
        // Bodies are preserved as `details` only where they carry nothing but
        // fixed codes and public identifiers: readiness, and relayed
        // smart-account deployments (whose on-chain tx hash must survive a
        // failure to record it).
        let relay = path.starts_with("/v1/relay/") || path == crate::oz_relay::PATH;
        let mut refusal = None;
        let details = if (path == "/ready" && status == StatusCode::SERVICE_UNAVAILABLE)
            || path == "/v1/account/smart-accounts/deployments"
            || path == "/v1/account/smart-accounts/payments"
            || path == "/v1/account/smart-accounts/balances"
            || (path.starts_with("/v1/account/organizations/") && path.ends_with("/payments"))
        {
            to_bytes(body, 64 * 1024)
                .await
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        } else {
            if relay {
                let bytes = to_bytes(body, 4 * 1024).await.unwrap_or_default();
                refusal = relay_refusal(&bytes);
            }
            None
        };
        let (code, message) = safe_error(status);
        let envelope = ErrorEnvelope {
            error: ErrorDetails { code, message },
            trace_id: trace_id.clone(),
            details,
        };
        let payload = match &refusal {
            Some(refusal) => serde_json::to_vec(refusal),
            None => serde_json::to_vec(&envelope),
        }
        .unwrap_or_else(|_| b"{}".to_vec());
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.remove(header::CONTENT_ENCODING);
        parts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        parts
            .headers
            .insert("x-error-code", HeaderValue::from_static(code));
        warn!(event = "api.request_failed", trace_id = %trace_id, status = status.as_u16(), "Public API request failed");
        Response::from_parts(parts, Body::from(payload))
    } else {
        Response::from_parts(parts, body)
    };
    let mut response = response;
    response.headers_mut().insert(
        "x-request-id",
        HeaderValue::from_str(&trace_id).expect("UUID is a valid header value"),
    );
    // The backend is a service API, never an indexed public destination.
    // This discourages search engine indexing but is NOT authentication.
    response.headers_mut().insert(
        "x-robots-tag",
        HeaderValue::from_static("noindex, nofollow, noarchive"),
    );
    // A contract instance is a time-sensitive public ledger observation, not
    // stable account identity. Never let intermediaries reuse stale presence.
    if path == "/v1/wallet/smart-account-kit"
        || path.starts_with("/v1/wallet/contracts/")
        || path.starts_with("/v1/wallet/recipient/")
        || path.starts_with("/v1/wallet/classic-recipient/")
    {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

fn token_matches(expected: &str, provided: &str) -> bool {
    if expected.len() != provided.len() {
        return false;
    }
    expected
        .bytes()
        .zip(provided.bytes())
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}
async fn internal_metrics(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<(StatusCode, [(header::HeaderName, HeaderValue); 1], String), StatusCode> {
    let token = state
        .metrics_token
        .as_deref()
        .ok_or(StatusCode::NOT_FOUND)?;
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !token_matches(token, supplied) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let metrics = &state.metrics;
    let age = metrics.ledger_age_seconds.load(Ordering::Relaxed);
    let age_line = if age == u64::MAX {
        String::new()
    } else {
        format!("stealthbridge_observed_ledger_age_seconds {age}\n")
    };
    let db_configured = u8::from(metrics.database_configured.load(Ordering::Relaxed));
    let db_available = u8::from(metrics.database_available.load(Ordering::Relaxed));
    let body=format!("# HELP stealthbridge_readiness_rpc_probes_total Readiness RPC probes.\n# TYPE stealthbridge_readiness_rpc_probes_total counter\nstealthbridge_readiness_rpc_probes_total {}\n# HELP stealthbridge_readiness_rpc_probe_errors_total Failed readiness RPC probes.\n# TYPE stealthbridge_readiness_rpc_probe_errors_total counter\nstealthbridge_readiness_rpc_probe_errors_total {}\n# HELP stealthbridge_readiness_rpc_probe_latency_ms_sum Cumulative readiness RPC probe latency in milliseconds.\n# TYPE stealthbridge_readiness_rpc_probe_latency_ms_sum counter\nstealthbridge_readiness_rpc_probe_latency_ms_sum {}\n# HELP stealthbridge_database_configured Whether PostgreSQL is configured.\n# TYPE stealthbridge_database_configured gauge\nstealthbridge_database_configured {db_configured}\n# HELP stealthbridge_database_available Whether configured PostgreSQL is reachable.\n# TYPE stealthbridge_database_available gauge\nstealthbridge_database_available {db_available}\n# HELP stealthbridge_observed_ledger_age_seconds Age of the latest verified Testnet ledger head.\n# TYPE stealthbridge_observed_ledger_age_seconds gauge\n{age_line}",
        metrics.rpc_probes_total.load(Ordering::Relaxed),metrics.rpc_probe_errors_total.load(Ordering::Relaxed),
        metrics.rpc_probe_latency_ms_sum.load(Ordering::Relaxed));
    Ok((
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    ))
}

pub fn router(state: AppState) -> Router {
    let state = Arc::new(state);
    Router::new()
        .route("/", get(api_home))
        .route("/v1", get(api_directory))
        .route("/health", get(health))
        .route("/ready", get(readiness))
        .route("/v1/diagnostics", get(dependency_diagnostics))
        .route(
            "/v1/diagnostics/features",
            get(crate::feature_readiness::feature_readiness),
        )
        .route("/internal/metrics", get(internal_metrics))
        .route("/v1/network", get(network))
        .route(
            "/v1/account/beneficiaries",
            get(crate::account_beneficiaries::list)
                .put(crate::account_beneficiaries::upsert)
                .delete(crate::account_beneficiaries::remove)
                .layer(axum::extract::DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/account/directory",
            get(crate::account_directory::account_directory),
        )
        .route(
            "/v1/account/organizations/{id}/team",
            get(crate::organization_team::get_organization_team)
                .post(crate::organization_team::post_organization_team)
                .layer(axum::extract::DefaultBodyLimit::max(512)),
        )
        .route(
            "/v1/account/team-invites",
            get(crate::team_invites::get_invites)
                .post(crate::team_invites::post_invites)
                .layer(axum::extract::DefaultBodyLimit::max(400)),
        )
        .route(
            "/v1/account/business-onboarding",
            get(crate::business_onboarding::list_business_applications)
                .post(crate::business_onboarding::create_business_application)
                .patch(crate::business_onboarding::amend_business_application)
                .delete(crate::business_onboarding::withdraw_business_application)
                .layer(axum::extract::DefaultBodyLimit::max(512)),
        )
        .route(
            crate::account_sessions::PATH,
            get(crate::account_sessions::list_sessions)
                .post(crate::account_sessions::session_action)
                .layer(axum::extract::DefaultBodyLimit::max(512)),
        )
        .route(
            "/v1/account/profile",
            get(crate::account_profile::get_profile)
                .patch(crate::account_profile::patch_profile)
                .layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v1/wallet/recipient/{address}",
            get(public_recipient_presence),
        )
        .route(
            "/v1/wallet/classic-recipient/{address}",
            get(public_classic_recipient_presence),
        )
        .route(
            crate::client_errors::PATH,
            axum::routing::post(crate::client_errors::report)
                .options(crate::client_errors::preflight)
                .layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            crate::private_relay::STATUS_PATH,
            get(crate::private_relay::status),
        )
        .route(
            crate::private_relay::TOP_UP_PATH,
            axum::routing::post(crate::private_relay::top_up)
                .layer(axum::extract::DefaultBodyLimit::max(64)),
        )
        .route(
            crate::private_relay::LEASE_PATH,
            axum::routing::post(crate::private_relay::lease)
                .options(crate::relay_tokens::preflight)
                .layer(axum::extract::DefaultBodyLimit::max(1024))
                .layer(from_fn(crate::relay_tokens::cors)),
        )
        .route(
            crate::private_relay::SIGN_PATH,
            axum::routing::post(crate::private_relay::sign)
                .options(crate::relay_tokens::preflight)
                .layer(axum::extract::DefaultBodyLimit::max(131_072))
                .layer(from_fn(crate::relay_tokens::cors)),
        )
        .route(
            crate::private_relay::RELEASE_PATH,
            axum::routing::post(crate::private_relay::release)
                .options(crate::relay_tokens::preflight)
                .layer(axum::extract::DefaultBodyLimit::max(1024))
                .layer(from_fn(crate::relay_tokens::cors)),
        )
        .route(
            crate::oz_relay::PATH,
            axum::routing::post(crate::oz_relay::relay)
                .options(crate::relay_tokens::preflight)
                .layer(axum::extract::DefaultBodyLimit::max(131_072))
                .layer(from_fn(crate::relay_tokens::cors)),
        )
        .route(
            crate::relay_tokens::KEY_PATH,
            get(crate::relay_tokens::key)
                .options(crate::relay_tokens::preflight)
                .layer(from_fn(crate::relay_tokens::cors)),
        )
        .route(
            crate::relay_tokens::ISSUE_PATH,
            axum::routing::post(crate::relay_tokens::issue)
                .layer(axum::extract::DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/v1/business/webhooks",
            get(crate::account_operations::list_webhooks)
                .put(crate::account_operations::upsert_webhook)
                .delete(crate::account_operations::delete_webhook)
                .layer(axum::extract::DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/business/webhooks/test",
            axum::routing::post(crate::account_operations::test_webhook)
                .layer(axum::extract::DefaultBodyLimit::max(512)),
        )
        .route(
            "/v1/business/webhooks/deliveries",
            get(crate::account_operations::list_webhook_deliveries),
        )
        .route(
            "/v1/business/webhooks/failed",
            get(crate::account_operations::list_failed_webhooks)
                .post(crate::account_operations::redeliver_webhook)
                .layer(axum::extract::DefaultBodyLimit::max(512)),
        )
        .route(
            crate::webhook_delivery::RETRY_PATH,
            get(crate::webhook_delivery::retry_job)
                .post(crate::webhook_delivery::retry_job)
                .layer(axum::extract::DefaultBodyLimit::max(64)),
        )
        .route(
            "/v1/business/api-credentials",
            get(crate::account_operations::list_api_credentials)
                .post(crate::account_operations::issue_api_credential)
                .delete(crate::account_operations::revoke_api_credential)
                .layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            crate::business_payouts::PATH,
            get(crate::business_payouts::get_payouts)
                .post(crate::business_payouts::post_payouts)
                .layer(axum::extract::DefaultBodyLimit::max(262144)),
        )
        .route(
            "/v1/payments",
            get(crate::platform_payments::list_payments)
                .post(crate::platform_payments::post_payment)
                .layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v1/payments/{id}",
            get(crate::platform_payments::get_payment),
        )
        .route(
            "/v1/payments/{id}/transaction",
            axum::routing::post(crate::platform_payments::post_transaction)
                .layer(axum::extract::DefaultBodyLimit::max(256)),
        )
        .route(
            crate::anchor_transfers::PATH,
            get(crate::anchor_transfers::get_transfers)
                .put(crate::anchor_transfers::put_transfer)
                .layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            crate::organization_review::PATH,
            get(crate::organization_review::get_reviews)
                .post(crate::organization_review::post_review)
                .layer(axum::extract::DefaultBodyLimit::max(2048)),
        )
        .route("/v1/transactions/{hash}", get(public_transaction))
        .layer(from_fn_with_state(
            Arc::clone(&state),
            limit_public_rpc_reads,
        ))
        .layer(from_fn(diagnostic_responses))
        .layer(from_fn(public_status_cors))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_dependency_diagnostics_never_claim_execution_or_hide_degradation() {
        for state in [
            "ready",
            "schema-incomplete",
            "unreachable",
            "not-configured",
        ] {
            let observed = dependency_diagnostic(true, state, 1800000000);
            assert_eq!(observed.read_only_ready, state == "ready");
            assert!(!observed.payment_execution_enabled);
            assert!(!observed.privacy_verified);
            assert!(!observed.fiat_payouts_enabled);
        }
        assert!(!dependency_diagnostic(false, "ready", 1800000000).read_only_ready);
    }
    #[test]
    fn classic_recipient_horizon_evidence_requires_matching_accounts() {
        let key = "GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX";
        assert_eq!(
            checked_horizon_account(
                &json!({"id":key,"account_id":key,"balances":[{"balance":"123"}]}),
                key
            ),
            Ok(true)
        );
        for bad in [
            json!({"id":key}),
            json!({"id":key,"account_id":"GFAKE"}),
            json!({"id":"GFAKE","account_id":key}),
            json!({}),
        ] {
            assert!(checked_horizon_account(&bad, key).is_err());
        }
        assert!(
            checked_horizon_account(&json!({"id":key,"account_id":key}), "not-an-account").is_err()
        );
    }
    #[tokio::test]
    async fn logs_carry_events_and_no_user_data() {
        // backend#81: requests carrying addresses, a tx hash, an XDR-like blob
        // and amounts must not put any of them into the logs.
        use std::sync::{Arc, Mutex};
        use tower::ServiceExt;
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let sink = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || sink.clone())
            .with_ansi(false)
            .without_time()
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "stealthbridge_backend=trace",
            ))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let addr = "GAZTNUSURECWQUXH2GZHXFIXSM3IFFIKKZDVE4D3W2DJTWYAHKGYVGZQ";
        let body = format!(
            r#"{{"func":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA3x","auth":["{addr}"],"amount":"12.5","tx":"8434c6a2096715ac05be3a8473db8f5b64006f997e1a3e6b92e6a8e094f2bfae"}}"#
        );
        for (method, uri, body) in [
            ("POST", crate::oz_relay::PATH.to_owned(), body.clone()),
            (
                "POST",
                crate::private_relay::LEASE_PATH.to_owned(),
                body.clone(),
            ),
            ("GET", format!("/v1/wallet/recipient/{addr}"), String::new()),
            (
                "GET",
                format!("/v1/transactions/{}", "ab".repeat(32)),
                String::new(),
            ),
            (
                "POST",
                "/v1/client-errors".to_owned(),
                format!(r#"{{"code":"X","message":"paid 12.5 to {addr}"}}"#),
            ),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap();
            let _ = router(AppState::without_db()).oneshot(req).await.unwrap();
        }
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(
            text.contains("api.request_failed"),
            "the failures were logged: {text}"
        );
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            assert!(
                line.contains("event="),
                "structured event field missing: {line}"
            );
            let leaks = crate::observability::log_leaks(line);
            assert!(
                leaks.is_empty(),
                "user data in a log line: {leaks:?} in {line}"
            );
        }
    }

    #[tokio::test]
    async fn public_status_endpoints_are_readable_cross_origin_and_nothing_else_is() {
        // Regression: the app's /status page (another origin) showed Unknown for
        // the API, private payments and relay because these GETs had no CORS header.
        use tower::ServiceExt;
        let get = |uri: &str| {
            Request::builder()
                .uri(uri)
                .header(header::ORIGIN, "https://stealthbridge.vercel.app")
                .body(Body::empty())
                .unwrap()
        };
        for uri in PUBLIC_STATUS_PATHS {
            let response = router(AppState::without_db())
                .oneshot(get(uri))
                .await
                .unwrap();
            assert_eq!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .map(|v| v.to_str().unwrap()),
                Some("*"),
                "{uri}"
            );
        }
        for uri in ["/v1/account/profile", "/v1/network", "/internal/metrics"] {
            let response = router(AppState::without_db())
                .oneshot(get(uri))
                .await
                .unwrap();
            assert!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .is_none(),
                "{uri}"
            );
        }
        let post = Request::builder()
            .method("POST")
            .uri("/ready")
            .body(Body::empty())
            .unwrap();
        let response = router(AppState::without_db()).oneshot(post).await.unwrap();
        assert!(response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none());
    }

    #[tokio::test]
    async fn feature_readiness_reports_evidence_not_flags() {
        use tower::ServiceExt;
        let app = router(AppState::without_db());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/diagnostics/features")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["schema_version"], 2);
        assert_eq!(body["network"], "testnet");
        // No database: nothing schema-backed may be reported active.
        assert_ne!(body["features"]["account_beneficiaries"], "active");
        // The Personal rail runs on Testnet (CLAUDE.md section 3).
        assert_eq!(body["features"]["private_payments"], "testnet");
        // Public body names features only: no table or env var names leak.
        let text = body.to_string();
        assert!(
            !text.contains("STEALTHBRIDGE_")
                && !text.contains("to_regclass")
                && !text.contains("_receipts")
        );
    }
    #[tokio::test]
    async fn classic_recipient_endpoint_is_get_only_and_cache_disabled() {
        use tower::ServiceExt;
        let app = router(AppState::without_db());
        let uri = "/v1/wallet/classic-recipient/invalid";
        let wrong = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
        assert_eq!(wrong.headers()[header::CACHE_CONTROL], "no-store");
        let blocked = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
    #[tokio::test]
    async fn recipient_presence_is_get_only_and_rejects_unknown_addresses() {
        use tower::ServiceExt;
        let app = router(AppState::without_db());
        let uri = "/v1/wallet/recipient/not-a-contract";
        let wrong = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
        assert_eq!(wrong.headers()[header::CACHE_CONTROL], "no-store");
        let blocked = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
    #[tokio::test]
    async fn sensitive_observer_metrics_are_hidden_without_operator_bearer() {
        use tower::ServiceExt;
        let unconfigured = router(AppState::without_db());
        let req = || {
            Request::builder()
                .uri("/internal/metrics")
                .body(Body::empty())
                .unwrap()
        };
        let absent = unconfigured.oneshot(req()).await.unwrap();
        assert_eq!(absent.status(), StatusCode::NOT_FOUND);

        let mut state = AppState::without_db();
        state.metrics_token = Some("unit-test-operator-bearer-1234567890".to_owned());
        let app = router(state);
        let unauthorized = app.clone().oneshot(req()).await.unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        let invalid = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/metrics")
                    .header(header::AUTHORIZATION, "Bearer invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
        let accepted = app
            .oneshot(
                Request::builder()
                    .uri("/internal/metrics")
                    .header(
                        header::AUTHORIZATION,
                        "Bearer unit-test-operator-bearer-1234567890",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::OK);
        let bytes = to_bytes(accepted.into_body(), 16_384).await.unwrap();
        let metrics = core::str::from_utf8(&bytes).unwrap();
        assert!(metrics.contains("stealthbridge_database_configured 0"));
        // No DB is configured: never fabricate observer metrics or emit IDs.
        assert!(!metrics.contains("stealthbridge_observer_public_events_stored"));
        assert!(!metrics.contains("contract_id"));
        assert!(!metrics.contains("transaction_hash"));
    }

    #[test]
    fn public_rpc_budget_is_bounded_per_peer_and_resets_only_after_window() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        let mut limit = PublicReadLimiter::new(2);
        let start = Instant::now();
        assert!(limit.admit(Some(peer), start));
        assert!(limit.admit(Some(peer), start));
        assert!(!limit.admit(Some(peer), start));
        assert!(limit.admit(Some(other), start));
        assert!(limit.admit(None, start));
        assert!(limit.admit(None, start));
        assert!(!limit.admit(None, start));
        assert!(limit.admit(Some(peer), start + Duration::from_secs(61)));
    }

    #[tokio::test]
    async fn public_rpc_429_stays_structured_and_does_not_serve_mock_data() {
        use tower::ServiceExt;
        let mut state = AppState::without_db();
        state.rpc_rate_limit = Arc::new(Mutex::new(PublicReadLimiter::new(1)));
        let app = router(state);
        let request = || {
            Request::builder()
                .uri("/v1/transactions/not-a-valid-hash")
                .body(Body::empty())
                .unwrap()
        };
        let first = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(first.status(), StatusCode::BAD_REQUEST);
        let second = app.oneshot(request()).await.unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            second.headers().get("x-error-code").unwrap(),
            "RATE_LIMITED"
        );
        assert_eq!(second.headers().get(header::RETRY_AFTER).unwrap(), "60");
    }

    #[test]
    fn network_rpc_rejects_incompatible_or_malformed_ledger_data() {
        let correct = json!({"passphrase": TESTNET_PASSPHRASE});
        let ledger = json!({
            "protocolVersion": 27, "sequence": 12345,
            "closeTime": "1790000000", "id": "a".repeat(64),
        });
        let valid = verified_network_status(&correct, &ledger).expect("well-formed Testnet ledger");
        assert_eq!(valid.network, "testnet");
        assert_eq!(valid.ledger_sequence, 12345);
        assert_eq!(valid.ledger_hash, "a".repeat(64));
        assert!(verified_network_status(
            &json!({"passphrase": "Public Global Stellar Network ; September 2015"}),
            &ledger
        )
        .is_err());
        for bad in [
            json!({"protocolVersion": 0, "sequence": 12345, "closeTime": "1790000000", "id": "a".repeat(64)}),
            json!({"protocolVersion": 27, "sequence": 0, "closeTime": "1790000000", "id": "a".repeat(64)}),
            json!({"protocolVersion": 27, "sequence": 12345, "closeTime": "yesterday", "id": "a".repeat(64)}),
            json!({"protocolVersion": 27, "sequence": 12345, "closeTime": "0", "id": "a".repeat(64)}),
            json!({"protocolVersion": 27, "sequence": 12345, "closeTime": "1790000000", "id": "not-a-ledger-hash"}),
        ] {
            assert!(verified_network_status(&correct, &bad).is_err(), "{bad}");
        }
        assert!(AppState::checked_rpc_envelope(
            &json!({"jsonrpc":"2.0","id":"wrong-id","result":ledger})
        )
        .is_err());
    }

    #[tokio::test]
    async fn stellar_rpc_client_does_not_follow_provider_redirects() {
        use axum::routing::post;
        let target_hits = Arc::new(AtomicU64::new(0));
        let visited = target_hits.clone();
        let test_app = Router::new()
            .route(
                "/rpc",
                post(|| async {
                    (
                        StatusCode::TEMPORARY_REDIRECT,
                        [(header::LOCATION, "/target")],
                    )
                }),
            )
            .route(
                "/target",
                post(move || {
                    let visited = visited.clone();
                    async move {
                        visited.fetch_add(1, Ordering::SeqCst);
                        Json(json!({"jsonrpc":"2.0","id":"stealthbridge-observer",
                        "result":{"passphrase":TESTNET_PASSPHRASE}}))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local redirect fixture");
        let addr = listener.local_addr().expect("address");
        let handle = tokio::spawn(async move {
            axum::serve(listener, test_app)
                .await
                .expect("test RPC server");
        });
        let state = AppState::without_db().with_rpc_urls(vec![format!("http://{addr}/rpc")]);
        assert!(state.rpc("getNetwork").await.is_err());
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
        handle.abort();
    }
    /// A mock RPC: `status` for every call but getNetwork, which names `passphrase`.
    /// Returns its URL and the number of non-getNetwork calls it served.
    async fn mock_rpc(status: u16, passphrase: &'static str) -> (String, Arc<AtomicU64>) {
        use axum::routing::post;
        let hits = Arc::new(AtomicU64::new(0));
        let counted = hits.clone();
        let app = Router::new().route(
            "/rpc",
            post(move |Json(req): Json<Value>| {
                let counted = counted.clone();
                async move {
                    if req["method"] == "getNetwork" {
                        return (
                            StatusCode::OK,
                            Json(json!({"jsonrpc":"2.0","id":"stealthbridge-observer","result":{"passphrase":passphrase}})),
                        );
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::from_u16(status).unwrap(),
                        Json(json!({"jsonrpc":"2.0","id":"stealthbridge-observer","result":{"from":"mock"}})),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/rpc", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, hits)
    }

    fn failover_state(urls: Vec<String>) -> AppState {
        AppState::without_db().with_rpc_urls(urls)
    }

    #[tokio::test]
    async fn rpc_fails_over_on_5xx_and_429_and_sticks_to_the_endpoint_that_answered() {
        for broken in [503u16, 500, 429] {
            let (a, a_hits) = mock_rpc(broken, TESTNET_PASSPHRASE).await;
            let (b, b_hits) = mock_rpc(200, TESTNET_PASSPHRASE).await;
            let state = failover_state(vec![a, b]);
            assert!(state.rpc("getLatestLedger").await.is_ok(), "{broken}");
            assert_eq!(a_hits.load(Ordering::SeqCst), 1);
            assert_eq!(b_hits.load(Ordering::SeqCst), 1);
            // Sticky: the next calls go straight to the endpoint that answered.
            assert!(state.rpc("getLatestLedger").await.is_ok());
            assert!(state.rpc("getLatestLedger").await.is_ok());
            assert_eq!(
                a_hits.load(Ordering::SeqCst),
                1,
                "{broken}: primary asked again"
            );
            assert_eq!(b_hits.load(Ordering::SeqCst), 3);
        }
    }

    #[tokio::test]
    async fn rpc_fails_over_on_a_network_error() {
        let dead = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            format!("http://{}/rpc", l.local_addr().unwrap())
        }; // listener dropped: connection refused
        let (b, b_hits) = mock_rpc(200, TESTNET_PASSPHRASE).await;
        let state = failover_state(vec![dead, b]);
        assert!(state.rpc("getLatestLedger").await.is_ok());
        assert_eq!(b_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_definite_answer_is_not_retried_elsewhere() {
        let (a, _) = mock_rpc(400, TESTNET_PASSPHRASE).await;
        let (b, b_hits) = mock_rpc(200, TESTNET_PASSPHRASE).await;
        let state = failover_state(vec![a, b]);
        assert!(state.rpc("getLatestLedger").await.is_err());
        assert_eq!(b_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_endpoint_on_another_network_is_never_used() {
        let (a, a_hits) = mock_rpc(200, "Public Global Stellar Network ; September 2015").await;
        let (b, b_hits) = mock_rpc(200, TESTNET_PASSPHRASE).await;
        let state = failover_state(vec![a, b]);
        for _ in 0..3 {
            assert!(state.rpc("getLatestLedger").await.is_ok());
        }
        assert_eq!(
            a_hits.load(Ordering::SeqCst),
            0,
            "the wrong network answered a call"
        );
        assert_eq!(b_hits.load(Ordering::SeqCst), 3);
        // Only wrong-network endpoints: nothing to use.
        let (c, c_hits) = mock_rpc(200, "Public Global Stellar Network ; September 2015").await;
        assert!(
            failover_state(vec![c]).rpc("getLatestLedger").await.is_ok(),
            "a single configured URL keeps the old behaviour"
        );
        assert_eq!(c_hits.load(Ordering::SeqCst), 1);
        let (d, _) = mock_rpc(200, "Public Global Stellar Network ; September 2015").await;
        let (e, e_hits) = mock_rpc(200, "Another Network").await;
        assert!(failover_state(vec![d, e])
            .rpc("getLatestLedger")
            .await
            .is_err());
        assert_eq!(e_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn rpc_urls_are_a_validated_comma_separated_list() {
        let two = parse_rpc_urls(" https://a.example/rpc , https://b.example/v1/KEY ").unwrap();
        assert_eq!(
            two,
            vec!["https://a.example/rpc", "https://b.example/v1/KEY"]
        );
        assert_eq!(
            parse_rpc_urls("https://soroban-testnet.stellar.org")
                .unwrap()
                .len(),
            1
        );
        for bad in [
            "",
            " , ",
            "http://a.example",
            "https://user:pw@a.example",
            "https://a.example/rpc?key=1",
            "https://a.example,http://b.example",
            "https://1.example,https://2.example,https://3.example,https://4.example,https://5.example,https://6.example",
        ] {
            assert!(parse_rpc_urls(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn remote_postgres_requires_tls_and_local_ci_remains_supported() {
        assert!(validate_database_transport("postgres://ci:ci@localhost:5432/ci").is_ok());
        assert!(validate_database_transport("postgresql://ci:ci@127.0.0.1/ci").is_ok());
        assert!(validate_database_transport(
            "postgresql://user:pass@db.example/neondb?channel_binding=require&sslmode=require"
        )
        .is_ok());
        assert!(validate_database_transport(
            "postgresql://user:pass@db.example/neondb?sslmode=verify-full"
        )
        .is_ok());
        for rejected in [
            "postgresql://user:pass@db.example/neondb",
            "postgresql://user:pass@db.example/neondb?sslmode=disable",
            "postgresql://user:pass@db.example/neondb?sslmode=prefer",
            "postgresql://user:pass@db.example/neondb?sslmode=require&sslmode=disable",
            "http://user:pass@db.example/neondb?sslmode=require",
        ] {
            assert!(validate_database_transport(rejected).is_err());
        }
    }
    #[tokio::test]
    async fn postgres_readiness_requires_every_embedded_migration() {
        let url = env::var("DATABASE_URL").expect("isolated CI PostgreSQL DATABASE_URL");
        let pool = PgPool::connect(&url)
            .await
            .expect("connect isolated CI database");
        MIGRATOR.run(&pool).await.expect("apply test schema");
        assert_eq!(database_schema_state(&pool).await, SchemaState::Current);
        // A database missing the newest migration marker is behind, never ready.
        let newest = *required_schema_versions().last().unwrap();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version=$1")
            .bind(newest)
            .execute(&mut *tx)
            .await
            .unwrap();
        let behind: bool = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM _sqlx_migrations WHERE success=TRUE AND version = ANY($1::bigint[])) = $2",
        )
        .bind(required_schema_versions().as_slice())
        .bind(required_schema_versions().len() as i64)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert!(!behind);
        tx.rollback().await.unwrap();
        pool.close().await;
    }
    #[test]
    fn readiness_requires_every_migration_file_in_the_repository() {
        // Regression (audit 2026-11-30): readiness checked 12 of 22 migrations.
        let files = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations"))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .is_ok_and(|e| e.path().extension().is_some_and(|x| x == "sql"))
            })
            .count();
        assert_eq!(required_schema_versions().len(), files);
        assert!(required_schema_versions().contains(&202612020001));
    }
    #[test]
    fn readiness_distinguishes_missing_behind_and_unavailable_database_states() {
        let missing = readiness_projection(true, None);
        assert_eq!(missing.status, "degraded");
        assert_eq!(missing.database, "not-configured");
        assert_eq!(missing.payments, "disabled");
        let behind = readiness_projection(true, Some(SchemaState::Behind));
        assert_eq!(behind.database, "schema-behind");
        assert_eq!(behind.status, "degraded");
        let unavailable = readiness_projection(true, Some(SchemaState::Unavailable));
        assert_eq!(unavailable.database, "unavailable");
        let rpc_down = readiness_projection(false, Some(SchemaState::Current));
        assert_eq!(rpc_down.stellar_rpc, "unavailable");
        assert_eq!(rpc_down.status, "degraded");
        assert_eq!(
            readiness_projection(true, Some(SchemaState::Current)).status,
            "ready"
        );
    }
    #[test]
    fn public_error_codes_and_metrics_auth_are_stable() {
        assert_eq!(safe_error(StatusCode::TOO_MANY_REQUESTS).0, "RATE_LIMITED");
        assert_eq!(
            safe_error(StatusCode::BAD_GATEWAY).0,
            "UPSTREAM_UNAVAILABLE"
        );
        assert_eq!(
            safe_error(StatusCode::SERVICE_UNAVAILABLE).0,
            "DEPENDENCY_UNAVAILABLE"
        );
        assert!(token_matches("internal-secret", "internal-secret"));
        assert!(!token_matches("internal-secret", "internal-secret-extra"));
        assert!(!token_matches("internal-secret", "public"));
    }
    #[test]
    fn router_constructs_without_database_or_credentials() {
        let _ = router(AppState::without_db());
    }
    #[test]
    fn testnet_network_passphrase_is_explicit() {
        assert_eq!(TESTNET_PASSPHRASE, "Test SDF Network ; September 2015");
    }
    #[test]
    fn upstream_must_have_matching_rpc_envelope_and_no_error() {
        let valid =
            json!({"jsonrpc":"2.0","id":"stealthbridge-observer","result":{"status":"NOT_FOUND"}});
        assert_eq!(
            AppState::checked_rpc_envelope(&valid).unwrap()["status"],
            "NOT_FOUND"
        );
        for broken in [
            json!({"id":"stealthbridge-observer","result":{}}),
            json!({"jsonrpc":"2.0","id":"another-client","result":{}}),
            json!({"jsonrpc":"2.0","id":"stealthbridge-observer","result":null}),
            json!({"jsonrpc":"2.0","id":"stealthbridge-observer","error":{"code":-32000}}),
        ] {
            assert!(AppState::checked_rpc_envelope(&broken).is_err());
        }
    }
    #[test]
    fn stale_and_future_dated_heads_make_readiness_degraded() {
        assert!(ledger_is_fresh("1760000000", 1760000010, 180));
        assert!(!ledger_is_fresh("1759999000", 1760000010, 180));
        assert!(!ledger_is_fresh("1760000100", 1760000010, 180));
        assert!(!ledger_is_fresh("not-a-timestamp", 1760000010, 180));
        assert!(!ledger_is_fresh("", 1760000010, 180));
        assert!(ledger_is_fresh("1760000030", 1760000010, 180));
    }
    #[test]
    fn backpressure_and_response_budget_are_finite() {
        assert_eq!(MAX_IN_FLIGHT_RPC, 16);
        assert_eq!(MAX_RPC_BODY_BYTES, 2 * 1024 * 1024);
    }
}
