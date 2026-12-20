//! Signed webhook delivery for business organisations.
//!
//! **Signing secret.** Each endpoint's secret is derived, not stored:
//! `HMAC-SHA256(bridge secret, domain ‖ organisation ‖ webhook id ‖ updated_at)`.
//! The database keeps only its SHA-256 (as before), the owner sees it once
//! when the endpoint is saved, and every save rotates it (new `updated_at`).
//! Deriving from the BFF bridge secret grants the BFF nothing new: it can
//! already act as any account and rotate the secret. If the bridge secret
//! changes, derived secrets no longer match their stored hash and deliveries
//! fail with `secret_rotated` until the endpoint is saved again. Endpoints
//! saved before derivation existed fail the same way.
//!
//! **Signature.** `x-stealthbridge-signature: t=<unix>,v1=<hex>` where
//! `hex = HMAC-SHA256(secret, "<unix>.<raw body>")`. Receivers recompute it
//! and reject timestamps older than a few minutes.
//!
//! **Network policy.** Endpoints are HTTPS DNS names on port 443 (checked on
//! save). At delivery the name is resolved once, every address must be
//! publicly routable, and the connection is pinned to that address with
//! redirects disabled, so DNS rebinding cannot reach internal services.
//!
//! **Delivery.** Each event is first queued (`business_webhook_queue`, body
//! sealed with a key derived from the bridge secret), then sent once inline:
//! 5 s per endpoint, 6 s per event, at most 5 endpoints, because Vercel
//! functions do not run background work after the response. What fails is
//! retried by a scheduled job (`run_due`) up to `MAX_ATTEMPTS`, then
//! dead-lettered for 30 days; owners and admins can list and resend it.
//! Delivery is at least once: a retry repeats the body and the
//! `x-stealthbridge-delivery` id with a new signature, and receivers drop ids
//! they have seen. Every attempt is recorded, without the payload, in
//! `business_webhook_deliveries`. An owner's test event is sent once.
//! The backend never sees private payments, so there are no payment events.

use crate::server::AppState;
use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use hmac::{Hmac, Mac};
use reqwest::{redirect::Policy, Client};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN},
    rand::{SecureRandom, SystemRandom},
};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Events an endpoint can subscribe to. `*` subscribes to all of them.
pub const EVENTS: [&str; 6] = [
    "webhook.test",
    "team.member_joined",
    "team.member_role_changed",
    "team.member_removed",
    "api_credential.created",
    "api_credential.revoked",
];
const SECRET_DOMAIN: &str = "stealthbridge-webhook-signing-secret-v1";
pub const SECRET_PREFIX: &str = "sbwh_test_";
const MAX_ENDPOINTS_PER_EVENT: i64 = 5;
const PER_ENDPOINT: Duration = Duration::from_secs(5);
const PER_EVENT: Duration = Duration::from_secs(6);

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1)
}

/// `a,b,c` of known events (or `*`), no blanks or duplicates.
pub fn valid_event_list(raw: &str) -> bool {
    if raw == "*" {
        return true;
    }
    let names: Vec<&str> = raw.split(',').collect();
    !names.is_empty()
        && names.iter().all(|n| EVENTS.contains(n))
        && names
            .iter()
            .enumerate()
            .all(|(i, n)| !names[..i].contains(n))
}

/// `*` as the database keeps it: the column refuses fewer than 3 characters.
const STORED_ALL: &str = "all";
pub fn stored_events(list: &str) -> &str {
    if list == "*" {
        STORED_ALL
    } else {
        list
    }
}
pub fn shown_events(stored: &str) -> &str {
    if stored == STORED_ALL {
        "*"
    } else {
        stored
    }
}

fn subscribed(list: &str, event: &str) -> bool {
    shown_events(list) == "*" || list.split(',').any(|n| n == event)
}

/// The endpoint's signing secret, or None without a bridge secret.
pub fn signing_secret(
    state: &AppState,
    organization: Uuid,
    webhook: Uuid,
    updated_at_unix: i64,
) -> Option<String> {
    let key = state.account_bridge_secret.as_ref()?;
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(
        format!("{SECRET_DOMAIN}\n{organization}\n{webhook}\n{updated_at_unix}\n").as_bytes(),
    );
    Some(format!(
        "{SECRET_PREFIX}{}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

/// `t=<unix>,v1=<hex HMAC-SHA256(secret, "<unix>.<body>")>`.
pub fn signature_header(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!(
        "t={timestamp},v1={}",
        hex::encode(mac.finalize().into_bytes())
    )
}

/// Publicly routable unicast only. Anything private, local, shared,
/// reserved, documentation, multicast or translated is refused.
pub fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return public_address(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x0064 && s[1] == 0xff9b)
                || s[0] == 0x2002
                || (s[0] == 0x2001 && s[1] == 0))
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Outcome {
    /// `delivered` (2xx) or `failed`.
    pub status: &'static str,
    pub http_status: Option<u16>,
    /// dns | blocked_address | invalid_url | connect | timeout | http_status |
    /// secret_rotated | unavailable | endpoint_disabled | unreadable
    pub failure: Option<&'static str>,
    pub duration_ms: u64,
}

impl Outcome {
    fn failed(reason: &'static str, started: Instant) -> Self {
        Self {
            status: "failed",
            http_status: None,
            failure: Some(reason),
            duration_ms: started.elapsed().as_millis() as u64,
        }
    }
}

/// POST one signed event with a prepared client. No address policy here:
/// `deliver` applies it. Public so tests can target a local receiver.
pub async fn send(
    client: &Client,
    url: &str,
    secret: &str,
    event_type: &str,
    event_id: Uuid,
    body: &[u8],
    timestamp: i64,
) -> Outcome {
    let started = Instant::now();
    let request = client
        .post(url)
        .header("content-type", "application/json")
        .header("user-agent", "StealthBridge-Webhooks/1")
        .header("x-stealthbridge-event", event_type)
        .header("x-stealthbridge-delivery", event_id.to_string())
        .header(
            "x-stealthbridge-signature",
            signature_header(secret, timestamp, body),
        )
        .body(body.to_vec());
    match tokio::time::timeout(PER_ENDPOINT, request.send()).await {
        Err(_) => Outcome::failed("timeout", started),
        Ok(Err(error)) if error.is_timeout() => Outcome::failed("timeout", started),
        Ok(Err(_)) => Outcome::failed("connect", started),
        Ok(Ok(response)) => {
            let code = response.status();
            Outcome {
                status: if code.is_success() {
                    "delivered"
                } else {
                    "failed"
                },
                http_status: Some(code.as_u16()),
                failure: (!code.is_success()).then_some("http_status"),
                duration_ms: started.elapsed().as_millis() as u64,
            }
        }
    }
}

/// Resolve, enforce the public-address policy, pin, then send.
async fn deliver(
    url: &str,
    secret: &str,
    event_type: &str,
    event_id: Uuid,
    body: &[u8],
    timestamp: i64,
) -> Outcome {
    let started = Instant::now();
    if !crate::account_operations::valid_https_webhook_url(url) {
        return Outcome::failed("invalid_url", started);
    }
    let Some(host) = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.domain().map(str::to_owned))
    else {
        return Outcome::failed("invalid_url", started);
    };
    let resolved = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((host.as_str(), 443)),
    )
    .await;
    let addresses: Vec<SocketAddr> = match resolved {
        Ok(Ok(found)) => found.collect(),
        _ => return Outcome::failed("dns", started),
    };
    if addresses.is_empty() {
        return Outcome::failed("dns", started);
    }
    if !addresses.iter().all(|a| public_address(a.ip())) {
        return Outcome::failed("blocked_address", started);
    }
    let Ok(client) = Client::builder()
        .redirect(Policy::none())
        .timeout(PER_ENDPOINT)
        .resolve(&host, addresses[0])
        .build()
    else {
        return Outcome::failed("unavailable", started);
    };
    send(&client, url, secret, event_type, event_id, body, timestamp).await
}

/// One recorded attempt, as the API returns it.
#[derive(Debug, Serialize)]
pub struct Delivery {
    pub id: Uuid,
    pub webhook_id: Uuid,
    pub event_id: Uuid,
    pub event_type: String,
    /// 1 for the first attempt of this event.
    pub attempt: i16,
    #[serde(flatten)]
    pub outcome: Outcome,
    pub attempted_at_unix: i64,
}

/// Records an attempt; false if the deliveries table is missing.
async fn record(pool: &PgPool, organization: Uuid, d: &Delivery) -> bool {
    sqlx::query(
        "INSERT INTO business_webhook_deliveries
         (id,organization_id,webhook_id,event_id,event_type,status,http_status,failure,duration_ms,attempted_at_unix,attempt)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(d.id)
    .bind(organization)
    .bind(d.webhook_id)
    .bind(d.event_id)
    .bind(&d.event_type)
    .bind(d.outcome.status)
    .bind(d.outcome.http_status.map(|c| c as i16))
    .bind(d.outcome.failure)
    .bind(d.outcome.duration_ms.min(i32::MAX as u64) as i32)
    .bind(d.attempted_at_unix)
    .bind(d.attempt)
    .execute(pool)
    .await
    .is_ok()
}

pub struct Endpoint {
    pub id: Uuid,
    pub url: String,
    pub secret_sha256: String,
    pub updated_at_unix: i64,
}

/// One signed request to make. The production sender is `send_public`; tests
/// pass their own to choose the outcome.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub organization: Uuid,
    pub webhook: Uuid,
    pub url: String,
    pub secret: String,
    pub event_type: String,
    pub event_id: Uuid,
    pub body: Vec<u8>,
    pub timestamp: i64,
}

/// Address policy, pinning and the 5 s limit, name resolution included.
pub async fn send_public(a: Attempt) -> Outcome {
    let started = Instant::now();
    tokio::time::timeout(
        PER_ENDPOINT,
        deliver(
            &a.url,
            &a.secret,
            &a.event_type,
            a.event_id,
            &a.body,
            a.timestamp,
        ),
    )
    .await
    .unwrap_or_else(|_| Outcome::failed("timeout", started))
}

/// One event for one endpoint, with its body.
struct Event {
    id: Uuid,
    kind: String,
    body: Vec<u8>,
    /// 1 for the first attempt.
    attempt: i16,
}

impl Event {
    fn new(organization: Uuid, kind: &str, data: &Value, now: i64) -> Self {
        let id = Uuid::new_v4();
        let body = json!({
            "id": id,
            "type": kind,
            "created_at_unix": now,
            "organization_id": organization,
            "network": "testnet",
            "data": data,
        });
        Self {
            id,
            kind: kind.to_owned(),
            body: body.to_string().into_bytes(),
            attempt: 1,
        }
    }
}

/// Sign and send one event once, then record the attempt. Returns the attempt
/// and whether it was recorded.
async fn attempt<F, Fut>(
    pool: &PgPool,
    state: &AppState,
    organization: Uuid,
    endpoint: &Endpoint,
    event: &Event,
    now: i64,
    send: &F,
) -> (Delivery, bool)
where
    F: Fn(Attempt) -> Fut,
    Fut: std::future::Future<Output = Outcome>,
{
    let started = Instant::now();
    let outcome = match signing_secret(state, organization, endpoint.id, endpoint.updated_at_unix) {
        None => Outcome::failed("unavailable", started),
        Some(secret)
            if hex::encode(Sha256::digest(secret.as_bytes())) != endpoint.secret_sha256 =>
        {
            Outcome::failed("secret_rotated", started)
        }
        Some(secret) => {
            send(Attempt {
                organization,
                webhook: endpoint.id,
                url: endpoint.url.clone(),
                secret,
                event_type: event.kind.clone(),
                event_id: event.id,
                body: event.body.clone(),
                timestamp: now,
            })
            .await
        }
    };
    let delivery = Delivery {
        id: Uuid::new_v4(),
        webhook_id: endpoint.id,
        event_id: event.id,
        event_type: event.kind.clone(),
        attempt: event.attempt,
        outcome,
        attempted_at_unix: now,
    };
    let recorded = record(pool, organization, &delivery).await;
    (delivery, recorded)
}

/// Send one event to one endpoint now, without retries (the owner's test event).
pub async fn deliver_event(
    pool: &PgPool,
    state: &AppState,
    organization: Uuid,
    endpoint: &Endpoint,
    event_type: &str,
    data: Value,
) -> (Delivery, bool) {
    let now = now_unix();
    let event = Event::new(organization, event_type, &data, now);
    attempt(
        pool,
        state,
        organization,
        endpoint,
        &event,
        now,
        &send_public,
    )
    .await
}

/// Deliver `event_type` to the organisation's enabled, subscribed endpoints.
/// Bounded, and never an error to the caller: what isn't delivered here is
/// retried by `run_due`.
pub async fn dispatch(
    pool: &PgPool,
    state: &Arc<AppState>,
    organization: Uuid,
    event_type: &'static str,
    data: Value,
) {
    dispatch_with(pool, state, organization, event_type, data, send_public).await
}

/// `dispatch` with a given sender.
pub async fn dispatch_with<F, Fut>(
    pool: &PgPool,
    state: &Arc<AppState>,
    organization: Uuid,
    event_type: &'static str,
    data: Value,
    send: F,
) where
    F: Fn(Attempt) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Outcome> + Send + 'static,
{
    let Ok(rows) = sqlx::query(
        "SELECT id,endpoint_url,subscribed_events,secret_sha256,updated_at_unix
         FROM business_webhooks WHERE organization_id=$1 AND enabled
         ORDER BY updated_at_unix DESC LIMIT $2",
    )
    .bind(organization)
    .bind(MAX_ENDPOINTS_PER_EVENT)
    .fetch_all(pool)
    .await
    else {
        return;
    };
    let mut tasks = tokio::task::JoinSet::new();
    for row in rows {
        let events: String = row.try_get("subscribed_events").unwrap_or_default();
        if !subscribed(&events, event_type) {
            continue;
        }
        let Ok(endpoint) = endpoint_of(&row) else {
            continue;
        };
        let now = now_unix();
        let event = Event::new(organization, event_type, &data, now);
        // Queued before it is sent, so a timeout or a crash can't lose it.
        enqueue(pool, state, organization, endpoint.id, &event, now).await;
        let (pool, state, send) = (pool.clone(), Arc::clone(state), send.clone());
        tasks.spawn(async move {
            let (delivery, _) =
                attempt(&pool, &state, organization, &endpoint, &event, now, &send).await;
            settle(&pool, &delivery, now).await;
        });
    }
    let _ = tokio::time::timeout(PER_EVENT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
}

fn endpoint_of(row: &sqlx::postgres::PgRow) -> Result<Endpoint, sqlx::Error> {
    Ok(Endpoint {
        id: row.try_get("id")?,
        url: row.try_get("endpoint_url")?,
        secret_sha256: row.try_get("secret_sha256")?,
        updated_at_unix: row.try_get("updated_at_unix")?,
    })
}

// ---------- Retries ----------

/// Attempts before an event is dead-lettered, the first one included.
pub const MAX_ATTEMPTS: i16 = 8;
const FIRST_DELAY: i64 = 15 * 60;
const MAX_DELAY: i64 = 8 * 60 * 60;
/// A claimed event nobody settled (the function died) is due again after this.
const LEASE: i64 = 120;
const DEAD_LETTER_RETENTION: i64 = 30 * 24 * 60 * 60;
const RUN_BATCH: i64 = 5;
const RUN_LIMIT: usize = 50;
const RUN_BUDGET: Duration = Duration::from_secs(20);

/// Seconds until the next attempt after `attempts` failed ones: 15 minutes,
/// doubling to 8 hours, spread by 20% either way so receivers that recover
/// aren't hit at once. Eight attempts take about a day.
pub fn retry_delay(attempts: i16, random: u8) -> i64 {
    let step = u32::from(attempts.clamp(1, 16) as u16) - 1;
    let delay = (FIRST_DELAY << step).min(MAX_DELAY);
    delay - delay / 5 + (2 * delay / 5) * i64::from(random) / 255
}

/// Trying again can't help until the owner changes the endpoint.
fn permanent(failure: &str) -> bool {
    matches!(
        failure,
        "invalid_url" | "blocked_address" | "secret_rotated" | "endpoint_disabled" | "unreadable"
    )
}

/// Key and associated data for one queued body. The database holds neither.
fn queue_key(state: &AppState) -> Option<LessSafeKey> {
    let mut mac = HmacSha256::new_from_slice(state.account_bridge_secret.as_ref()?).ok()?;
    mac.update(b"stealthbridge-webhook-queue-v1");
    let key = UnboundKey::new(&AES_256_GCM, &mac.finalize().into_bytes()).ok()?;
    Some(LessSafeKey::new(key))
}
fn queue_aad(organization: Uuid, webhook: Uuid, event: Uuid) -> Aad<Vec<u8>> {
    Aad::from(
        [organization, webhook, event]
            .iter()
            .flat_map(|id| *id.as_bytes())
            .collect(),
    )
}

/// AES-256-GCM: nonce, then ciphertext and tag.
fn seal(key: &LessSafeKey, aad: Aad<Vec<u8>>, body: &[u8]) -> Option<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).ok()?;
    let mut sealed = body.to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), aad, &mut sealed)
        .ok()?;
    Some([nonce.as_slice(), &sealed].concat())
}
fn unseal(key: &LessSafeKey, aad: Aad<Vec<u8>>, sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, body) = sealed.split_at_checked(NONCE_LEN)?;
    let mut body = body.to_vec();
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    Some(key.open_in_place(nonce, aad, &mut body).ok()?.to_vec())
}

async fn enqueue(
    pool: &PgPool,
    state: &AppState,
    organization: Uuid,
    webhook: Uuid,
    event: &Event,
    now: i64,
) {
    let sealed = queue_key(state).and_then(|key| {
        seal(
            &key,
            queue_aad(organization, webhook, event.id),
            &event.body,
        )
    });
    let queued = match sealed {
        None => false,
        Some(sealed) => sqlx::query(
            "INSERT INTO business_webhook_queue
             (organization_id,webhook_id,event_id,event_type,sealed_body,attempts,next_attempt_at_unix,created_at_unix)
             VALUES($1,$2,$3,$4,$5,1,$6,$7)",
        )
        .bind(organization)
        .bind(webhook)
        .bind(event.id)
        .bind(&event.kind)
        .bind(sealed)
        .bind(now + LEASE)
        .bind(now)
        .execute(pool)
        .await
        .is_ok(),
    };
    if !queued {
        tracing::warn!(
            event = "webhook.not_queued",
            "A webhook event will be sent once, without retries"
        );
    }
}

/// Delivered: forget the event. Failed: schedule the next attempt, or
/// dead-letter it.
async fn settle(pool: &PgPool, d: &Delivery, now: i64) -> &'static str {
    let Some(failure) = d.outcome.failure else {
        let _ =
            sqlx::query("DELETE FROM business_webhook_queue WHERE webhook_id=$1 AND event_id=$2")
                .bind(d.webhook_id)
                .bind(d.event_id)
                .execute(pool)
                .await;
        return "delivered";
    };
    let state = if permanent(failure) || d.attempt >= MAX_ATTEMPTS {
        "dead"
    } else {
        "pending"
    };
    let _ = sqlx::query(
        "UPDATE business_webhook_queue SET state=$3,next_attempt_at_unix=$4,last_failure=$5,last_http_status=$6
         WHERE webhook_id=$1 AND event_id=$2",
    )
    .bind(d.webhook_id)
    .bind(d.event_id)
    .bind(state)
    .bind(now + retry_delay(d.attempt, Uuid::new_v4().as_bytes()[0]))
    .bind(failure)
    .bind(d.outcome.http_status.map(|c| c as i16))
    .execute(pool)
    .await;
    state
}

const CLAIMED: &str =
    "q.organization_id,q.webhook_id,q.event_id,q.event_type,q.sealed_body,q.attempts";

/// Send one claimed event again: the same body and id, signed now.
async fn resend<F, Fut>(
    pool: &PgPool,
    state: &AppState,
    row: &sqlx::postgres::PgRow,
    now: i64,
    send: &F,
) -> Result<(Delivery, &'static str), sqlx::Error>
where
    F: Fn(Attempt) -> Fut,
    Fut: std::future::Future<Output = Outcome>,
{
    let (organization, webhook, id): (Uuid, Uuid, Uuid) = (
        row.try_get("organization_id")?,
        row.try_get("webhook_id")?,
        row.try_get("event_id")?,
    );
    let (kind, number): (String, i16) = (row.try_get("event_type")?, row.try_get("attempts")?);
    let sealed: Vec<u8> = row.try_get("sealed_body")?;
    let hook = sqlx::query(
        "SELECT id,endpoint_url,secret_sha256,updated_at_unix,enabled FROM business_webhooks
         WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization)
    .bind(webhook)
    .fetch_one(pool)
    .await?;
    let body = queue_key(state)
        .and_then(|key| unseal(&key, queue_aad(organization, webhook, id), &sealed));
    let refused = if !hook.try_get::<bool, _>("enabled")? {
        Some("endpoint_disabled")
    } else if body.is_none() {
        Some("unreadable")
    } else {
        None
    };
    let event = Event {
        id,
        kind,
        body: body.unwrap_or_default(),
        attempt: number,
    };
    let delivery = match refused {
        None => {
            attempt(
                pool,
                state,
                organization,
                &endpoint_of(&hook)?,
                &event,
                now,
                send,
            )
            .await
            .0
        }
        Some(reason) => {
            let delivery = Delivery {
                id: Uuid::new_v4(),
                webhook_id: webhook,
                event_id: id,
                event_type: event.kind,
                attempt: number,
                outcome: Outcome::failed(reason, Instant::now()),
                attempted_at_unix: now,
            };
            record(pool, organization, &delivery).await;
            delivery
        }
    };
    let settled = settle(pool, &delivery, now).await;
    Ok((delivery, settled))
}

/// What one run did. Counts only.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct Run {
    pub attempted: usize,
    pub delivered: usize,
    pub dead: usize,
}

/// Retry due events: at most 50 and for about 20 s, five at a time. Runs may
/// overlap; a claim belongs to one of them.
pub async fn run_due<F, Fut>(
    pool: &PgPool,
    state: &Arc<AppState>,
    now: i64,
    send: F,
) -> Result<Run, sqlx::Error>
where
    F: Fn(Attempt) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Outcome> + Send + 'static,
{
    let started = Instant::now();
    sqlx::query("DELETE FROM business_webhook_queue WHERE state='dead' AND created_at_unix < $1")
        .bind(now - DEAD_LETTER_RETENTION)
        .execute(pool)
        .await?;
    let mut run = Run::default();
    while run.attempted < RUN_LIMIT && started.elapsed() < RUN_BUDGET {
        let rows = sqlx::query(&format!(
            "WITH due AS (
               SELECT webhook_id,event_id FROM business_webhook_queue
               WHERE state='pending' AND next_attempt_at_unix<=$1
               ORDER BY next_attempt_at_unix LIMIT $2 FOR UPDATE SKIP LOCKED)
             UPDATE business_webhook_queue q SET attempts=q.attempts+1,next_attempt_at_unix=$3
             FROM due WHERE q.webhook_id=due.webhook_id AND q.event_id=due.event_id
             RETURNING {CLAIMED}"
        ))
        .bind(now)
        .bind(RUN_BATCH)
        .bind(now.max(now_unix()) + LEASE)
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            break;
        }
        run.attempted += rows.len();
        let mut tasks = tokio::task::JoinSet::new();
        for row in rows {
            let (pool, state, send) = (pool.clone(), Arc::clone(state), send.clone());
            tasks.spawn(async move { resend(&pool, &state, &row, now, &send).await });
        }
        while let Some(done) = tasks.join_next().await {
            match done {
                Ok(Ok((_, "delivered"))) => run.delivered += 1,
                Ok(Ok((_, "dead"))) => run.dead += 1,
                _ => {}
            }
        }
    }
    Ok(run)
}

/// Send one undelivered event again now, for its organisation only.
/// `None` if there is no such event.
pub async fn redeliver<F, Fut>(
    pool: &PgPool,
    state: &AppState,
    organization: Uuid,
    webhook: Uuid,
    event: Uuid,
    send: F,
) -> Result<Option<(Delivery, &'static str)>, sqlx::Error>
where
    F: Fn(Attempt) -> Fut,
    Fut: std::future::Future<Output = Outcome>,
{
    let now = now_unix();
    let row = sqlx::query(&format!(
        "UPDATE business_webhook_queue q SET attempts=q.attempts+1,state='pending',next_attempt_at_unix=$4
         WHERE q.organization_id=$1 AND q.webhook_id=$2 AND q.event_id=$3 RETURNING {CLAIMED}"
    ))
    .bind(organization)
    .bind(webhook)
    .bind(event)
    .bind(now + LEASE)
    .fetch_optional(pool)
    .await?;
    match row {
        None => Ok(None),
        Some(row) => resend(pool, state, &row, now, &send).await.map(Some),
    }
}

/// Scheduled job: GET (Vercel Cron) or POST (GitHub workflow) with
/// `Authorization: Bearer $CRON_SECRET`. Answers with counts only.
pub const RETRY_PATH: &str = "/v1/jobs/webhook-retries";
pub async fn retry_job(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let secret = std::env::var("CRON_SECRET").ok();
    let header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if !crate::private_relay::top_up_authorized(header, secret.as_deref()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match run_due(pool, &state, now_unix(), send_public).await {
        Ok(run) => ([(header::CACHE_CONTROL, "no-store")], Json(run)).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_back_off_within_their_jitter_for_about_a_day() {
        let bases = [900, 1800, 3600, 7200, 14400, 28800, 28800];
        for (n, base) in (1i16..).zip(bases) {
            assert_eq!(retry_delay(n, 0), base - base / 5);
            assert_eq!(retry_delay(n, 255), base + base / 5);
            for random in 0..=255 {
                assert!((base - base / 5..=base + base / 5).contains(&retry_delay(n, random)));
            }
        }
        assert_eq!(bases.len() + 1, MAX_ATTEMPTS as usize);
        assert!(retry_delay(i16::MAX, 255) <= MAX_DELAY + MAX_DELAY / 5);
    }

    #[test]
    fn queued_bodies_open_only_for_their_own_event_and_key() {
        let key = |secret: &[u8]| {
            let mut state = AppState::without_db();
            state.account_bridge_secret = Some(Arc::new(secret.to_vec()));
            queue_key(&state).unwrap()
        };
        let (org, hook, event) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let a = key(b"secure-ci-only-account-bridge-secret-0000000");
        let body = br#"{"account_address":"GTEST"}"#;
        let sealed = seal(&a, queue_aad(org, hook, event), body).unwrap();
        assert!(!sealed.windows(5).any(|w| w == b"GTEST"));
        assert_ne!(sealed, seal(&a, queue_aad(org, hook, event), body).unwrap());
        assert_eq!(
            unseal(&a, queue_aad(org, hook, event), &sealed).unwrap(),
            body
        );
        assert!(unseal(&a, queue_aad(hook, org, event), &sealed).is_none());
        let b = key(b"another-ci-only-account-bridge-secret-000000");
        assert!(unseal(&b, queue_aad(org, hook, event), &sealed).is_none());
        assert!(unseal(&a, queue_aad(org, hook, event), b"short").is_none());
    }

    #[test]
    fn event_lists_are_known_and_unique() {
        assert!(valid_event_list("*"));
        assert!(valid_event_list("webhook.test"));
        assert!(valid_event_list(
            "team.member_joined,team.member_removed,api_credential.created"
        ));
        for bad in [
            "",
            "settlement.updated",
            "team.member_joined, team.member_removed",
            "team.member_joined,team.member_joined",
            "team.member_joined,",
            "*,webhook.test",
        ] {
            assert!(!valid_event_list(bad), "{bad}");
        }
        assert!(subscribed("*", "team.member_removed"));
        assert!(subscribed(
            "webhook.test,team.member_removed",
            "team.member_removed"
        ));
        assert!(!subscribed("team.member_removed_x", "team.member_removed"));
    }

    #[test]
    fn only_public_unicast_addresses_are_deliverable() {
        for ok in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(public_address(ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "192.0.0.8",
            "198.18.0.1",
            "203.0.113.5",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001:db8::1",
        ] {
            assert!(!public_address(bad.parse().unwrap()), "{bad}");
        }
    }

    #[test]
    fn secrets_are_derived_per_endpoint_and_rotation() {
        let mut state = AppState::without_db();
        assert!(signing_secret(&state, Uuid::nil(), Uuid::nil(), 1).is_none());
        state.account_bridge_secret = Some(Arc::new(b"k".repeat(32)));
        let (org, hook) = (Uuid::new_v4(), Uuid::new_v4());
        let a = signing_secret(&state, org, hook, 100).unwrap();
        assert!(a.starts_with(SECRET_PREFIX) && a.len() == SECRET_PREFIX.len() + 64);
        assert_eq!(a, signing_secret(&state, org, hook, 100).unwrap());
        assert_ne!(a, signing_secret(&state, org, hook, 101).unwrap());
        assert_ne!(a, signing_secret(&state, org, Uuid::new_v4(), 100).unwrap());
        assert_ne!(
            a,
            signing_secret(&state, Uuid::new_v4(), hook, 100).unwrap()
        );
    }

    #[test]
    fn signature_header_matches_the_documented_scheme() {
        // Receiver-side recomputation, as the integration note describes.
        let header = signature_header("sbwh_test_secret", 1_800_000_000, b"{\"a\":1}");
        let mut mac = HmacSha256::new_from_slice(b"sbwh_test_secret").unwrap();
        mac.update(b"1800000000.{\"a\":1}");
        assert_eq!(
            header,
            format!(
                "t=1800000000,v1={}",
                hex::encode(mac.finalize().into_bytes())
            )
        );
    }

    #[tokio::test]
    async fn internal_and_unresolvable_endpoints_are_never_contacted() {
        let id = Uuid::new_v4();
        // `.invalid` never resolves (RFC 6761).
        let out = deliver(
            "https://hooks.example.invalid/x",
            "s",
            "webhook.test",
            id,
            b"{}",
            1,
        )
        .await;
        assert_eq!(out.failure, Some("dns"));
        let out = deliver("https://127.0.0.1/x", "s", "webhook.test", id, b"{}", 1).await;
        assert_eq!(out.failure, Some("invalid_url"));
        // `localhost` names are refused before resolution.
        let out = deliver("https://localhost/x", "s", "webhook.test", id, b"{}", 1).await;
        assert_eq!(out.failure, Some("invalid_url"));
    }
}
