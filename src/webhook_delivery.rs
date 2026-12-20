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
//! **Delivery.** Inline and bounded (5 s per endpoint, 6 s per event, at most
//! 5 endpoints), because Vercel functions do not run background work after
//! the response. There are no automatic retries yet; each attempt is
//! recorded (without the payload) in `business_webhook_deliveries` when
//! migration 202612030001 is applied, and owners can send a test event.
//! The backend never sees private payments, so there are no payment events.

use crate::server::AppState;
use hmac::{Hmac, Mac};
use reqwest::{redirect::Policy, Client};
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
    /// secret_rotated | unavailable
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
    #[serde(flatten)]
    pub outcome: Outcome,
    pub attempted_at_unix: i64,
}

/// Records an attempt; false if the deliveries table is missing.
async fn record(pool: &PgPool, organization: Uuid, d: &Delivery) -> bool {
    sqlx::query(
        "INSERT INTO business_webhook_deliveries
         (id,organization_id,webhook_id,event_id,event_type,status,http_status,failure,duration_ms,attempted_at_unix)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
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

/// Sign and deliver one event to one endpoint, then record the attempt.
/// Returns the attempt and whether it was recorded.
pub async fn deliver_event(
    pool: &PgPool,
    state: &AppState,
    organization: Uuid,
    endpoint: &Endpoint,
    event_type: &str,
    data: Value,
) -> (Delivery, bool) {
    let event_id = Uuid::new_v4();
    let timestamp = now_unix();
    let started = Instant::now();
    let secret = signing_secret(state, organization, endpoint.id, endpoint.updated_at_unix);
    let outcome = match secret {
        None => Outcome::failed("unavailable", started),
        Some(secret)
            if hex::encode(Sha256::digest(secret.as_bytes())) != endpoint.secret_sha256 =>
        {
            Outcome::failed("secret_rotated", started)
        }
        Some(secret) => {
            let body = json!({
                "id": event_id,
                "type": event_type,
                "created_at_unix": timestamp,
                "organization_id": organization,
                "network": "testnet",
                "data": data,
            })
            .to_string();
            deliver(
                &endpoint.url,
                &secret,
                event_type,
                event_id,
                body.as_bytes(),
                timestamp,
            )
            .await
        }
    };
    let delivery = Delivery {
        id: Uuid::new_v4(),
        webhook_id: endpoint.id,
        event_id,
        event_type: event_type.to_owned(),
        outcome,
        attempted_at_unix: timestamp,
    };
    let recorded = record(pool, organization, &delivery).await;
    (delivery, recorded)
}

/// Deliver `event_type` to the organisation's enabled, subscribed endpoints.
/// Best effort and bounded: failures are recorded, never returned.
pub async fn dispatch(
    pool: &PgPool,
    state: &Arc<AppState>,
    organization: Uuid,
    event_type: &'static str,
    data: Value,
) {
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
        let (Ok(id), Ok(url), Ok(secret_sha256), Ok(updated_at_unix)) = (
            row.try_get("id"),
            row.try_get("endpoint_url"),
            row.try_get("secret_sha256"),
            row.try_get("updated_at_unix"),
        ) else {
            continue;
        };
        let endpoint = Endpoint {
            id,
            url,
            secret_sha256,
            updated_at_unix,
        };
        let (pool, state, data) = (pool.clone(), Arc::clone(state), data.clone());
        tasks.spawn(async move {
            deliver_event(&pool, &state, organization, &endpoint, event_type, data).await;
        });
    }
    let _ = tokio::time::timeout(PER_EVENT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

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
