//! Organization-scoped business webhooks and API credentials stored in
//! PostgreSQL, for fintechs integrating StealthBridge (Phase 3). API
//! credentials are issued and revoked here and accepted by `platform_payments`.
//! Webhook signing and delivery live in `webhook_delivery`.
//! Uses canonical HMAC BFF attestation (`authorize_account_request`),
//! single-use nonce replay receipts, and tenant RBAC against `organization_members`.

use crate::{account_auth::authorize_account_request, server::AppState};
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const WH_DOMAIN: &str = "stealthbridge-business-webhooks-v1";
const WH_PATH: &str = "/v1/business/webhooks";
const KEY_DOMAIN: &str = "stealthbridge-business-api-credentials-v1";
const KEY_PATH: &str = "/v1/business/api-credentials";

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1)
}

fn valid_label(label: &str, min: usize, max: usize) -> bool {
    let n = label.chars().count();
    (min..=max).contains(&n)
        && label.trim() == label
        && !label
            .chars()
            .any(|c| c.is_control() || c == '<' || c == '>')
}

pub fn valid_https_webhook_url(raw: &str) -> bool {
    if raw.len() < 12 || raw.len() > 256 || raw.trim() != raw {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    // Audit H-4: the previous prefix denylist missed 172.16/12, 169.254/16
    // (cloud metadata), 100.64/10 and decimal/hex/octal IPv4 spellings. The URL
    // parser normalises all of those to `Host::Ipv4`, so any IP literal is
    // refused outright: webhook endpoints must be DNS names. DNS names that
    // resolve to private ranges must additionally be rejected at delivery
    // time, after resolution (there is no delivery worker yet).
    // `domain()` is None for every IPv4/IPv6 literal host.
    let Some(host) = url.domain() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    const INTERNAL_SUFFIXES: [&str; 7] = [
        ".localhost",
        ".local",
        ".internal",
        ".intranet",
        ".lan",
        ".home.arpa",
        ".corp",
    ];
    if lower == "localhost"
        || INTERNAL_SUFFIXES.iter().any(|s| lower.ends_with(s))
        || url.port().is_some_and(|p| p != 443)
    {
        return false;
    }
    // Require a dotted name whose final label is alphabetic (a real TLD).
    match lower.rsplit_once('.') {
        Some((rest, tld)) => {
            !rest.is_empty() && tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase())
        }
        None => false,
    }
}

pub(crate) async fn resolve_org_role(
    db: &PgPool,
    account: &str,
    organization_id: Uuid,
) -> Result<Option<(String, String)>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT m.role, o.status FROM organization_members m
         INNER JOIN organizations o ON o.id = m.organization_id
         WHERE m.organization_id = $1 AND m.subject = $2 AND m.revoked_at IS NULL
         LIMIT 1",
    )
    .bind(organization_id)
    .bind(account)
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let role: String = row.try_get("role")?;
    let status: String = row.try_get("status")?;
    // Audit H-5: only operator-activated organizations may issue credentials,
    // webhooks or invoices. `pending` is self-registered and unverified, and
    // team invites / business reviews already require `active`.
    if status != "active" {
        return Ok(None);
    }
    Ok(Some((role, status)))
}

pub(crate) async fn claim_nonce(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    table: &str,
    nonce: Uuid,
    account: &str,
    op: &str,
) -> Result<bool, sqlx::Error> {
    let sql = format!(
        "INSERT INTO {table}(nonce, account_address, operation) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING RETURNING nonce"
    );
    let inserted = sqlx::query(&sql)
        .bind(nonce)
        .bind(account)
        .bind(op)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(inserted.is_some())
}

// ---------- Webhooks (/v1/business/webhooks) ----------

#[derive(Deserialize)]
pub struct OrgQuery {
    pub organization_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateWebhook {
    organization_id: Uuid,
    id: Uuid,
    endpoint_url: String,
    subscribed_events: String,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteOrgItem {
    organization_id: Uuid,
    id: Uuid,
}

#[derive(Serialize)]
struct WebhookRecord {
    id: Uuid,
    organization_id: Uuid,
    endpoint_url: String,
    subscribed_events: String,
    secret_prefix: String,
    enabled: bool,
    created_by: String,
    created_at_unix: i64,
    updated_at_unix: i64,
}

pub async fn list_webhooks(
    State(state): State<Arc<AppState>>,
    Query(query): Query<OrgQuery>,
    headers: HeaderMap,
) -> Response {
    let Some((account, _)) =
        authorize_account_request(&headers, &state, "GET", &[], now_unix(), WH_DOMAIN, WH_PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Some((role, _))) = resolve_org_role(db, &account, query.organization_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !matches!(role.as_str(), "owner" | "admin" | "operator") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(rows) = sqlx::query(
        "SELECT id, organization_id, endpoint_url, subscribed_events, secret_prefix, enabled, created_by, created_at_unix, updated_at_unix
         FROM business_webhooks WHERE organization_id = $1 ORDER BY updated_at_unix DESC LIMIT 20",
    )
    .bind(query.organization_id)
    .fetch_all(db)
    .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let items: Vec<WebhookRecord> = rows
        .into_iter()
        .map(|row| WebhookRecord {
            id: row.try_get("id").unwrap_or_default(),
            organization_id: row.try_get("organization_id").unwrap_or_default(),
            endpoint_url: row.try_get("endpoint_url").unwrap_or_default(),
            subscribed_events: crate::webhook_delivery::shown_events(
                &row.try_get::<String, _>("subscribed_events")
                    .unwrap_or_default(),
            )
            .to_owned(),
            secret_prefix: row.try_get("secret_prefix").unwrap_or_default(),
            enabled: row.try_get("enabled").unwrap_or(true),
            created_by: row.try_get("created_by").unwrap_or_default(),
            created_at_unix: row.try_get("created_at_unix").unwrap_or(1),
            updated_at_unix: row.try_get("updated_at_unix").unwrap_or(1),
        })
        .collect();
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({
            "schema_version": 1,
            "organization_id": query.organization_id,
            "items": items,
            "supported_events": crate::webhook_delivery::EVENTS,
        })),
    )
        .into_response()
}

pub async fn upsert_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = now_unix();
    let Some((account, Some(nonce))) =
        authorize_account_request(&headers, &state, "PUT", &body, now, WH_DOMAIN, WH_PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(payload) = serde_json::from_slice::<CreateWebhook>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // The column holds 256 characters: subscribe to `*` rather than to nearly all.
    if !valid_https_webhook_url(&payload.endpoint_url)
        || payload.subscribed_events.len() > 256
        || !crate::webhook_delivery::valid_event_list(&payload.subscribed_events)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Some((role, _))) = resolve_org_role(db, &account, payload.organization_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !matches!(role.as_str(), "owner" | "admin") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(mut tx) = db.begin().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(true) = claim_nonce(&mut tx, "business_webhook_receipts", nonce, &account, "PUT").await
    else {
        return StatusCode::CONFLICT.into_response();
    };
    // Derived (see webhook_delivery) so deliveries can be signed. Every save
    // must rotate it, so updated_at strictly increases even for two saves
    // in the same second. Only its SHA-256 is stored.
    let Ok(previous) = sqlx::query_scalar::<_, i64>(
        "SELECT updated_at_unix FROM business_webhooks
         WHERE organization_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(payload.organization_id)
    .bind(payload.id)
    .fetch_optional(&mut *tx)
    .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let updated_at = previous.map_or(now, |p| now.max(p + 1));
    let Some(raw_secret) = crate::webhook_delivery::signing_secret(
        &state,
        payload.organization_id,
        payload.id,
        updated_at,
    ) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let prefix: String = raw_secret.chars().take(14).collect();
    let secret_sha256 = hex::encode(Sha256::digest(raw_secret.as_bytes()));
    if sqlx::query(
        "INSERT INTO business_webhooks(organization_id, id, endpoint_url, subscribed_events, secret_prefix, secret_sha256, enabled, created_by, created_at_unix, updated_at_unix)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         ON CONFLICT(organization_id, id) DO UPDATE
         SET endpoint_url = EXCLUDED.endpoint_url, subscribed_events = EXCLUDED.subscribed_events,
             enabled = EXCLUDED.enabled, updated_at_unix = EXCLUDED.updated_at_unix,
             secret_prefix = EXCLUDED.secret_prefix, secret_sha256 = EXCLUDED.secret_sha256",
    )
    .bind(payload.organization_id)
    .bind(payload.id)
    .bind(&payload.endpoint_url)
    .bind(crate::webhook_delivery::stored_events(
        &payload.subscribed_events,
    ))
    .bind(&prefix)
    .bind(&secret_sha256)
    .bind(payload.enabled)
    .bind(&account)
    .bind(now)
    .bind(updated_at)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if tx.commit().await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({
            "saved": true,
            "id": payload.id,
            "secret_prefix": prefix,
            "signing_secret_once": raw_secret,
            "updated_at_unix": updated_at
        })),
    )
        .into_response()
}

pub async fn delete_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = now_unix();
    let Some((account, Some(nonce))) =
        authorize_account_request(&headers, &state, "DELETE", &body, now, WH_DOMAIN, WH_PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(payload) = serde_json::from_slice::<DeleteOrgItem>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Some((role, _))) = resolve_org_role(db, &account, payload.organization_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !matches!(role.as_str(), "owner" | "admin") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(mut tx) = db.begin().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(true) = claim_nonce(
        &mut tx,
        "business_webhook_receipts",
        nonce,
        &account,
        "DELETE",
    )
    .await
    else {
        return StatusCode::CONFLICT.into_response();
    };
    let _ = sqlx::query("DELETE FROM business_webhooks WHERE organization_id = $1 AND id = $2")
        .bind(payload.organization_id)
        .bind(payload.id)
        .execute(&mut *tx)
        .await;
    if tx.commit().await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({ "deleted": true, "id": payload.id })),
    )
        .into_response()
}

// ---------- 4. Organization API Credentials (/v1/business/api-credentials) ----------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueApiCredential {
    organization_id: Uuid,
    id: Uuid,
    label: String,
    scopes: String,
}

#[derive(Serialize)]
struct ApiCredentialRecord {
    id: Uuid,
    organization_id: Uuid,
    label: String,
    scopes: String,
    key_prefix: String,
    created_by: String,
    created_at_unix: i64,
    revoked_at_unix: Option<i64>,
}

pub async fn list_api_credentials(
    State(state): State<Arc<AppState>>,
    Query(query): Query<OrgQuery>,
    headers: HeaderMap,
) -> Response {
    let Some((account, _)) = authorize_account_request(
        &headers,
        &state,
        "GET",
        &[],
        now_unix(),
        KEY_DOMAIN,
        KEY_PATH,
    ) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Some((role, _))) = resolve_org_role(db, &account, query.organization_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !matches!(role.as_str(), "owner" | "admin") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(rows) = sqlx::query(
        "SELECT id, organization_id, label, scopes, key_prefix, created_by, created_at_unix, revoked_at_unix
         FROM business_api_credentials WHERE organization_id = $1 ORDER BY created_at_unix DESC LIMIT 25",
    )
    .bind(query.organization_id)
    .fetch_all(db)
    .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let items: Vec<ApiCredentialRecord> = rows
        .into_iter()
        .map(|row| ApiCredentialRecord {
            id: row.try_get("id").unwrap_or_default(),
            organization_id: row.try_get("organization_id").unwrap_or_default(),
            label: row.try_get("label").unwrap_or_default(),
            scopes: row.try_get("scopes").unwrap_or_default(),
            key_prefix: row.try_get("key_prefix").unwrap_or_default(),
            created_by: row.try_get("created_by").unwrap_or_default(),
            created_at_unix: row.try_get("created_at_unix").unwrap_or(1),
            revoked_at_unix: row.try_get("revoked_at_unix").unwrap_or(None),
        })
        .collect();
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({ "schema_version": 1, "organization_id": query.organization_id, "items": items })),
    )
        .into_response()
}

pub async fn issue_api_credential(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = now_unix();
    let Some((account, Some(nonce))) =
        authorize_account_request(&headers, &state, "POST", &body, now, KEY_DOMAIN, KEY_PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(payload) = serde_json::from_slice::<IssueApiCredential>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !valid_label(&payload.label, 2, 48) || !valid_label(&payload.scopes, 4, 128) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Some((role, _))) = resolve_org_role(db, &account, payload.organization_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !matches!(role.as_str(), "owner" | "admin") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(mut tx) = db.begin().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(true) = claim_nonce(
        &mut tx,
        "business_api_credential_receipts",
        nonce,
        &account,
        "POST",
    )
    .await
    else {
        return StatusCode::CONFLICT.into_response();
    };
    let raw_token = format!(
        "sb_test_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let key_prefix: String = raw_token.chars().take(16).collect();
    let secret_sha256 = hex::encode(Sha256::digest(raw_token.as_bytes()));
    if sqlx::query(
        "INSERT INTO business_api_credentials(organization_id, id, label, scopes, key_prefix, secret_sha256, created_by, created_at_unix)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(payload.organization_id)
    .bind(payload.id)
    .bind(&payload.label)
    .bind(&payload.scopes)
    .bind(&key_prefix)
    .bind(&secret_sha256)
    .bind(&account)
    .bind(now)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return StatusCode::CONFLICT.into_response();
    }
    if tx.commit().await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    crate::webhook_delivery::dispatch(
        db,
        &state,
        payload.organization_id,
        "api_credential.created",
        serde_json::json!({
            "id": payload.id,
            "label": payload.label,
            "key_prefix": key_prefix,
            "created_by": account,
        }),
    )
    .await;
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({
            "issued": true,
            "id": payload.id,
            "key_prefix": key_prefix,
            "token_once": raw_token,
            "created_at_unix": now
        })),
    )
        .into_response()
}

pub async fn revoke_api_credential(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = now_unix();
    let Some((account, Some(nonce))) =
        authorize_account_request(&headers, &state, "DELETE", &body, now, KEY_DOMAIN, KEY_PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(payload) = serde_json::from_slice::<DeleteOrgItem>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Some((role, _))) = resolve_org_role(db, &account, payload.organization_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !matches!(role.as_str(), "owner" | "admin") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(mut tx) = db.begin().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(true) = claim_nonce(
        &mut tx,
        "business_api_credential_receipts",
        nonce,
        &account,
        "DELETE",
    )
    .await
    else {
        return StatusCode::CONFLICT.into_response();
    };
    let revoked = sqlx::query(
        "UPDATE business_api_credentials SET revoked_at_unix = $1
         WHERE organization_id = $2 AND id = $3 AND revoked_at_unix IS NULL",
    )
    .bind(now)
    .bind(payload.organization_id)
    .bind(payload.id)
    .execute(&mut *tx)
    .await
    .map(|done| done.rows_affected() == 1);
    let Ok(revoked) = revoked else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if tx.commit().await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    // Unknown or already revoked: nothing changed (idempotent for the caller).
    if !revoked {
        return StatusCode::NOT_FOUND.into_response();
    }
    crate::webhook_delivery::dispatch(
        db,
        &state,
        payload.organization_id,
        "api_credential.revoked",
        serde_json::json!({ "id": payload.id, "revoked_by": account }),
    )
    .await;
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({ "revoked": true, "id": payload.id, "revoked_at_unix": now })),
    )
        .into_response()
}

// ---------- Webhook test event and delivery history ----------

const WH_TEST_PATH: &str = "/v1/business/webhooks/test";
const WH_DELIVERIES_PATH: &str = "/v1/business/webhooks/deliveries";

#[derive(Deserialize)]
pub struct DeliveriesQuery {
    pub organization_id: Uuid,
    pub webhook_id: Uuid,
}

/// POST /v1/business/webhooks/test: owner/admin sends a signed
/// `webhook.test` event to one endpoint now, enabled or not, and gets the
/// attempt back.
pub async fn test_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = now_unix();
    let Some((account, Some(nonce))) = authorize_account_request(
        &headers,
        &state,
        "POST",
        &body,
        now,
        WH_DOMAIN,
        WH_TEST_PATH,
    ) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(payload) = serde_json::from_slice::<DeleteOrgItem>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Some((role, _))) = resolve_org_role(db, &account, payload.organization_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !matches!(role.as_str(), "owner" | "admin") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(mut tx) = db.begin().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(true) = claim_nonce(
        &mut tx,
        "business_webhook_receipts",
        nonce,
        &account,
        "POST",
    )
    .await
    else {
        return StatusCode::CONFLICT.into_response();
    };
    if tx.commit().await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Ok(row) = sqlx::query(
        "SELECT endpoint_url, secret_sha256, updated_at_unix FROM business_webhooks
         WHERE organization_id = $1 AND id = $2",
    )
    .bind(payload.organization_id)
    .bind(payload.id)
    .fetch_optional(db)
    .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(row) = row else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let endpoint = crate::webhook_delivery::Endpoint {
        id: payload.id,
        url: row.try_get("endpoint_url").unwrap_or_default(),
        secret_sha256: row.try_get("secret_sha256").unwrap_or_default(),
        updated_at_unix: row.try_get("updated_at_unix").unwrap_or(0),
    };
    let (delivery, recorded) = crate::webhook_delivery::deliver_event(
        db,
        &state,
        payload.organization_id,
        &endpoint,
        "webhook.test",
        serde_json::json!({ "sent_by": account }),
    )
    .await;
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({
            "schema_version": 1,
            "delivery": delivery,
            "recorded": recorded,
        })),
    )
        .into_response()
}

/// GET /v1/business/webhooks/deliveries?organization_id=…&webhook_id=…:
/// the latest 50 attempts for one endpoint (owner/admin/operator).
pub async fn list_webhook_deliveries(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DeliveriesQuery>,
    headers: HeaderMap,
) -> Response {
    let Some((account, _)) = authorize_account_request(
        &headers,
        &state,
        "GET",
        &[],
        now_unix(),
        WH_DOMAIN,
        WH_DELIVERIES_PATH,
    ) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Some((role, _))) = resolve_org_role(db, &account, query.organization_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !matches!(role.as_str(), "owner" | "admin" | "operator") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let rows = sqlx::query(
        "SELECT id, event_id, event_type, status, http_status, failure, duration_ms, attempted_at_unix, attempt
         FROM business_webhook_deliveries WHERE organization_id = $1 AND webhook_id = $2
         ORDER BY attempted_at_unix DESC, id LIMIT 50",
    )
    .bind(query.organization_id)
    .bind(query.webhook_id)
    .fetch_all(db)
    .await;
    // Missing table (migration 202612030001 not applied): say so, no 5xx.
    let available = rows.is_ok();
    let items: Vec<serde_json::Value> = rows
        .unwrap_or_default()
        .into_iter()
        .map(|row| {
            serde_json::json!({
                "id": row.try_get::<Uuid, _>("id").unwrap_or_default(),
                "webhook_id": query.webhook_id,
                "event_id": row.try_get::<Uuid, _>("event_id").unwrap_or_default(),
                "event_type": row.try_get::<String, _>("event_type").unwrap_or_default(),
                "status": row.try_get::<String, _>("status").unwrap_or_default(),
                "http_status": row.try_get::<Option<i16>, _>("http_status").unwrap_or(None),
                "failure": row.try_get::<Option<String>, _>("failure").unwrap_or(None),
                "duration_ms": row.try_get::<i32, _>("duration_ms").unwrap_or(0),
                "attempted_at_unix": row.try_get::<i64, _>("attempted_at_unix").unwrap_or(0),
                "attempt": row.try_get::<i16, _>("attempt").unwrap_or(1),
            })
        })
        .collect();
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({
            "schema_version": 1,
            "organization_id": query.organization_id,
            "webhook_id": query.webhook_id,
            "deliveries_available": available,
            "items": items,
        })),
    )
        .into_response()
}

const WH_FAILED_PATH: &str = "/v1/business/webhooks/failed";

/// GET /v1/business/webhooks/failed?organization_id=…: events not delivered
/// yet, waiting for a retry or dead-lettered (owner/admin). Never the body or
/// the endpoint's URL.
pub async fn list_failed_webhooks(
    State(state): State<Arc<AppState>>,
    Query(query): Query<OrgQuery>,
    headers: HeaderMap,
) -> Response {
    let Some((account, _)) = authorize_account_request(
        &headers,
        &state,
        "GET",
        &[],
        now_unix(),
        WH_DOMAIN,
        WH_FAILED_PATH,
    ) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Some((role, _))) = resolve_org_role(db, &account, query.organization_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !matches!(role.as_str(), "owner" | "admin") {
        return StatusCode::FORBIDDEN.into_response();
    }
    // Events on their first attempt right now have not failed.
    let Ok(rows) = sqlx::query(
        "SELECT webhook_id,event_id,event_type,state,attempts,last_failure,last_http_status,next_attempt_at_unix,created_at_unix
         FROM business_webhook_queue WHERE organization_id=$1 AND last_failure IS NOT NULL
         ORDER BY created_at_unix DESC, event_id LIMIT 50",
    )
    .bind(query.organization_id)
    .fetch_all(db)
    .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let state: String = row.try_get("state").unwrap_or_default();
            let next: i64 = row.try_get("next_attempt_at_unix").unwrap_or(0);
            serde_json::json!({
                "webhook_id": row.try_get::<Uuid, _>("webhook_id").unwrap_or_default(),
                "event_id": row.try_get::<Uuid, _>("event_id").unwrap_or_default(),
                "event_type": row.try_get::<String, _>("event_type").unwrap_or_default(),
                "attempts": row.try_get::<i16, _>("attempts").unwrap_or(0),
                "last_failure": row.try_get::<Option<String>, _>("last_failure").unwrap_or(None),
                "last_http_status": row.try_get::<Option<i16>, _>("last_http_status").unwrap_or(None),
                "next_attempt_at_unix": (state == "pending").then_some(next),
                "created_at_unix": row.try_get::<i64, _>("created_at_unix").unwrap_or(0),
                "state": state,
            })
        })
        .collect();
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({
            "schema_version": 1,
            "organization_id": query.organization_id,
            "max_attempts": crate::webhook_delivery::MAX_ATTEMPTS,
            "items": items,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Redeliver {
    organization_id: Uuid,
    webhook_id: Uuid,
    event_id: Uuid,
}

/// POST /v1/business/webhooks/failed: owner/admin sends one undelivered event
/// again now.
pub async fn redeliver_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((account, Some(nonce))) = authorize_account_request(
        &headers,
        &state,
        "POST",
        &body,
        now_unix(),
        WH_DOMAIN,
        WH_FAILED_PATH,
    ) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(payload) = serde_json::from_slice::<Redeliver>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Some((role, _))) = resolve_org_role(db, &account, payload.organization_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !matches!(role.as_str(), "owner" | "admin") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(mut tx) = db.begin().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(true) = claim_nonce(
        &mut tx,
        "business_webhook_receipts",
        nonce,
        &account,
        "POST",
    )
    .await
    else {
        return StatusCode::CONFLICT.into_response();
    };
    if tx.commit().await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    match crate::webhook_delivery::redeliver(
        db,
        &state,
        payload.organization_id,
        payload.webhook_id,
        payload.event_id,
        crate::webhook_delivery::send_public,
    )
    .await
    {
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Ok(Some((delivery, state))) => (
            [(header::CACHE_CONTROL, "private, no-store")],
            Json(serde_json::json!({ "schema_version": 1, "delivery": delivery, "state": state })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_url_rejects_http_localhost_and_private_hosts() {
        assert!(valid_https_webhook_url(
            "https://hooks.acme-treasury.example/stealthbridge"
        ));
        assert!(!valid_https_webhook_url(
            "http://hooks.acme-treasury.example/stealthbridge"
        ));
        assert!(!valid_https_webhook_url("https://localhost/webhook"));
        assert!(!valid_https_webhook_url("https://127.0.0.1/webhook"));
        assert!(!valid_https_webhook_url("https://192.168.1.10/webhook"));
        assert!(!valid_https_webhook_url(
            "https://user:pass@hooks.example.com/hook"
        ));
    }

    /// Audit H-4 bypasses of the old prefix denylist.
    #[test]
    fn webhook_url_rejects_every_ip_literal_and_internal_name() {
        for raw in [
            "https://172.16.0.5/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/hook",
            "https://2130706433/hook",
            "https://0x7f000001/hook",
            "https://0177.0.0.1/hook",
            "https://8.8.8.8/hook",
            "https://[::1]/hook",
            "https://[fd00::1]/hook",
            "https://metadata.google.internal/hook",
            "https://router.lan/hook",
            "https://printer.home.arpa/hook",
            "https://hooks.example.com:8443/hook",
            "https://nodot/hook",
        ] {
            assert!(!valid_https_webhook_url(raw), "{raw} must be rejected");
        }
        assert!(valid_https_webhook_url(
            "https://hooks.example.com:443/hook"
        ));
    }
}
