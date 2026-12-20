//! Payment records for fintechs, authenticated with an organisation's API key.
//!
//! Non-custodial: the fintech's own client proves and submits the private
//! payment with the SDK. This API gives it an id to retry safely, a status read
//! from the ledger and signed `payment.status_changed` webhooks. It never asks
//! for the recipient or the amount, because it doesn't need them.
use crate::{
    account_operations::now_unix,
    business_payouts::{valid_text, PayoutError as ApiError},
    pool_evidence::{self, Kind, REPLACEABLE_AFTER},
    server::AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool};
use std::sync::Arc;
use uuid::Uuid;

/// What an API key must hold; the app issues keys with this scope.
const SCOPE: &str = "api:testnet";
const LIFETIME: i64 = 86_400;
const MAX_PER_MINUTE: i64 = 120;
const COLUMNS: &str = "id,asset,reference,
 CASE WHEN status='created' AND expires_at_unix<=$2 THEN 'expired' ELSE status END AS status,
 created_at_unix,expires_at_unix,tx_hash,ledger,failure";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewPayment {
    /// Chosen by the caller: sending the same id again is safe.
    pub id: Uuid,
    pub asset: String,
    /// The fintech's own order number. Don't put personal data here.
    #[serde(default)]
    pub reference: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub tx_hash: String,
}

#[derive(Debug, Serialize, FromRow, PartialEq, Eq)]
pub struct Payment {
    pub id: Uuid,
    pub asset: String,
    pub reference: String,
    pub status: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub tx_hash: Option<String>,
    pub ledger: Option<i64>,
    pub failure: Option<String>,
}

/// The organisation and credential an API key belongs to. Revoked keys and
/// organisations that aren't active are refused.
pub async fn authenticate(
    pool: &PgPool,
    headers: &HeaderMap,
) -> Result<Option<(Uuid, Uuid)>, sqlx::Error> {
    let Some(key) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|k| k.len() == 72 && k.starts_with("sb_test_"))
    else {
        return Ok(None);
    };
    let row: Option<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT c.organization_id,c.id,c.scopes FROM business_api_credentials c
         JOIN organizations o ON o.id=c.organization_id
         WHERE c.secret_sha256=$1 AND c.revoked_at_unix IS NULL AND o.status='active'",
    )
    .bind(hex::encode(Sha256::digest(key.as_bytes())))
    .fetch_optional(pool)
    .await?;
    Ok(row
        .filter(|(_, _, scopes)| scopes.split([',', ' ']).any(|s| s == SCOPE))
        .map(|(organization, credential, _)| (organization, credential)))
}

pub async fn find(
    pool: &PgPool,
    organization: Uuid,
    id: Uuid,
    now: i64,
) -> Result<Option<Payment>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM platform_payments WHERE organization_id=$1 AND id=$3"
    ))
    .bind(organization)
    .bind(now)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Creates a record, or returns the existing one for the same id and content.
/// The flag is true when it is new.
pub async fn create(
    pool: &PgPool,
    (organization, credential): (Uuid, Uuid),
    new: &NewPayment,
    now: i64,
) -> Result<(Payment, bool), ApiError> {
    if new.id.is_nil()
        || pool_evidence::pool_of(&new.asset).is_none()
        || !valid_text(&new.reference, 64)
    {
        return Err(ApiError::Invalid);
    }
    let inserted = sqlx::query(
        "INSERT INTO platform_payments(organization_id,id,credential_id,asset,reference,created_at_unix,expires_at_unix)
         SELECT $1,$2,$3,$4,$5,$6,$7 WHERE (SELECT COUNT(*) FROM platform_payments
           WHERE organization_id=$1 AND created_at_unix>$6-60) < $8
         ON CONFLICT(organization_id,id) DO NOTHING",
    )
    .bind(organization)
    .bind(new.id)
    .bind(credential)
    .bind(&new.asset)
    .bind(&new.reference)
    .bind(now)
    .bind(now + LIFETIME)
    .bind(MAX_PER_MINUTE)
    .execute(pool)
    .await?
    .rows_affected()
        == 1;
    // Nothing there and nothing inserted: the rate limit.
    let payment = find(pool, organization, new.id, now)
        .await?
        .ok_or(ApiError::Unavailable)?;
    if payment.asset != new.asset || payment.reference != new.reference {
        return Err(ApiError::Conflict);
    }
    Ok((payment, inserted))
}

/// Records which transaction to look for. Repeating the same hash is safe.
pub async fn submitted(
    pool: &PgPool,
    organization: Uuid,
    id: Uuid,
    hash: &str,
    now: i64,
) -> Result<bool, ApiError> {
    if !crate::transaction::valid_hash(hash) {
        return Err(ApiError::Invalid);
    }
    let hash = hash.to_ascii_lowercase();
    let changed = sqlx::query(
        "UPDATE platform_payments SET status='submitted',tx_hash=$3,submitted_at_unix=$4,
           checked_at_unix=NULL,failure=NULL
         WHERE organization_id=$1 AND id=$2 AND tx_hash IS DISTINCT FROM $3
         AND ((status='created' AND expires_at_unix>$4) OR status='failed'
              OR (status='submitted' AND submitted_at_unix<$5))",
    )
    .bind(organization)
    .bind(id)
    .bind(&hash)
    .bind(now)
    .bind(now - REPLACEABLE_AFTER)
    .execute(pool)
    .await?
    .rows_affected()
        == 1;
    if !changed {
        let same = find(pool, organization, id, now)
            .await?
            .is_some_and(|p| p.tx_hash.as_deref() == Some(&hash));
        if !same {
            return Err(ApiError::Conflict);
        }
    }
    Ok(changed)
}

fn reply(status: StatusCode, body: impl Serialize) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(body),
    )
        .into_response()
}

macro_rules! caller {
    ($state:expr, $headers:expr) => {{
        let Some(pool) = $state.db.as_ref() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        match authenticate(pool, &$headers).await {
            Ok(Some(who)) => (pool, who),
            Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }};
}

pub async fn post_payment(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (pool, who) = caller!(state, headers);
    let Ok(new) = serde_json::from_slice::<NewPayment>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match create(pool, who, &new, now_unix()).await {
        Ok((payment, true)) => reply(StatusCode::CREATED, payment),
        Ok((payment, false)) => reply(StatusCode::OK, payment),
        Err(ApiError::Unavailable) => StatusCode::TOO_MANY_REQUESTS.into_response(),
        Err(error) => error.into_response(),
    }
}

pub async fn list_payments(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (pool, (organization, _)) = caller!(state, headers);
    let now = now_unix();
    let items: Result<Vec<Payment>, _> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM platform_payments WHERE organization_id=$1
         ORDER BY created_at_unix DESC,id LIMIT 100"
    ))
    .bind(organization)
    .bind(now)
    .fetch_all(pool)
    .await;
    match items {
        Ok(items) => reply(StatusCode::OK, json!({ "items": items })),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

pub async fn get_payment(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let (pool, (organization, _)) = caller!(state, headers);
    let now = now_unix();
    let _ = pool_evidence::check(pool, &state, Kind::Payment, organization, id, now).await;
    match find(pool, organization, id, now).await {
        Ok(Some(payment)) => reply(StatusCode::OK, payment),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

pub async fn post_transaction(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (pool, (organization, _)) = caller!(state, headers);
    let Ok(sent) = serde_json::from_slice::<Submission>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let now = now_unix();
    match submitted(pool, organization, id, &sent.tx_hash, now).await {
        Err(error) => return error.into_response(),
        Ok(false) => {}
        Ok(true) => {
            crate::webhook_delivery::dispatch(
                pool,
                &state,
                organization,
                Kind::Payment.event(),
                json!({ "ids": [id], "status": "submitted" }),
            )
            .await
        }
    }
    let _ = pool_evidence::check(pool, &state, Kind::Payment, organization, id, now).await;
    match find(pool, organization, id, now).await {
        Ok(Some(payment)) => reply(StatusCode::OK, payment),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
