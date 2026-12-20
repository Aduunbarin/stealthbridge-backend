//! Cash-in and cash-out at an anchor: its transaction id and a coarse status.
//!
//! **The customer's app reports the status; this service never asks the
//! anchor.** SEP-24 needs the customer's own login token (SEP-10) to read a
//! transaction, and that token would also let us read their identity, bank
//! details and amounts. So it stays in the app, which polls the anchor itself.
//! The price: a status here is what the app last said (`source` in the answer),
//! and it stops moving while no app is open.
//!
//! An anchor knows who its customer is. This table tells us which account used
//! which anchor and when, and nothing else.
use crate::{
    account_auth::authorize_account_request,
    account_operations::{claim_nonce, now_unix},
    authz::{self, MembershipError, Permission},
    business_payouts::PayoutError as ApiError,
    server::AppState,
};
use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{FromRow, PgPool};
use std::sync::Arc;
use uuid::Uuid;

pub const PATH: &str = "/v1/account/anchor-transfers";
const DOMAIN: &str = "stealthbridge-anchor-transfers-v1";
/// Testnet anchors only. `STEALTHBRIDGE_ANCHOR_DOMAINS` (comma separated) replaces it.
const DEFAULT_DOMAINS: &str = "testanchor.stellar.org";
const MAX_OPEN: i64 = 50;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub id: Uuid,
    /// Set for a business transfer: its webhooks get the status changes.
    #[serde(default)]
    pub organization_id: Option<Uuid>,
    pub anchor_domain: String,
    pub anchor_transaction_id: String,
    pub kind: String,
    pub status: String,
}

#[derive(Debug, Serialize, FromRow)]
pub struct Transfer {
    pub id: Uuid,
    pub organization_id: Option<Uuid>,
    pub anchor_domain: String,
    pub anchor_transaction_id: String,
    pub kind: String,
    pub status: String,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

pub fn allowed_domain(domain: &str, configured: Option<&str>) -> bool {
    configured
        .filter(|c| !c.trim().is_empty())
        .unwrap_or(DEFAULT_DOMAINS)
        .split(',')
        .any(|d| d.trim() == domain)
}

/// Adds a transfer or moves its status. True when the status changed.
pub async fn report(
    pool: &PgPool,
    account: &str,
    nonce: Uuid,
    r: &Report,
    now: i64,
) -> Result<bool, ApiError> {
    let id_ok = (1..=128).contains(&r.anchor_transaction_id.len())
        && r.anchor_transaction_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if r.id.is_nil()
        || !id_ok
        || !matches!(r.kind.as_str(), "deposit" | "withdrawal")
        || !matches!(
            r.status.as_str(),
            "started" | "needs_action" | "processing" | "completed" | "failed"
        )
    {
        return Err(ApiError::Invalid);
    }
    if let Some(organization) = r.organization_id {
        match authz::authorize_member(pool, organization, account, Permission::CreateDraft).await {
            Ok(_) => {}
            Err(MembershipError::Database(_)) => return Err(ApiError::Unavailable),
            Err(_) => return Err(ApiError::Forbidden),
        }
    }
    let mut tx = pool.begin().await?;
    if !claim_nonce(
        &mut tx,
        "business_action_receipts",
        nonce,
        account,
        "anchor",
    )
    .await?
    {
        return Err(ApiError::Conflict);
    }
    let known: Option<Transfer> = sqlx::query_as(
        "SELECT id,organization_id,anchor_domain,anchor_transaction_id,kind,status,created_at_unix,updated_at_unix
         FROM anchor_transfers WHERE account_address=$1 AND id=$2 FOR UPDATE",
    )
    .bind(account)
    .bind(r.id)
    .fetch_optional(&mut *tx)
    .await?;
    let changed = match known {
        None => {
            let open: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM anchor_transfers WHERE account_address=$1 AND status NOT IN('completed','failed')",
            )
            .bind(account)
            .fetch_one(&mut *tx)
            .await?;
            if open >= MAX_OPEN {
                return Err(ApiError::Conflict);
            }
            sqlx::query(
                "INSERT INTO anchor_transfers(account_address,id,organization_id,anchor_domain,anchor_transaction_id,kind,status,created_at_unix,updated_at_unix)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$8)",
            )
            .bind(account)
            .bind(r.id)
            .bind(r.organization_id)
            .bind(&r.anchor_domain)
            .bind(&r.anchor_transaction_id)
            .bind(&r.kind)
            .bind(&r.status)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            true
        }
        Some(t) => {
            let same = t.organization_id == r.organization_id
                && t.anchor_domain == r.anchor_domain
                && t.anchor_transaction_id == r.anchor_transaction_id
                && t.kind == r.kind;
            let changed = t.status != r.status;
            // A finished transfer stays finished.
            if !same || (changed && matches!(t.status.as_str(), "completed" | "failed")) {
                return Err(ApiError::Conflict);
            }
            sqlx::query(
                "UPDATE anchor_transfers SET status=$3,updated_at_unix=GREATEST($4,updated_at_unix)
                 WHERE account_address=$1 AND id=$2",
            )
            .bind(account)
            .bind(r.id)
            .bind(&r.status)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            changed
        }
    };
    tx.commit().await?;
    Ok(changed)
}

pub async fn list(pool: &PgPool, account: &str) -> Result<Vec<Transfer>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id,organization_id,anchor_domain,anchor_transaction_id,kind,status,created_at_unix,updated_at_unix
         FROM anchor_transfers WHERE account_address=$1 ORDER BY created_at_unix DESC,id LIMIT 50",
    )
    .bind(account)
    .fetch_all(pool)
    .await
}

async fn answer(pool: &PgPool, account: &str) -> Response {
    match list(pool, account).await {
        Ok(items) => (
            [(header::CACHE_CONTROL, "private, no-store")],
            Json(json!({"schema_version":1,"source":"reported_by_app","items":items})),
        )
            .into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

pub async fn get_transfers(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Some((account, _)) =
        authorize_account_request(&headers, &state, "GET", &[], now_unix(), DOMAIN, PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    answer(pool, &account).await
}

pub async fn put_transfer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = now_unix();
    let Some((account, Some(nonce))) =
        authorize_account_request(&headers, &state, "PUT", &body, now, DOMAIN, PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(r) = serde_json::from_slice::<Report>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let configured = std::env::var("STEALTHBRIDGE_ANCHOR_DOMAINS").ok();
    if !allowed_domain(&r.anchor_domain, configured.as_deref()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match report(pool, &account, nonce, &r, now).await {
        Err(error) => return error.into_response(),
        Ok(false) => {}
        Ok(true) => {
            if let Some(organization) = r.organization_id {
                crate::webhook_delivery::dispatch(
                    pool,
                    &state,
                    organization,
                    "anchor_transfer.status_changed",
                    json!({"id":r.id,"kind":r.kind,"status":r.status,"source":"reported_by_app"}),
                )
                .await;
            }
        }
    }
    answer(pool, &account).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_anchors_are_accepted() {
        assert!(allowed_domain("testanchor.stellar.org", None));
        assert!(allowed_domain("testanchor.stellar.org", Some(" ")));
        assert!(allowed_domain("b.example", Some("a.example, b.example")));
        for bad in ["", "evil.example", "testanchor.stellar.org.evil.example"] {
            assert!(!allowed_domain(bad, None), "{bad}");
        }
        assert!(!allowed_domain("testanchor.stellar.org", Some("a.example")));
    }
}
