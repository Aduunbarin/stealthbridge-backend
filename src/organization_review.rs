//! Operator review of organisations that start `pending` (any network other
//! than Testnet). On Testnet they start `active` and this queue stays empty.
//!
//! **Who reviews.** `STEALTHBRIDGE_OPERATORS` lists reviewers as
//! `G…=<sha256 of their token>`, comma separated, set by whoever runs the
//! deployment. A reviewer sends their own token, so every decision names a
//! person, and a customer's session can never reach these routes. A reviewer
//! who is or was a member of an organisation can't review it.
//!
//! Activation lets a team use its workspace. It is not permission to pay:
//! roles and maker-checker still apply.
use crate::{
    account_operations::now_unix,
    business_payouts::{valid_text, PayoutError as ApiError},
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
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool};
use std::sync::Arc;
use uuid::Uuid;

pub const PATH: &str = "/internal/organizations/reviews";
pub const OPERATORS: &str = "STEALTHBRIDGE_OPERATORS";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    /// New for every decision: a repeated id is refused.
    pub id: Uuid,
    pub organization_id: Uuid,
    /// activated | rejected | suspended
    pub decision: String,
    pub reason: String,
}

#[derive(Serialize, FromRow)]
pub struct Waiting {
    pub organization_id: Uuid,
    pub display_name: String,
    pub created_at_unix: i64,
}

/// The reviewer whose token this is.
pub fn reviewer(configured: Option<&str>, authorization: Option<&str>) -> Option<String> {
    let token = authorization?
        .strip_prefix("Bearer ")
        .filter(|t| t.len() >= 32)?;
    let digest = hex::encode(Sha256::digest(token.as_bytes()));
    configured?.split(',').find_map(|entry| {
        let (account, hash) = entry.trim().split_once('=')?;
        (hash == digest && crate::wallet::decode_account_address(account).is_some())
            .then(|| account.to_owned())
    })
}

pub async fn waiting(pool: &PgPool) -> Result<Vec<Waiting>, sqlx::Error> {
    sqlx::query_as(
        "SELECT o.id AS organization_id,o.display_name,EXTRACT(EPOCH FROM o.created_at)::bigint AS created_at_unix
         FROM organizations o WHERE o.status='pending'
         AND NOT EXISTS(SELECT 1 FROM organization_reviews r WHERE r.organization_id=o.id)
         ORDER BY o.created_at LIMIT 100",
    )
    .fetch_all(pool)
    .await
}

pub async fn decide(pool: &PgPool, reviewer: &str, r: &Review, now: i64) -> Result<(), ApiError> {
    let (from, to) = match r.decision.as_str() {
        "activated" => ("pending", "active"),
        // Stays `pending`, which can do nothing; the review row closes it.
        "rejected" => ("pending", "pending"),
        "suspended" => ("active", "suspended"),
        _ => return Err(ApiError::Invalid),
    };
    if r.id.is_nil() || !valid_text(&r.reason, 280) || r.reason.chars().count() < 3 {
        return Err(ApiError::Invalid);
    }
    let mut tx = pool.begin().await?;
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM organizations WHERE id=$1 FOR UPDATE")
            .bind(r.organization_id)
            .fetch_optional(&mut *tx)
            .await?;
    let (member, rejected): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM organization_members WHERE organization_id=$1 AND subject=$2),
                EXISTS(SELECT 1 FROM organization_reviews WHERE organization_id=$1 AND decision='rejected')",
    )
    .bind(r.organization_id)
    .bind(reviewer)
    .fetch_one(&mut *tx)
    .await?;
    if member {
        return Err(ApiError::Forbidden);
    }
    if status.as_deref() != Some(from) || rejected {
        return Err(ApiError::Conflict);
    }
    sqlx::query(
        "INSERT INTO organization_reviews(id,organization_id,reviewer,decision,reason,decided_at_unix)
         VALUES($1,$2,$3,$4,$5,$6)",
    )
    .bind(r.id)
    .bind(r.organization_id)
    .bind(reviewer)
    .bind(&r.decision)
    .bind(&r.reason)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE organizations SET status=$2 WHERE id=$1")
        .bind(r.organization_id)
        .bind(to)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

fn signed_in(headers: &HeaderMap) -> Option<String> {
    reviewer(
        std::env::var(OPERATORS).ok().as_deref(),
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
    )
}

pub async fn get_reviews(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if signed_in(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match waiting(pool).await {
        Ok(items) => (
            [(header::CACHE_CONTROL, "private, no-store")],
            Json(json!({ "items": items })),
        )
            .into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

pub async fn post_review(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(reviewer) = signed_in(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(review) = serde_json::from_slice::<Review>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match decide(pool, &reviewer, &review, now_unix()).await {
        Ok(()) => Json(json!({ "id": review.id, "decision": review.decision })).into_response(),
        Err(error) => error.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reviewer_is_known_by_their_own_token() {
        const WHO: &str = "GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX";
        let token = "ci-only-operator-token-of-32-characters";
        let listed = format!("{WHO}={}", hex::encode(Sha256::digest(token)));
        let bearer = format!("Bearer {token}");
        assert_eq!(reviewer(Some(&listed), Some(&bearer)).as_deref(), Some(WHO));
        for (configured, sent) in [
            (None, Some(bearer.as_str())),
            (Some(listed.as_str()), None),
            (
                Some(listed.as_str()),
                Some("Bearer another-token-that-is-long-enough-00"),
            ),
            (Some(listed.as_str()), Some("Bearer ")),
            (Some(""), Some(bearer.as_str())),
        ] {
            assert_eq!(reviewer(configured, sent), None);
        }
    }
}
