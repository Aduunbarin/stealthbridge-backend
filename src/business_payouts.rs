//! Business payouts: one member asks, another approves, and the approver's own
//! browser proves and submits the private payment. This service keeps the
//! request, the decision and the public transaction hash; it holds no key,
//! proof or note and cannot move money. It does see the recipient and amount
//! of a request, which the ledger doesn't show (PRIVACY-MODEL.md).
//!
//! The rules here keep a team's records straight. They are not what protects
//! the money: the treasury account's on-chain approvals do that for the public
//! balance, and whoever holds the shielded keys controls the private one.
use crate::{
    account_auth::authorize_account_request,
    account_operations::{claim_nonce, now_unix, resolve_org_role, OrgQuery},
    authz::{permits, Permission, Role},
    pool_evidence::{self, Kind, REPLACEABLE_AFTER},
    server::AppState,
};
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{FromRow, PgPool};
use std::sync::Arc;
use uuid::Uuid;

pub const PATH: &str = "/v1/business/payouts";
const DOMAIN: &str = "stealthbridge-business-payouts-v1";
const LIFETIME: i64 = 7 * 86_400;
pub const MAX_BATCH: usize = 50;
const MAX_OPEN: i64 = 500;
const PAGE: i64 = 200;

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct NewPayout {
    pub id: Uuid,
    pub recipient: String,
    pub asset: String,
    /// Units of 0.0000001, as a string: JavaScript numbers lose precision.
    pub amount: String,
    #[serde(default)]
    pub reference: String,
}

#[derive(Deserialize, Clone)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Create {
        organization_id: Uuid,
        #[serde(default)]
        batch_id: Option<Uuid>,
        items: Vec<NewPayout>,
    },
    Approve {
        organization_id: Uuid,
        ids: Vec<Uuid>,
    },
    Reject {
        organization_id: Uuid,
        ids: Vec<Uuid>,
    },
    Cancel {
        organization_id: Uuid,
        ids: Vec<Uuid>,
    },
    /// The approver's browser sent the payment: which transaction to look for.
    Submitted {
        organization_id: Uuid,
        id: Uuid,
        tx_hash: String,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum PayoutError {
    Invalid,
    Forbidden,
    Conflict,
    Unavailable,
}
impl From<sqlx::Error> for PayoutError {
    fn from(error: sqlx::Error) -> Self {
        match error.as_database_error() {
            Some(e) if e.is_unique_violation() => Self::Conflict,
            _ => Self::Unavailable,
        }
    }
}
impl IntoResponse for PayoutError {
    fn into_response(self) -> Response {
        match self {
            Self::Invalid => StatusCode::BAD_REQUEST,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
        .into_response()
    }
}

pub(crate) fn valid_text(text: &str, max: usize) -> bool {
    text.chars().count() <= max && text.trim() == text && !text.chars().any(char::is_control)
}

fn valid_recipient(to: &str) -> bool {
    if let Some(keys) = to.strip_prefix("sbz1:") {
        let hex = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        return matches!(keys.split_once(':'), Some((note, enc))
            if note.len() == 64 && hex(note) && (64..=4096).contains(&enc.len()) && enc.len() % 2 == 0 && hex(enc));
    }
    crate::wallet::decode_account_address(to).is_some() && to.len() == 56
}

fn units(amount: &str) -> Option<i64> {
    let plain = !amount.is_empty()
        && amount.len() <= 19
        && !amount.starts_with('0')
        && amount.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| amount.parse().ok()).flatten()
}

/// Applies one action and returns the payouts it touched and their new status.
pub async fn act(
    pool: &PgPool,
    account: &str,
    nonce: Uuid,
    action: &Action,
    now: i64,
) -> Result<(Vec<Uuid>, &'static str), PayoutError> {
    let (organization, operation, permission) = match action {
        Action::Create {
            organization_id, ..
        } => (*organization_id, "create", Permission::CreateDraft),
        Action::Approve {
            organization_id, ..
        } => (*organization_id, "approve", Permission::ApproveIntent),
        Action::Reject {
            organization_id, ..
        } => (*organization_id, "reject", Permission::ApproveIntent),
        // Only the person who asked can cancel; checked below.
        Action::Cancel {
            organization_id, ..
        } => (*organization_id, "cancel", Permission::CreateDraft),
        Action::Submitted {
            organization_id, ..
        } => (*organization_id, "submitted", Permission::ApproveIntent),
    };
    let mut tx = pool.begin().await?;
    // Locked, so a role change or removal can't overlap with the decision.
    let role: Option<String> = sqlx::query_scalar(
        "SELECT m.role FROM organization_members m JOIN organizations o ON o.id=m.organization_id
         WHERE m.organization_id=$1 AND m.subject=$2 AND m.revoked_at IS NULL AND o.status='active'
         FOR SHARE",
    )
    .bind(organization)
    .bind(account)
    .fetch_optional(&mut *tx)
    .await?;
    let allowed = role
        .as_deref()
        .and_then(Role::from_db)
        .is_some_and(|r| permits(r, permission));
    if !allowed {
        return Err(PayoutError::Forbidden);
    }
    if !claim_nonce(
        &mut tx,
        "business_action_receipts",
        nonce,
        account,
        operation,
    )
    .await?
    {
        return Err(PayoutError::Conflict);
    }
    let done = match action {
        Action::Create {
            batch_id, items, ..
        } => {
            if items.is_empty() || items.len() > MAX_BATCH {
                return Err(PayoutError::Invalid);
            }
            let open: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM business_payouts WHERE organization_id=$1
                 AND status IN('pending','approved','submitted') AND expires_at_unix>$2",
            )
            .bind(organization)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
            if open + items.len() as i64 > MAX_OPEN {
                return Err(PayoutError::Conflict);
            }
            for p in items {
                let amount = units(&p.amount).ok_or(PayoutError::Invalid)?;
                if !valid_recipient(&p.recipient)
                    || pool_evidence::pool_of(&p.asset).is_none()
                    || !valid_text(&p.reference, 140)
                    || p.id.is_nil()
                {
                    return Err(PayoutError::Invalid);
                }
                sqlx::query(
                    "INSERT INTO business_payouts(organization_id,id,batch_id,recipient,asset,amount,reference,requested_by,created_at_unix,expires_at_unix)
                     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                )
                .bind(organization)
                .bind(p.id)
                .bind(batch_id)
                .bind(&p.recipient)
                .bind(&p.asset)
                .bind(amount)
                .bind(&p.reference)
                .bind(account)
                .bind(now)
                .bind(now + LIFETIME)
                .execute(&mut *tx)
                .await?;
            }
            (items.iter().map(|p| p.id).collect(), "pending")
        }
        Action::Approve { ids, .. } | Action::Reject { ids, .. } | Action::Cancel { ids, .. } => {
            let mut unique = ids.clone();
            unique.sort();
            unique.dedup();
            if ids.is_empty() || ids.len() > MAX_BATCH || unique.len() != ids.len() {
                return Err(PayoutError::Invalid);
            }
            let own: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM business_payouts WHERE organization_id=$1 AND id=ANY($2) AND requested_by=$3",
            )
            .bind(organization)
            .bind(ids)
            .bind(account)
            .fetch_one(&mut *tx)
            .await?;
            let cancel = operation == "cancel";
            if (cancel && own != ids.len() as i64) || (!cancel && own != 0) {
                return Err(PayoutError::Forbidden);
            }
            let (status, from): (&str, &[&str]) = match operation {
                "approve" => ("approved", &["pending"]),
                "reject" => ("rejected", &["pending"]),
                _ => ("cancelled", &["pending", "approved"]),
            };
            // An approved payout has its own week to be sent.
            let changed = sqlx::query(
                "UPDATE business_payouts SET status=$3,
                   decided_by=CASE WHEN $4 THEN decided_by ELSE $5 END,
                   decided_at_unix=CASE WHEN $4 THEN decided_at_unix ELSE $6 END,
                   expires_at_unix=CASE WHEN $3='approved' THEN $7 ELSE expires_at_unix END
                 WHERE organization_id=$1 AND id=ANY($2) AND status=ANY($8) AND expires_at_unix>$6",
            )
            .bind(organization)
            .bind(ids)
            .bind(status)
            .bind(cancel)
            .bind(account)
            .bind(now)
            .bind(now + LIFETIME)
            .bind(from)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            // All of them or none.
            if changed != ids.len() as u64 {
                return Err(PayoutError::Conflict);
            }
            (ids.clone(), status)
        }
        Action::Submitted { id, tx_hash, .. } => {
            if !crate::transaction::valid_hash(tx_hash) {
                return Err(PayoutError::Invalid);
            }
            // Only the person who approved it sends it. A transaction that
            // failed, or never reached the ledger, can be replaced.
            let changed = sqlx::query(
                "UPDATE business_payouts SET status='submitted',tx_hash=$4,submitted_at_unix=$5,
                   checked_at_unix=NULL,failure=NULL
                 WHERE organization_id=$1 AND id=$2 AND decided_by=$3
                 AND ((status='approved' AND expires_at_unix>$5) OR status='failed'
                      OR (status='submitted' AND submitted_at_unix<$6))",
            )
            .bind(organization)
            .bind(id)
            .bind(account)
            .bind(tx_hash.to_ascii_lowercase())
            .bind(now)
            .bind(now - REPLACEABLE_AFTER)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if changed != 1 {
                return Err(PayoutError::Conflict);
            }
            (vec![*id], "submitted")
        }
    };
    tx.commit().await?;
    Ok(done)
}

#[derive(Serialize, FromRow)]
pub struct Payout {
    id: Uuid,
    batch_id: Option<Uuid>,
    recipient: String,
    asset: String,
    amount: String,
    reference: String,
    status: String,
    requested_by: String,
    created_at_unix: i64,
    expires_at_unix: i64,
    decided_by: Option<String>,
    decided_at_unix: Option<i64>,
    tx_hash: Option<String>,
    ledger: Option<i64>,
    failure: Option<String>,
}

pub async fn list(pool: &PgPool, organization: Uuid, now: i64) -> Result<Vec<Payout>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id,batch_id,recipient,asset,amount::text AS amount,reference,
           CASE WHEN status IN('pending','approved') AND expires_at_unix<=$2 THEN 'expired' ELSE status END AS status,
           requested_by,created_at_unix,expires_at_unix,decided_by,decided_at_unix,tx_hash,ledger,failure
         FROM business_payouts WHERE organization_id=$1 ORDER BY created_at_unix DESC,id LIMIT $3",
    )
    .bind(organization)
    .bind(now)
    .bind(PAGE)
    .fetch_all(pool)
    .await
}

pub async fn get_payouts(
    State(state): State<Arc<AppState>>,
    Query(query): Query<OrgQuery>,
    headers: HeaderMap,
) -> Response {
    let now = now_unix();
    let Some((account, _)) =
        authorize_account_request(&headers, &state, "GET", &[], now, DOMAIN, PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let organization = query.organization_id;
    let role = match resolve_org_role(pool, &account, organization).await {
        Ok(Some((role, _))) => role,
        Ok(None) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let _ = pool_evidence::check_due(pool, &state, Kind::Payout, Some(organization), 3, now).await;
    match list(pool, organization, now).await {
        Ok(items) => (
            [(header::CACHE_CONTROL, "private, no-store")],
            Json(json!({"schema_version":1,"organization_id":organization,"your_role":role,"items":items})),
        )
            .into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

pub async fn post_payouts(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = now_unix();
    let Some((account, Some(nonce))) =
        authorize_account_request(&headers, &state, "POST", &body, now, DOMAIN, PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(action) = serde_json::from_slice::<Action>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let (ids, status) = match act(pool, &account, nonce, &action, now).await {
        Ok(done) => done,
        Err(error) => return error.into_response(),
    };
    let (Action::Create {
        organization_id, ..
    }
    | Action::Approve {
        organization_id, ..
    }
    | Action::Reject {
        organization_id, ..
    }
    | Action::Cancel {
        organization_id, ..
    }
    | Action::Submitted {
        organization_id, ..
    }) = &action;
    crate::webhook_delivery::dispatch(
        pool,
        &state,
        *organization_id,
        Kind::Payout.event(),
        json!({ "ids": ids, "status": status }),
    )
    .await;
    if status == "submitted" {
        let _ =
            pool_evidence::check(pool, &state, Kind::Payout, *organization_id, ids[0], now).await;
    }
    match list(pool, *organization_id, now).await {
        Ok(items) => {
            let items: Vec<_> = items.into_iter().filter(|p| ids.contains(&p.id)).collect();
            (
                [(header::CACHE_CONTROL, "private, no-store")],
                Json(json!({"schema_version":1,"organization_id":organization_id,"items":items})),
            )
                .into_response()
        }
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipients_and_amounts_are_checked() {
        let (note, enc) = ("a".repeat(64), "0f".repeat(600));
        assert!(valid_recipient(&format!("sbz1:{note}:{enc}")));
        assert!(valid_recipient(
            "GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX"
        ));
        for bad in [
            format!("sbz1:{note}"),
            format!("sbz1:{note}:{}", "g".repeat(64)),
            format!("sbz1:{note}:{}", "a".repeat(65)),
            "GABC".into(),
        ] {
            assert!(!valid_recipient(&bad), "{bad}");
        }
        assert_eq!(units("25000000"), Some(25_000_000));
        for bad in ["", "0", "01", "-1", "1.5", "1e3", "9999999999999999999"] {
            assert_eq!(units(bad), None, "{bad}");
        }
    }
}
