//! Server-side browser sessions: list them and sign out everywhere.
//!
//! The BFF keeps a signed session cookie. At sign-in it registers a random
//! session id here; on use it checks that the id is still active. "Sign out
//! everywhere" revokes every session of the account, so other browsers fail
//! their next check. Requests use the canonical signed BFF scheme
//! (`account_auth::authorize_account_request`).
//!
//! Replays are harmless by construction: registering an existing id never
//! revives it (insert-or-nothing), checks are reads, and revocations are
//! idempotent. Until the `account_sessions` table exists every call returns
//! 503 and the BFF keeps working on its cookie alone.
use crate::{account_auth::authorize_account_request, server::AppState};
use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub const DOMAIN: &str = "stealthbridge-account-sessions-v1";
pub const PATH: &str = "/v1/account/sessions";
const MAX_LIFETIME_SECS: i64 = 86_400;
const LIST_LIMIT: i64 = 20;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionAction {
    Register {
        session_id: Uuid,
        label: String,
        expires_at_unix: i64,
    },
    Check {
        session_id: Uuid,
    },
    Revoke {
        session_id: Uuid,
    },
    RevokeAll {},
}

impl SessionAction {
    fn valid(&self, now: i64) -> bool {
        match self {
            Self::Register {
                session_id,
                label,
                expires_at_unix,
            } => {
                !session_id.is_nil()
                    && (1..=64).contains(&label.chars().count())
                    && !label.chars().any(char::is_control)
                    && *expires_at_unix > now
                    && *expires_at_unix <= now + MAX_LIFETIME_SECS
            }
            Self::Check { session_id } | Self::Revoke { session_id } => !session_id.is_nil(),
            Self::RevokeAll {} => true,
        }
    }
}

fn no_store(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        )],
        Json(body),
    )
        .into_response()
}

fn pool(state: &AppState) -> Option<&PgPool> {
    state.db.as_ref()
}

/// GET /v1/account/sessions: the account's active sessions, newest first.
pub async fn list_sessions(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Some((account, _)) =
        authorize_account_request(&headers, &state, "GET", b"", now_unix(), DOMAIN, PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(db) = pool(&state) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match tokio::time::timeout(Duration::from_secs(4), active_sessions(db, &account)).await {
        Ok(Ok(items)) => no_store(
            StatusCode::OK,
            json!({"schema_version":1,"account_address":account,"items":items}),
        ),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// POST /v1/account/sessions: register, check, revoke or revoke_all.
pub async fn session_action(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.is_empty() || body.len() > 512 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let now = now_unix();
    let Some((account, _)) =
        authorize_account_request(&headers, &state, "POST", &body, now, DOMAIN, PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(action) = serde_json::from_slice::<SessionAction>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !action.valid(now) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(db) = pool(&state) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let outcome = tokio::time::timeout(Duration::from_secs(4), apply(db, &account, action)).await;
    match outcome {
        Ok(Ok(Outcome::Registered(true))) => no_store(
            StatusCode::CREATED,
            json!({"schema_version":1,"registered":true}),
        ),
        // Same id already registered for this account: never revived.
        Ok(Ok(Outcome::Registered(false))) => StatusCode::CONFLICT.into_response(),
        Ok(Ok(Outcome::Active(active))) => {
            no_store(StatusCode::OK, json!({"schema_version":1,"active":active}))
        }
        Ok(Ok(Outcome::Revoked(count))) => {
            no_store(StatusCode::OK, json!({"schema_version":1,"revoked":count}))
        }
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Registered(bool),
    Active(bool),
    Revoked(u64),
}

pub async fn apply(
    db: &PgPool,
    account: &str,
    action: SessionAction,
) -> Result<Outcome, sqlx::Error> {
    match action {
        SessionAction::Register {
            session_id,
            label,
            expires_at_unix,
        } => {
            // A session ends after a day at most; nothing needs it a day later.
            sqlx::query("DELETE FROM account_sessions WHERE expires_at < now() - INTERVAL '1 day'")
                .execute(db)
                .await?;
            let inserted = sqlx::query(
                "INSERT INTO account_sessions(id,account,label,expires_at)
                 VALUES($1,$2,$3,to_timestamp($4)) ON CONFLICT(id) DO NOTHING",
            )
            .bind(session_id)
            .bind(account)
            .bind(label)
            .bind(expires_at_unix as f64)
            .execute(db)
            .await?
            .rows_affected();
            Ok(Outcome::Registered(inserted == 1))
        }
        SessionAction::Check { session_id } => {
            // Touch last_seen at most once a minute; another account's id,
            // a revoked id or an expired id are all simply "not active".
            let active = sqlx::query_scalar::<_, bool>(
                "WITH hit AS (
                   SELECT id FROM account_sessions
                   WHERE id=$1 AND account=$2 AND revoked_at IS NULL AND expires_at > now())
                 , touched AS (
                   UPDATE account_sessions SET last_seen_at=now()
                   WHERE id IN (SELECT id FROM hit) AND last_seen_at < now() - INTERVAL '1 minute')
                 SELECT EXISTS(SELECT 1 FROM hit)",
            )
            .bind(session_id)
            .bind(account)
            .fetch_one(db)
            .await?;
            Ok(Outcome::Active(active))
        }
        SessionAction::Revoke { session_id } => {
            let count = sqlx::query(
                "UPDATE account_sessions SET revoked_at=now()
                 WHERE id=$1 AND account=$2 AND revoked_at IS NULL",
            )
            .bind(session_id)
            .bind(account)
            .execute(db)
            .await?
            .rows_affected();
            Ok(Outcome::Revoked(count))
        }
        SessionAction::RevokeAll {} => {
            let count = sqlx::query(
                "UPDATE account_sessions SET revoked_at=now()
                 WHERE account=$1 AND revoked_at IS NULL",
            )
            .bind(account)
            .execute(db)
            .await?
            .rows_affected();
            Ok(Outcome::Revoked(count))
        }
    }
}

pub async fn active_sessions(db: &PgPool, account: &str) -> Result<Vec<Value>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (Uuid, String, i64, i64, i64)>(
        "SELECT id,label,
           EXTRACT(EPOCH FROM created_at)::bigint,
           EXTRACT(EPOCH FROM last_seen_at)::bigint,
           EXTRACT(EPOCH FROM expires_at)::bigint
         FROM account_sessions
         WHERE account=$1 AND revoked_at IS NULL AND expires_at > now()
         ORDER BY created_at DESC LIMIT $2",
    )
    .bind(account)
    .bind(LIST_LIMIT)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, label, created, seen, expires)| {
            json!({"session_id":id,"label":label,"created_at_unix":created,
                   "last_seen_unix":seen,"expires_at_unix":expires})
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions_parse_strictly_and_validate_lifetimes() {
        let now = 1_800_000_000;
        let id = Uuid::new_v4();
        let ok: SessionAction = serde_json::from_value(json!({
            "action":"register","session_id":id,"label":"Chrome on Linux","expires_at_unix":now+7200
        }))
        .unwrap();
        assert!(ok.valid(now));
        for bad in [
            json!({"action":"register","session_id":id,"label":"","expires_at_unix":now+60}),
            json!({"action":"register","session_id":id,"label":"x","expires_at_unix":now}),
            json!({"action":"register","session_id":id,"label":"x","expires_at_unix":now+86_401}),
            json!({"action":"register","session_id":id,"label":"a\nb","expires_at_unix":now+60}),
            json!({"action":"check","session_id":Uuid::nil()}),
        ] {
            let parsed: SessionAction = serde_json::from_value(bad.clone()).unwrap();
            assert!(!parsed.valid(now), "{bad}");
        }
        assert!(serde_json::from_value::<SessionAction>(
            json!({"action":"revoke_all","account":"G..."})
        )
        .is_err());
        assert!(serde_json::from_value::<SessionAction>(json!({"action":"delete"})).is_err());
    }

    #[tokio::test]
    async fn sign_out_everywhere_revokes_every_session_and_never_revives_one() {
        let url = std::env::var("DATABASE_URL").expect("CI PostgreSQL");
        let db = PgPool::connect(&url).await.expect("CI db");
        sqlx::migrate!("./migrations")
            .run(&db)
            .await
            .expect("schema");
        let fresh = || {
            stellar_strkey::ed25519::PublicKey(
                *Uuid::new_v4()
                    .as_bytes()
                    .repeat(2)
                    .first_chunk::<32>()
                    .unwrap(),
            )
            .to_string()
        };
        let (alice, mallory) = (fresh(), fresh());
        let expires = now_unix() + 7200;
        let register = |id| SessionAction::Register {
            session_id: id,
            label: "CI browser".into(),
            expires_at_unix: expires,
        };
        let (laptop, phone) = (Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(
            apply(&db, &alice, register(laptop)).await.unwrap(),
            Outcome::Registered(true)
        );
        assert_eq!(
            apply(&db, &alice, register(phone)).await.unwrap(),
            Outcome::Registered(true)
        );
        // Another account cannot claim, check or revoke Alice's session.
        assert_eq!(
            apply(&db, &mallory, register(laptop)).await.unwrap(),
            Outcome::Registered(false)
        );
        assert_eq!(
            apply(&db, &mallory, SessionAction::Check { session_id: laptop })
                .await
                .unwrap(),
            Outcome::Active(false)
        );
        assert_eq!(
            apply(&db, &mallory, SessionAction::RevokeAll {})
                .await
                .unwrap(),
            Outcome::Revoked(0)
        );
        assert_eq!(active_sessions(&db, &alice).await.unwrap().len(), 2);

        // Sign out everywhere: both sessions stop being active.
        assert_eq!(
            apply(&db, &alice, SessionAction::RevokeAll {})
                .await
                .unwrap(),
            Outcome::Revoked(2)
        );
        for id in [laptop, phone] {
            assert_eq!(
                apply(&db, &alice, SessionAction::Check { session_id: id })
                    .await
                    .unwrap(),
                Outcome::Active(false)
            );
        }
        // A replayed registration never revives a revoked session.
        assert_eq!(
            apply(&db, &alice, register(laptop)).await.unwrap(),
            Outcome::Registered(false)
        );
        assert_eq!(
            apply(&db, &alice, SessionAction::Check { session_id: laptop })
                .await
                .unwrap(),
            Outcome::Active(false)
        );
        assert!(active_sessions(&db, &alice).await.unwrap().is_empty());

        // Single-session sign-out leaves the others.
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        apply(&db, &alice, register(a)).await.unwrap();
        apply(&db, &alice, register(b)).await.unwrap();
        assert_eq!(
            apply(&db, &alice, SessionAction::Revoke { session_id: a })
                .await
                .unwrap(),
            Outcome::Revoked(1)
        );
        assert_eq!(
            apply(&db, &alice, SessionAction::Check { session_id: b })
                .await
                .unwrap(),
            Outcome::Active(true)
        );
    }
}
