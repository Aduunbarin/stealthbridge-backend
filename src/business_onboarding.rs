//! Self-service business workspaces (organisations) on Testnet.
//!
//! Creating one makes the signed-in account its owner and the organisation
//! `active` immediately, so the owner can build a team, issue API credentials
//! and register webhooks. `active` is an operational state, not a legal or
//! compliance verification: `organization_verified` is always false and no
//! payment authority follows from it. An operator can still `suspend` an
//! organisation, which every business route refuses. Organisations created
//! before this change stay `pending` (and are listed) until an operator
//! activates them.
//! A verified Next.js session signs method/path/account/timestamp/request ID/body.
use crate::{server::AppState, wallet};
use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

type AuthMac = Hmac<Sha256>;
const PATH: &str = "/v1/account/business-onboarding";
const DOMAIN: &str = "stealthbridge-business-onboarding-v1";
/// Organisations one account may own (pending or active) through self-service.
const MAX_OWNED: i64 = 5;
const MAX_RESULTS: i64 = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationInput {
    display_name: String,
}
impl ApplicationInput {
    fn valid(&self) -> bool {
        let v = &self.display_name;
        !v.is_empty()
            && v.len() <= 120
            && v.trim() == v
            && !v.chars().any(|c| c.is_control() || c == '<' || c == '>')
    }
}
#[derive(Serialize)]
struct PendingBusiness {
    id: Uuid,
    display_name: String,
    /// `active` (created since Testnet self-service) or `pending` (legacy).
    status: String,
    role: &'static str,
}
#[derive(Serialize)]
struct OnboardingResult {
    schema_version: u8,
    network: &'static str,
    source: &'static str,
    account_address: String,
    applications: Vec<PendingBusiness>,
    has_more: bool,
    organization_verified: bool,
    payment_execution_enabled: bool,
    organization_payment_authorized: bool,
}
fn response_for(
    account: String,
    applications: Vec<PendingBusiness>,
    has_more: bool,
) -> OnboardingResult {
    OnboardingResult {
        schema_version: 1,
        network: "testnet",
        source: "neon-pending-business-applications",
        account_address: account,
        applications,
        has_more,
        organization_verified: false,
        payment_execution_enabled: false,
        organization_payment_authorized: false,
    }
}
fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
fn verify_request(
    headers: &HeaderMap,
    secret: Option<&[u8]>,
    method: &str,
    request_id: &str,
    digest: &str,
    now: i64,
) -> Option<String> {
    let secret = secret.filter(|s| s.len() >= 32)?;
    let address = headers.get("x-stealthbridge-account")?.to_str().ok()?;
    wallet::decode_account_address(address)?;
    let timestamp = headers.get("x-stealthbridge-issued-at")?.to_str().ok()?;
    if timestamp.is_empty()
        || timestamp.len() > 12
        || !timestamp.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let issued = timestamp.parse::<i64>().ok()?;
    if issued <= 0 || issued > now + 5 || now.saturating_sub(issued) > 30 {
        return None;
    }
    let signature = headers.get("x-stealthbridge-signature")?.to_str().ok()?;
    if signature.len() != 64 || !signature.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let raw = hex::decode(signature).ok()?;
    let signed =
        format!("{DOMAIN}\n{method}\n{PATH}\n{address}\n{timestamp}\n{request_id}\n{digest}\n");
    let mut mac = AuthMac::new_from_slice(secret).ok()?;
    mac.update(signed.as_bytes());
    mac.verify_slice(&raw).ok()?;
    Some(address.to_string())
}
fn signing_key(state: &AppState) -> Option<&[u8]> {
    state.account_bridge_secret.as_ref().map(|x| x.as_slice())
}
async fn list_pending(
    pool: &PgPool,
    account: &str,
) -> Result<(Vec<PendingBusiness>, bool), sqlx::Error> {
    let rows = sqlx::query(
        r#"SELECT o.id,o.display_name,
    CASE WHEN o.status='pending' AND EXISTS(SELECT 1 FROM organization_reviews r
      WHERE r.organization_id=o.id AND r.decision='rejected') THEN 'rejected' ELSE o.status END AS status
   FROM organizations o
   JOIN organization_members m ON m.organization_id=o.id
   WHERE m.subject=$1 AND m.role='owner' AND m.revoked_at IS NULL
     AND o.status IN ('pending','active')
   ORDER BY o.created_at DESC,o.id DESC LIMIT 11"#,
    )
    .bind(account)
    .fetch_all(pool)
    .await?;
    let has_more = rows.len() as i64 > MAX_RESULTS;
    let mut applications = Vec::with_capacity(rows.len().min(MAX_RESULTS as usize));
    for row in rows.into_iter().take(MAX_RESULTS as usize) {
        applications.push(PendingBusiness {
            id: row.try_get("id")?,
            display_name: row.try_get("display_name")?,
            status: row.try_get("status")?,
            role: "owner",
        });
    }
    Ok((applications, has_more))
}
pub async fn list_business_applications(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let Some(secret) = signing_key(&state) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(account) = verify_request(&headers, Some(secret), "GET", "", "", now_unix()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match tokio::time::timeout(Duration::from_secs(4), list_pending(pool, &account)).await {
        Ok(Ok((items, has_more))) => (
            [(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            )],
            Json(response_for(account, items, has_more)),
        )
            .into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
#[derive(Debug)]
enum CreateError {
    Limit,
    Replay,
    Database(sqlx::Error),
}
impl From<sqlx::Error> for CreateError {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(e)
    }
}
/// Status a self-service organisation starts in, by the configured network.
///
/// Audit H-5 relaxation is Testnet-only: on Testnet a new organisation starts
/// `active` (test keys, no value behind them); on any other network it starts
/// `pending` until an operator verifies it. This binary only serves Testnet
/// today (its RPC must identify as Testnet), so an unset
/// `STEALTHBRIDGE_NETWORK` means Testnet; any other value is treated as a
/// non-Testnet deployment and fails closed to `pending`.
pub(crate) fn initial_organization_status(network: Option<&str>) -> &'static str {
    match network.map(str::trim) {
        None | Some("") | Some("testnet") => "active",
        Some(_) => "pending",
    }
}

fn configured_initial_status() -> &'static str {
    initial_organization_status(std::env::var("STEALTHBRIDGE_NETWORK").ok().as_deref())
}

async fn create_pending(
    pool: &PgPool,
    account: &str,
    id: Uuid,
    display_name: &str,
) -> Result<PendingBusiness, CreateError> {
    create_with_status(pool, account, id, display_name, configured_initial_status()).await
}

async fn create_with_status(
    pool: &PgPool,
    account: &str,
    id: Uuid,
    display_name: &str,
    status: &'static str,
) -> Result<PendingBusiness, CreateError> {
    let mut transaction = pool.begin().await?;
    // Serializes creations from the SAME wallet, including concurrent
    // Vercel functions, so the ownership cap cannot be raced.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,731))")
        .bind(account)
        .execute(&mut *transaction)
        .await?;
    let number: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM organizations o
   JOIN organization_members m ON m.organization_id=o.id
   WHERE m.subject=$1 AND m.role='owner' AND m.revoked_at IS NULL
    AND o.status IN ('pending','active')"#,
    )
    .bind(account)
    .fetch_one(&mut *transaction)
    .await?;
    // UUID is both the exact signed idempotency nonce and organization primary key.
    // Never return or elevate another user's application when IDs collide.
    if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM organizations WHERE id=$1)")
        .bind(id)
        .fetch_one(&mut *transaction)
        .await?
    {
        return Err(CreateError::Replay);
    }
    if number >= MAX_OWNED {
        return Err(CreateError::Limit);
    }
    sqlx::query("INSERT INTO organizations(id,display_name,status) VALUES($1,$2,$3)")
        .bind(id)
        .bind(display_name)
        .bind(status)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "INSERT INTO organization_members(organization_id,subject,role) VALUES($1,$2,'owner')",
    )
    .bind(id)
    .bind(account)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(PendingBusiness {
        id,
        display_name: display_name.to_string(),
        status: status.into(),
        role: "owner",
    })
}
pub async fn create_business_application(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = signing_key(&state) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if body.len() > 512 || body.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(id) = headers
        .get("x-stealthbridge-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Uuid::parse_str(v).ok())
        .filter(|id| !id.is_nil())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let digest = hex::encode(Sha256::digest(&body));
    let Some(account) = verify_request(
        &headers,
        Some(secret),
        "POST",
        &id.to_string(),
        &digest,
        now_unix(),
    ) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(input) = serde_json::from_slice::<ApplicationInput>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !input.valid() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match tokio::time::timeout(
        Duration::from_secs(5),
        create_pending(pool, &account, id, &input.display_name),
    )
    .await
    {
        Ok(Ok(record)) => (
            StatusCode::CREATED,
            [(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            )],
            Json(response_for(account, vec![record], false)),
        )
            .into_response(),
        Ok(Err(CreateError::Limit)) => StatusCode::TOO_MANY_REQUESTS.into_response(),
        Ok(Err(CreateError::Replay)) => StatusCode::CONFLICT.into_response(),
        Ok(Err(CreateError::Database(error))) => {
            tracing::warn!(
                event = "business.db_unavailable",
                error_kind = crate::observability::database_error_kind(&error),
                "business application database unavailable"
            );
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_signature_is_bound_to_real_method_account_nonce_and_body() {
        let secret = b"CI-only-integration-HMAC-1234567890123456789";
        let account = "GC3YRVLB7IN7SNUYVWFUC6OD3QWJXCUZ4HOBNIPVGY7BZDVOYMDNX5TN";
        let now = 1_800_000_000_i64;
        let stamp = now.to_string();
        let nonce = Uuid::new_v4().to_string();
        let digest = "a".repeat(64);
        let content = format!("{DOMAIN}\nPOST\n{PATH}\n{account}\n{stamp}\n{nonce}\n{digest}\n");
        let mut mac = AuthMac::new_from_slice(secret).unwrap();
        mac.update(content.as_bytes());
        let signature = hex::encode(mac.finalize().into_bytes());
        let mut headers = HeaderMap::new();
        headers.insert("x-stealthbridge-account", HeaderValue::from_static(account));
        headers.insert(
            "x-stealthbridge-issued-at",
            HeaderValue::from_str(&stamp).unwrap(),
        );
        headers.insert(
            "x-stealthbridge-signature",
            HeaderValue::from_str(&signature).unwrap(),
        );
        assert_eq!(
            verify_request(&headers, Some(secret), "POST", &nonce, &digest, now),
            Some(account.into())
        );
        assert!(verify_request(&headers, Some(secret), "GET", &nonce, &digest, now).is_none());
        assert!(
            verify_request(&headers, Some(secret), "POST", "different", &digest, now).is_none()
        );
        assert!(verify_request(&headers, Some(secret), "POST", &nonce, "different", now).is_none());
        assert!(
            verify_request(&headers, Some(secret), "POST", &nonce, &digest, now + 31).is_none()
        );
        assert!(verify_request(&headers, None, "POST", &nonce, &digest, now).is_none());
    }
    #[test]
    fn only_testnet_starts_self_service_organisations_active() {
        // H-5 is relaxed for Testnet only; every other network fails closed.
        assert_eq!(initial_organization_status(None), "active");
        assert_eq!(initial_organization_status(Some("")), "active");
        assert_eq!(initial_organization_status(Some("testnet")), "active");
        for other in ["mainnet", "public", "futurenet", "Testnet", "test net"] {
            assert_eq!(
                initial_organization_status(Some(other)),
                "pending",
                "{other}"
            );
        }
    }
    #[tokio::test]
    async fn non_testnet_organisations_are_stored_pending_until_verified() {
        let url = std::env::var("DATABASE_URL").expect("CI PostgreSQL");
        let pool = PgPool::connect(&url).await.expect("CI db");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("schema");
        let owner = stellar_strkey::ed25519::PublicKey(
            *Uuid::new_v4()
                .as_bytes()
                .repeat(2)
                .first_chunk::<32>()
                .unwrap(),
        )
        .to_string();
        let pending = Uuid::new_v4();
        let record = create_with_status(
            &pool,
            &owner,
            pending,
            "CI ONLY MAINNET PENDING",
            initial_organization_status(Some("mainnet")),
        )
        .await
        .expect("create");
        assert_eq!(record.status, "pending");
        let active = Uuid::new_v4();
        let record = create_with_status(
            &pool,
            &owner,
            active,
            "CI ONLY TESTNET ACTIVE",
            initial_organization_status(Some("testnet")),
        )
        .await
        .expect("create");
        assert_eq!(record.status, "active");
        for (id, want) in [(pending, "pending"), (active, "active")] {
            let stored: String = sqlx::query_scalar("SELECT status FROM organizations WHERE id=$1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("row");
            assert_eq!(stored, want);
        }
    }
    #[tokio::test]
    async fn self_service_organisations_are_active_capped_replay_safe_and_unverified() {
        let url = std::env::var("DATABASE_URL").expect("CI PostgreSQL");
        let pool = PgPool::connect(&url).await.expect("CI db");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("schema");
        // A fresh account: the ownership cap counts every active organisation
        // the account owns, and other tests run concurrently.
        let fresh = stellar_strkey::ed25519::PublicKey(
            *Uuid::new_v4()
                .as_bytes()
                .repeat(2)
                .first_chunk::<32>()
                .unwrap(),
        )
        .to_string();
        let account = fresh.as_str();
        let orgs = sqlx::query_scalar::<_, Uuid>(
            "SELECT o.id FROM organizations o JOIN organization_members m ON m.organization_id=o.id
     WHERE m.subject=$1 AND o.display_name LIKE 'CI ONLY PENDING ONBOARDING %'",
        )
        .bind(account)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert!(orgs.is_empty(), "CI fixtures must be clean at test start");
        let ids: Vec<Uuid> = (0..MAX_OWNED).map(|_| Uuid::new_v4()).collect();
        for (i, id) in ids.iter().enumerate() {
            let business = format!("CI ONLY PENDING ONBOARDING {i}");
            let entry = create_pending(&pool, account, *id, &business)
                .await
                .expect("pending");
            assert_eq!(entry.status, "active");
            assert_eq!(entry.role, "owner");
        }
        assert!(matches!(
            create_pending(&pool, account, ids[0], "CI ONLY DUPLICATE").await,
            Err(CreateError::Replay)
        ));
        assert!(matches!(
            create_pending(&pool, account, Uuid::new_v4(), "CI ONLY FOURTH").await,
            Err(CreateError::Limit)
        ));
        let (pending, more) = list_pending(&pool, account).await.unwrap();
        assert!(pending.iter().filter(|row| ids.contains(&row.id)).count() == ids.len());
        assert!(!more);
        for id in ids {
            let status: String = sqlx::query_scalar("SELECT status FROM organizations WHERE id=$1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(status, "active");
            sqlx::query("DELETE FROM organization_members WHERE organization_id=$1")
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("DELETE FROM organizations WHERE id=$1")
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
        }
    }
    #[test]
    fn application_name_is_not_legal_verification() {
        assert!(ApplicationInput {
            display_name: "Independent importer".into()
        }
        .valid());
        for value in ["", "  Untrimmed", "<script>", "a\nnewline"] {
            assert!(!ApplicationInput {
                display_name: value.into()
            }
            .valid());
        }
        assert!(!ApplicationInput {
            display_name: "a".repeat(121)
        }
        .valid());
        assert!(serde_json::from_str::<ApplicationInput>(
            r#"{"display_name":"Acme","kyc_verified":true}"#
        )
        .is_err());
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AmendmentInput {
    organization_id: Uuid,
    expected_display_name: String,
    display_name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawalInput {
    organization_id: Uuid,
    confirm_display_name: String,
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 120
        && name.trim() == name
        && !name.chars().any(|c| c.is_control() || c == '<' || c == '>')
}
#[derive(Debug)]
enum ChangeError {
    NotFound,
    Conflict,
    Database(sqlx::Error),
}
impl From<sqlx::Error> for ChangeError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}
/// Locks an organisation the caller owns, returning its name and status.
/// Suspended organisations are invisible here (operator decision).
async fn lock_owned(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    account: &str,
    organization: Uuid,
) -> Result<(String, String), ChangeError> {
    let row = sqlx::query(
        "SELECT o.display_name,o.status FROM organizations o \
   JOIN organization_members m ON m.organization_id=o.id \
   WHERE o.id=$1 AND m.subject=$2 AND m.role='owner' \
   AND m.revoked_at IS NULL FOR UPDATE OF o,m",
    )
    .bind(organization)
    .bind(account)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ChangeError::NotFound)?;
    let status: String = row.try_get("status")?;
    if status != "pending" && status != "active" {
        return Err(ChangeError::NotFound);
    }
    let name: String = row.try_get("display_name")?;
    Ok((name, status))
}
async fn amend_pending(
    pool: &PgPool,
    account: &str,
    organization: Uuid,
    expected: &str,
    name: &str,
) -> Result<PendingBusiness, ChangeError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,731))")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    let (current, status) = lock_owned(&mut tx, account, organization).await?;
    if current != expected {
        return Err(ChangeError::Conflict);
    }
    if current == name {
        return Err(ChangeError::Conflict);
    }
    // Any owner may rename; the expected name guards against lost updates.
    let changed = sqlx::query(
        "UPDATE organizations SET display_name=$1 WHERE id=$2 AND status=$3 AND display_name=$4",
    )
    .bind(name)
    .bind(organization)
    .bind(&status)
    .bind(expected)
    .execute(&mut *tx)
    .await?;
    if changed.rows_affected() != 1 {
        return Err(ChangeError::Conflict);
    }
    tx.commit().await?;
    Ok(PendingBusiness {
        id: organization,
        display_name: name.to_string(),
        status,
        role: "owner",
    })
}
async fn withdraw_pending(
    pool: &PgPool,
    account: &str,
    organization: Uuid,
    confirmation: &str,
) -> Result<(), ChangeError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,731))")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    let (current, _) = lock_owned(&mut tx, account, organization).await?;
    if current != confirmation {
        return Err(ChangeError::Conflict);
    }
    // Only a single-member organisation may be deleted: a team must remove
    // its other members first.
    let members: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM organization_members WHERE organization_id=$1")
            .bind(organization)
            .fetch_one(&mut *tx)
            .await?;
    if members != 1 {
        return Err(ChangeError::Conflict);
    }
    // Developer settings carry no foreign key; remove them with the
    // organisation so no credential or endpoint outlives it. Other foreign
    // keys (invitations, login challenges, team events) are RESTRICT, so the
    // transaction rolls back rather than losing linked evidence.
    sqlx::query("DELETE FROM business_api_credentials WHERE organization_id=$1")
        .bind(organization)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM business_webhooks WHERE organization_id=$1")
        .bind(organization)
        .execute(&mut *tx)
        .await?;
    let removed = sqlx::query(
        "DELETE FROM organization_members WHERE organization_id=$1 AND subject=$2 \
   AND role='owner' AND revoked_at IS NULL",
    )
    .bind(organization)
    .bind(account)
    .execute(&mut *tx)
    .await?;
    if removed.rows_affected() != 1 {
        return Err(ChangeError::Conflict);
    }
    let removed =
        sqlx::query("DELETE FROM organizations WHERE id=$1 AND status IN ('pending','active')")
            .bind(organization)
            .execute(&mut *tx)
            .await?;
    if removed.rows_affected() != 1 {
        return Err(ChangeError::Conflict);
    }
    tx.commit().await?;
    Ok(())
}
/// Rename an organisation the caller owns. A stale expected name fails
/// rather than overwriting a more recent change.
pub async fn amend_business_application(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = signing_key(&state) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if body.is_empty() || body.len() > 512 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(request_id) = headers
        .get("x-stealthbridge-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Uuid::parse_str(v).ok())
        .filter(|id| !id.is_nil())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let digest = hex::encode(Sha256::digest(&body));
    let Some(account) = verify_request(
        &headers,
        Some(secret),
        "PATCH",
        &request_id.to_string(),
        &digest,
        now_unix(),
    ) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(input) = serde_json::from_slice::<AmendmentInput>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if input.organization_id.is_nil()
        || !valid_name(&input.expected_display_name)
        || !valid_name(&input.display_name)
        || input.expected_display_name == input.display_name
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match tokio::time::timeout(
        Duration::from_secs(5),
        amend_pending(
            pool,
            &account,
            input.organization_id,
            &input.expected_display_name,
            &input.display_name,
        ),
    )
    .await
    {
        Ok(Ok(record)) => (
            [
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                ),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
            ],
            Json(response_for(account, vec![record], false)),
        )
            .into_response(),
        Ok(Err(ChangeError::NotFound)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(ChangeError::Conflict)) => StatusCode::CONFLICT.into_response(),
        Ok(Err(ChangeError::Database(error))) => {
            tracing::warn!(
                event = "business.db_unavailable",
                error_kind = crate::observability::database_error_kind(&error),
                "pending business amendment unavailable"
            );
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
/// Irreversibly delete a single-member organisation the caller owns, with its
/// API credentials and webhooks. Not available for suspended organisations.
pub async fn withdraw_business_application(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = signing_key(&state) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if body.is_empty() || body.len() > 512 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(request_id) = headers
        .get("x-stealthbridge-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Uuid::parse_str(v).ok())
        .filter(|id| !id.is_nil())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let digest = hex::encode(Sha256::digest(&body));
    let Some(account) = verify_request(
        &headers,
        Some(secret),
        "DELETE",
        &request_id.to_string(),
        &digest,
        now_unix(),
    ) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(input) = serde_json::from_slice::<WithdrawalInput>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if input.organization_id.is_nil() || !valid_name(&input.confirm_display_name) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(pool) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match tokio::time::timeout(
        Duration::from_secs(5),
        withdraw_pending(
            pool,
            &account,
            input.organization_id,
            &input.confirm_display_name,
        ),
    )
    .await
    {
        Ok(Ok(())) => (
            [
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                ),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
            ],
            Json(response_for(account, vec![], false)),
        )
            .into_response(),
        Ok(Err(ChangeError::NotFound)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(ChangeError::Conflict)) => StatusCode::CONFLICT.into_response(),
        Ok(Err(ChangeError::Database(error))) => {
            tracing::warn!(
                event = "business.db_unavailable",
                error_kind = crate::observability::database_error_kind(&error),
                "pending business withdrawal unavailable"
            );
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[cfg(test)]
mod pending_management_tests {
    use super::*;
    // Separate from the other parallel Testnet onboarding and team fixtures.
    const OWNER: &str = "GBBCOFZZ3RDQHTC662EVM3UO5SAXQEZB6DL64HLEJYEYJ4KBVL3CDLTE";
    const OTHER: &str = "GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX";
    #[test]
    fn amendment_shape_enforces_exact_pending_only_fields() {
        assert!(serde_json::from_str::<AmendmentInput>(
    r#"{"organization_id":"9a1a395f-249c-4907-b657-d48df4b38d28","expected_display_name":"Before","display_name":"After"}"#
  ).is_ok());
        for bad in [
            r#"{"organization_id":"9a1a395f-249c-4907-b657-d48df4b38d28","display_name":"After","verified":true}"#,
            r#"{"organization_id":"bad","expected_display_name":"Before","display_name":"After"}"#,
        ] {
            assert!(serde_json::from_str::<AmendmentInput>(bad).is_err());
        }
        assert!(serde_json::from_str::<WithdrawalInput>(
   r#"{"organization_id":"9a1a395f-249c-4907-b657-d48df4b38d28","confirm_display_name":"Before","approve_payments":true}"#
  ).is_err());
    }
    #[test]
    fn amended_and_withdrawn_requests_use_distinct_signed_method_and_body() {
        const ACCOUNT: &str = "GBBCOFZZ3RDQHTC662EVM3UO5SAXQEZB6DL64HLEJYEYJ4KBVL3CDLTE";
        let key = b"CI-only-boundary-test-signature-key-12345678";
        let now = 1_800_000_000_i64;
        let request = Uuid::new_v4().to_string();
        let digest = hex::encode(Sha256::digest(b"CI-only-body"));
        for method in ["PATCH", "DELETE"] {
            let message =
                format!("{DOMAIN}\n{method}\n{PATH}\n{ACCOUNT}\n{now}\n{request}\n{digest}\n");
            let mut mac = AuthMac::new_from_slice(key.as_slice()).unwrap();
            mac.update(message.as_bytes());
            let signature = hex::encode(mac.finalize().into_bytes());
            let mut headers = HeaderMap::new();
            headers.insert("x-stealthbridge-account", HeaderValue::from_static(ACCOUNT));
            headers.insert(
                "x-stealthbridge-issued-at",
                HeaderValue::from_str(&now.to_string()).unwrap(),
            );
            headers.insert(
                "x-stealthbridge-signature",
                HeaderValue::from_str(&signature).unwrap(),
            );
            assert_eq!(
                verify_request(&headers, Some(key), method, &request, &digest, now),
                Some(ACCOUNT.to_string())
            );
            assert!(verify_request(
                &headers,
                Some(key),
                if method == "PATCH" { "DELETE" } else { "PATCH" },
                &request,
                &digest,
                now
            )
            .is_none());
            assert!(
                verify_request(&headers, Some(key), method, "forged-id", &digest, now).is_none()
            );
            assert!(
                verify_request(&headers, Some(key), method, &request, "forged-body", now).is_none()
            );
            assert!(
                verify_request(&headers, Some(key), method, &request, &digest, now + 31).is_none()
            );
        }
    }
    #[tokio::test]
    async fn owners_rename_and_delete_single_member_organisations_but_not_suspended_ones() {
        let url = std::env::var("DATABASE_URL").expect("isolated CI PostgreSQL");
        let pool = PgPool::connect(&url).await.expect("CI db");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrations");
        let id = Uuid::new_v4();
        assert!(wallet::decode_account_address(OWNER).is_some());
        let first = create_pending(&pool, OWNER, id, "CI ONLY CORRECTION START")
            .await
            .expect("create organisation");
        assert_eq!(first.status, "active");

        assert!(matches!(
            amend_pending(
                &pool,
                OTHER,
                id,
                "CI ONLY CORRECTION START",
                "CI ONLY FORGED"
            )
            .await,
            Err(ChangeError::NotFound)
        ));
        let result = amend_pending(
            &pool,
            OWNER,
            id,
            "CI ONLY CORRECTION START",
            "CI ONLY CORRECTION FIXED",
        )
        .await
        .expect("owner can correct an untouched application");
        assert_eq!(result.display_name, "CI ONLY CORRECTION FIXED");
        assert!(matches!(
            amend_pending(
                &pool,
                OWNER,
                id,
                "CI ONLY CORRECTION START",
                "CI ONLY REPLAYED"
            )
            .await,
            Err(ChangeError::Conflict)
        ));
        assert!(matches!(
            withdraw_pending(&pool, OTHER, id, "CI ONLY CORRECTION FIXED").await,
            Err(ChangeError::NotFound)
        ));
        assert!(matches!(
            withdraw_pending(&pool, OWNER, id, "CI ONLY INCORRECT NAME").await,
            Err(ChangeError::Conflict)
        ));
        // Existing other membership blocks destructive withdrawal, even if
        // the organization is still marked pending in PostgreSQL.
        sqlx::query(
            "INSERT INTO organization_members(organization_id,subject,role) VALUES($1,$2,'viewer')",
        )
        .bind(id)
        .bind(OTHER)
        .execute(&pool)
        .await
        .expect("add reviewer");
        assert!(matches!(
            withdraw_pending(&pool, OWNER, id, "CI ONLY CORRECTION FIXED").await,
            Err(ChangeError::Conflict)
        ));
        sqlx::query("DELETE FROM organization_members WHERE organization_id=$1 AND subject=$2")
            .bind(id)
            .bind(OTHER)
            .execute(&pool)
            .await
            .expect("revoke fixture row");
        sqlx::query("UPDATE organizations SET status='suspended' WHERE id=$1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("suspend only in isolated test");
        assert!(matches!(
            amend_pending(
                &pool,
                OWNER,
                id,
                "CI ONLY CORRECTION FIXED",
                "CI ONLY FORGED"
            )
            .await,
            Err(ChangeError::NotFound)
        ));
        assert!(matches!(
            withdraw_pending(&pool, OWNER, id, "CI ONLY CORRECTION FIXED").await,
            Err(ChangeError::NotFound)
        ));
        sqlx::query("UPDATE organizations SET status='active' WHERE id=$1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("lift the suspension");
        // Developer settings are deleted with the organisation.
        sqlx::query(
            "INSERT INTO business_api_credentials(organization_id,id,label,scopes,key_prefix,secret_sha256,created_by,created_at_unix)
             VALUES($1,$2,'CI key','read','sb_test_abcdefgh',$3,$4,1)",
        )
        .bind(id)
        .bind(Uuid::new_v4())
        .bind("a".repeat(64))
        .bind(OWNER)
        .execute(&pool)
        .await
        .expect("credential fixture");
        withdraw_pending(&pool, OWNER, id, "CI ONLY CORRECTION FIXED")
            .await
            .expect("owner can delete a single-member organisation");
        let left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM business_api_credentials WHERE organization_id=$1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(left, 0);
        assert!(matches!(
            withdraw_pending(&pool, OWNER, id, "CI ONLY CORRECTION FIXED").await,
            Err(ChangeError::NotFound)
        ));
        assert!(
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM organizations WHERE id=$1")
                .bind(id)
                .fetch_optional(&pool)
                .await
                .unwrap()
                .is_none()
        );
    }
}
