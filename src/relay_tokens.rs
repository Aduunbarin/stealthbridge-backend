//! Unlinkable relay access (#63): anonymous, single-use tokens instead of the
//! signed-in session.
//!
//! **Scheme.** RFC 9474 blind RSA signatures, RSABSSA-SHA384-PSS-Deterministic
//! with 2048-bit keys (what Privacy Pass, RFC 9578, uses for type 2), from the
//! `blind-rsa-signatures` crate; the SDK uses Cloudflare's `blindrsa-ts`.
//!
//! **Issuing** (`ISSUE_PATH`, signed in): the device picks random nonces,
//! blinds them and sends the blinded values. The server signs without seeing
//! the nonces, and keeps only how many it signed for that account and IP
//! today, under day-keyed HMACs.
//!
//! **Spending**: the device sends one token (nonce and unblinded signature)
//! in `TOKEN_HEADER`, straight to the relay, with no session. The server checks
//! its own signature and stores a hash of the nonce so it can't be spent again.
//! It never saw that nonce or signature before, so nothing it stores or
//! received can say which issuance the token came from.
//!
//! **Keys** last one week for issuing and one more for spending; the private
//! key is sealed in the database. A server could single out a user by giving
//! them a key of their own, so the key is served at a public address the
//! device reads without its session (`KEY_PATH`).
//!
//! **Still visible to us**: the transaction, its time, and the IP address at
//! the hosting platform. A token fetched moments before it is spent can be
//! guessed at by timing, which is why the SDK fetches them ahead.

use crate::{account_auth::authorize_account_request, sealed, server::AppState};
use axum::{
    body::Bytes,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use blind_rsa_signatures::{
    DefaultRng, KeyPairSha384PSSDeterministic, PublicKeySha384PSSDeterministic,
    SecretKeySha384PSSDeterministic, Signature,
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub const KEY_PATH: &str = "/v1/relay/tokens/key";
pub const ISSUE_PATH: &str = "/v1/relay/tokens/issue";
pub const TOKEN_HEADER: &str = "x-stealthbridge-relay-token";
const DOMAIN: &str = "stealthbridge-relay-tokens-v1";
const MESSAGE: &[u8] = b"stealthbridge-relay-token-v1\n";
const SEAL: &str = "stealthbridge-relay-token-keys-v1";
const KEY_BITS: usize = 2048;
const KEY_BYTES: usize = KEY_BITS / 8;
const WEEK: i64 = 7 * 86_400;
pub const MAX_BATCH: usize = 20;
/// One token pays for one payment, so this is also payments per account per day.
pub const MAX_PER_ACCOUNT_DAY: i32 = 60;
pub const MAX_PER_IP_DAY: i32 = 240;

type Refusal = (&'static str, StatusCode);
const UNAVAILABLE: Refusal = ("RELAY_TOKENS_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE);

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn fail((code, status): Refusal) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

// --------------------------------------------------------------- keys

struct SigningKey {
    id: String,
    secret: SecretKeySha384PSSDeterministic,
    public: PublicKeySha384PSSDeterministic,
}

/// This week's key if it exists and opens with the current bridge secret.
async fn stored_key(
    db: &mut PgConnection,
    state: &AppState,
    week: i64,
) -> Result<Option<SigningKey>, Refusal> {
    let seal = sealed::key(state, SEAL).ok_or(UNAVAILABLE)?;
    let rows = sqlx::query(
        "SELECT key_id, sealed_private_der FROM relay_token_keys WHERE week = $1 ORDER BY key_id",
    )
    .bind(week)
    .fetch_all(db)
    .await
    .map_err(|_| UNAVAILABLE)?;
    Ok(rows.iter().find_map(|row| {
        let id: String = row.get("key_id");
        let der = sealed::unseal(
            &seal,
            id.as_bytes(),
            &row.get::<Vec<u8>, _>("sealed_private_der"),
        )?;
        let secret = SecretKeySha384PSSDeterministic::from_der(&der).ok()?;
        let public = secret.public_key().ok()?;
        Some(SigningKey { id, secret, public })
    }))
}

/// This week's signing key, created on first use.
async fn current_key(db: &PgPool, state: &AppState, now: i64) -> Result<SigningKey, Refusal> {
    let week = now / WEEK;
    let mut tx = db.begin().await.map_err(|_| UNAVAILABLE)?;
    if let Some(key) = stored_key(&mut tx, state, week).await? {
        return Ok(key);
    }
    // Two requests at once must not make two keys: that would split the crowd.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('stealthbridge-relay-token-keys'))")
        .execute(&mut *tx)
        .await
        .map_err(|_| UNAVAILABLE)?;
    if let Some(key) = stored_key(&mut tx, state, week).await? {
        return Ok(key);
    }
    let pair = tokio::task::spawn_blocking(|| {
        KeyPairSha384PSSDeterministic::generate(&mut DefaultRng, KEY_BITS)
    })
    .await
    .map_err(|_| UNAVAILABLE)?
    .map_err(|_| UNAVAILABLE)?;
    let public_der = pair.pk.to_der().map_err(|_| UNAVAILABLE)?;
    let id = hex::encode(&Sha256::digest(&public_der)[..8]);
    let sealed_private = sealed::key(state, SEAL)
        .zip(pair.sk.to_der().ok())
        .and_then(|(key, der)| sealed::seal(&key, id.as_bytes(), &der))
        .ok_or(UNAVAILABLE)?;
    // Retired keys go, and their spent tokens with them.
    sqlx::query("DELETE FROM relay_token_keys WHERE week < $1")
        .bind(week - 1)
        .execute(&mut *tx)
        .await
        .map_err(|_| UNAVAILABLE)?;
    sqlx::query(
        "INSERT INTO relay_token_keys (key_id, week, public_der, sealed_private_der) VALUES ($1, $2, $3, $4)",
    )
    .bind(&id)
    .bind(week)
    .bind(&public_der)
    .bind(&sealed_private)
    .execute(&mut *tx)
    .await
    .map_err(|_| UNAVAILABLE)?;
    tx.commit().await.map_err(|_| UNAVAILABLE)?;
    Ok(SigningKey {
        id,
        secret: pair.sk,
        public: pair.pk,
    })
}

/// Hex without leading zero bytes, as browsers want an exponent.
fn shortest(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    hex::encode(&bytes[zeros..])
}

/// GET: the current public key, the same for everyone. No session.
pub async fn key(State(state): State<Arc<AppState>>) -> Response {
    let Some(db) = state.db.as_ref() else {
        return fail(UNAVAILABLE);
    };
    let now = now();
    match current_key(db, &state, now).await {
        Ok(key) => Json(json!({
            "keyId": key.id,
            "algorithm": "RSABSSA-SHA384-PSS-Deterministic",
            "n": hex::encode(key.public.components().n()),
            "e": shortest(&key.public.components().e()),
            "issueUntilUnix": (now / WEEK + 1) * WEEK,
            "spendUntilUnix": (now / WEEK + 2) * WEEK,
            "maxBatch": MAX_BATCH,
        }))
        .into_response(),
        Err(refusal) => fail(refusal),
    }
}

// ------------------------------------------------------------- issuing

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IssueBody {
    key_id: String,
    blinded: Vec<String>,
}

fn bucket(secret: &[u8], day: i64, kind: &str, value: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac key");
    mac.update(format!("relay-token-issuance\n{day}\n{kind}\n{value}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Signs `blinded` values for `account`, within the daily limits. All or none.
pub async fn issue_batch(
    db: &PgPool,
    state: &AppState,
    account: &str,
    client_ip: Option<&str>,
    key_id: &str,
    blinded: &[Vec<u8>],
    now: i64,
) -> Result<Vec<Vec<u8>>, Refusal> {
    if blinded.is_empty()
        || blinded.len() > MAX_BATCH
        || blinded.iter().any(|b| b.len() != KEY_BYTES)
    {
        return Err(("INVALID_REQUEST", StatusCode::BAD_REQUEST));
    }
    let key = current_key(db, state, now).await?;
    if key.id != key_id {
        return Err(("TOKEN_KEY_RETIRED", StatusCode::CONFLICT));
    }
    let signatures = blinded
        .iter()
        .map(|b| key.secret.blind_sign(b).map(|s| s.0))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ("INVALID_REQUEST", StatusCode::BAD_REQUEST))?;
    let secret = state.account_bridge_secret.as_ref().ok_or(UNAVAILABLE)?;
    let day = now / 86_400;
    let mut tx = db.begin().await.map_err(|_| UNAVAILABLE)?;
    sqlx::query("DELETE FROM relay_token_issuance WHERE day < $1")
        .bind(day)
        .execute(&mut *tx)
        .await
        .map_err(|_| UNAVAILABLE)?;
    let buckets = [
        Some((bucket(secret, day, "account", account), MAX_PER_ACCOUNT_DAY)),
        client_ip.map(|ip| (bucket(secret, day, "ip", ip), MAX_PER_IP_DAY)),
    ];
    for (bucket, limit) in buckets.into_iter().flatten() {
        let counted = sqlx::query(
            "INSERT INTO relay_token_issuance AS i (bucket, day, issued) VALUES ($1, $2, $3)
             ON CONFLICT (bucket, day) DO UPDATE SET issued = i.issued + EXCLUDED.issued
             WHERE i.issued + EXCLUDED.issued <= $4 RETURNING issued",
        )
        .bind(bucket)
        .bind(day)
        .bind(blinded.len() as i32)
        .bind(limit)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| UNAVAILABLE)?;
        if counted.is_none() {
            return Err(("RATE_LIMITED_TOKENS", StatusCode::TOO_MANY_REQUESTS));
        }
    }
    tx.commit().await.map_err(|_| UNAVAILABLE)?;
    Ok(signatures)
}

/// POST, signed in (BFF request): blind-sign a batch.
pub async fn issue(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((account, Some(_))) =
        authorize_account_request(&headers, &state, "POST", &body, now(), DOMAIN, ISSUE_PATH)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(db) = state.db.as_ref() else {
        return fail(UNAVAILABLE);
    };
    let invalid = ("INVALID_REQUEST", StatusCode::BAD_REQUEST);
    let Ok(req) = serde_json::from_slice::<IssueBody>(&body) else {
        return fail(invalid);
    };
    let Ok(blinded) = req
        .blinded
        .iter()
        .map(hex::decode)
        .collect::<Result<Vec<_>, _>>()
    else {
        return fail(invalid);
    };
    let ip = headers
        .get("x-stealthbridge-client-ip")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 64);
    match issue_batch(db, &state, &account, ip, &req.key_id, &blinded, now()).await {
        Ok(signatures) => {
            let signatures: Vec<String> = signatures.iter().map(hex::encode).collect();
            (
                [(header::CACHE_CONTROL, "private, no-store")],
                Json(json!({ "keyId": req.key_id, "signatures": signatures })),
            )
                .into_response()
        }
        Err(refusal) => fail(refusal),
    }
}

// ------------------------------------------------------------ spending

/// The token of a request without a session, if it carries one.
pub fn token_of(headers: &HeaderMap) -> Option<&str> {
    headers.get(TOKEN_HEADER)?.to_str().ok()
}

/// Spends `v1.<key id>.<nonce>.<signature>` (hex) inside the caller's
/// transaction: if that rolls back, the token is unspent. Returns a hash that
/// names the spent token and nothing else.
pub async fn spend(db: &mut PgConnection, token: &str, now: i64) -> Result<String, Refusal> {
    const INVALID: Refusal = ("TOKEN_INVALID", StatusCode::UNAUTHORIZED);
    let parts: Vec<&str> = token.split('.').collect();
    let ["v1", key_id, nonce, signature] = parts[..] else {
        return Err(INVALID);
    };
    if key_id.len() != 16 || nonce.len() != 64 || signature.len() != 2 * KEY_BYTES {
        return Err(INVALID);
    }
    let (Ok(nonce), Ok(signature)) = (hex::decode(nonce), hex::decode(signature)) else {
        return Err(INVALID);
    };
    let der: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT public_der FROM relay_token_keys WHERE key_id = $1 AND week BETWEEN $2 AND $3",
    )
    .bind(key_id)
    .bind(now / WEEK - 1)
    .bind(now / WEEK)
    .fetch_optional(&mut *db)
    .await
    .map_err(|_| UNAVAILABLE)?;
    let der = der.ok_or(("TOKEN_EXPIRED", StatusCode::UNAUTHORIZED))?;
    let key = PublicKeySha384PSSDeterministic::from_der(&der).map_err(|_| UNAVAILABLE)?;
    key.verify(&Signature(signature), None, [MESSAGE, &nonce].concat())
        .map_err(|_| INVALID)?;
    let hash = hex::encode(Sha256::digest([MESSAGE, &nonce].concat()));
    let spent = sqlx::query(
        "INSERT INTO relay_tokens_spent (token_hash, key_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(&hash)
    .bind(key_id)
    .execute(db)
    .await
    .map_err(|_| UNAVAILABLE)?;
    if spent.rows_affected() != 1 {
        return Err(("TOKEN_SPENT", StatusCode::CONFLICT));
    }
    Ok(hash)
}

/// Relay routes are called from the app's page without its session, so any
/// origin may call them: a token is all they accept there.
pub async fn cors(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    for (name, value) in [
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS"),
        (
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            "content-type, x-stealthbridge-relay-token",
        ),
        (header::ACCESS_CONTROL_MAX_AGE, "600"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    response
}
pub async fn preflight() -> StatusCode {
    StatusCode::NO_CONTENT
}
