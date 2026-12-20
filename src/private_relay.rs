//! Hidden-sender relay for private pool transfers and withdrawals (#58).
//!
//! Upstream SPP (`pool.transact(proof, ext_data, sender)` at 95f1e45) calls
//! `sender.require_auth()` on every call, and the sender is public. For a
//! private transfer or withdrawal the sender moves no tokens and is bound to
//! neither the proof nor the ext-data hash, so any existing account may send
//! someone's proof. Upstream's client separates the note owner from the
//! signing account (`client.account({ userAddress, signerAddress })`) but
//! builds, signs through its signer and submits the transaction itself.
//!
//! So StealthBridge runs a few *channel accounts*: Testnet accounts whose keys
//! are derived from the relayer secret. The SDK leases one, upstream builds the
//! pool transaction with the channel as source and `sender`, this endpoint
//! checks it strictly and signs it, and upstream submits it. On the ledger
//! every hidden send shows one of the channels, never the user's address.
//!
//! The relay signs only: one `transact` on a locked plain pool, sent by the
//! leased channel, with `ext_amount <= 0` (never a deposit), source-account
//! authorization for exactly that call and nothing nested, a capped fee, no
//! memo, on Testnet. It holds no admin rights and never signs for a user's
//! account. Rows keep a day-keyed hash of the account and IP, never the
//! address, and are deleted after two days.

use crate::{account_auth::authorize_account_request, relayer, server::AppState};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use stellar_xdr::{
    AccountId, HostFunction, Limits, Memo, MuxedAccount, OperationBody, Preconditions, PublicKey,
    ReadXdr, ScAddress, ScVal, SorobanAuthorizedFunction, SorobanCredentials, TransactionEnvelope,
    Uint256, WriteXdr,
};

pub const LEASE_PATH: &str = "/v1/relay/private/lease";
pub const SIGN_PATH: &str = "/v1/relay/private/sign";
pub const RELEASE_PATH: &str = "/v1/relay/private/release";
pub const STATUS_PATH: &str = "/v1/relay/private/status";
pub const TOP_UP_PATH: &str = "/v1/relay/private/top-up";
const DOMAIN: &str = "stealthbridge-private-relay-v1";

/// Plain shielded pools in the privacy lock (stealthbridge-contracts
/// integrations/privacy-dependency-lock.v2.json): upstream's XLM and EURC
/// pools and StealthBridge's USDC pool, all running pool WASM `12f113fd…`.
pub const PRIVATE_POOLS: [&str; 3] = [
    "CCVQ542UHTVJ7IMRH4A4X5IPPY5FTOHONQLFXBKRAOTSQBIIBW7RR3ZI",
    "CC3ON5MXB3BC6GIOUG55XKGZWOI6J7D62FROSO7ELUNPP6R2AQMJHLXZ",
    "CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC",
];
/// Most a relayed transaction may pay (2 XLM).
pub const MAX_FEE: u32 = 20_000_000;
pub const LEASE_SECS: i64 = 300;
pub const MAX_PER_SESSION_HOUR: i64 = 30;
/// Transactions one relay token may have signed: the payment and its rebuilds.
pub const MAX_PER_LEASE: i64 = 4;
pub const MAX_PER_IP_HOUR: i64 = 60;
/// Default daily budget across all users, in stroops (1,000 XLM).
pub const DEFAULT_DAILY_BUDGET: i64 = 10_000_000_000;
const DEFAULT_CHANNELS: u32 = 4;
/// Top a channel up below this balance (Testnet only), in stroops.
const LOW_BALANCE: i64 = 1_000_000_000;
const MAX_TX_BYTES: usize = 96 * 1024;

// ------------------------------------------------------------ channels

/// Channel `i`'s key, derived from the relayer secret; no extra secret to store.
pub fn channel_key(relayer: &SigningKey, i: u32) -> SigningKey {
    let mut h = Sha256::new();
    h.update(b"stealthbridge-private-relay-channel-v1");
    h.update(relayer.to_bytes());
    h.update(i.to_be_bytes());
    SigningKey::from_bytes(&h.finalize().into())
}

pub fn channel_address(key: &SigningKey) -> String {
    stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes())
        .to_string()
        .as_str()
        .to_owned()
}

fn channel_count() -> u32 {
    std::env::var("STEALTHBRIDGE_PRIVATE_RELAY_CHANNELS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|n| (1..=32).contains(n))
        .unwrap_or(DEFAULT_CHANNELS)
}

fn daily_budget() -> i64 {
    std::env::var("STEALTHBRIDGE_PRIVATE_RELAY_DAILY_BUDGET")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|n: &i64| *n > 0)
        .unwrap_or(DEFAULT_DAILY_BUDGET)
}

// ---------------------------------------------------------- validation

fn pool_bytes() -> Vec<[u8; 32]> {
    PRIVATE_POOLS
        .iter()
        .map(|c| crate::oz_relay::contract_bytes(c).expect("pinned pool"))
        .collect()
}

fn is_account(a: &ScAddress, key: [u8; 32]) -> bool {
    matches!(a, ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(k)))) if *k == key)
}

/// Checks a transaction the relay is asked to sign as channel `channel`.
/// Returns the stable refusal code for anything but exactly one hidden-sender
/// `transact` on a locked pool.
pub fn check_pool_tx(
    env: &TransactionEnvelope,
    channel: [u8; 32],
    pools: &[[u8; 32]],
) -> Result<(), &'static str> {
    let TransactionEnvelope::Tx(v1) = env else {
        return Err("ENVELOPE_TYPE");
    };
    let tx = &v1.tx;
    if !matches!(&tx.source_account, MuxedAccount::Ed25519(Uint256(k)) if *k == channel) {
        return Err("SOURCE_NOT_CHANNEL");
    }
    if tx.fee > MAX_FEE {
        return Err("FEE_TOO_HIGH");
    }
    if !matches!(tx.memo, Memo::None) {
        return Err("MEMO_NOT_ALLOWED");
    }
    if !matches!(tx.cond, Preconditions::None | Preconditions::Time(_)) {
        return Err("PRECONDITIONS_NOT_ALLOWED");
    }
    let [op] = tx.operations.as_slice() else {
        return Err("OPERATION_COUNT");
    };
    if let Some(src) = &op.source_account {
        if !matches!(src, MuxedAccount::Ed25519(Uint256(k)) if *k == channel) {
            return Err("OPERATION_SOURCE");
        }
    }
    let OperationBody::InvokeHostFunction(invoke) = &op.body else {
        return Err("OPERATION_NOT_ALLOWED");
    };
    let HostFunction::InvokeContract(call) = &invoke.host_function else {
        return Err("HOST_FUNCTION_NOT_ALLOWED");
    };
    let pool = match &call.contract_address {
        ScAddress::Contract(c) => c.0 .0,
        _ => return Err("POOL_NOT_ALLOWED"),
    };
    if !pools.contains(&pool) {
        return Err("POOL_NOT_ALLOWED");
    }
    if call.function_name.0.as_slice() != b"transact" {
        return Err("FUNCTION_NOT_ALLOWED");
    }
    let [_proof, ext_data, ScVal::Address(sender)] = call.args.as_slice() else {
        return Err("POOL_ARGS");
    };
    if !is_account(sender, channel) {
        return Err("SENDER_NOT_CHANNEL");
    }
    match crate::oz_relay::ext_amount_of(ext_data) {
        Some(a) if a <= 0 => {}
        Some(_) => return Err("DEPOSIT_NOT_ALLOWED"),
        None => return Err("POOL_EXT_AMOUNT"),
    }
    let [entry] = invoke.auth.as_slice() else {
        return Err("AUTH_COUNT");
    };
    if !matches!(entry.credentials, SorobanCredentials::SourceAccount) {
        return Err("AUTH_CREDENTIALS");
    }
    let root = &entry.root_invocation;
    let same = matches!(&root.function, SorobanAuthorizedFunction::ContractFn(a)
        if a.to_xdr(Limits::none()).ok() == call.to_xdr(Limits::none()).ok());
    if !same {
        return Err("AUTH_MISMATCH");
    }
    if !root.sub_invocations.is_empty() {
        return Err("UNEXPECTED_SUBCALL");
    }
    Ok(())
}

/// Hourly and daily limits. `budget_used` and `fee` are in stroops.
pub fn limits_ok(
    session_last_hour: i64,
    ip_last_hour: i64,
    budget_used_today: i64,
    fee: i64,
    budget: i64,
) -> Result<(), &'static str> {
    if session_last_hour >= MAX_PER_SESSION_HOUR {
        return Err("RATE_LIMITED_SESSION");
    }
    if ip_last_hour >= MAX_PER_IP_HOUR {
        return Err("RATE_LIMITED_IP");
    }
    if budget_used_today.saturating_add(fee) > budget {
        return Err("DAILY_BUDGET_EXHAUSTED");
    }
    Ok(())
}

/// Stored in `account_smart_account_payment_receipts.account_address`, which is
/// NOT NULL: the all-zero Stellar account, never the caller's.
const NO_ACCOUNT: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

/// Claims the nonce of one signed BFF request: `false` if it was used before.
/// The row says nothing about who asked. A signed request is valid for 30
/// seconds (`account_auth`), so claims are removed after an hour.
pub async fn claim_account_relay_nonce(
    db: &sqlx::PgPool,
    nonce: uuid::Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "DELETE FROM account_smart_account_payment_receipts WHERE recorded_at < now() - interval '1 hour'",
    )
    .execute(db)
    .await?;
    let claimed = sqlx::query(
        "INSERT INTO account_smart_account_payment_receipts(nonce,account_address) VALUES($1,$2) ON CONFLICT DO NOTHING",
    )
    .bind(nonce)
    .bind(NO_ACCOUNT)
    .execute(db)
    .await?;
    Ok(claimed.rows_affected() == 1)
}

/// Retention: relay rows are only for limits and retries.
async fn purge_jobs(db: &sqlx::PgPool) {
    let _ =
        sqlx::query("DELETE FROM private_relay_jobs WHERE created_at < now() - interval '2 days'")
            .execute(db)
            .await;
}

/// Counts one fee-sponsored account-relay submission (passkey or OpenZeppelin
/// account) against the same hourly per-session and per-IP limits and the same
/// daily budget as the hidden-sender relay, and records it. Rows hold day-keyed
/// HMACs only, of the request's key too, so no other row can be matched to them. `Err` is the refusal code (HTTP 429) or `RELAY_UNAVAILABLE`.
pub async fn admit_account_relay(
    db: &sqlx::PgPool,
    secret: &[u8],
    account: &str,
    client_ip: Option<&str>,
    idempotency_key: &str,
    tx_hash: &str,
    fee: i64,
) -> Result<(), &'static str> {
    let day = now() / 86_400;
    let session = day_hash(secret, day, account);
    let ip = day_hash(secret, day, client_ip.unwrap_or("unknown"));
    let counts = sqlx::query(
        "SELECT
           count(*) FILTER (WHERE session_hash = $1 AND created_at > now() - interval '1 hour') AS s,
           count(*) FILTER (WHERE ip_hash = $2 AND created_at > now() - interval '1 hour') AS i,
           coalesce(sum(fee) FILTER (WHERE created_at > now() - interval '1 day'), 0)::bigint AS b
         FROM private_relay_jobs",
    )
    .bind(&session)
    .bind(&ip)
    .fetch_one(db)
    .await
    .map_err(|_| "RELAY_UNAVAILABLE")?;
    limits_ok(
        counts.get("s"),
        if client_ip.is_some() {
            counts.get("i")
        } else {
            0
        },
        counts.get("b"),
        fee,
        daily_budget(),
    )?;
    sqlx::query(
        "INSERT INTO private_relay_jobs (session_hash, ip_hash, idempotency_key, channel, tx_hash, fee, status)
         VALUES ($1, $2, $3, 'account-relay', $4, $5, 'signed')",
    )
    .bind(&session)
    .bind(&ip)
    .bind(day_hash(secret, day, idempotency_key))
    .bind(tx_hash)
    .bind(fee)
    .execute(db)
    .await
    .map_err(|_| "RELAY_UNAVAILABLE")?;
    purge_jobs(db).await;
    Ok(())
}

/// Day-keyed HMAC: rate limits work within a day without storing addresses.
fn day_hash(secret: &[u8], day: i64, value: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac key");
    mac.update(b"private-relay");
    mac.update(&day.to_be_bytes());
    mac.update(value.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

// ----------------------------------------------------------- handlers

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn fail(code: &str, status: StatusCode) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

struct Ctx {
    db: sqlx::PgPool,
    relayer: SigningKey,
    session: String,
    ip: String,
    /// Whether the BFF named the client IP; without it only the session limit applies.
    ip_known: bool,
    max_signatures: i64,
    passphrase: String,
}

enum Caller {
    /// Signed in, through the BFF. Goes away once the app uses tokens.
    Session(String),
    /// No session: `lease` needs a relay token, and the secret lease token it
    /// returns is all that `sign` and `release` go by. Holds that lease's name.
    Anonymous(String),
}

/// Names a lease in stored rows without its secret.
fn lease_name(lease_token: &str) -> String {
    hex::encode(Sha256::digest(format!(
        "private-relay-lease\n{lease_token}"
    )))
}

fn anonymous_caller(headers: &HeaderMap, body: &[u8], path: &str) -> Option<Caller> {
    if path == LEASE_PATH {
        crate::relay_tokens::token_of(headers)?;
        return Some(Caller::Anonymous(String::new()));
    }
    let body: serde_json::Value = serde_json::from_slice(body).ok()?;
    let token = body.get("leaseToken")?.as_str()?;
    Some(Caller::Anonymous(lease_name(token)))
}

async fn context(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
    path: &str,
) -> Result<Ctx, Box<Response>> {
    let stamp = now();
    let caller = match authorize_account_request(headers, state, "POST", body, stamp, DOMAIN, path)
    {
        Some((account, Some(_nonce))) => Caller::Session(account),
        _ => anonymous_caller(headers, body, path)
            .ok_or_else(|| Box::new(StatusCode::UNAUTHORIZED.into_response()))?,
    };
    let relayer = std::env::var("STEALTHBRIDGE_RELAYER_SECRET")
        .ok()
        .and_then(|s| relayer::relayer_key(&s))
        .ok_or_else(|| {
            Box::new(fail(
                "RELAYER_NOT_CONFIGURED",
                StatusCode::SERVICE_UNAVAILABLE,
            ))
        })?;
    let db = state
        .db
        .clone()
        .ok_or_else(|| Box::new(fail("RELAY_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE)))?;
    let passphrase = match relayer::network_passphrase(state).await {
        Ok(p) => p,
        Err(relayer::RelayError::NotTestnet) => {
            return Err(Box::new(fail("NETWORK_NOT_ALLOWED", StatusCode::FORBIDDEN)))
        }
        Err(_) => {
            return Err(Box::new(fail(
                "NETWORK_UNAVAILABLE",
                StatusCode::BAD_GATEWAY,
            )))
        }
    };
    let secret = state.account_bridge_secret.clone().unwrap_or_default();
    let day = stamp / 86_400;
    let ip = headers
        .get("x-stealthbridge-client-ip")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 64);
    let ip_known = ip.is_some();
    let ip = ip.unwrap_or("unknown");
    if let Caller::Anonymous(lease) = caller {
        return Ok(Ctx {
            db,
            session: lease,
            // Never kept for a caller without a session.
            ip: String::new(),
            ip_known: false,
            max_signatures: MAX_PER_LEASE,
            relayer,
            passphrase,
        });
    }
    let Caller::Session(account) = caller else {
        unreachable!("returned above")
    };
    Ok(Ctx {
        db,
        max_signatures: MAX_PER_SESSION_HOUR,
        session: day_hash(&secret, day, &account),
        ip: day_hash(&secret, day, ip),
        ip_known,
        relayer,
        passphrase,
    })
}

/// Leases a free channel for `LEASE_SECS`, creating or topping it up on Testnet.
pub async fn lease(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ctx = match context(&state, &headers, &body, LEASE_PATH).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    // The token is spent only if a channel is leased (one transaction).
    let anonymous = ctx.session.is_empty();
    let session = if anonymous {
        lease_name(&token)
    } else {
        ctx.session.clone()
    };
    let unavailable = || fail("RELAY_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE);
    let Ok(mut tx) = ctx.db.begin().await else {
        return unavailable();
    };
    if anonymous {
        let relay_token = crate::relay_tokens::token_of(&headers).unwrap_or_default();
        if let Err((code, status)) = crate::relay_tokens::spend(&mut tx, relay_token, now()).await {
            return fail(code, status);
        }
    }
    for i in 0..channel_count() {
        let key = channel_key(&ctx.relayer, i);
        let address = channel_address(&key);
        let leased = sqlx::query(
            "INSERT INTO private_relay_leases (channel, lease_token, session_hash, leased_until)
             VALUES ($1, $2, $3, now() + make_interval(secs => $4))
             ON CONFLICT (channel) DO UPDATE SET lease_token = EXCLUDED.lease_token,
               session_hash = EXCLUDED.session_hash, leased_until = EXCLUDED.leased_until
             WHERE private_relay_leases.leased_until < now()
             RETURNING channel",
        )
        .bind(&address)
        .bind(&token)
        .bind(&session)
        .bind(LEASE_SECS as f64)
        .fetch_optional(&mut *tx)
        .await;
        match leased {
            Ok(Some(_)) => {
                if tx.commit().await.is_err() {
                    return unavailable();
                }
                if ctx.passphrase == relayer::TESTNET_PASSPHRASE {
                    if let Err(code) = ensure_funded(&state, &key, &ctx.passphrase).await {
                        return fail(code, StatusCode::BAD_GATEWAY);
                    }
                }
                return (
                    StatusCode::OK,
                    Json(json!({ "channel": address, "leaseToken": token, "expiresInSeconds": LEASE_SECS })),
                )
                    .into_response();
            }
            Ok(None) => continue,
            Err(_) => return unavailable(),
        }
    }
    fail("RELAY_BUSY", StatusCode::TOO_MANY_REQUESTS)
}

// ------------------------------------------------------------ funding

/// Balance and sequence of a classic account, or `None` if it does not exist.
async fn account_state(
    state: &AppState,
    key: [u8; 32],
) -> Result<Option<(i64, i64)>, &'static str> {
    let lk = stellar_xdr::LedgerKey::Account(stellar_xdr::LedgerKeyAccount {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key))),
    });
    let lk = lk.to_xdr(Limits::none()).map_err(|_| "RELAY_UNAVAILABLE")?;
    let reply = state
        .rpc_with_params(
            "getLedgerEntries",
            Some(json!({ "keys": [relayer::b64(&lk)] })),
        )
        .await
        .map_err(|_| "NETWORK_UNAVAILABLE")?;
    let Some(entry) = reply["entries"].as_array().and_then(|e| e.first()) else {
        return Ok(None);
    };
    let raw = crate::b64::decode_base64_bounded(entry["xdr"].as_str().unwrap_or(""), 8192)
        .map_err(|_| "NETWORK_UNAVAILABLE")?;
    match stellar_xdr::LedgerEntryData::from_xdr(&raw, Limits::len(raw.len())) {
        Ok(stellar_xdr::LedgerEntryData::Account(a)) => Ok(Some((a.balance, a.seq_num.0))),
        _ => Err("NETWORK_UNAVAILABLE"),
    }
}

async fn friendbot(state: &AppState, address: &str) -> Result<(), &'static str> {
    // The override exists for local tests only; it is ignored unless the
    // local-network switch is on, so production always uses SDF's Friendbot.
    let base = std::env::var("STEALTHBRIDGE_FRIENDBOT_URL")
        .ok()
        .filter(|_| relayer::local_network_allowed())
        .unwrap_or_else(|| "https://friendbot.stellar.org/".to_owned());
    let url = format!("{base}?addr={address}");
    match state.http().get(url).send().await {
        Ok(r) if r.status().is_success() => Ok(()),
        _ => Err("CHANNEL_FUNDING_FAILED"),
    }
}

/// Testnet only: create a missing channel with Friendbot; when it runs low,
/// fund a throwaway account with Friendbot and merge it into the channel
/// (Friendbot only funds new accounts). Uses no relayer funds.
async fn ensure_funded(
    state: &AppState,
    key: &SigningKey,
    passphrase: &str,
) -> Result<(), &'static str> {
    if passphrase != relayer::TESTNET_PASSPHRASE {
        return Ok(());
    }
    let channel = key.verifying_key().to_bytes();
    match account_state(state, channel).await? {
        None => friendbot(state, &channel_address(key)).await,
        Some((balance, _)) if balance >= LOW_BALANCE => Ok(()),
        Some(_) => {
            // Throwaway key for one Friendbot top-up (Testnet XLM only).
            let seed: [u8; 32] =
                Sha256::digest(format!("{}{}", uuid::Uuid::new_v4(), uuid::Uuid::new_v4())).into();
            let temp = SigningKey::from_bytes(&seed);
            friendbot(state, &channel_address(&temp)).await?;
            let Some((_, seq)) = account_state(state, temp.verifying_key().to_bytes()).await?
            else {
                return Err("CHANNEL_FUNDING_FAILED");
            };
            let tx = top_up_tx(temp.verifying_key().to_bytes(), seq + 1, channel);
            match relayer::send_envelope(state, &relayer::sign(tx, passphrase, &temp)).await {
                relayer::SendOutcome::Accepted => Ok(()),
                _ => Err("CHANNEL_FUNDING_FAILED"),
            }
        }
    }
}

/// Merges a throwaway Friendbot account into `channel`.
pub fn top_up_tx(temp: [u8; 32], seq: i64, channel: [u8; 32]) -> stellar_xdr::Transaction {
    stellar_xdr::Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(temp)),
        fee: 100,
        seq_num: stellar_xdr::SequenceNumber(seq),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![stellar_xdr::Operation {
            source_account: None,
            body: OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256(channel))),
        }]
        .try_into()
        .expect("one operation"),
        ext: stellar_xdr::TransactionExt::V0,
    }
}

// ------------------------------------------------------------- status

const STROOPS_PER_XLM: f64 = 10_000_000.0;

/// Channels under the top-up threshold and the lowest balance, in stroops.
/// A channel that does not exist yet counts as an empty one.
pub fn channel_health(balances: &[Option<i64>]) -> (usize, Option<i64>) {
    let below = balances
        .iter()
        .filter(|b| b.unwrap_or(0) < LOW_BALANCE)
        .count();
    (below, balances.iter().map(|b| b.unwrap_or(0)).min())
}

/// What the public status says. Counts and XLM amounts only: never a channel
/// address, an IP, a session or a transaction.
pub fn status_body(
    configured: bool,
    network: &str,
    channels: u32,
    balances: &[Option<i64>],
    spent: i64,
    budget: i64,
    observed_at: i64,
) -> serde_json::Value {
    let (below, lowest) = channel_health(balances);
    json!({
        "configured": configured,
        "network": network,
        "channels": channels,
        "channelsBelowThreshold": below,
        "lowBalanceThresholdXlm": LOW_BALANCE as f64 / STROOPS_PER_XLM,
        "lowestChannelBalanceXlm": lowest.map(|l| l as f64 / STROOPS_PER_XLM),
        "spentLast24hXlm": spent as f64 / STROOPS_PER_XLM,
        "dailyBudgetXlm": budget as f64 / STROOPS_PER_XLM,
        "observedAtUnix": observed_at,
    })
}

/// Balances of the channel accounts in one RPC call; `None` for a channel
/// that does not exist yet.
async fn channel_balances(
    state: &AppState,
    relayer: &SigningKey,
) -> Result<Vec<Option<i64>>, &'static str> {
    let keys: Vec<[u8; 32]> = (0..channel_count())
        .map(|i| channel_key(relayer, i).verifying_key().to_bytes())
        .collect();
    let mut ledger_keys = Vec::with_capacity(keys.len());
    for k in &keys {
        let lk = stellar_xdr::LedgerKey::Account(stellar_xdr::LedgerKeyAccount {
            account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(*k))),
        })
        .to_xdr(Limits::none())
        .map_err(|_| "RELAY_UNAVAILABLE")?;
        ledger_keys.push(relayer::b64(&lk));
    }
    let reply = state
        .rpc_with_params("getLedgerEntries", Some(json!({ "keys": ledger_keys })))
        .await
        .map_err(|_| "NETWORK_UNAVAILABLE")?;
    let mut found: std::collections::HashMap<[u8; 32], i64> = std::collections::HashMap::new();
    for entry in reply["entries"].as_array().into_iter().flatten() {
        let raw = crate::b64::decode_base64_bounded(entry["xdr"].as_str().unwrap_or(""), 8192)
            .map_err(|_| "NETWORK_UNAVAILABLE")?;
        if let Ok(stellar_xdr::LedgerEntryData::Account(a)) =
            stellar_xdr::LedgerEntryData::from_xdr(&raw, Limits::len(raw.len()))
        {
            let AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(id))) = a.account_id;
            found.insert(id, a.balance);
        }
    }
    Ok(keys.iter().map(|k| found.get(k).copied()).collect())
}

/// Public, read-only relay health for monitoring.
pub async fn status(State(state): State<Arc<AppState>>) -> Response {
    let observed_at = now();
    let budget = daily_budget();
    let relayer = std::env::var("STEALTHBRIDGE_RELAYER_SECRET")
        .ok()
        .and_then(|s| relayer::relayer_key(&s));
    let body = match relayer {
        None => status_body(false, "unavailable", 0, &[], 0, budget, observed_at),
        Some(relayer) => {
            let network = match relayer::network_passphrase(&state).await {
                Ok(p) if p == relayer::TESTNET_PASSPHRASE => "testnet",
                Ok(_) => "local",
                Err(relayer::RelayError::NotTestnet) => "unavailable",
                Err(_) => return fail("NETWORK_UNAVAILABLE", StatusCode::BAD_GATEWAY),
            };
            let balances = match channel_balances(&state, &relayer).await {
                Ok(b) => b,
                Err(code) => return fail(code, StatusCode::BAD_GATEWAY),
            };
            let Some(db) = state.db.as_ref() else {
                return fail("RELAY_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE);
            };
            let spent = sqlx::query_scalar::<_, i64>(
                "SELECT coalesce(sum(fee), 0)::bigint FROM private_relay_jobs
                 WHERE created_at > now() - interval '1 day'",
            )
            .fetch_one(db)
            .await;
            let Ok(spent) = spent else {
                return fail("RELAY_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE);
            };
            status_body(
                true,
                network,
                channel_count(),
                &balances,
                spent,
                budget,
                observed_at,
            )
        }
    };
    (
        StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(body),
    )
        .into_response()
}

// ------------------------------------------------------------- top-up

/// `Authorization: Bearer <CRON_SECRET>`, compared in constant time; a secret
/// under 32 bytes is never accepted.
pub fn top_up_authorized(header: Option<&str>, secret: Option<&str>) -> bool {
    let (Some(header), Some(secret)) = (header, secret) else {
        return false;
    };
    let expected = format!("Bearer {secret}");
    secret.len() >= 32
        && header.len() == expected.len()
        && header
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |d, (a, b)| d | (a ^ b))
            == 0
}

/// Friendbot exists only on Testnet: any other named network refuses.
pub fn top_up_network_allowed(network: Option<&str>) -> bool {
    matches!(network.map(str::trim), None | Some("") | Some("testnet"))
}

/// Tops up every channel under the threshold from Friendbot (Testnet only).
/// For a scheduled monitor; counts only.
pub async fn top_up(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let secret = std::env::var("CRON_SECRET").ok();
    let header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if !top_up_authorized(header, secret.as_deref()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !top_up_network_allowed(std::env::var("STEALTHBRIDGE_NETWORK").ok().as_deref()) {
        return fail("NETWORK_NOT_ALLOWED", StatusCode::FORBIDDEN);
    }
    let Some(relayer) = std::env::var("STEALTHBRIDGE_RELAYER_SECRET")
        .ok()
        .and_then(|s| relayer::relayer_key(&s))
    else {
        return fail("RELAYER_NOT_CONFIGURED", StatusCode::SERVICE_UNAVAILABLE);
    };
    match relayer::network_passphrase(&state).await {
        Ok(p) if p == relayer::TESTNET_PASSPHRASE => {}
        Ok(_) | Err(relayer::RelayError::NotTestnet) => {
            return fail("NETWORK_NOT_ALLOWED", StatusCode::FORBIDDEN)
        }
        Err(_) => return fail("NETWORK_UNAVAILABLE", StatusCode::BAD_GATEWAY),
    }
    let balances = match channel_balances(&state, &relayer).await {
        Ok(b) => b,
        Err(code) => return fail(code, StatusCode::BAD_GATEWAY),
    };
    let (mut topped_up, mut failed) = (0u32, 0u32);
    for (i, balance) in balances.iter().enumerate() {
        if balance.unwrap_or(0) >= LOW_BALANCE {
            continue;
        }
        let key = channel_key(&relayer, i as u32);
        match ensure_funded(&state, &key, relayer::TESTNET_PASSPHRASE).await {
            Ok(()) => topped_up += 1,
            Err(_) => failed += 1,
        }
    }
    let status = if failed == 0 {
        StatusCode::OK
    } else {
        StatusCode::BAD_GATEWAY
    };
    (
        status,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "channels": balances.len(),
            "alreadyFunded": balances.len() as u32 - topped_up - failed,
            "toppedUp": topped_up,
            "failed": failed,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignBody {
    channel: String,
    lease_token: String,
    idempotency_key: String,
    transaction: String,
}

/// Signs the leased channel's pool transaction after `check_pool_tx`.
pub async fn sign(State(state): State<Arc<AppState>>, headers: HeaderMap, body: Bytes) -> Response {
    let ctx = match context(&state, &headers, &body, SIGN_PATH).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let Ok(req) = serde_json::from_slice::<SignBody>(&body) else {
        return fail("INVALID_REQUEST", StatusCode::BAD_REQUEST);
    };
    if req.idempotency_key.is_empty()
        || req.idempotency_key.len() > 64
        || req.transaction.len() > MAX_TX_BYTES
    {
        return fail("INVALID_REQUEST", StatusCode::BAD_REQUEST);
    }
    let Ok(raw) = crate::b64::decode_base64_bounded(&req.transaction, MAX_TX_BYTES) else {
        return fail("INVALID_XDR", StatusCode::BAD_REQUEST);
    };
    let Ok(env) = TransactionEnvelope::from_xdr(&raw, Limits::len(raw.len())) else {
        return fail("INVALID_XDR", StatusCode::BAD_REQUEST);
    };
    // The lease names the channel; its key is the only one this call can use.
    let lease = sqlx::query(
        "SELECT 1 FROM private_relay_leases WHERE channel = $1 AND lease_token = $2
           AND session_hash = $3 AND leased_until > now()",
    )
    .bind(&req.channel)
    .bind(&req.lease_token)
    .bind(&ctx.session)
    .fetch_optional(&ctx.db)
    .await;
    match lease {
        Ok(Some(_)) => {}
        Ok(None) => return fail("LEASE_INVALID", StatusCode::FORBIDDEN),
        Err(_) => return fail("RELAY_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE),
    }
    let Some(key) = (0..channel_count())
        .map(|i| channel_key(&ctx.relayer, i))
        .find(|k| channel_address(k) == req.channel)
    else {
        return fail("LEASE_INVALID", StatusCode::FORBIDDEN);
    };
    if let Err(code) = check_pool_tx(&env, key.verifying_key().to_bytes(), &pool_bytes()) {
        return fail(code, StatusCode::FORBIDDEN);
    }
    let TransactionEnvelope::Tx(v1) = env else {
        unreachable!("checked above")
    };
    let hash = relayer::transaction_hash(&v1.tx, &ctx.passphrase);
    let fee = i64::from(v1.tx.fee);

    // Idempotent retry: the same key and transaction signs again without
    // counting twice; the same key with another transaction is refused.
    let existing = sqlx::query(
        "SELECT tx_hash FROM private_relay_jobs WHERE session_hash = $1 AND idempotency_key = $2",
    )
    .bind(&ctx.session)
    .bind(&req.idempotency_key)
    .fetch_optional(&ctx.db)
    .await;
    match existing {
        Ok(Some(row)) => {
            if row.get::<String, _>("tx_hash") != hash {
                return fail("IDEMPOTENCY_CONFLICT", StatusCode::CONFLICT);
            }
        }
        Ok(None) => {
            let counts = sqlx::query(
                "SELECT
                   count(*) FILTER (WHERE session_hash = $1 AND created_at > now() - interval '1 hour') AS s,
                   count(*) FILTER (WHERE ip_hash = $2 AND created_at > now() - interval '1 hour') AS i,
                   coalesce(sum(fee) FILTER (WHERE created_at > now() - interval '1 day'), 0)::bigint AS b
                 FROM private_relay_jobs",
            )
            .bind(&ctx.session)
            .bind(&ctx.ip)
            .fetch_one(&ctx.db)
            .await;
            let Ok(c) = counts else {
                return fail("RELAY_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE);
            };
            if let Err(code) = limits_ok(
                // `limits_ok` refuses at MAX_PER_SESSION_HOUR.
                c.get::<i64, _>("s") + MAX_PER_SESSION_HOUR - ctx.max_signatures,
                if ctx.ip_known { c.get("i") } else { 0 },
                c.get("b"),
                fee,
                daily_budget(),
            ) {
                return fail(code, StatusCode::TOO_MANY_REQUESTS);
            }
            let inserted = sqlx::query(
                "INSERT INTO private_relay_jobs (session_hash, ip_hash, idempotency_key, channel, tx_hash, fee, status)
                 VALUES ($1, $2, $3, $4, $5, $6, 'signed') ON CONFLICT (session_hash, idempotency_key) DO NOTHING",
            )
            .bind(&ctx.session)
            .bind(&ctx.ip)
            .bind(&req.idempotency_key)
            .bind(&req.channel)
            .bind(&hash)
            .bind(fee)
            .execute(&ctx.db)
            .await;
            if inserted.is_err() {
                return fail("RELAY_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE);
            }
            purge_jobs(&ctx.db).await;
        }
        Err(_) => return fail("RELAY_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE),
    }
    let signed = relayer::sign(v1.tx, &ctx.passphrase, &key);
    let Ok(xdr) = signed.to_xdr(Limits::none()) else {
        return fail("INVALID_XDR", StatusCode::INTERNAL_SERVER_ERROR);
    };
    (
        StatusCode::OK,
        Json(json!({ "signedTxXdr": relayer::b64(&xdr), "hash": hash })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReleaseBody {
    channel: String,
    lease_token: String,
}

/// Ends a lease early.
pub async fn release(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ctx = match context(&state, &headers, &body, RELEASE_PATH).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let Ok(req) = serde_json::from_slice::<ReleaseBody>(&body) else {
        return fail("INVALID_REQUEST", StatusCode::BAD_REQUEST);
    };
    let _ = sqlx::query(
        "UPDATE private_relay_leases SET leased_until = now() - interval '1 second'
         WHERE channel = $1 AND lease_token = $2 AND session_hash = $3",
    )
    .bind(&req.channel)
    .bind(&req.lease_token)
    .bind(&ctx.session)
    .execute(&ctx.db)
    .await;
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use stellar_xdr::{
        ContractId, Hash, Int256Parts, InvokeContractArgs, InvokeHostFunctionOp, Operation, ScMap,
        ScMapEntry, ScSymbol, SequenceNumber, SorobanAddressCredentials, SorobanAuthorizationEntry,
        SorobanAuthorizedInvocation, TimeBounds, TimePoint, Transaction, TransactionExt,
        TransactionV1Envelope,
    };

    fn relayer() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }
    fn channel() -> [u8; 32] {
        channel_key(&relayer(), 0).verifying_key().to_bytes()
    }
    fn pool() -> [u8; 32] {
        pool_bytes()[2]
    }
    fn ext_data(amount: i128) -> ScVal {
        let u = amount as u128;
        let neg = amount < 0;
        ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: ScVal::Symbol(ScSymbol("ext_amount".try_into().unwrap())),
                val: ScVal::I256(Int256Parts {
                    hi_hi: if neg { -1 } else { 0 },
                    hi_lo: if neg { u64::MAX } else { 0 },
                    lo_hi: (u >> 64) as u64,
                    lo_lo: u as u64,
                }),
            }]
            .try_into()
            .unwrap(),
        )))
    }
    fn account(k: [u8; 32]) -> ScAddress {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(k))))
    }
    fn call(pool: [u8; 32], f: &str, sender: ScAddress, amount: i128) -> InvokeContractArgs {
        InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash(pool))),
            function_name: ScSymbol(f.try_into().unwrap()),
            args: vec![ScVal::Void, ext_data(amount), ScVal::Address(sender)]
                .try_into()
                .unwrap(),
        }
    }
    fn tx_with(c: InvokeContractArgs, auth: Vec<SorobanAuthorizationEntry>) -> Transaction {
        Transaction {
            source_account: MuxedAccount::Ed25519(Uint256(channel())),
            fee: 1_000_000,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(c),
                    auth: auth.try_into().unwrap(),
                }),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        }
    }
    fn source_auth(c: &InvokeContractArgs) -> SorobanAuthorizationEntry {
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(c.clone()),
                sub_invocations: vec![].try_into().unwrap(),
            },
        }
    }
    fn good_tx(amount: i128) -> Transaction {
        let c = call(pool(), "transact", account(channel()), amount);
        let a = source_auth(&c);
        tx_with(c, vec![a])
    }
    fn env(tx: Transaction) -> TransactionEnvelope {
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![].try_into().unwrap(),
        })
    }
    fn check(tx: Transaction) -> Result<(), &'static str> {
        check_pool_tx(&env(tx), channel(), &pool_bytes())
    }

    #[test]
    fn accepts_a_hidden_sender_transfer_and_withdrawal() {
        assert_eq!(check(good_tx(0)), Ok(()));
        assert_eq!(check(good_tx(-5_000_000)), Ok(()));
    }

    #[test]
    fn refuses_a_deposit() {
        assert_eq!(check(good_tx(1)), Err("DEPOSIT_NOT_ALLOWED"));
    }

    #[test]
    fn refuses_another_source_or_sender() {
        let mut tx = good_tx(0);
        tx.source_account = MuxedAccount::Ed25519(Uint256([9; 32]));
        assert_eq!(check(tx), Err("SOURCE_NOT_CHANNEL"));
        let c = call(pool(), "transact", account([9; 32]), 0);
        let a = source_auth(&c);
        assert_eq!(check(tx_with(c, vec![a])), Err("SENDER_NOT_CHANNEL"));
        let c = call(
            pool(),
            "transact",
            ScAddress::Contract(ContractId(Hash(channel()))),
            0,
        );
        let a = source_auth(&c);
        assert_eq!(check(tx_with(c, vec![a])), Err("SENDER_NOT_CHANNEL"));
    }

    #[test]
    fn refuses_unlocked_pools_and_other_functions() {
        let c = call([3; 32], "transact", account(channel()), 0);
        let a = source_auth(&c);
        assert_eq!(check(tx_with(c, vec![a])), Err("POOL_NOT_ALLOWED"));
        for f in ["claim_fees", "upgrade", "transfer"] {
            let c = call(pool(), f, account(channel()), 0);
            let a = source_auth(&c);
            assert_eq!(
                check(tx_with(c, vec![a])),
                Err("FUNCTION_NOT_ALLOWED"),
                "{f}"
            );
        }
    }

    #[test]
    fn refuses_fees_over_the_cap_memos_and_extra_conditions() {
        let mut tx = good_tx(0);
        tx.fee = MAX_FEE + 1;
        assert_eq!(check(tx), Err("FEE_TOO_HIGH"));
        let mut tx = good_tx(0);
        tx.memo = Memo::Id(1);
        assert_eq!(check(tx), Err("MEMO_NOT_ALLOWED"));
        let mut tx = good_tx(0);
        tx.cond = Preconditions::Time(TimeBounds {
            min_time: TimePoint(0),
            max_time: TimePoint(9),
        });
        assert_eq!(check(tx), Ok(()));
    }

    #[test]
    fn refuses_other_operations_and_extra_operations() {
        let mut tx = good_tx(0);
        let op = tx.operations[0].clone();
        tx.operations = vec![op.clone(), op].try_into().unwrap();
        assert_eq!(check(tx), Err("OPERATION_COUNT"));
        let mut tx = good_tx(0);
        tx.operations = vec![Operation {
            source_account: None,
            body: OperationBody::Inflation,
        }]
        .try_into()
        .unwrap();
        assert_eq!(check(tx), Err("OPERATION_NOT_ALLOWED"));
        let mut tx = good_tx(0);
        let mut op = tx.operations[0].clone();
        op.source_account = Some(MuxedAccount::Ed25519(Uint256([9; 32])));
        tx.operations = vec![op].try_into().unwrap();
        assert_eq!(check(tx), Err("OPERATION_SOURCE"));
    }

    #[test]
    fn refuses_any_auth_but_the_channel_source_for_exactly_this_call() {
        let c = call(pool(), "transact", account(channel()), 0);
        assert_eq!(check(tx_with(c.clone(), vec![])), Err("AUTH_COUNT"));
        let a = source_auth(&c);
        assert_eq!(
            check(tx_with(c.clone(), vec![a.clone(), a.clone()])),
            Err("AUTH_COUNT")
        );
        let mut addr = a.clone();
        addr.credentials = SorobanCredentials::Address(SorobanAddressCredentials {
            address: account(channel()),
            nonce: 1,
            signature_expiration_ledger: 1,
            signature: ScVal::Void,
        });
        assert_eq!(
            check(tx_with(c.clone(), vec![addr])),
            Err("AUTH_CREDENTIALS")
        );
        let other = call(pool(), "transact", account(channel()), -1);
        assert_eq!(
            check(tx_with(c.clone(), vec![source_auth(&other)])),
            Err("AUTH_MISMATCH")
        );
        let mut nested = a;
        nested.root_invocation.sub_invocations = vec![source_auth(&other).root_invocation]
            .try_into()
            .unwrap();
        assert_eq!(check(tx_with(c, vec![nested])), Err("UNEXPECTED_SUBCALL"));
    }

    #[test]
    fn limits_per_session_ip_and_daily_budget() {
        assert_eq!(limits_ok(0, 0, 0, 100, 1_000), Ok(()));
        assert_eq!(
            limits_ok(MAX_PER_SESSION_HOUR, 0, 0, 1, 1_000),
            Err("RATE_LIMITED_SESSION")
        );
        assert_eq!(
            limits_ok(0, MAX_PER_IP_HOUR, 0, 1, 1_000),
            Err("RATE_LIMITED_IP")
        );
        assert_eq!(
            limits_ok(0, 0, 950, 100, 1_000),
            Err("DAILY_BUDGET_EXHAUSTED")
        );
    }

    #[test]
    fn channels_are_distinct_stable_and_not_the_relayer() {
        let r = relayer();
        let a = channel_key(&r, 0);
        assert_eq!(a.to_bytes(), channel_key(&r, 0).to_bytes());
        assert_ne!(a.to_bytes(), channel_key(&r, 1).to_bytes());
        assert_ne!(a.to_bytes(), r.to_bytes());
        assert!(channel_address(&a).starts_with('G'));
    }

    #[test]
    fn rows_never_hold_the_address_and_change_daily() {
        let a = day_hash(b"0123456789abcdef0123456789abcdef", 1, "GABC");
        assert!(!a.contains("GABC"));
        assert_ne!(a, day_hash(b"0123456789abcdef0123456789abcdef", 2, "GABC"));
    }

    #[test]
    fn top_up_only_merges_a_throwaway_account_into_the_channel() {
        let tx = top_up_tx([1; 32], 5, channel());
        let [op] = tx.operations.as_slice() else {
            panic!()
        };
        assert!(
            matches!(&op.body, OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256(k))) if *k == channel())
        );
        assert!(matches!(tx.source_account, MuxedAccount::Ed25519(Uint256(k)) if k == [1; 32]));
        // The relay's own check would never sign it.
        assert_eq!(check(tx), Err("SOURCE_NOT_CHANNEL"));
    }

    #[test]
    fn status_counts_low_and_missing_channels_and_never_names_one() {
        let (below, lowest) = channel_health(&[Some(5_000_000_000), Some(LOW_BALANCE - 1), None]);
        assert_eq!((below, lowest), (2, Some(0)));
        assert_eq!(channel_health(&[Some(LOW_BALANCE)]), (0, Some(LOW_BALANCE)));
        assert_eq!(channel_health(&[]), (0, None));
        let body = status_body(
            true,
            "testnet",
            2,
            &[Some(25_000_000_000), Some(1_500_000_000)],
            125_000_000,
            10_000_000_000,
            7,
        );
        assert_eq!(body["channelsBelowThreshold"], 0);
        assert_eq!(body["lowestChannelBalanceXlm"], 150.0);
        assert_eq!(body["spentLast24hXlm"], 12.5);
        assert_eq!(body["dailyBudgetXlm"], 1000.0);
        let text = body.to_string();
        assert!(!text.contains("\"G") && !text.contains("\"channel\":"));
    }

    #[test]
    fn top_up_needs_the_cron_secret_and_testnet() {
        let secret = "0123456789abcdef0123456789abcdef";
        let good = format!("Bearer {secret}");
        assert!(top_up_authorized(Some(&good), Some(secret)));
        assert!(!top_up_authorized(None, Some(secret)));
        assert!(!top_up_authorized(Some(&good), None));
        assert!(!top_up_authorized(
            Some("Bearer 0123456789abcdef0123456789abcdeX"),
            Some(secret)
        ));
        assert!(!top_up_authorized(Some(secret), Some(secret)));
        // A short secret never authorizes, even when it matches.
        assert!(!top_up_authorized(Some("Bearer short"), Some("short")));
        assert!(top_up_network_allowed(None));
        assert!(top_up_network_allowed(Some("testnet")));
        assert!(!top_up_network_allowed(Some("mainnet")));
        assert!(!top_up_network_allowed(Some("public")));
    }

    #[test]
    fn only_testnet_or_explicit_local_is_allowed() {
        assert!(relayer::allowed_network(relayer::TESTNET_PASSPHRASE));
        assert!(!relayer::allowed_network(
            "Public Global Stellar Network ; September 2015"
        ));
    }
}
