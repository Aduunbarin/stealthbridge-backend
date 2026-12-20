//! What the ledger says about a private payment's transaction. `sent` is only
//! ever set from here, never because a client says so.
//!
//! A private payment shows neither recipient nor amount, so this proves only
//! that the named transaction succeeded, calls `transact` on the asset's locked
//! pool and is not older than the request. That it paid the right person the
//! right amount is known to the payer and the recipient alone.
use crate::{private_relay::PRIVATE_POOLS, server::AppState, transaction};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::sync::Arc;
use stellar_xdr::{
    FeeBumpTransactionInnerTx, HostFunction, Limits, OperationBody, ReadXdr, ScAddress,
    TransactionEnvelope,
};
use uuid::Uuid;

/// Clocks and ledger close times may differ by this much.
const CLOCK_SKEW: i64 = 120;
/// A submitted transaction not on the ledger after this can be replaced.
pub const REPLACEABLE_AFTER: i64 = 600;
/// RPC keeps about a week of history; after that nothing more can be learned.
const STOP_CHECKING_AFTER: i64 = 7 * 86_400;

pub fn pool_of(asset: &str) -> Option<&'static str> {
    Some(match asset {
        "XLM" => PRIVATE_POOLS[0],
        "EURC" => PRIVATE_POOLS[1],
        "USDC" => PRIVATE_POOLS[2],
        _ => return None,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Evidence {
    Sent(i64),
    Failed(&'static str),
    NotFound,
}

/// Is the operation a `transact` on `pool`?
fn calls_pool(envelope: &TransactionEnvelope, pool: [u8; 32]) -> bool {
    let operations = match envelope {
        TransactionEnvelope::Tx(v1) => &v1.tx.operations,
        TransactionEnvelope::TxFeeBump(bump) => match &bump.tx.inner_tx {
            FeeBumpTransactionInnerTx::Tx(v1) => &v1.tx.operations,
        },
        TransactionEnvelope::TxV0(_) => return false,
    };
    let [op] = operations.as_slice() else {
        return false;
    };
    let OperationBody::InvokeHostFunction(invoke) = &op.body else {
        return false;
    };
    let HostFunction::InvokeContract(call) = &invoke.host_function else {
        return false;
    };
    matches!(&call.contract_address, ScAddress::Contract(c) if c.0 .0 == pool)
        && call.function_name.0.as_slice() == b"transact"
}

/// Reads a `getTransaction` answer. `None` means it could not be understood.
pub fn judge(hash: &str, asset: &str, not_before: i64, result: &Value) -> Option<Evidence> {
    let Some(seen) = transaction::parse_result(hash, result).ok()? else {
        return Some(Evidence::NotFound);
    };
    if seen.status != "SUCCESS" {
        return Some(Evidence::Failed("transaction_failed"));
    }
    let bytes = result
        .get("envelopeXdr")
        .and_then(Value::as_str)
        .and_then(|b| crate::b64::decode_base64_bounded(b, 512 * 1024).ok())?;
    let envelope = TransactionEnvelope::from_xdr(&bytes, Limits::len(bytes.len())).ok()?;
    let pool = pool_of(asset).and_then(crate::oz_relay::contract_bytes)?;
    let closed: i64 = seen.closed_at_unix.parse().ok()?;
    if !calls_pool(&envelope, pool) || closed + CLOCK_SKEW < not_before {
        return Some(Evidence::Failed("not_this_payment"));
    }
    i64::try_from(seen.ledger).ok().map(Evidence::Sent)
}

/// The two tables whose rows carry a transaction to check.
#[derive(Clone, Copy)]
pub enum Kind {
    Payout,
    Payment,
}
impl Kind {
    pub fn table(self) -> &'static str {
        match self {
            Self::Payout => "business_payouts",
            Self::Payment => "platform_payments",
        }
    }
    pub fn event(self) -> &'static str {
        match self {
            Self::Payout => "payout.status_changed",
            Self::Payment => "payment.status_changed",
        }
    }
}

/// Looks up one submitted transaction and records what the ledger says. Sends
/// the webhook only when this call changed the status.
pub async fn check(
    pool: &PgPool,
    state: &Arc<AppState>,
    kind: Kind,
    organization: Uuid,
    id: Uuid,
    now: i64,
) -> Result<(), sqlx::Error> {
    let table = kind.table();
    let Some(row) = sqlx::query(&format!(
        "UPDATE {table} SET checked_at_unix=$3
         WHERE organization_id=$1 AND id=$2 AND status='submitted'
         AND (checked_at_unix IS NULL OR checked_at_unix<$3-2)
         RETURNING tx_hash,asset,created_at_unix"
    ))
    .bind(organization)
    .bind(id)
    .bind(now)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(());
    };
    let (hash, asset, created): (String, String, i64) =
        (row.try_get(0)?, row.try_get(1)?, row.try_get(2)?);
    let Ok(result) = state
        .rpc_with_params("getTransaction", Some(json!({ "hash": hash })))
        .await
    else {
        return Ok(());
    };
    let (status, ledger, failure) = match judge(&hash, &asset, created, &result) {
        Some(Evidence::Sent(ledger)) => ("sent", Some(ledger), None),
        Some(Evidence::Failed(why)) => ("failed", None, Some(why)),
        Some(Evidence::NotFound) | None => return Ok(()),
    };
    let changed = sqlx::query(&format!(
        "UPDATE {table} SET status=$3,ledger=$4,failure=$5
         WHERE organization_id=$1 AND id=$2 AND status='submitted' AND tx_hash=$6"
    ))
    .bind(organization)
    .bind(id)
    .bind(status)
    .bind(ledger)
    .bind(failure)
    .bind(&hash)
    .execute(pool)
    .await?
    .rows_affected();
    if changed == 1 {
        crate::webhook_delivery::dispatch(
            pool,
            state,
            organization,
            kind.event(),
            json!({ "ids": [id], "status": status, "tx_hash": hash }),
        )
        .await;
    }
    Ok(())
}

/// Checks submitted transactions, the longest unchecked first: a few for one
/// organisation, or for all of them from the scheduled job.
pub async fn check_due(
    pool: &PgPool,
    state: &Arc<AppState>,
    kind: Kind,
    organization: Option<Uuid>,
    limit: i64,
    now: i64,
) -> Result<(), sqlx::Error> {
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(&format!(
        "SELECT organization_id,id FROM {} WHERE status='submitted' AND submitted_at_unix>$1
         AND ($2::uuid IS NULL OR organization_id=$2)
         ORDER BY checked_at_unix NULLS FIRST LIMIT $3",
        kind.table()
    ))
    .bind(now - STOP_CHECKING_AFTER)
    .bind(organization)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    for (organization, id) in rows {
        check(pool, state, kind, organization, id, now).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use stellar_xdr::{
        ContractId, Hash, InvokeContractArgs, InvokeHostFunctionOp, Memo, MuxedAccount, Operation,
        Preconditions, ScSymbol, SequenceNumber, Transaction, TransactionExt,
        TransactionV1Envelope, Uint256, VecM, WriteXdr,
    };

    fn base64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
            for i in 0..4 {
                let digit = ALPHABET[(n >> (18 - 6 * i) & 63) as usize];
                out.push(if i <= chunk.len() { digit as char } else { '=' });
            }
        }
        out
    }

    /// A `getTransaction` answer for one contract call.
    fn answer(hash: &str, contract: &str, function: &str, closed: i64) -> Value {
        let call = InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash(
                crate::oz_relay::contract_bytes(contract).unwrap(),
            ))),
            function_name: ScSymbol(function.try_into().unwrap()),
            args: VecM::default(),
        };
        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([7; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(call),
                    auth: VecM::default(),
                }),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        };
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        });
        json!({"txHash":hash,"status":"SUCCESS","ledger":10,"latestLedger":12,
               "createdAt":closed.to_string(),
               "envelopeXdr":base64(&envelope.to_xdr(Limits::none()).unwrap())})
    }

    #[test]
    fn only_a_fresh_successful_call_to_the_assets_pool_counts_as_sent() {
        let hash = "ab".repeat(32);
        let judged = |asset: &str, v: &Value| judge(&hash, asset, 1_000, v);
        let wrong = Some(Evidence::Failed("not_this_payment"));
        let good = answer(&hash, PRIVATE_POOLS[1], "transact", 1_000);
        assert_eq!(judged("EURC", &good), Some(Evidence::Sent(10)));
        assert_eq!(judged("USDC", &good), wrong);
        assert_eq!(
            judged("EURC", &answer(&hash, PRIVATE_POOLS[1], "register", 1_000)),
            wrong
        );
        // An old payment can't be presented as this one.
        assert_eq!(
            judged("EURC", &answer(&hash, PRIVATE_POOLS[1], "transact", 800)),
            wrong
        );
        let mut failed = good.clone();
        failed["status"] = json!("FAILED");
        assert_eq!(
            judged("EURC", &failed),
            Some(Evidence::Failed("transaction_failed"))
        );
        assert_eq!(
            judged("EURC", &json!({"txHash":hash,"status":"NOT_FOUND"})),
            Some(Evidence::NotFound)
        );
        // Another transaction's answer is never used.
        assert!(judge(&"cd".repeat(32), "EURC", 1_000, &good).is_none());
    }
}
