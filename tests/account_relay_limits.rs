//! The account relay (passkey accounts) shares the hidden-sender relay's daily
//! budget. Its callers are anonymous, and its rows name nobody.
use sqlx::{PgPool, Row};
use stealthbridge_backend::private_relay::admit_account_relay;

const SECRET: &[u8] = b"isolated-ci-account-relay-limits-secret-32b";

async fn db() -> PgPool {
    let db = PgPool::connect(&std::env::var("DATABASE_URL").expect("CI PostgreSQL"))
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&db).await.unwrap();
    db
}

#[tokio::test]
async fn account_relay_counts_against_the_daily_budget() {
    let token = uuid::Uuid::new_v4().to_string();
    assert_eq!(
        admit_account_relay(&db().await, SECRET, &token, &"b".repeat(64), i64::MAX / 2).await,
        Err("DAILY_BUDGET_EXHAUSTED")
    );
}

/// backend#83. A stored row must not lead back to the token list or a person.
#[tokio::test]
async fn stored_rows_never_say_who_was_sponsored() {
    let db = db().await;
    let token = uuid::Uuid::new_v4();
    let tx = format!("{:064x}", token.as_u128());
    // A leftover claim of an earlier version.
    let old = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO account_smart_account_payment_receipts(nonce,account_address,recorded_at) VALUES($1,$2,now() - interval '2 hours')")
        .bind(old)
        .bind("GAZTNUSURECWQUXH2GZHXFIXSM3IFFIKKZDVE4D3W2DJTWYAHKGYVGZQ")
        .execute(&db)
        .await
        .unwrap();
    admit_account_relay(&db, SECRET, &token.to_string(), &tx, 1)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM account_smart_account_payment_receipts WHERE nonce = $1",
    )
    .bind(old)
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(left, 0, "old claims are removed");
    let job: String = sqlx::query(
        "SELECT row_to_json(j)::text AS j FROM private_relay_jobs j WHERE tx_hash = $1",
    )
    .bind(&tx)
    .fetch_one(&db)
    .await
    .unwrap()
    .get("j");
    assert!(!job.contains(&token.to_string()), "{job}");

    // The only columns these tables may have. A new one (a credential id, a
    // device name) must be justified in PRIVACY-MODEL.md first.
    for (table, allowed) in [
        (
            "account_smart_account_payment_receipts",
            "account_address,nonce,recorded_at",
        ),
        (
            "private_relay_jobs",
            "channel,created_at,fee,id,idempotency_key,ip_hash,session_hash,status,tx_hash",
        ),
        (
            "private_relay_leases",
            "channel,lease_token,leased_until,session_hash",
        ),
    ] {
        let columns: String = sqlx::query("SELECT string_agg(column_name, ',' ORDER BY column_name COLLATE \"C\") AS c FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1")
            .bind(table)
            .fetch_one(&db)
            .await
            .unwrap()
            .get("c");
        assert_eq!(columns, allowed, "{table}");
    }
}
