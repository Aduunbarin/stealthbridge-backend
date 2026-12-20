//! The account relay (OpenZeppelin and passkey accounts) shares the hidden-sender
//! relay's hourly per-session and per-IP limits and its daily budget, and stores
//! only day-keyed HMACs (never an address).
use sqlx::{PgPool, Row};
use stealthbridge_backend::private_relay::{
    admit_account_relay, claim_account_relay_nonce, MAX_PER_IP_HOUR, MAX_PER_SESSION_HOUR,
};

#[tokio::test]
async fn account_relay_counts_against_session_ip_and_budget_limits() {
    let db = PgPool::connect(&std::env::var("DATABASE_URL").expect("CI PostgreSQL"))
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&db).await.unwrap();
    let secret = b"isolated-ci-account-relay-limits-secret-32b";
    let run = format!("{}", std::process::id());
    let account = format!("GACCOUNTRELAYLIMITS{run}");
    let ip = format!("198.51.100.{}", std::process::id() % 200);

    for i in 0..MAX_PER_SESSION_HOUR {
        admit_account_relay(
            &db,
            secret,
            &account,
            None,
            &format!("k-{run}-{i}"),
            &format!("{i:064}"),
            1,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        admit_account_relay(
            &db,
            secret,
            &account,
            None,
            &format!("k-{run}-x"),
            &"f".repeat(64),
            1
        )
        .await,
        Err("RATE_LIMITED_SESSION")
    );
    // Rows never hold the account or IP.
    let leaked: i64 = sqlx::query(
        "SELECT count(*) AS n FROM private_relay_jobs WHERE session_hash = $1 OR ip_hash = $2",
    )
    .bind(&account)
    .bind(&ip)
    .fetch_one(&db)
    .await
    .unwrap()
    .get("n");
    assert_eq!(leaked, 0);
    let raw_keys: i64 =
        sqlx::query("SELECT count(*) AS n FROM private_relay_jobs WHERE idempotency_key LIKE $1")
            .bind(format!("k-{run}-%"))
            .fetch_one(&db)
            .await
            .unwrap()
            .get("n");
    assert_eq!(raw_keys, 0);

    // Per IP: other sessions from one IP.
    for i in 0..MAX_PER_IP_HOUR {
        admit_account_relay(
            &db,
            secret,
            &format!("{account}-ip-{i}"),
            Some(&ip),
            &format!("ip-{run}-{i}"),
            &"a".repeat(64),
            1,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        admit_account_relay(
            &db,
            secret,
            &format!("{account}-ip-x"),
            Some(&ip),
            &format!("ip-{run}-x"),
            &"a".repeat(64),
            1
        )
        .await,
        Err("RATE_LIMITED_IP")
    );

    // Daily budget (shared with the hidden-sender relay).
    assert_eq!(
        admit_account_relay(
            &db,
            secret,
            &format!("{account}-budget"),
            None,
            &format!("b-{run}"),
            &"b".repeat(64),
            i64::MAX / 2
        )
        .await,
        Err("DAILY_BUDGET_EXHAUSTED")
    );
}

/// backend#83. One passkey sponsorship used to leave the wallet's address and
/// the request nonce in one table and that nonce with the day's session hash in
/// another: joined, the database alone named every hidden send of that day.
#[tokio::test]
async fn stored_rows_never_say_who_was_sponsored() {
    let db = PgPool::connect(&std::env::var("DATABASE_URL").expect("CI PostgreSQL"))
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&db).await.unwrap();
    let secret = b"isolated-ci-account-relay-limits-secret-32b";
    let account = "GAZTNUSURECWQUXH2GZHXFIXSM3IFFIKKZDVE4D3W2DJTWYAHKGYVGZQ";
    let ip = "203.0.113.77";
    let nonce = uuid::Uuid::new_v4();
    let tx = format!("{:064x}", nonce.as_u128());

    // An expired claim, as production holds from before: with an address.
    let old = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO account_smart_account_payment_receipts(nonce,account_address,recorded_at) VALUES($1,$2,now() - interval '2 hours')")
        .bind(old)
        .bind(account)
        .execute(&db)
        .await
        .unwrap();

    assert!(claim_account_relay_nonce(&db, nonce).await.unwrap());
    assert!(
        !claim_account_relay_nonce(&db, nonce).await.unwrap(),
        "a nonce works once"
    );
    admit_account_relay(
        &db,
        secret,
        account,
        Some(ip),
        &format!("oz-relay:{nonce}"),
        &tx,
        1,
    )
    .await
    .unwrap();

    let claims: Vec<String> = sqlx::query(
        "SELECT row_to_json(r)::text AS j FROM account_smart_account_payment_receipts r",
    )
    .fetch_all(&db)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("j"))
    .collect();
    assert!(claims.iter().any(|c| c.contains(&nonce.to_string())));
    assert!(
        !claims.iter().any(|c| c.contains(&old.to_string())),
        "expired claims are removed"
    );
    assert!(!claims.iter().any(|c| c.contains(account)), "{claims:?}");

    let job: String = sqlx::query(
        "SELECT row_to_json(j)::text AS j FROM private_relay_jobs j WHERE tx_hash = $1",
    )
    .bind(&tx)
    .fetch_one(&db)
    .await
    .unwrap()
    .get("j");
    for secretive in [account, ip, nonce.to_string().as_str()] {
        assert!(!job.contains(secretive), "{secretive} in {job}");
    }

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
