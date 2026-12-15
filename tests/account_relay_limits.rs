//! The account relay (OpenZeppelin and passkey accounts) shares the hidden-sender
//! relay's hourly per-session and per-IP limits and its daily budget, and stores
//! only day-keyed HMACs (never an address).
use sqlx::{PgPool, Row};
use stealthbridge_backend::private_relay::{
    admit_account_relay, MAX_PER_IP_HOUR, MAX_PER_SESSION_HOUR,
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
    let marked: i64 = sqlx::query("SELECT count(*) AS n FROM private_relay_jobs WHERE channel = 'account-relay' AND idempotency_key LIKE $1")
        .bind(format!("k-{run}-%"))
        .fetch_one(&db)
        .await
        .unwrap()
        .get("n");
    assert_eq!(marked, MAX_PER_SESSION_HOUR);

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
