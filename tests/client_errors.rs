//! POST /v1/client-errors over HTTP and PostgreSQL: what is stored is scrubbed,
//! the hourly limit holds and old rows are deleted.
use axum::serve;
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use stealthbridge_backend::server::{router, AppState};
use uuid::Uuid;

const G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
const HASH: &str = "d832e5987bfde0c5d97c90f93ae629a6a805d59d3a3e2cef1dcd45312f238723";

async fn start() -> (String, PgPool) {
    let db = PgPool::connect(&std::env::var("DATABASE_URL").expect("CI PostgreSQL"))
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&db).await.unwrap();
    std::env::set_var(
        "STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET",
        "isolated-ci-client-errors-bridge-secret-32bytes",
    );
    let app = router(AppState::from_env().await.unwrap());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { serve(l, app).await.unwrap() });
    (base, db)
}

fn body(code: &str) -> Value {
    json!({
        "code": code,
        "message": format!("Could not send 25.5 EURC to {G} (tx {HASH})"),
        "route": format!("/app/send?to={G}&amount=25.5"),
        "sdkVersion": "0.4.0-next.6",
        "appVersion": "9f62052",
        "userAgentFamily": "Chrome"
    })
}

async fn post(base: &str, ip: &str, body: &Value) -> StatusCode {
    Client::new()
        .post(format!("{base}/v1/client-errors"))
        .header("x-real-ip", ip)
        .json(body)
        .send()
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn stored_rows_hold_no_address_hash_amount_or_ip() {
    let (base, db) = start().await;
    // Letters only: digits runs in a code are scrubbed like any other text.
    let code = format!(
        "SEND_{}",
        Uuid::new_v4().as_bytes()[..8]
            .iter()
            .map(|b| (b'A' + b % 26) as char)
            .collect::<String>()
    );
    let ip = "203.0.113.77";
    assert_eq!(post(&base, ip, &body(&code)).await, StatusCode::NO_CONTENT);
    let row = sqlx::query("SELECT * FROM client_error_reports WHERE code = $1")
        .bind(&code)
        .fetch_one(&db)
        .await
        .unwrap();
    let all: String = [
        "ip_hash",
        "code",
        "message",
        "route",
        "sdk_version",
        "app_version",
    ]
    .iter()
    .map(|c| row.get::<String, _>(*c))
    .collect::<Vec<_>>()
    .join(" ");
    for secret in [G, HASH, "25.5", "amount", ip] {
        assert!(!all.contains(secret), "{secret} was stored: {all}");
    }
    assert_eq!(
        row.get::<String, _>("message"),
        "Could not send [n] EURC to [key] (tx [hex])"
    );
    assert_eq!(row.get::<String, _>("route"), "/app/send");
}

#[tokio::test]
async fn invalid_reports_are_refused_and_preflight_answers() {
    let (base, _db) = start().await;
    let mut bad = body("X");
    bad["extra"] = json!(1);
    assert_eq!(
        post(&base, "203.0.113.78", &bad).await,
        StatusCode::BAD_REQUEST
    );
    let r = Client::new()
        .request(reqwest::Method::OPTIONS, format!("{base}/v1/client-errors"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(r.headers()["access-control-allow-origin"], "*");
}

#[tokio::test]
async fn one_client_gets_twenty_reports_an_hour_and_old_rows_are_deleted() {
    let (base, db) = start().await;
    let ip = format!("198.51.100.{}", Uuid::new_v4().as_u128() % 200);
    sqlx::query(
        "INSERT INTO client_error_reports (ip_hash, code, message, route, sdk_version, app_version, created_at)
         VALUES ('old', 'OLD_ROW', 'm', '/r', '1', '1', now() - interval '31 days')",
    )
    .execute(&db)
    .await
    .unwrap();
    for _ in 0..20 {
        assert_eq!(
            post(&base, &ip, &body("LIMITED")).await,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        post(&base, &ip, &body("LIMITED")).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Another client is unaffected.
    assert_eq!(
        post(&base, "192.0.2.200", &body("LIMITED")).await,
        StatusCode::NO_CONTENT
    );
    let old: i64 =
        sqlx::query_scalar("SELECT count(*) FROM client_error_reports WHERE code = 'OLD_ROW'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(old, 0, "rows older than 30 days are deleted on insert");
}
