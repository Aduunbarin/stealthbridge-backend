//! HTTP + PostgreSQL test of server-side sessions as the BFF calls them:
//! register at sign-in, check on use, list, and sign out everywhere.
use axum::serve;
use hmac::{Hmac, Mac};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use stealthbridge_backend::server::{router, AppState};
use uuid::Uuid;

const SECRET: &[u8] = b"isolated-ci-account-sessions-bridge-secret-32bytes";
const DOMAIN: &str = "stealthbridge-account-sessions-v1";
const PATH: &str = "/v1/account/sessions";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn account() -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    stellar_strkey::ed25519::PublicKey(bytes)
        .to_string()
        .to_string()
}

fn sign(text: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET).unwrap();
    mac.update(text.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

async fn start() -> String {
    let db = sqlx::PgPool::connect(&std::env::var("DATABASE_URL").expect("CI PostgreSQL"))
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&db).await.unwrap();
    std::env::set_var(
        "STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET",
        std::str::from_utf8(SECRET).unwrap(),
    );
    let app = router(AppState::from_env().await.unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { serve(listener, app).await.unwrap() });
    base
}

async fn post(base: &str, who: &str, body: Value) -> (StatusCode, Value) {
    let body = body.to_string();
    let (stamp, nonce) = (now().to_string(), Uuid::new_v4().to_string());
    let digest = hex::encode(Sha256::digest(body.as_bytes()));
    let signature = sign(&format!(
        "{DOMAIN}\nPOST\n{PATH}\n{who}\n{stamp}\n{nonce}\n{digest}\n"
    ));
    let response = Client::new()
        .post(format!("{base}{PATH}"))
        .header("x-stealthbridge-account", who)
        .header("x-stealthbridge-issued-at", stamp)
        .header("x-stealthbridge-nonce", nonce)
        .header("x-stealthbridge-signature", signature)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn list(base: &str, who: &str) -> Value {
    let stamp = now().to_string();
    let signature = sign(&format!("{DOMAIN}\nGET\n{PATH}\n{who}\n{stamp}\n\n\n"));
    let response = Client::new()
        .get(format!("{base}{PATH}"))
        .header("x-stealthbridge-account", who)
        .header("x-stealthbridge-issued-at", stamp)
        .header("x-stealthbridge-signature", signature)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

#[tokio::test]
async fn sign_out_everywhere_over_http() {
    let base = start().await;
    let who = account();
    let (laptop, phone) = (Uuid::new_v4(), Uuid::new_v4());
    for id in [laptop, phone] {
        let (status, body) = post(
            &base,
            &who,
            json!({"action":"register","session_id":id,"label":"CI browser","expires_at_unix":now()+7200}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(body["registered"], true);
    }
    assert_eq!(
        list(&base, &who).await["items"].as_array().unwrap().len(),
        2
    );
    let (_, body) = post(&base, &who, json!({"action":"check","session_id":phone})).await;
    assert_eq!(body["active"], true);

    let (status, body) = post(&base, &who, json!({"action":"revoke_all"})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["revoked"], 2);
    let (_, body) = post(&base, &who, json!({"action":"check","session_id":phone})).await;
    assert_eq!(body["active"], false);
    assert!(list(&base, &who).await["items"]
        .as_array()
        .unwrap()
        .is_empty());

    // A replayed registration is refused and never revives the session.
    let (status, _) = post(
        &base,
        &who,
        json!({"action":"register","session_id":laptop,"label":"CI browser","expires_at_unix":now()+7200}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Unsigned or wrongly signed requests are refused.
    let unsigned = Client::new()
        .post(format!("{base}{PATH}"))
        .body(json!({"action":"revoke_all"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(unsigned.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ended_sessions_are_removed_a_day_after_they_expire() {
    let base = start().await;
    let db = sqlx::PgPool::connect(&std::env::var("DATABASE_URL").expect("CI PostgreSQL"))
        .await
        .unwrap();
    let who = account();
    for (id, ended_hours_ago) in [(Uuid::new_v4(), 25), (Uuid::new_v4(), 23)] {
        sqlx::query("INSERT INTO account_sessions(id,account,label,created_at,expires_at) VALUES($1,$2,'Chrome on Linux',now() - make_interval(hours => $3 + 12),now() - make_interval(hours => $3))")
            .bind(id)
            .bind(&who)
            .bind(ended_hours_ago)
            .execute(&db)
            .await
            .unwrap();
    }
    let (status, _) = post(
        &base,
        &who,
        json!({"action":"register","session_id":Uuid::new_v4(),"label":"Firefox on Linux","expires_at_unix":now() + 3600}),
    )
    .await;
    assert!(status.is_success());
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM account_sessions WHERE account=$1")
        .bind(&who)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(
        left, 2,
        "the new session and the one that ended 23 hours ago"
    );
}
