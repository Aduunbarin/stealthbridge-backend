//! Blind-signed relay tokens (#63), over HTTP and against PostgreSQL: what is
//! stored can't connect a spent token to who it was issued to, and a token
//! works once.
use axum::{routing::post, serve, Json, Router};
use blind_rsa_signatures::{
    BlindMessage, BlindSignature, BlindingResult, DefaultRng, PublicKeySha384PSSDeterministic,
    Secret,
};
use hmac::{Hmac, Mac};
use reqwest::{Client, Response};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use stealthbridge_backend::{
    relay_tokens::{self, ISSUE_PATH, KEY_PATH, MAX_BATCH, MAX_PER_ACCOUNT_DAY, TOKEN_HEADER},
    relayer::TESTNET_PASSPHRASE,
    server::{router, AppState},
};
use uuid::Uuid;

const SECRET: &str = "isolated-ci-relay-tokens-bridge-secret-32-bytes";
const LEASE: &str = "/v1/relay/private/lease";
const IP: &str = "203.0.113.45";
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

struct Ci {
    db: PgPool,
    base: String,
}
impl Ci {
    async fn start() -> Self {
        let db = PgPool::connect(&std::env::var("DATABASE_URL").expect("isolated CI PostgreSQL"))
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        for table in [
            "relay_token_keys CASCADE",
            "relay_token_issuance",
            "private_relay_leases",
            "private_relay_jobs",
        ] {
            sqlx::query(&format!("TRUNCATE {table}"))
                .execute(&db)
                .await
                .unwrap();
        }
        // Testnet's passphrase, but no ledger: funding a channel then fails
        // after the lease, which these tests don't need.
        let rpc = Router::new()
            .route(
                "/rpc",
                post(|Json(req): Json<Value>| async move {
                    let result = match req["method"].as_str() {
                        Some("getNetwork") => json!({ "passphrase": TESTNET_PASSPHRASE }),
                        _ => json!({ "entries": [], "latestLedger": 1 }),
                    };
                    Json(json!({ "jsonrpc": "2.0", "id": "stealthbridge-observer", "result": result }))
                }),
            )
            .route("/friendbot", axum::routing::get(|| async { "ok" }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { serve(l, rpc).await.unwrap() });
        let relayer =
            stellar_strkey::Unredacted(&stellar_strkey::ed25519::PrivateKey([7u8; 32])).to_string();
        for (name, value) in [
            ("STEALTHBRIDGE_ALLOW_LOCAL_NETWORK", "true"),
            ("STELLAR_RPC_URL", &format!("{node}/rpc")),
            ("STEALTHBRIDGE_FRIENDBOT_URL", &format!("{node}/friendbot")),
            ("STEALTHBRIDGE_RELAYER_SECRET", relayer.as_str()),
            ("STEALTHBRIDGE_PRIVATE_RELAY_CHANNELS", "2"),
            ("STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET", SECRET),
        ] {
            std::env::set_var(name, value);
        }
        let app = router(AppState::from_env().await.unwrap());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { serve(l, app).await.unwrap() });
        Self { db, base }
    }

    async fn key(&self) -> (String, PublicKeySha384PSSDeterministic) {
        let key: Value = Client::new()
            .get(format!("{}{KEY_PATH}", self.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(key["n"].as_str().unwrap().len(), 512);
        assert_eq!(key["e"], "010001");
        let der: Vec<u8> =
            sqlx::query_scalar("SELECT public_der FROM relay_token_keys WHERE key_id = $1")
                .bind(key["keyId"].as_str().unwrap())
                .fetch_one(&self.db)
                .await
                .unwrap();
        let public = PublicKeySha384PSSDeterministic::from_der(&der).unwrap();
        (key["keyId"].as_str().unwrap().to_owned(), public)
    }

    /// The BFF's signed request for `who`.
    async fn issue(&self, who: &str, key_id: &str, blinded: &[String]) -> Response {
        let body = json!({ "keyId": key_id, "blinded": blinded }).to_string();
        let (stamp, nonce) = (now(), Uuid::new_v4());
        let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(
            format!(
                "stealthbridge-relay-tokens-v1\nPOST\n{ISSUE_PATH}\n{who}\n{stamp}\n{nonce}\n{}\n",
                hex::encode(Sha256::digest(body.as_bytes()))
            )
            .as_bytes(),
        );
        Client::new()
            .post(format!("{}{ISSUE_PATH}", self.base))
            .header("x-stealthbridge-account", who)
            .header("x-stealthbridge-issued-at", stamp.to_string())
            .header("x-stealthbridge-nonce", nonce.to_string())
            .header("x-stealthbridge-client-ip", IP)
            .header(
                "x-stealthbridge-signature",
                hex::encode(mac.finalize().into_bytes()),
            )
            .body(body)
            .send()
            .await
            .unwrap()
    }

    /// One token for `who`, and everything the server saw while issuing it.
    async fn token(&self, who: &str) -> (String, [String; 2]) {
        let (key_id, key) = self.key().await;
        let nonce: [u8; 32] = Sha256::digest(Uuid::new_v4().as_bytes()).into();
        let message = [b"stealthbridge-relay-token-v1\n".as_slice(), &nonce].concat();
        let BlindingResult {
            blind_message: BlindMessage(blind_message),
            secret: Secret(secret),
            ..
        } = key.blind(&mut DefaultRng, &message).unwrap();
        let blinded = hex::encode(&blind_message);
        let res = self
            .issue(who, &key_id, std::slice::from_ref(&blinded))
            .await;
        assert_eq!(res.status(), 200);
        let reply: Value = res.json().await.unwrap();
        let blind_signature = reply["signatures"][0].as_str().unwrap().to_owned();
        let signature = key
            .finalize(
                &BlindSignature(hex::decode(&blind_signature).unwrap()),
                &BlindingResult {
                    blind_message: BlindMessage(blind_message),
                    secret: Secret(secret),
                    msg_randomizer: None,
                },
                &message,
            )
            .unwrap();
        let token = format!(
            "v1.{key_id}.{}.{}",
            hex::encode(nonce),
            hex::encode(signature.0)
        );
        (token, [blinded, blind_signature])
    }

    /// As the app's page calls it: no session, no cookie, no BFF signature.
    async fn lease(&self, token: &str) -> (u16, Value) {
        let res = Client::new()
            .post(format!("{}{LEASE}", self.base))
            .header(TOKEN_HEADER, token)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(res.headers()["access-control-allow-origin"], "*");
        (
            res.status().as_u16(),
            res.json().await.unwrap_or(Value::Null),
        )
    }

    /// Every row of every table, as text.
    async fn everything_stored(&self) -> String {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::text FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'",
        )
        .fetch_all(&self.db)
        .await
        .unwrap();
        let mut all = String::new();
        for t in tables {
            let rows: Vec<String> =
                sqlx::query_scalar(&format!("SELECT row_to_json(t)::text FROM \"{t}\" t"))
                    .fetch_all(&self.db)
                    .await
                    .unwrap();
            all.push_str(&format!("{t}: {}\n", rows.join("\n")));
        }
        all
    }
}

#[tokio::test]
async fn a_spent_token_cannot_be_linked_to_the_session_it_was_issued_to() {
    let _guard = ONE_AT_A_TIME.lock().await;
    let ci = Ci::start().await;
    let (alice, bob) = (account(), account());
    let (token, seen_for_alice) = ci.token(&alice).await;
    let (_unspent, seen_for_bob) = ci.token(&bob).await;
    let issued = ci.everything_stored().await;

    let (status, lease) = ci.lease(&token).await;
    assert_eq!(status, 200, "{lease}");

    // What the server saw when it issued the token is not in the token, and
    // was stored for nobody.
    let stored = ci.everything_stored().await;
    for seen in seen_for_alice.iter().chain(&seen_for_bob) {
        assert!(!token.contains(seen.as_str()));
        assert!(!stored.contains(seen.as_str()));
    }
    // Nor are the accounts, the IP address, the nonce or the signature.
    let parts: Vec<&str> = token.split('.').collect();
    for secretive in [alice.as_str(), &bob, IP, parts[2], parts[3]] {
        assert!(!stored.contains(secretive), "{secretive}");
    }
    // Spending changed nothing in what issuance stored, and what it added
    // names no one: the hash was never stored while issuing.
    let hash = hex::encode(Sha256::digest(
        [
            b"stealthbridge-relay-token-v1\n".as_slice(),
            &hex::decode(parts[2]).unwrap(),
        ]
        .concat(),
    ));
    assert!(!issued.contains(&hash) && stored.contains(&hash));
    let counters = |all: &str| {
        all.split("relay_token_issuance: ")
            .nth(1)
            .unwrap()
            .split("\n\n")
            .next()
            .unwrap()
            .lines()
            .take_while(|l| l.starts_with('{'))
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(counters(&issued).len(), 3, "two accounts and one IP");
    assert_eq!(counters(&issued), counters(&stored));

    // A new column here (a time, an account) must be justified in
    // PRIVACY-MODEL.md first: it could connect the two sides.
    for (table, allowed) in [
        (
            "relay_token_keys",
            "key_id,public_der,sealed_private_der,week",
        ),
        ("relay_token_issuance", "bucket,day,issued"),
        ("relay_tokens_spent", "key_id,token_hash"),
    ] {
        let columns: String = sqlx::query_scalar("SELECT string_agg(column_name, ',' ORDER BY column_name COLLATE \"C\") FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1")
            .bind(table)
            .fetch_one(&ci.db)
            .await
            .unwrap();
        assert_eq!(columns, allowed, "{table}");
    }
}

#[tokio::test]
async fn a_token_works_once_and_only_if_we_signed_it() {
    let _guard = ONE_AT_A_TIME.lock().await;
    let ci = Ci::start().await;
    let (token, _) = ci.token(&account()).await;

    // Forged, altered, malformed and unknown-key tokens.
    let parts: Vec<&str> = token.split('.').collect();
    let other_nonce = format!("v1.{}.{}.{}", parts[1], "ab".repeat(32), parts[3]);
    let no_signature = format!("v1.{}.{}.{}", parts[1], parts[2], "00".repeat(256));
    for bad in [
        &other_nonce,
        &no_signature,
        "x",
        "v1...",
        &token[..token.len() - 2],
    ] {
        let (status, body) = ci.lease(bad).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (401, Some("TOKEN_INVALID")),
            "{bad}"
        );
    }
    let unknown = token.replace(parts[1], "0123456789abcdef");
    assert_eq!(ci.lease(&unknown).await.1["error"], "TOKEN_EXPIRED");

    // Ten at once: one lease.
    let tries = (0..10).map(|_| ci.lease(&token));
    let mut results = vec![];
    for r in futures_join(tries).await {
        results.push(r);
    }
    let leased: Vec<_> = results.iter().filter(|r| r.0 == 200).collect();
    assert_eq!(leased.len(), 1, "{results:?}");
    assert!(results
        .iter()
        .filter(|r| r.0 != 200)
        .all(|r| r.0 == 409 && r.1["error"] == "TOKEN_SPENT"));
    assert_eq!(ci.lease(&token).await.0, 409);

    // The same token doesn't pay for a passkey account's fee either.
    let mut tx = ci.db.begin().await.unwrap();
    let again = relay_tokens::spend(&mut tx, &token, now()).await;
    assert_eq!(again.unwrap_err().0, "TOKEN_SPENT");
    drop(tx);

    // Signing goes by the secret lease token: a guess gets nothing.
    let channel = leased[0].1["channel"].as_str().unwrap();
    let sign = |lease_token: String| {
        Client::new()
            .post(format!("{}/v1/relay/private/sign", ci.base))
            .json(&json!({"channel": channel, "leaseToken": lease_token, "idempotencyKey": "k", "transaction": "AAAA"}))
            .send()
    };
    let refused: Value = sign("0".repeat(64)).await.unwrap().json().await.unwrap();
    assert!(
        refused["error"] == "INVALID_XDR" || refused["error"] == "LEASE_INVALID",
        "{refused}"
    );

    // No token and no session: nothing.
    let res = Client::new()
        .post(format!("{}{LEASE}", ci.base))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);

    // When every channel is leased the token is kept for later.
    let (second, _) = ci.token(&account()).await;
    assert_eq!(ci.lease(&second).await.0, 200);
    let (third, _) = ci.token(&account()).await;
    assert_eq!(ci.lease(&third).await.1["error"], "RELAY_BUSY");
    sqlx::query("UPDATE private_relay_leases SET leased_until = now() - interval '1 second'")
        .execute(&ci.db)
        .await
        .unwrap();
    assert_eq!(ci.lease(&third).await.0, 200);

    // Tokens expire with their key, the week after it stops issuing.
    let (fourth, _) = ci.token(&account()).await;
    let week = 7 * 86_400;
    for (at, expected) in [
        (now() + week, Ok(())),
        (now() + 2 * week, Err("TOKEN_EXPIRED")),
    ] {
        let mut tx = ci.db.begin().await.unwrap();
        let spent = relay_tokens::spend(&mut tx, &fourth, at).await;
        assert_eq!(spent.map(|_| ()).map_err(|e| e.0), expected);
    }
}

#[tokio::test]
async fn issuing_is_limited_per_account_and_day() {
    let _guard = ONE_AT_A_TIME.lock().await;
    let ci = Ci::start().await;
    let (who, (key_id, key)) = (account(), ci.key().await);
    let blinded = hex::encode(key.blind(&mut DefaultRng, b"x").unwrap().blind_message.0);
    let batch = vec![blinded.clone(); MAX_BATCH];
    for _ in 0..MAX_PER_ACCOUNT_DAY as usize / MAX_BATCH {
        assert_eq!(ci.issue(&who, &key_id, &batch).await.status(), 200);
    }
    assert_eq!(ci.issue(&who, &key_id, &batch[..1]).await.status(), 429);
    assert_eq!(
        ci.issue(&account(), &key_id, &batch[..1]).await.status(),
        200
    );
    let too_many = vec![blinded; MAX_BATCH + 1];
    assert_eq!(ci.issue(&account(), &key_id, &too_many).await.status(), 400);
    assert_eq!(
        ci.issue(&account(), "0123456789abcdef", &batch[..1])
            .await
            .status(),
        409
    );
}

async fn futures_join<F: std::future::Future>(all: impl Iterator<Item = F>) -> Vec<F::Output> {
    let mut pinned: Vec<_> = all.map(|f| (Box::pin(f), None)).collect();
    std::future::poll_fn(|cx| {
        let mut waiting = false;
        for (f, out) in &mut pinned {
            if out.is_none() {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(v) => *out = Some(v),
                    std::task::Poll::Pending => waiting = true,
                }
            }
        }
        if waiting {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    pinned.into_iter().map(|(_, v)| v.unwrap()).collect()
}
