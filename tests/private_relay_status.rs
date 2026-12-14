//! GET /v1/relay/private/status against a mock Stellar RPC and PostgreSQL:
//! counts and XLM amounts only, never a channel address.
use axum::{routing::post, serve, Json, Router};
use reqwest::Client;
use serde_json::{json, Value};
use stealthbridge_backend::{
    private_relay::channel_key,
    relayer::{relayer_key, TESTNET_PASSPHRASE},
    server::{router, AppState},
};
use stellar_xdr::{
    AccountEntry, AccountEntryExt, AccountId, LedgerEntryData, LedgerKey, Limits, PublicKey,
    ReadXdr, SequenceNumber, Thresholds, Uint256, WriteXdr,
};

use stealthbridge_backend::relayer::b64;

fn account_entry(key: [u8; 32], balance: i64) -> String {
    let data = LedgerEntryData::Account(AccountEntry {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key))),
        balance,
        seq_num: SequenceNumber(1),
        num_sub_entries: 0,
        inflation_dest: None,
        flags: 0,
        home_domain: Default::default(),
        thresholds: Thresholds([1, 0, 0, 0]),
        signers: Default::default(),
        ext: AccountEntryExt::V0,
    });
    b64(&data.to_xdr(Limits::none()).unwrap())
}

#[tokio::test]
async fn status_reports_counts_and_spend_without_addresses() {
    let secret =
        stellar_strkey::Unredacted(&stellar_strkey::ed25519::PrivateKey([7u8; 32])).to_string();
    let relayer = relayer_key(secret.as_str()).unwrap();
    let ch: Vec<[u8; 32]> = (0..3)
        .map(|i| channel_key(&relayer, i).verifying_key().to_bytes())
        .collect();
    let balances = vec![(ch[0], 50_000_000_000i64), (ch[1], 500_000_000)]; // 5,000 and 50 XLM; channel 2 missing

    let rpc = Router::new().route(
        "/rpc",
        post(move |Json(req): Json<Value>| {
            let balances = balances.clone();
            async move {
                let result = match req["method"].as_str() {
                    Some("getNetwork") => json!({ "passphrase": TESTNET_PASSPHRASE }),
                    Some("getLedgerEntries") => {
                        let mut entries = vec![];
                        for k in req["params"]["keys"].as_array().unwrap() {
                            let raw = base64_decode(k.as_str().unwrap());
                            let LedgerKey::Account(a) =
                                LedgerKey::from_xdr(&raw, Limits::none()).unwrap()
                            else {
                                panic!("account keys only")
                            };
                            let AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(id))) =
                                a.account_id;
                            if let Some((_, bal)) = balances.iter().find(|(k, _)| *k == id) {
                                entries.push(json!({ "key": k, "xdr": account_entry(id, *bal) }));
                            }
                        }
                        json!({ "entries": entries, "latestLedger": 1 })
                    }
                    _ => json!({}),
                };
                Json(json!({ "jsonrpc": "2.0", "id": "stealthbridge-observer", "result": result }))
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_url = format!("http://{}/rpc", l.local_addr().unwrap());
    tokio::spawn(async move { serve(l, rpc).await.unwrap() });

    let db = sqlx::PgPool::connect(&std::env::var("DATABASE_URL").expect("CI PostgreSQL"))
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&db).await.unwrap();
    sqlx::query("DELETE FROM private_relay_jobs")
        .execute(&db)
        .await
        .unwrap();
    for (i, age) in [("a", "1 hour"), ("b", "2 hours"), ("old", "3 days")] {
        sqlx::query(
            "INSERT INTO private_relay_jobs (session_hash, ip_hash, idempotency_key, channel, tx_hash, fee, status, created_at)
             VALUES ('s', 'i', $1, 'c', $1, 12500000, 'signed', now() - $2::interval)",
        )
        .bind(i)
        .bind(age)
        .execute(&db)
        .await
        .unwrap();
    }

    std::env::set_var("STEALTHBRIDGE_ALLOW_LOCAL_NETWORK", "true");
    std::env::set_var("STELLAR_RPC_URL", &rpc_url);
    std::env::set_var("STEALTHBRIDGE_RELAYER_SECRET", secret.as_str());
    std::env::set_var("STEALTHBRIDGE_PRIVATE_RELAY_CHANNELS", "3");
    std::env::set_var("STEALTHBRIDGE_PRIVATE_RELAY_DAILY_BUDGET", "10000000000");
    let app = router(AppState::from_env().await.unwrap());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { serve(l, app).await.unwrap() });

    let response = Client::new()
        .get(format!("{base}/v1/relay/private/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let text = response.text().await.unwrap();
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["configured"], true);
    assert_eq!(body["network"], "testnet");
    assert_eq!(body["channels"], 3);
    assert_eq!(body["channelsBelowThreshold"], 2); // 50 XLM and the missing one
    assert_eq!(body["lowestChannelBalanceXlm"], 0.0);
    assert_eq!(body["spentLast24hXlm"], 2.5); // the 3-day-old job is outside the day
    assert_eq!(body["dailyBudgetXlm"], 1000.0);
    for k in &ch {
        let address = stellar_strkey::ed25519::PublicKey(*k).to_string();
        assert!(!text.contains(address.as_str()), "a channel address leaked");
    }
}

fn base64_decode(s: &str) -> Vec<u8> {
    let t = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut out, mut acc, mut bits) = (vec![], 0u32, 0);
    for c in s.bytes().filter(|c| *c != b'=') {
        acc = (acc << 6) | t.iter().position(|x| *x == c).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}
