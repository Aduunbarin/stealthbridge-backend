//! POST /v1/relay/private/top-up against a mock Stellar RPC and Friendbot.
use axum::{
    routing::{get, post},
    serve, Json, Router,
};
use reqwest::Client;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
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

const CRON: &str = "cron-secret-for-the-top-up-test-0123456789";

#[tokio::test]
async fn top_up_funds_only_channels_under_the_threshold_and_only_for_the_cron_secret() {
    let secret =
        stellar_strkey::Unredacted(&stellar_strkey::ed25519::PrivateKey([7u8; 32])).to_string();
    let relayer = relayer_key(secret.as_str()).unwrap();
    let ch: Vec<[u8; 32]> = (0..3)
        .map(|i| channel_key(&relayer, i).verifying_key().to_bytes())
        .collect();
    // Channel 0: 5,000 XLM. Channel 1: 50 XLM (low). Channel 2: does not exist.
    let known = vec![(ch[0], 50_000_000_000i64), (ch[1], 500_000_000)];
    let friendbot_hits = Arc::new(AtomicUsize::new(0));
    let sends = Arc::new(AtomicUsize::new(0));

    let (s2, k2) = (sends.clone(), known.clone());
    let missing = ch[2];
    let rpc = Router::new().route(
        "/rpc",
        post(move |Json(req): Json<Value>| {
            let (sends, known) = (s2.clone(), k2.clone());
            async move {
                let result = match req["method"].as_str() {
                    Some("getNetwork") => json!({ "passphrase": TESTNET_PASSPHRASE }),
                    Some("sendTransaction") => {
                        sends.fetch_add(1, Ordering::SeqCst);
                        json!({ "status": "PENDING" })
                    }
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
                            if id == missing {
                                continue;
                            }
                            // Unknown accounts are the throwaway Friendbot accounts.
                            let bal = known
                                .iter()
                                .find(|(k, _)| *k == id)
                                .map_or(100_000_000_000, |(_, b)| *b);
                            entries.push(json!({ "key": k, "xdr": account_entry(id, bal) }));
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

    let hits = friendbot_hits.clone();
    let friendbot = Router::new().route(
        "/",
        get(move || {
            let hits = hits.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                "ok"
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let friendbot_url = format!("http://{}/", l.local_addr().unwrap());
    tokio::spawn(async move { serve(l, friendbot).await.unwrap() });

    std::env::set_var("STEALTHBRIDGE_ALLOW_LOCAL_NETWORK", "true");
    std::env::set_var("STELLAR_RPC_URL", &rpc_url);
    std::env::set_var("STEALTHBRIDGE_FRIENDBOT_URL", &friendbot_url);
    std::env::set_var("STEALTHBRIDGE_RELAYER_SECRET", secret.as_str());
    std::env::set_var("STEALTHBRIDGE_PRIVATE_RELAY_CHANNELS", "3");
    std::env::set_var("CRON_SECRET", CRON);
    let app = router(AppState::from_env().await.unwrap());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/relay/private/top-up", l.local_addr().unwrap());
    tokio::spawn(async move { serve(l, app).await.unwrap() });
    let http = Client::new();

    // Without the secret, or with the wrong one: refused, nothing funded.
    assert_eq!(http.post(&url).send().await.unwrap().status(), 401);
    assert_eq!(
        http.post(&url)
            .bearer_auth("wrong-secret-wrong-secret-wrong-secret")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    // Not Testnet: refused before any call to Friendbot.
    std::env::set_var("STEALTHBRIDGE_NETWORK", "mainnet");
    assert_eq!(
        http.post(&url)
            .bearer_auth(CRON)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    std::env::remove_var("STEALTHBRIDGE_NETWORK");
    assert_eq!(friendbot_hits.load(Ordering::SeqCst), 0);

    let response = http.post(&url).bearer_auth(CRON).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let text = response.text().await.unwrap();
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        body,
        json!({ "channels": 3, "alreadyFunded": 1, "toppedUp": 2, "failed": 0 })
    );
    // The missing channel: one Friendbot call. The low channel: one throwaway
    // account from Friendbot, merged into it with one transaction.
    assert_eq!(friendbot_hits.load(Ordering::SeqCst), 2);
    assert_eq!(sends.load(Ordering::SeqCst), 1);
    for k in &ch {
        let address = stellar_strkey::ed25519::PublicKey(*k).to_string();
        assert!(!text.contains(address.as_str()));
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
