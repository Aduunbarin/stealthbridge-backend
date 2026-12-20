//! Who may do what to payout requests, payment records, anchor transfers and
//! organisation reviews, against PostgreSQL.
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use stealthbridge_backend::{
    anchor_transfers::{self, Report},
    business_payouts::{act, list, Action, PayoutError},
    organization_review::{decide, waiting, Review},
    platform_payments::{authenticate, create, find, submitted, NewPayment},
};
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;
const WEEK: i64 = 7 * 86_400;

async fn db() -> PgPool {
    let db = PgPool::connect(&std::env::var("DATABASE_URL").expect("isolated CI PostgreSQL"))
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&db).await.unwrap();
    db
}
fn account() -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    stellar_strkey::ed25519::PublicKey(bytes)
        .to_string()
        .to_string()
}
async fn org(db: &PgPool, status: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO organizations(id,display_name,status) VALUES($1,'CI',$2)")
        .bind(id)
        .bind(status)
        .execute(db)
        .await
        .unwrap();
    id
}
async fn member(db: &PgPool, org: Uuid, role: &str) -> String {
    let who = account();
    sqlx::query("INSERT INTO organization_members(organization_id,subject,role) VALUES($1,$2,$3)")
        .bind(org)
        .bind(&who)
        .bind(role)
        .execute(db)
        .await
        .unwrap();
    who
}
fn action(value: serde_json::Value) -> Action {
    serde_json::from_value(value).unwrap()
}

#[tokio::test]
async fn payouts_need_a_second_person_and_move_one_way() {
    let db = db().await;
    let o = org(&db, "active").await;
    let (maker, approver, boss, viewer) = (
        member(&db, o, "operator").await,
        member(&db, o, "approver").await,
        member(&db, o, "owner").await,
        member(&db, o, "viewer").await,
    );
    let run = |who: String, at: i64, a: serde_json::Value| {
        let db = db.clone();
        async move { act(&db, &who, Uuid::new_v4(), &action(a), at).await }
    };
    let ids: Vec<Uuid> = (0..4).map(|_| Uuid::new_v4()).collect();
    let item = |id: &Uuid| json!({"id":id,"recipient":account(),"asset":"EURC","amount":"25000000","reference":"INV-1"});
    let create = json!({"action":"create","organization_id":o,"items":ids.iter().map(item).collect::<Vec<_>>()});
    for who in [&approver, &viewer, &account()] {
        assert_eq!(
            run(who.clone(), NOW, create.clone()).await,
            Err(PayoutError::Forbidden)
        );
    }
    assert!(run(maker.clone(), NOW, create.clone()).await.is_ok());
    assert_eq!(
        run(maker.clone(), NOW, create).await,
        Err(PayoutError::Conflict),
        "same ids"
    );

    let on = |name: &str, ids: &[Uuid]| json!({"action":name,"organization_id":o,"ids":ids});
    // Not the maker, not an operator or viewer, not another organisation.
    assert_eq!(
        run(maker.clone(), NOW, on("approve", &ids[..1])).await,
        Err(PayoutError::Forbidden)
    );
    assert_eq!(
        run(viewer, NOW, on("approve", &ids[..1])).await,
        Err(PayoutError::Forbidden)
    );
    let elsewhere = org(&db, "active").await;
    let stranger = member(&db, elsewhere, "owner").await;
    assert_eq!(
        run(stranger.clone(), NOW, on("approve", &ids[..1])).await,
        Err(PayoutError::Forbidden)
    );
    let theirs = json!({"action":"approve","organization_id":elsewhere,"ids":&ids[..1]});
    assert_eq!(run(stranger, NOW, theirs).await, Err(PayoutError::Conflict));
    // An owner can't approve what they asked for either.
    let own = Uuid::new_v4();
    run(
        boss.clone(),
        NOW,
        json!({"action":"create","organization_id":o,"items":[item(&own)]}),
    )
    .await
    .unwrap();
    assert_eq!(
        run(boss.clone(), NOW, on("approve", &[own])).await,
        Err(PayoutError::Forbidden)
    );

    // One decision each; a list with a decided payout changes nothing.
    run(approver.clone(), NOW, on("approve", &ids[..1]))
        .await
        .unwrap();
    assert_eq!(
        run(boss.clone(), NOW, on("reject", &ids[..2])).await,
        Err(PayoutError::Conflict)
    );
    run(boss.clone(), NOW, on("reject", &ids[1..2]))
        .await
        .unwrap();
    assert_eq!(
        run(approver.clone(), NOW, on("cancel", &ids[2..3])).await,
        Err(PayoutError::Forbidden)
    );
    run(maker.clone(), NOW, on("cancel", &ids[2..3]))
        .await
        .unwrap();
    assert_eq!(
        run(approver.clone(), NOW + WEEK, on("approve", &ids[3..])).await,
        Err(PayoutError::Conflict),
        "expired"
    );

    // A nonce works once.
    let nonce = Uuid::new_v4();
    let again = action(on("reject", &[own]));
    act(&db, &approver, nonce, &again, NOW).await.unwrap();
    assert_eq!(
        act(&db, &approver, nonce, &again, NOW).await,
        Err(PayoutError::Conflict)
    );

    // Only the approver names the transaction, and that isn't "sent".
    let hash = hex::encode(Sha256::digest(ids[0].as_bytes()));
    let sent = |id: &Uuid| json!({"action":"submitted","organization_id":o,"id":id,"tx_hash":hash});
    assert_eq!(
        run(boss, NOW, sent(&ids[0])).await,
        Err(PayoutError::Conflict)
    );
    assert_eq!(
        run(approver.clone(), NOW, sent(&ids[1])).await,
        Err(PayoutError::Conflict),
        "rejected"
    );
    run(approver.clone(), NOW, sent(&ids[0])).await.unwrap();
    let statuses = serde_json::to_value(list(&db, o, NOW + WEEK).await.unwrap()).unwrap();
    let status = |id: &Uuid| {
        statuses
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == json!(id))
            .unwrap()["status"]
            .clone()
    };
    assert_eq!(
        [
            status(&ids[0]),
            status(&ids[1]),
            status(&ids[2]),
            status(&ids[3])
        ],
        ["submitted", "rejected", "cancelled", "expired"]
    );
    // Nobody can mark a payout sent without a ledger number, even in SQL.
    assert!(
        sqlx::query("UPDATE business_payouts SET status='sent' WHERE id=$1")
            .bind(ids[0])
            .execute(&db)
            .await
            .is_err()
    );
    // It can be replaced only once it clearly didn't reach the ledger.
    let other = json!({"action":"submitted","organization_id":o,"id":ids[0],"tx_hash":hex::encode(Sha256::digest(ids[1].as_bytes()))});
    assert_eq!(
        run(approver.clone(), NOW + 60, other.clone()).await,
        Err(PayoutError::Conflict)
    );
    assert!(run(approver, NOW + 601, other).await.is_ok());
}

#[tokio::test]
async fn payment_records_are_idempotent_and_belong_to_their_key() {
    let db = db().await;
    let mut keys = vec![];
    for scope in ["api:testnet", "api:testnet", "read-nothing"] {
        let (o, id) = (org(&db, "active").await, Uuid::new_v4());
        let key = format!(
            "sb_test_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        sqlx::query("INSERT INTO business_api_credentials(organization_id,id,label,scopes,key_prefix,secret_sha256,created_by,created_at_unix) VALUES($1,$2,'CI',$3,'sb_test_12345678',$4,$5,$6)")
            .bind(o).bind(id).bind(scope).bind(hex::encode(Sha256::digest(&key))).bind(account()).bind(NOW)
            .execute(&db).await.unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {key}").parse().unwrap());
        keys.push((headers, o, id));
    }
    let a = authenticate(&db, &keys[0].0).await.unwrap().unwrap();
    let b = authenticate(&db, &keys[1].0).await.unwrap().unwrap();
    assert_eq!(a, (keys[0].1, keys[0].2));
    assert!(
        authenticate(&db, &keys[2].0).await.unwrap().is_none(),
        "wrong scope"
    );

    let new = |id, reference: &str| NewPayment {
        id,
        asset: "USDC".into(),
        reference: reference.into(),
    };
    let id = Uuid::new_v4();
    assert!(create(&db, a, &new(id, "order-1"), NOW).await.unwrap().1);
    let (same, fresh) = create(&db, a, &new(id, "order-1"), NOW + 5).await.unwrap();
    assert!(!fresh && same.created_at_unix == NOW);
    assert_eq!(
        create(&db, a, &new(id, "order-2"), NOW).await.unwrap_err(),
        PayoutError::Conflict
    );
    assert!(
        find(&db, b.0, id, NOW).await.unwrap().is_none(),
        "another tenant"
    );
    let hash = hex::encode(Sha256::digest(id.as_bytes()));
    assert_eq!(
        submitted(&db, b.0, id, &hash, NOW).await,
        Err(PayoutError::Conflict)
    );
    assert_eq!(submitted(&db, a.0, id, &hash, NOW).await, Ok(true));
    assert_eq!(
        submitted(&db, a.0, id, &hash, NOW).await,
        Ok(false),
        "a retry"
    );
    assert_eq!(
        submitted(&db, a.0, id, &"f".repeat(64), NOW).await,
        Err(PayoutError::Conflict)
    );

    sqlx::query("UPDATE business_api_credentials SET revoked_at_unix=$2 WHERE id=$1")
        .bind(a.1)
        .bind(NOW)
        .execute(&db)
        .await
        .unwrap();
    assert!(
        authenticate(&db, &keys[0].0).await.unwrap().is_none(),
        "revoked"
    );
    sqlx::query("UPDATE organizations SET status='suspended' WHERE id=$1")
        .bind(b.0)
        .execute(&db)
        .await
        .unwrap();
    assert!(
        authenticate(&db, &keys[1].0).await.unwrap().is_none(),
        "suspended"
    );
}

#[tokio::test]
async fn anchor_transfers_keep_their_identity_and_stay_finished() {
    let db = db().await;
    let (who, id) = (account(), Uuid::new_v4());
    let r = |status: &str, tx: &str, organization_id| Report {
        id,
        organization_id,
        anchor_domain: "testanchor.stellar.org".into(),
        anchor_transaction_id: tx.into(),
        kind: "withdrawal".into(),
        status: status.into(),
    };
    let send = |r: Report| {
        let (db, who) = (db.clone(), who.clone());
        async move { anchor_transfers::report(&db, &who, Uuid::new_v4(), &r, NOW).await }
    };
    let o = org(&db, "active").await;
    assert_eq!(
        send(r("started", "t-1", Some(o))).await,
        Err(PayoutError::Forbidden),
        "not a member"
    );
    assert_eq!(
        send(r("paid", "t-1", None)).await,
        Err(PayoutError::Invalid)
    );
    assert_eq!(send(r("started", "t-1", None)).await, Ok(true));
    assert_eq!(send(r("started", "t-1", None)).await, Ok(false));
    assert_eq!(
        send(r("processing", "t-2", None)).await,
        Err(PayoutError::Conflict)
    );
    assert_eq!(send(r("completed", "t-1", None)).await, Ok(true));
    assert_eq!(
        send(r("started", "t-1", None)).await,
        Err(PayoutError::Conflict)
    );
    assert_eq!(anchor_transfers::list(&db, &who).await.unwrap().len(), 1);
    assert!(anchor_transfers::list(&db, &account())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn reviews_are_single_decisions_by_outsiders() {
    let db = db().await;
    let o = org(&db, "pending").await;
    let insider = member(&db, o, "viewer").await;
    sqlx::query("UPDATE organization_members SET revoked_at=now() WHERE subject=$1")
        .bind(&insider)
        .execute(&db)
        .await
        .unwrap();
    let operator = account();
    let r = |organization_id, decision: &str| Review {
        id: Uuid::new_v4(),
        organization_id,
        decision: decision.into(),
        reason: "Register checked".into(),
    };
    assert!(waiting(&db)
        .await
        .unwrap()
        .iter()
        .any(|w| w.organization_id == o));
    assert_eq!(
        decide(&db, &insider, &r(o, "activated"), NOW).await,
        Err(PayoutError::Forbidden)
    );
    assert_eq!(
        decide(&db, &operator, &r(o, "suspended"), NOW).await,
        Err(PayoutError::Conflict)
    );
    let first = r(o, "activated");
    assert_eq!(decide(&db, &operator, &first, NOW).await, Ok(()));
    assert_eq!(
        decide(&db, &operator, &first, NOW).await,
        Err(PayoutError::Conflict)
    );
    assert_eq!(
        decide(&db, &operator, &r(o, "suspended"), NOW).await,
        Ok(())
    );
    let refused = org(&db, "pending").await;
    assert_eq!(
        decide(&db, &operator, &r(refused, "rejected"), NOW).await,
        Ok(())
    );
    assert_eq!(
        decide(&db, &operator, &r(refused, "activated"), NOW).await,
        Err(PayoutError::Conflict)
    );
    assert!(!waiting(&db)
        .await
        .unwrap()
        .iter()
        .any(|w| w.organization_id == refused));
}
