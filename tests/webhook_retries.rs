//! Webhook retries, dead letters and manual redelivery against PostgreSQL.
//! Outcomes are scripted through the sender; the HTTP routes use the real one,
//! whose `.invalid` endpoints fail at DNS. One test at a time: a retry run
//! takes due events of every organisation.
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, Response, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::sync::{Arc, Mutex};
use stealthbridge_backend::{
    server::{router, AppState},
    webhook_delivery::{self as hooks, Attempt, Outcome, MAX_ATTEMPTS},
};
use uuid::Uuid;

const SECRET: &str = "isolated-ci-webhook-retries-bridge-secret-32bytes";
const CRON: &str = "isolated-ci-webhook-retries-cron-secret-32bytes";
const FAILED: &str = "/v1/business/webhooks/failed";
const EVENT: &str = "api_credential.revoked";
const HOUR: i64 = 3600;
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

fn answered(code: u16) -> Outcome {
    let ok = (200..300).contains(&code);
    Outcome {
        status: if ok { "delivered" } else { "failed" },
        http_status: Some(code),
        failure: (!ok).then_some("http_status"),
        duration_ms: 1,
    }
}

/// Answers every request with one status and remembers what was sent.
#[derive(Clone, Default)]
struct Receiver(Arc<Mutex<Vec<Attempt>>>);
impl Receiver {
    fn answers(
        &self,
        code: u16,
    ) -> impl Fn(Attempt) -> std::future::Ready<Outcome> + Clone + Send + Sync + 'static {
        let seen = self.0.clone();
        move |attempt| {
            seen.lock().unwrap().push(attempt);
            std::future::ready(answered(code))
        }
    }
    fn seen(&self) -> Vec<Attempt> {
        self.0.lock().unwrap().clone()
    }
}

struct Ci {
    db: PgPool,
    state: Arc<AppState>,
    base: String,
}
impl Ci {
    async fn start() -> Self {
        let db = PgPool::connect(&std::env::var("DATABASE_URL").expect("isolated CI PostgreSQL"))
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("DELETE FROM business_webhook_queue")
            .execute(&db)
            .await
            .unwrap();
        std::env::set_var("STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET", SECRET);
        std::env::set_var("CRON_SECRET", CRON);
        let state = Arc::new(AppState::from_env().await.unwrap());
        let app = router(AppState::from_env().await.unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { db, state, base }
    }

    /// An organisation with an owner and one enabled endpoint.
    async fn org(&self) -> (Uuid, Uuid, String) {
        let (org, hook, owner, at) = (Uuid::new_v4(), Uuid::new_v4(), account(), now());
        sqlx::query("INSERT INTO organizations(id,display_name,status) VALUES($1,'CI','active')")
            .bind(org)
            .execute(&self.db)
            .await
            .unwrap();
        self.member(org, &owner, "owner").await;
        let secret = hooks::signing_secret(&self.state, org, hook, at).unwrap();
        sqlx::query(
            "INSERT INTO business_webhooks(organization_id,id,endpoint_url,subscribed_events,secret_prefix,secret_sha256,created_by,created_at_unix,updated_at_unix)
             VALUES($1,$2,'https://hooks.ci-receiver.invalid/in','all',$3,$4,$5,$6,$6)",
        )
        .bind(org)
        .bind(hook)
        .bind(&secret[..14])
        .bind(hex::encode(Sha256::digest(secret.as_bytes())))
        .bind(&owner)
        .bind(at)
        .execute(&self.db)
        .await
        .unwrap();
        (org, hook, owner)
    }

    async fn member(&self, org: Uuid, who: &str, role: &str) {
        sqlx::query(
            "INSERT INTO organization_members(organization_id,subject,role) VALUES($1,$2,$3)",
        )
        .bind(org)
        .bind(who)
        .bind(role)
        .execute(&self.db)
        .await
        .unwrap();
    }

    async fn event(&self, org: Uuid, to: &Receiver, code: u16) {
        let data = json!({"id": "marker-in-the-body"});
        hooks::dispatch_with(&self.db, &self.state, org, EVENT, data, to.answers(code)).await;
    }

    async fn run(&self, at: i64, to: &Receiver, code: u16) -> hooks::Run {
        hooks::run_due(&self.db, &self.state, at, to.answers(code))
            .await
            .unwrap()
    }

    /// (state, attempts, next attempt, last failure) of the one queued event.
    async fn queued(&self, hook: Uuid) -> Option<(String, i16, i64, Option<String>)> {
        sqlx::query("SELECT * FROM business_webhook_queue WHERE webhook_id=$1")
            .bind(hook)
            .fetch_optional(&self.db)
            .await
            .unwrap()
            .map(|r| {
                (
                    r.get("state"),
                    r.get("attempts"),
                    r.get("next_attempt_at_unix"),
                    r.get("last_failure"),
                )
            })
    }

    async fn recorded(&self, hook: Uuid) -> Vec<(i16, String)> {
        sqlx::query(
            "SELECT attempt,status FROM business_webhook_deliveries WHERE webhook_id=$1 ORDER BY attempt,status",
        )
        .bind(hook)
        .fetch_all(&self.db)
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get("attempt"), r.get("status")))
        .collect()
    }

    /// The route as the BFF calls it.
    async fn call(&self, method: Method, who: &str, org: Uuid, body: Option<Value>) -> Response {
        let (stamp, body) = (now(), body.map(|b| b.to_string()));
        let (nonce, digest) = match &body {
            None => (String::new(), String::new()),
            Some(b) => (
                Uuid::new_v4().to_string(),
                hex::encode(Sha256::digest(b.as_bytes())),
            ),
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(
            format!("stealthbridge-business-webhooks-v1\n{method}\n{FAILED}\n{who}\n{stamp}\n{nonce}\n{digest}\n")
                .as_bytes(),
        );
        let mut request = Client::new()
            .request(
                method,
                format!("{}{FAILED}?organization_id={org}", self.base),
            )
            .header("x-stealthbridge-account", who)
            .header("x-stealthbridge-issued-at", stamp.to_string())
            .header(
                "x-stealthbridge-signature",
                hex::encode(mac.finalize().into_bytes()),
            );
        if let Some(body) = body {
            request = request.header("x-stealthbridge-nonce", nonce).body(body);
        }
        request.send().await.unwrap()
    }

    async fn failed(&self, who: &str, org: Uuid) -> Value {
        let res = self.call(Method::GET, who, org, None).await;
        assert_eq!(res.status(), 200);
        res.json().await.unwrap()
    }
}

#[tokio::test]
async fn a_failed_event_is_retried_until_the_receiver_is_back() {
    let _guard = ONE_AT_A_TIME.lock().await;
    let ci = Ci::start().await;
    let (org, hook, _) = ci.org().await;
    let receiver = Receiver::default();

    // Delivered at once: nothing is kept.
    ci.event(org, &receiver, 200).await;
    assert_eq!(ci.queued(hook).await, None);

    let at = now();
    ci.event(org, &receiver, 503).await;
    let (state, attempts, next, failure) = ci.queued(hook).await.unwrap();
    assert_eq!((state.as_str(), attempts), ("pending", 1));
    assert_eq!(failure.as_deref(), Some("http_status"));
    assert!((at + 720..=now() + 1080).contains(&next), "{}", next - at);
    // The body is sealed, not readable in the database.
    let sealed: Vec<u8> =
        sqlx::query_scalar("SELECT sealed_body FROM business_webhook_queue WHERE webhook_id=$1")
            .bind(hook)
            .fetch_one(&ci.db)
            .await
            .unwrap();
    assert!(!sealed.windows(6).any(|w| w == b"marker"));

    // Not due yet, then due, then gone.
    assert_eq!(ci.run(at, &receiver, 200).await, hooks::Run::default());
    let run = ci.run(next, &receiver, 200).await;
    assert_eq!((run.attempted, run.delivered, run.dead), (1, 1, 0));
    assert_eq!(ci.queued(hook).await, None);
    assert_eq!(ci.run(next, &receiver, 200).await.attempted, 0);

    // The retry repeats the id and body with a fresh timestamp to sign.
    let seen = receiver.seen();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[1].event_id, seen[2].event_id);
    assert_eq!(seen[1].body, seen[2].body);
    assert_eq!(seen[1].secret, seen[2].secret);
    assert_eq!(seen[2].timestamp, next);
    let recorded = ci.recorded(hook).await;
    let expected = [(1, "delivered"), (1, "failed"), (2, "delivered")];
    assert_eq!(recorded, expected.map(|(n, s)| (n, s.to_owned())));
}

#[tokio::test]
async fn an_event_is_dead_lettered_after_the_last_attempt_and_kept_30_days() {
    let _guard = ONE_AT_A_TIME.lock().await;
    let ci = Ci::start().await;
    let (org, hook, _) = ci.org().await;
    let receiver = Receiver::default();
    ci.event(org, &receiver, 500).await;
    let mut at = now();
    for attempt in 2..=MAX_ATTEMPTS {
        let (state, attempts, next, _) = ci.queued(hook).await.unwrap();
        assert_eq!((state.as_str(), attempts), ("pending", attempt - 1));
        at = next;
        let run = ci.run(at, &receiver, 500).await;
        assert_eq!(
            (run.attempted, run.dead),
            (1, usize::from(attempt == MAX_ATTEMPTS))
        );
    }
    let (state, attempts, _, failure) = ci.queued(hook).await.unwrap();
    assert_eq!((state.as_str(), attempts), ("dead", MAX_ATTEMPTS));
    assert_eq!(failure.as_deref(), Some("http_status"));
    assert_eq!(ci.recorded(hook).await.len(), MAX_ATTEMPTS as usize);

    // Never tried again by itself, and dropped after 30 days.
    assert_eq!(
        ci.run(at + 20 * 24 * HOUR, &receiver, 200).await.attempted,
        0
    );
    assert!(ci.queued(hook).await.is_some());
    ci.run(at + 31 * 24 * HOUR, &receiver, 200).await;
    assert_eq!(ci.queued(hook).await, None);
}

#[tokio::test]
async fn an_event_that_cannot_succeed_or_was_interrupted_is_handled() {
    let _guard = ONE_AT_A_TIME.lock().await;
    let ci = Ci::start().await;
    let receiver = Receiver::default();

    // Switched off between attempts: nothing is sent, dead at once.
    let (org, hook, _) = ci.org().await;
    ci.event(org, &receiver, 500).await;
    sqlx::query("UPDATE business_webhooks SET enabled=false WHERE id=$1")
        .bind(hook)
        .execute(&ci.db)
        .await
        .unwrap();
    assert_eq!(ci.run(now() + HOUR, &receiver, 200).await.dead, 1);
    assert_eq!(receiver.seen().len(), 1);
    let (state, _, _, failure) = ci.queued(hook).await.unwrap();
    assert_eq!(
        (state.as_str(), failure.as_deref()),
        ("dead", Some("endpoint_disabled"))
    );

    // The real sender still refuses an address literal, and that is final.
    let (org, hook, owner) = ci.org().await;
    sqlx::query(
        "UPDATE business_webhooks SET endpoint_url='https://169.254.169.254/x' WHERE id=$1",
    )
    .bind(hook)
    .execute(&ci.db)
    .await
    .unwrap();
    hooks::dispatch(&ci.db, &ci.state, org, EVENT, json!({})).await;
    let (state, _, _, failure) = ci.queued(hook).await.unwrap();
    assert_eq!(
        (state.as_str(), failure.as_deref()),
        ("dead", Some("invalid_url"))
    );

    // The function died mid-attempt: not listed as failed, sent two minutes on.
    let (org, hook, _) = ci.org().await;
    ci.member(org, &owner, "admin").await;
    let stuck = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        hooks::dispatch_with(&ci.db, &ci.state, org, EVENT, json!({}), |_| {
            std::future::pending::<Outcome>()
        }),
    );
    assert!(stuck.await.is_err());
    assert_eq!(ci.failed(&owner, org).await["items"], json!([]));
    assert_eq!(ci.run(now(), &receiver, 200).await.attempted, 0);
    assert_eq!(ci.run(now() + 121, &receiver, 200).await.delivered, 1);
    assert_eq!(ci.queued(hook).await, None);
}

#[tokio::test]
async fn only_owners_and_admins_see_and_resend_their_own_failed_events() {
    let _guard = ONE_AT_A_TIME.lock().await;
    let ci = Ci::start().await;
    let (org, hook, owner) = ci.org().await;
    let (other_org, _, stranger) = ci.org().await;
    let (admin, operator) = (account(), account());
    ci.member(org, &admin, "admin").await;
    ci.member(org, &operator, "operator").await;
    let receiver = Receiver::default();
    ci.event(org, &receiver, 500).await;
    let event = receiver.seen()[0].event_id;

    for who in [&owner, &admin] {
        let listed = ci.failed(who, org).await;
        assert_eq!(listed["max_attempts"], MAX_ATTEMPTS);
        let item = &listed["items"][0];
        assert_eq!(item["event_id"], event.to_string());
        assert_eq!(item["webhook_id"], hook.to_string());
        assert_eq!(item["state"], "pending");
        assert_eq!(item["last_http_status"], 500);
        assert!(item["next_attempt_at_unix"].as_i64().unwrap() > now());
        // Neither the body nor the endpoint's URL.
        let text = listed.to_string();
        assert!(!text.contains("marker") && !text.contains("ci-receiver"));
    }
    for who in [&operator, &stranger] {
        let res = ci.call(Method::GET, who, org, None).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(ci.failed(&stranger, other_org).await["items"], json!([]));

    let body = |org: Uuid| json!({"organization_id":org,"webhook_id":hook,"event_id":event});
    for who in [&operator, &stranger] {
        let res = ci.call(Method::POST, who, org, Some(body(org))).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
    // Through another organisation the event doesn't exist.
    let res = ci
        .call(Method::POST, &stranger, other_org, Some(body(other_org)))
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(ci.queued(hook).await.unwrap().1, 1);

    // The route really sends: `.invalid` fails at DNS and stays queued.
    let res = ci.call(Method::POST, &admin, org, Some(body(org))).await;
    assert_eq!(res.status(), 200);
    let sent: Value = res.json().await.unwrap();
    assert_eq!(sent["state"], "pending");
    assert_eq!(sent["delivery"]["attempt"], 2);
    assert_eq!(sent["delivery"]["failure"], "dns");

    // A dead letter can be delivered by hand.
    sqlx::query("UPDATE business_webhook_queue SET state='dead',attempts=$2 WHERE webhook_id=$1")
        .bind(hook)
        .bind(MAX_ATTEMPTS)
        .execute(&ci.db)
        .await
        .unwrap();
    assert!(ci.failed(&owner, org).await["items"][0]["next_attempt_at_unix"].is_null());
    let (delivery, state) =
        hooks::redeliver(&ci.db, &ci.state, org, hook, event, receiver.answers(204))
            .await
            .unwrap()
            .unwrap();
    assert_eq!((state, delivery.attempt), ("delivered", MAX_ATTEMPTS + 1));
    assert_eq!(receiver.seen()[0].body, receiver.seen()[1].body);
    assert_eq!(ci.failed(&owner, org).await["items"], json!([]));
    let res = ci.call(Method::POST, &owner, org, Some(body(org))).await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // The job needs the cron secret and answers with counts only.
    let job = format!("{}{}", ci.base, hooks::RETRY_PATH);
    for secret in ["", "wrong"] {
        let res = Client::new().post(&job).bearer_auth(secret).send().await;
        assert_eq!(res.unwrap().status(), StatusCode::UNAUTHORIZED);
    }
    for method in [Method::GET, Method::POST] {
        let res = Client::new().request(method, &job).bearer_auth(CRON).send();
        let run: Value = res.await.unwrap().json().await.unwrap();
        assert_eq!(run, json!({"attempted":0,"delivered":0,"dead":0}));
    }
}
