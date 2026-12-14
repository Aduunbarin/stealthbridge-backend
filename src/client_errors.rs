//! Privacy-safe client error reports (#61): `POST /v1/client-errors`.
//!
//! The app and SDK report failures (a stable code, a short message, the route)
//! so production problems are visible without anyone's payment data. Nothing
//! that identifies a person or a payment may reach a row or a log line, so the
//! free-text fields are scrubbed *before* anything is stored: Stellar
//! addresses and keys of every kind, shielded (`sbz1:`) addresses, hashes and
//! other long hex, base64 blobs (XDR), seed-phrase-like word runs, URL query
//! strings and fragments, and every number that could be an amount (a decimal
//! point, or four or more digits). Versions and the browser family are not
//! free text: they must match a strict pattern or the report is refused.
//!
//! Rate limit: 20 reports per client per hour, keyed by a day-keyed HMAC of
//! the platform-reported IP (never stored raw). Rows older than 30 days are
//! deleted on insert.

use crate::server::AppState;
use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use hmac::{Hmac, Mac};
use regex::Regex;
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;
use std::{
    sync::{Arc, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

pub const PATH: &str = "/v1/client-errors";
pub const MAX_PER_IP_HOUR: i64 = 20;
const MAX_MESSAGE_CHARS: usize = 300;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Report {
    code: String,
    message: String,
    route: String,
    sdk_version: String,
    app_version: String,
    user_agent_family: Option<String>,
}

/// A report that passed the schema and was scrubbed; safe to store.
#[derive(Debug, PartialEq, Eq)]
pub struct Clean {
    pub code: String,
    pub message: String,
    pub route: String,
    pub sdk_version: String,
    pub app_version: String,
    pub user_agent_family: Option<String>,
}

fn rules() -> &'static [(Regex, &'static str)] {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    RULES.get_or_init(|| {
        let r = |p: &str, to| (Regex::new(p).expect("scrub rule"), to);
        vec![
            // URL or path query strings and fragments (they carry addresses, amounts, tokens).
            r(r"((?:https?://|/)[^\s?#]*)[?#]\S*", "$1"),
            // Shielded addresses: sbz1:<hex>:<hex>.
            r(r"(?i)sbz1:?[0-9a-f:]*", "[address]"),
            // Stellar strkeys of every kind (G, C, M, S, T, X, P, B, L): base32, 56+ characters.
            r(r"[A-Z2-7]{56,}", "[key]"),
            // Hashes and raw keys: long hex, with or without 0x.
            r(r"(?i)(?:0x)?[0-9a-f]{32,}", "[hex]"),
            // Base64 blobs such as XDR: more than 40 characters.
            r(r"[A-Za-z0-9+/_-]{41,}={0,2}", "[blob]"),
            // Twelve or more short words in a row: a recovery phrase.
            r(r"(?i)\b(?:[a-z]{3,8}[ \t,;]+){11,}[a-z]{3,8}\b", "[phrase]"),
            // Amounts: anything with a decimal point or comma between digits, grouped thousands, or 4+ digits.
            r(r"[0-9]+(?:[.,_][0-9]+)+|\.[0-9]+|[0-9]{4,}", "[n]"),
        ]
    })
}

/// Removes everything in `text` that could identify a person or a payment.
pub fn scrub(text: &str) -> String {
    let mut out = text.to_owned();
    for (re, to) in rules() {
        out = re.replace_all(&out, *to).into_owned();
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn strict(value: &str, pattern: &str) -> bool {
    Regex::new(pattern).is_ok_and(|re| re.is_match(value))
}

/// Strict schema plus scrubbing. `Err` is the stable refusal code.
fn clean(report: Report) -> Result<Clean, &'static str> {
    if !strict(&report.code, r"^[A-Za-z0-9_.:-]{1,64}$")
        || report.message.is_empty()
        || report.message.chars().count() > 1000
        || report.route.is_empty()
        || report.route.chars().count() > 200
        || !strict(&report.sdk_version, r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,23}$")
        || !strict(&report.app_version, r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,23}$")
        || report
            .user_agent_family
            .as_deref()
            .is_some_and(|f| !strict(f, r"^[A-Za-z][A-Za-z ]{0,23}$"))
    {
        return Err("INVALID_REQUEST");
    }
    // Scrub the whole text first, then cut: a secret is never cut in half and kept.
    let route_path = report.route.split(['?', '#']).next().unwrap_or("");
    Ok(Clean {
        code: truncate(&scrub(&report.code), 64),
        message: truncate(&scrub(&report.message), MAX_MESSAGE_CHARS),
        route: truncate(&scrub(route_path), 200),
        sdk_version: report.sdk_version,
        app_version: report.app_version,
        user_agent_family: report.user_agent_family,
    })
}

/// Parses and scrubs a request body.
pub fn parse(body: &[u8]) -> Result<Clean, &'static str> {
    let report = serde_json::from_slice::<Report>(body).map_err(|_| "INVALID_REQUEST")?;
    clean(report)
}

fn cors(mut response: Response) -> Response {
    let h = response.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("POST, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("content-type"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub async fn preflight() -> Response {
    cors(StatusCode::NO_CONTENT.into_response())
}

fn day_hash(secret: &[u8], day: i64, value: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac key");
    mac.update(b"client-errors");
    mac.update(&day.to_be_bytes());
    mac.update(value.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn reply(status: StatusCode, code: &str) -> Response {
    cors((status, Json(json!({ "error": code }))).into_response())
}

pub async fn report(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (Some(db), Some(secret)) = (state.db.as_ref(), state.account_bridge_secret.as_ref()) else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "CLIENT_ERRORS_UNAVAILABLE");
    };
    let clean = match parse(&body) {
        Ok(c) => c,
        Err(code) => return reply(StatusCode::BAD_REQUEST, code),
    };
    // Only headers the platform sets itself; a caller-supplied header would
    // let anyone pick their own rate-limit bucket.
    let ip = ["x-real-ip", "x-vercel-forwarded-for"]
        .iter()
        .find_map(|h| headers.get(*h).and_then(|v| v.to_str().ok()))
        .filter(|v| !v.is_empty() && v.len() <= 64)
        .unwrap_or("unknown");
    let day = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64 / 86_400)
        .unwrap_or(0);
    let ip_hash = day_hash(secret, day, ip);
    let recent = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM client_error_reports
         WHERE ip_hash = $1 AND created_at > now() - interval '1 hour'",
    )
    .bind(&ip_hash)
    .fetch_one(db)
    .await;
    match recent {
        Ok(n) if n >= MAX_PER_IP_HOUR => {
            return reply(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED")
        }
        Ok(_) => {}
        Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "CLIENT_ERRORS_UNAVAILABLE"),
    }
    let inserted = sqlx::query(
        "INSERT INTO client_error_reports (ip_hash, code, message, route, sdk_version, app_version, user_agent_family)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&ip_hash)
    .bind(&clean.code)
    .bind(&clean.message)
    .bind(&clean.route)
    .bind(&clean.sdk_version)
    .bind(&clean.app_version)
    .bind(&clean.user_agent_family)
    .execute(db)
    .await;
    if inserted.is_err() {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "CLIENT_ERRORS_UNAVAILABLE");
    }
    // Retention: 30 days.
    let _ = sqlx::query(
        "DELETE FROM client_error_reports WHERE created_at < now() - interval '30 days'",
    )
    .execute(db)
    .await;
    cors(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
    const C: &str = "CCVQ542UHTVJ7IMRH4A4X5IPPY5FTOHONQLFXBKRAOTSQBIIBW7RR3ZI";
    const M: &str = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAGCA";
    const S: &str = "SBZVMB74Z76QZ3ZOY7UTDFYKMEGKW5XFJEB6PFKBF4UYSSWHG4EDH7PY";
    const HEX64: &str = "d832e5987bfde0c5d97c90f93ae629a6a805d59d3a3e2cef1dcd45312f238723";
    const XDR: &str =
        "AAAAAgAAAADZ4rfZ9fC2jT3B2hvQ6pT7oYv0ZB6mPqW1QxZt3yT5hQAAAGQAAAAAAAAAAQAAAAAAAAAA";

    fn gone(input: &str, secret: &str) {
        let out = scrub(input);
        assert!(!out.contains(secret), "{secret:?} survived in {out:?}");
    }

    #[test]
    fn stellar_addresses_and_keys_of_every_kind_are_removed() {
        for key in [G, C, M, S] {
            gone(&format!("send to {key} failed"), key);
            gone(&format!("send to {key}failed"), key);
        }
        assert_eq!(scrub(&format!("from {G} to {C}")), "from [key] to [key]");
    }

    #[test]
    fn shielded_addresses_hashes_and_blobs_are_removed() {
        let sbz = format!("sbz1:{HEX64}:{HEX64}{HEX64}");
        gone(&format!("recipient {sbz} unknown"), "sbz1");
        gone(&format!("recipient {sbz} unknown"), HEX64);
        gone(&format!("tx {HEX64} failed"), HEX64);
        gone(&format!("tx 0x{HEX64} failed"), HEX64);
        gone(&format!("bad envelope {XDR}"), "AAAAAg");
        gone(&format!("bad envelope {XDR}=="), "AAAAAg");
        // Short identifiers and ordinary words stay readable.
        assert_eq!(scrub("deadbeef request failed"), "deadbeef request failed");
    }

    #[test]
    fn seed_phrase_like_word_runs_are_removed() {
        let phrase =
            "abandon ability able about above absent absorb abstract absurd abuse access accident";
        let out = scrub(&format!("restore failed: {phrase}"));
        assert_eq!(out, "restore failed: [phrase]");
        gone(&format!("typed {phrase} oops"), "abandon");
        // A short sentence is not a phrase.
        assert_eq!(
            scrub("could not reach the proof worker"),
            "could not reach the proof worker"
        );
    }

    #[test]
    fn url_query_strings_and_fragments_are_removed() {
        assert_eq!(
            scrub(&format!(
                "GET https://stealthbridge.vercel.app/app/send?to={G}&amount=5 failed"
            )),
            "GET https://stealthbridge.vercel.app/app/send failed"
        );
        assert_eq!(scrub("see /app/receive#note-abc"), "see /app/receive");
        assert_eq!(scrub("What happened?"), "What happened?");
    }

    #[test]
    fn numbers_that_could_be_amounts_are_removed() {
        for (input, leaked) in [
            ("sent 12.50 EURC", "12.50"),
            ("sent 0.0000001 XLM", "0000001"),
            ("balance 1,234.5", "1,234"),
            ("amount 1000 too high", "1000"),
            ("amount 123456789 stroops", "123456789"),
            ("fee .25", ".25"),
            ("sent 1_000_000", "1_000"),
        ] {
            let out = scrub(input);
            assert!(!out.contains(leaked), "{input:?} -> {out:?}");
        }
        // Small counters and HTTP statuses are kept.
        assert_eq!(scrub("HTTP 502 on attempt 3"), "HTTP 502 on attempt 3");
    }

    #[test]
    fn a_report_is_scrubbed_before_it_can_be_stored() {
        // The regression the scrubber exists for: this exact body, unscrubbed,
        // would put an address, a hash and an amount in the table.
        let body = json!({
            "code": "SEND_FAILED",
            "message": format!("Could not send 25.5 EURC to {G} (tx {HEX64})"),
            "route": format!("/app/send?to={G}&amount=25.5"),
            "sdkVersion": "0.4.0-next.6",
            "appVersion": "9f62052",
            "userAgentFamily": "Chrome"
        });
        let c = parse(body.to_string().as_bytes()).unwrap();
        let all = format!("{} {} {}", c.message, c.route, c.code);
        for secret in [G, HEX64, "25.5", "amount"] {
            assert!(!all.contains(secret), "{secret} survived: {all}");
        }
        assert_eq!(c.message, "Could not send [n] EURC to [key] (tx [hex])");
        assert_eq!(c.route, "/app/send");
        assert_eq!(c.sdk_version, "0.4.0-next.6");
    }

    #[test]
    fn the_schema_is_strict() {
        let ok = json!({"code":"X","message":"m","route":"/r","sdkVersion":"1.0.0","appVersion":"abc1234"});
        assert!(parse(ok.to_string().as_bytes()).is_ok());
        let with = |k: &str, v: serde_json::Value| {
            let mut b = ok.clone();
            b[k] = v;
            parse(b.to_string().as_bytes())
        };
        assert!(with("extra", json!(1)).is_err());
        assert!(with("code", json!("has space")).is_err());
        assert!(with("message", json!("")).is_err());
        assert!(with("message", json!("x".repeat(1001))).is_err());
        assert!(with("sdkVersion", json!(format!("v{G}"))).is_err());
        assert!(with("appVersion", json!("1.0 beta")).is_err());
        assert!(with("userAgentFamily", json!("Chrome 120.0.1")).is_err());
        assert!(parse(b"{}").is_err());
        assert!(parse(b"not json").is_err());
        // Long messages are cut after scrubbing.
        let long = with("message", json!("transient failure ".repeat(40))).unwrap();
        assert_eq!(long.message.chars().count(), MAX_MESSAGE_CHARS);
    }

    #[test]
    fn scrubbing_is_stable() {
        let once = scrub(&format!("{G} {HEX64} 12.5 {XDR}"));
        assert_eq!(scrub(&once), once);
    }

    #[test]
    fn rows_never_hold_the_ip_and_change_daily() {
        let a = day_hash(b"0123456789abcdef0123456789abcdef", 1, "203.0.113.9");
        assert!(!a.contains("203"));
        assert_ne!(
            a,
            day_hash(b"0123456789abcdef0123456789abcdef", 2, "203.0.113.9")
        );
    }
}
