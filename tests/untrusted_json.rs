//! RUSTSEC-2026-0650: serde_json before 1.0.157 let nested
//! `$serde_json::private::RawValue` keys bypass the 128-level depth limit, so
//! one request body could overflow the stack and abort the process. The
//! `raw_value` feature is on through axum and sqlx.

fn nested(layers: usize) -> String {
    let mut text = "1".to_string();
    for _ in 0..layers {
        let inner = format!("{}{text}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        text = format!(r#"{{"$serde_json::private::RawValue":"{inner}"}}"#);
    }
    text
}

#[test]
fn nested_raw_values_cannot_bypass_the_depth_limit() {
    // On a vulnerable version this aborts the whole test process.
    assert!(serde_json::from_str::<serde_json::Value>(&nested(400)).is_err());
}
