//! Allowlisted diagnostic categories. Database driver messages can contain
//! user data and connection information, so never format them into logs.

pub(crate) fn database_error_kind(error: &sqlx::Error) -> &'static str {
    match error {
        sqlx::Error::Database(_) => "database",
        sqlx::Error::Io(_) | sqlx::Error::Tls(_) => "connection",
        sqlx::Error::PoolTimedOut => "pool_timeout",
        sqlx::Error::PoolClosed => "pool_closed",
        sqlx::Error::RowNotFound => "row_not_found",
        sqlx::Error::Protocol(_) => "protocol",
        sqlx::Error::Decode(_) | sqlx::Error::ColumnDecode { .. } => "decode",
        sqlx::Error::Configuration(_) => "configuration",
        _ => "other",
    }
}

/// Everything in a log line that looks like user data: Stellar addresses and
/// keys (G/C/M/S strkeys), long hex (tx or note hashes) or base64 blobs (XDR),
/// and amount-like decimals. Used by the log-leak regression test.
#[cfg(test)]
pub(crate) fn log_leaks(line: &str) -> Vec<String> {
    let mut found = Vec::new();
    for word in
        line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '.'))
    {
        let w = word.trim_end_matches('.');
        let strkey = w.len() == 56
            && matches!(w.as_bytes()[0], b'G' | b'C' | b'M' | b'S')
            && w.bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b));
        let hex = w.len() >= 40 && w.bytes().all(|b| b.is_ascii_hexdigit());
        let b64 = w.len() >= 40
            && w.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
            && w.bytes().any(|b| b.is_ascii_digit())
            && w.bytes().any(|b| b.is_ascii_uppercase());
        let amount = w.split_once('.').is_some_and(|(a, b)| {
            !a.is_empty()
                && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit())
        });
        if strkey || hex || b64 || amount {
            found.push(w.to_owned());
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_use_fixed_categories_never_error_payloads() {
        let error = sqlx::Error::Protocol("private fixture: amount=123.45".to_owned());
        assert_eq!(database_error_kind(&error), "protocol");
        let error = sqlx::Error::Io(std::io::Error::other("private fixture: credentials"));
        assert_eq!(database_error_kind(&error), "connection");
        assert_eq!(
            database_error_kind(&sqlx::Error::PoolTimedOut),
            "pool_timeout"
        );
        assert_eq!(database_error_kind(&sqlx::Error::PoolClosed), "pool_closed");
        assert_eq!(
            database_error_kind(&sqlx::Error::RowNotFound),
            "row_not_found"
        );
        assert_eq!(
            database_error_kind(&sqlx::Error::InvalidArgument("private fixture".to_owned())),
            "other"
        );
    }

    #[test]
    fn the_leak_scanner_catches_user_data_and_passes_clean_lines() {
        let dirty = "event=x who=GAZTNUSURECWQUXH2GZHXFIXSM3IFFIKKZDVE4D3W2DJTWYAHKGYVGZQ \
            pool=CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC \
            tx=8434c6a2096715ac05be3a8473db8f5b64006f997e1a3e6b92e6a8e094f2bfae amount=12.5";
        assert_eq!(log_leaks(dirty).len(), 4, "{:?}", log_leaks(dirty));
        let clean = "WARN stealthbridge_backend::server: Public API request failed event=\"api.request_failed\" trace_id=4b9a3c1e-2f4d-4a7b-9c2e-1d3f5a6b7c8d status=401";
        assert!(log_leaks(clean).is_empty(), "{:?}", log_leaks(clean));
    }
}
