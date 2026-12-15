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
}
