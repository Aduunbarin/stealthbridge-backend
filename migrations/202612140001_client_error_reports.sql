-- Privacy-safe client error reports (#61). Additive.
-- The API scrubs addresses, keys, hashes, blobs, seed-like word runs, URL
-- queries and amounts before a row is written. `ip_hash` is a day-keyed HMAC
-- used only for the hourly rate limit, never the address. Rows older than 30
-- days are deleted by the API on insert.
CREATE TABLE IF NOT EXISTS client_error_reports (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ip_hash TEXT NOT NULL,
    code TEXT NOT NULL CHECK (char_length(code) <= 200),
    message TEXT NOT NULL CHECK (char_length(message) <= 300),
    route TEXT NOT NULL CHECK (char_length(route) <= 200),
    sdk_version TEXT NOT NULL CHECK (char_length(sdk_version) <= 24),
    app_version TEXT NOT NULL CHECK (char_length(app_version) <= 24),
    user_agent_family TEXT CHECK (char_length(user_agent_family) <= 24)
);

CREATE INDEX IF NOT EXISTS client_error_reports_created_idx ON client_error_reports (created_at);
CREATE INDEX IF NOT EXISTS client_error_reports_ip_idx ON client_error_reports (ip_hash, created_at);
