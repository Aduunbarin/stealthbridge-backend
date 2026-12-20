-- Unlinkable relay access (#63): blind-signed tokens. Additive.
-- Nothing here connects a token to whoever asked for it: issuance keeps only
-- how many tokens a day-keyed HMAC got that day, and a spent token is a hash
-- the server sees for the first time when it is spent. No timestamps.
CREATE TABLE IF NOT EXISTS relay_token_keys (
    key_id TEXT PRIMARY KEY CHECK (key_id ~ '^[0-9a-f]{16}$'),
    week BIGINT NOT NULL CHECK (week > 0),
    public_der BYTEA NOT NULL,
    sealed_private_der BYTEA NOT NULL
);
CREATE INDEX IF NOT EXISTS relay_token_keys_week_idx ON relay_token_keys (week);

CREATE TABLE IF NOT EXISTS relay_token_issuance (
    bucket TEXT NOT NULL,
    day BIGINT NOT NULL,
    issued INTEGER NOT NULL CHECK (issued > 0),
    PRIMARY KEY (bucket, day)
);

CREATE TABLE IF NOT EXISTS relay_tokens_spent (
    token_hash TEXT PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    key_id TEXT NOT NULL REFERENCES relay_token_keys (key_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS relay_tokens_spent_key_idx ON relay_tokens_spent (key_id);
