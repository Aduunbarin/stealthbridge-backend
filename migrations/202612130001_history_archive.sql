-- History service (D2): archive of the followed SPP contracts' events (pools,
-- ASP membership, key registry) from their deployment ledger, served to the
-- private payment client as an SPP bootnode past the RPC's ~7-day window.
-- Public chain data only: events exactly as Stellar RPC getEvents returns
-- them. Additive.
CREATE TABLE IF NOT EXISTS history_archive_events (
    id TEXT PRIMARY KEY,
    contract_id TEXT NOT NULL,
    ledger INTEGER NOT NULL CHECK (ledger > 0),
    event JSONB NOT NULL,
    archived_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS history_archive_events_contract_id_idx
    ON history_archive_events (contract_id, id);

-- One row per followed contract set. archived_through: every event of every
-- ledger from start_ledger up to it is stored (the archive tip).
CREATE TABLE IF NOT EXISTS history_archive_state (
    deployment_key TEXT PRIMARY KEY,
    start_ledger INTEGER NOT NULL CHECK (start_ledger > 0),
    archived_through INTEGER NOT NULL,
    ready BOOLEAN NOT NULL DEFAULT false,
    rpc_oldest INTEGER,
    rpc_latest INTEGER,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
