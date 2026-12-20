-- Business payout requests, fintech payment records, anchor transfer statuses
-- and operator reviews of organisations. Additive; nothing existing changes.

-- A payout one member asks for and another approves. The recipient and amount
-- are visible to this service, unlike on the ledger (PRIVACY-MODEL.md).
CREATE TABLE IF NOT EXISTS business_payouts (
 organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
 id UUID NOT NULL,
 batch_id UUID,
 recipient VARCHAR(4300) NOT NULL CHECK(recipient ~ '^(G[A-Z2-7]{55}|sbz1:[0-9a-f]{64}:[0-9a-f]+)$'),
 asset VARCHAR(4) NOT NULL CHECK(asset IN('XLM','EURC','USDC')),
 amount BIGINT NOT NULL CHECK(amount > 0),
 reference VARCHAR(140) NOT NULL DEFAULT '',
 status VARCHAR(10) NOT NULL DEFAULT 'pending'
  CHECK(status IN('pending','approved','rejected','cancelled','submitted','sent','failed')),
 requested_by VARCHAR(56) NOT NULL CHECK(requested_by ~ '^G[A-Z2-7]{55}$'),
 created_at_unix BIGINT NOT NULL CHECK(created_at_unix > 0),
 expires_at_unix BIGINT NOT NULL CHECK(expires_at_unix > created_at_unix),
 decided_by VARCHAR(56) CHECK(decided_by IS NULL OR decided_by <> requested_by),
 decided_at_unix BIGINT,
 tx_hash CHAR(64) CHECK(tx_hash IS NULL OR tx_hash ~ '^[0-9a-f]{64}$'),
 submitted_at_unix BIGINT,
 checked_at_unix BIGINT,
 ledger BIGINT,
 failure VARCHAR(32),
 PRIMARY KEY(organization_id, id),
 CHECK(status <> 'sent' OR (tx_hash IS NOT NULL AND ledger IS NOT NULL)),
 CHECK(status NOT IN('approved','submitted','sent','failed') OR decided_by IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS business_payouts_latest ON business_payouts(organization_id, created_at_unix DESC, id);
CREATE INDEX IF NOT EXISTS business_payouts_unconfirmed ON business_payouts(checked_at_unix NULLS FIRST) WHERE status = 'submitted';
CREATE UNIQUE INDEX IF NOT EXISTS business_payouts_tx ON business_payouts(tx_hash) WHERE tx_hash IS NOT NULL;

-- A payment a fintech tracks with an API key. No recipient and no amount:
-- its own client proves and submits the payment.
CREATE TABLE IF NOT EXISTS platform_payments (
 organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
 id UUID NOT NULL,
 credential_id UUID NOT NULL,
 asset VARCHAR(4) NOT NULL CHECK(asset IN('XLM','EURC','USDC')),
 reference VARCHAR(64) NOT NULL DEFAULT '',
 status VARCHAR(10) NOT NULL DEFAULT 'created' CHECK(status IN('created','submitted','sent','failed')),
 created_at_unix BIGINT NOT NULL CHECK(created_at_unix > 0),
 expires_at_unix BIGINT NOT NULL CHECK(expires_at_unix > created_at_unix),
 tx_hash CHAR(64) CHECK(tx_hash IS NULL OR tx_hash ~ '^[0-9a-f]{64}$'),
 submitted_at_unix BIGINT,
 checked_at_unix BIGINT,
 ledger BIGINT,
 failure VARCHAR(32),
 PRIMARY KEY(organization_id, id),
 CHECK(status <> 'sent' OR (tx_hash IS NOT NULL AND ledger IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS platform_payments_latest ON platform_payments(organization_id, created_at_unix DESC, id);
CREATE INDEX IF NOT EXISTS platform_payments_unconfirmed ON platform_payments(checked_at_unix NULLS FIRST) WHERE status = 'submitted';
CREATE UNIQUE INDEX IF NOT EXISTS platform_payments_tx ON platform_payments(tx_hash) WHERE tx_hash IS NOT NULL;

-- A cash-in or cash-out at an anchor: its id and a coarse status, as reported
-- by the customer's app. No amount, address, identity, bank detail or token.
CREATE TABLE IF NOT EXISTS anchor_transfers (
 account_address VARCHAR(56) NOT NULL CHECK(account_address ~ '^G[A-Z2-7]{55}$'),
 id UUID NOT NULL,
 organization_id UUID REFERENCES organizations(id) ON DELETE RESTRICT,
 anchor_domain VARCHAR(253) NOT NULL,
 anchor_transaction_id VARCHAR(128) NOT NULL CHECK(length(anchor_transaction_id) > 0),
 kind VARCHAR(10) NOT NULL CHECK(kind IN('deposit','withdrawal')),
 status VARCHAR(12) NOT NULL CHECK(status IN('started','needs_action','processing','completed','failed')),
 created_at_unix BIGINT NOT NULL CHECK(created_at_unix > 0),
 updated_at_unix BIGINT NOT NULL CHECK(updated_at_unix >= created_at_unix),
 PRIMARY KEY(account_address, id),
 UNIQUE(account_address, anchor_domain, anchor_transaction_id)
);

-- An operator's decision on an organisation. Append-only.
CREATE TABLE IF NOT EXISTS organization_reviews (
 id UUID PRIMARY KEY,
 organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
 reviewer VARCHAR(56) NOT NULL CHECK(reviewer ~ '^G[A-Z2-7]{55}$'),
 decision VARCHAR(10) NOT NULL CHECK(decision IN('activated','rejected','suspended')),
 reason VARCHAR(280) NOT NULL CHECK(length(btrim(reason)) >= 3),
 decided_at_unix BIGINT NOT NULL CHECK(decided_at_unix > 0)
);
CREATE INDEX IF NOT EXISTS organization_reviews_by_org ON organization_reviews(organization_id, decided_at_unix DESC);

-- Nonces of signed writes to the tables above: each is accepted once.
CREATE TABLE IF NOT EXISTS business_action_receipts (
 nonce UUID PRIMARY KEY,
 account_address VARCHAR(56) NOT NULL CHECK(account_address ~ '^G[A-Z2-7]{55}$'),
 operation VARCHAR(16) NOT NULL,
 recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
