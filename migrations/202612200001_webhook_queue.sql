-- Webhook events not yet delivered: waiting for a retry, or dead-lettered.
-- Additive. The body is sealed with a key the database doesn't hold; a
-- delivered event's row is deleted, a dead one after 30 days.
CREATE TABLE IF NOT EXISTS business_webhook_queue (
 organization_id UUID NOT NULL,
 webhook_id UUID NOT NULL,
 event_id UUID NOT NULL,
 event_type VARCHAR(48) NOT NULL CHECK(event_type ~ '^[a-z_]+\.[a-z_]+$'),
 sealed_body BYTEA NOT NULL CHECK(octet_length(sealed_body) BETWEEN 29 AND 16384),
 state VARCHAR(8) NOT NULL DEFAULT 'pending' CHECK(state IN('pending','dead')),
 attempts SMALLINT NOT NULL CHECK(attempts > 0),
 next_attempt_at_unix BIGINT NOT NULL CHECK(next_attempt_at_unix > 0),
 last_failure VARCHAR(32) CHECK(last_failure IS NULL OR last_failure ~ '^[a-z_]+$'),
 last_http_status SMALLINT CHECK(last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599),
 created_at_unix BIGINT NOT NULL CHECK(created_at_unix > 0),
 PRIMARY KEY(webhook_id, event_id),
 FOREIGN KEY(organization_id, webhook_id) REFERENCES business_webhooks(organization_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS business_webhook_queue_due
 ON business_webhook_queue(next_attempt_at_unix) WHERE state = 'pending';
CREATE INDEX IF NOT EXISTS business_webhook_queue_by_org
 ON business_webhook_queue(organization_id, created_at_unix DESC);
-- Which attempt of its event a recorded delivery was.
ALTER TABLE business_webhook_deliveries
 ADD COLUMN IF NOT EXISTS attempt SMALLINT NOT NULL DEFAULT 1 CHECK(attempt > 0);
