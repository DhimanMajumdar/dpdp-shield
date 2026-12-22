CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID PRIMARY KEY,
  request_id VARCHAR(128) NOT NULL,
  event_type VARCHAR(64) NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  outcome VARCHAR(16) NOT NULL CHECK (outcome IN ('success', 'failure')),
  http_status SMALLINT NOT NULL,
  duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
  entity_counts JSONB NOT NULL DEFAULT '{}'::jsonb,
  error_category VARCHAR(64) NULL,
  subject_id VARCHAR(128) NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_occurred_at
  ON audit_logs (occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_subject_id
  ON audit_logs (subject_id)
  WHERE subject_id IS NOT NULL;
