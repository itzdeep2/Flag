-- Preserve existing staff/project/ledger keys and invalidate legacy Slack sessions.
ALTER TABLE staff ADD COLUMN hca_id TEXT;
ALTER TABLE staff ADD COLUMN verified_slack_id TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX staff_hca_id_unique ON staff(hca_id);
CREATE TABLE staff_grants (
  identifier TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK(role IN ('admin','reviewer')),
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- Carry forward explicitly existing Slack-ID staff records, not unverified emails.
INSERT INTO staff_grants(identifier,role,active)
SELECT slack_id,role,active FROM staff WHERE substr(slack_id,1,1) IN ('U','W');
UPDATE staff SET active=0;
DELETE FROM sessions;
CREATE TABLE hca_sessions (
  token_hash TEXT PRIMARY KEY,
  hca_id TEXT NOT NULL,
  email TEXT NOT NULL DEFAULT '',
  verified_slack_id TEXT NOT NULL DEFAULT '',
  display_name TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX hca_sessions_identity_idx ON hca_sessions(hca_id);
CREATE INDEX hca_sessions_expiry_idx ON hca_sessions(expires_at);
