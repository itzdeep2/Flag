PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS staff (
  slack_id TEXT PRIMARY KEY,
  team_id TEXT NOT NULL,
  display_name TEXT NOT NULL,
  email TEXT NOT NULL DEFAULT '',
  avatar TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK(role IN ('admin','reviewer')),
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  slack_id TEXT NOT NULL REFERENCES staff(slack_id),
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS sessions_expires_idx ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS hackers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  handle TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hacker_id INTEGER NOT NULL REFERENCES hackers(id),
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'other',
  repository_url TEXT NOT NULL DEFAULT '',
  demo_url TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'in_review' CHECK(status IN ('in_review','needs_changes','approved','rejected','fraud_review')),
  assigned_to TEXT REFERENCES staff(slack_id),
  claim_at INTEGER,
  submitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS projects_status_idx ON projects(status,submitted_at);
CREATE INDEX IF NOT EXISTS projects_hacker_idx ON projects(hacker_id);
CREATE TABLE IF NOT EXISTS decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id),
  reviewer_id TEXT NOT NULL REFERENCES staff(slack_id),
  verdict TEXT NOT NULL CHECK(verdict IN ('approved','needs_changes','rejected','fraud_review')),
  previous_status TEXT NOT NULL,
  note TEXT NOT NULL,
  coins_awarded INTEGER NOT NULL DEFAULT 0,
  reverted_at TEXT,
  reverted_by TEXT REFERENCES staff(slack_id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS decisions_project_idx ON decisions(project_id,id);
CREATE TABLE IF NOT EXISTS coin_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hacker_id INTEGER NOT NULL REFERENCES hackers(id),
  project_id INTEGER REFERENCES projects(id),
  decision_id INTEGER REFERENCES decisions(id),
  order_id INTEGER,
  amount INTEGER NOT NULL CHECK(amount<>0),
  type TEXT NOT NULL CHECK(type IN ('project','manual','purchase','refund','reversal')),
  reason TEXT NOT NULL,
  actor_id TEXT REFERENCES staff(slack_id),
  reversed_entry_id INTEGER REFERENCES coin_ledger(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ledger_hacker_idx ON coin_ledger(hacker_id,id);
CREATE TABLE IF NOT EXISTS shop_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  price INTEGER NOT NULL CHECK(price>=0),
  inventory INTEGER NOT NULL DEFAULT 0 CHECK(inventory>=0),
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hacker_id INTEGER NOT NULL REFERENCES hackers(id),
  item_id INTEGER NOT NULL REFERENCES shop_items(id),
  quantity INTEGER NOT NULL CHECK(quantity>0),
  total INTEGER NOT NULL CHECK(total>=0),
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','fulfilled','cancelled')),
  note TEXT NOT NULL DEFAULT '',
  fulfilled_by TEXT REFERENCES staff(slack_id),
  fulfilled_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS orders_status_idx ON orders(status,created_at);
CREATE TABLE IF NOT EXISTS reviewathons (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL REFERENCES staff(slack_id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id TEXT REFERENCES staff(slack_id),
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS audit_action_idx ON audit_log(created_at);
