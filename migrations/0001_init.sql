-- MCP Rug-Pull Sentinel — Cloudflare D1 Schema

CREATE TABLE IF NOT EXISTS monitored_servers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  headers_json TEXT,
  owner_email TEXT NOT NULL,
  plan_tier TEXT NOT NULL DEFAULT 'free',
  webhook_url TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_checked_at TEXT,
  last_status TEXT NOT NULL DEFAULT 'pending',
  last_server_sha256 TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_snapshots (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  server_sha256 TEXT NOT NULL,
  tools_json TEXT NOT NULL,
  captured_at TEXT NOT NULL,
  FOREIGN KEY (server_id) REFERENCES monitored_servers(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tool_snapshots_server_time
  ON tool_snapshots (server_id, captured_at DESC);

CREATE TABLE IF NOT EXISTS drift_alerts (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  server_name TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  before_sha256 TEXT,
  after_sha256 TEXT,
  diff_json TEXT NOT NULL,
  findings_json TEXT NOT NULL,
  gemini_verdict_json TEXT,
  acknowledged INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY (server_id) REFERENCES monitored_servers(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_drift_alerts_created
  ON drift_alerts (created_at DESC);

CREATE TABLE IF NOT EXISTS subscriptions (
  customer_id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  plan_tier TEXT NOT NULL,
  status TEXT NOT NULL,
  paddle_subscription_id TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
