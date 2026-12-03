-- SentinelAI+ initial schema
-- Every table maps directly to a section of the dashboard so that no
-- dashboard value ever needs to be invented — it is either queried here
-- or explicitly marked as demo/simulation input.

CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  email         TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'analyst', -- 'admin' | 'analyst'
  created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Raw ingested traffic (from live agent or dataset/simulation mode)
CREATE TABLE IF NOT EXISTS traffic_events (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp         TEXT NOT NULL DEFAULT (datetime('now')),
  source_ip         TEXT NOT NULL,
  destination_ip    TEXT NOT NULL,
  source_port       INTEGER,
  destination_port  INTEGER,
  protocol          TEXT,
  packet_length     INTEGER,
  flow_duration     REAL,
  packet_count      INTEGER,
  byte_count        INTEGER,
  packet_rate       REAL,
  bytes_per_second  REAL,
  tcp_flags         TEXT,
  extracted_features TEXT,     -- JSON blob of the full feature vector fed to the ML models
  data_source       TEXT NOT NULL DEFAULT 'dataset', -- 'live' | 'dataset'
  batch_id          TEXT,      -- groups records ingested together (dataset upload or agent session)
  processed         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_traffic_batch ON traffic_events(batch_id);
CREATE INDEX IF NOT EXISTS idx_traffic_source_ip ON traffic_events(source_ip);

CREATE TABLE IF NOT EXISTS alerts (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  traffic_event_id  INTEGER REFERENCES traffic_events(id),
  timestamp         TEXT NOT NULL DEFAULT (datetime('now')),
  source_ip         TEXT NOT NULL,
  destination_ip    TEXT NOT NULL,
  attack_type       TEXT NOT NULL,      -- BENIGN | DoS | DDoS | Port Scan | Brute Force | Botnet | Web Attack | Infiltration | UNKNOWN ANOMALY
  rf_prediction     TEXT,               -- raw Random Forest label
  rf_confidence     REAL,               -- Random Forest class probability
  anomaly_score     REAL,               -- Isolation Forest score (higher = more anomalous)
  is_anomaly        INTEGER,            -- Isolation Forest binary flag
  model_prediction  TEXT,               -- combined model verdict
  confidence        REAL,               -- calibrated confidence used for thresholding (post-DTCL)
  threat_score      REAL NOT NULL,      -- 0-100 composite score, see services/threatScoring.js
  severity          TEXT NOT NULL,      -- Low | Medium | High | Critical
  explanation       TEXT,               -- JSON: {top_features:[...], summary: "..."}
  data_source       TEXT NOT NULL DEFAULT 'dataset',
  status            TEXT NOT NULL DEFAULT 'open', -- open | investigating | resolved
  created_at        TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at);

CREATE TABLE IF NOT EXISTS threat_intelligence (
  ip            TEXT PRIMARY KEY,
  country       TEXT,
  city          TEXT,
  isp           TEXT,
  asn           TEXT,
  reputation    TEXT,        -- e.g. 'clean' | 'suspicious' | 'malicious' | 'unknown'
  source        TEXT,        -- which provider answered, or 'unavailable'
  raw_response  TEXT,        -- JSON of provider response, for audit
  last_updated  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS analyst_feedback (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id    INTEGER NOT NULL REFERENCES alerts(id),
  analyst_id  INTEGER NOT NULL REFERENCES users(id),
  decision    TEXT NOT NULL,   -- true_positive | false_positive | benign | needs_investigation
  comment     TEXT,
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_feedback_alert ON analyst_feedback(alert_id);

-- Dynamic Threat Confidence Learning history — every threshold change is logged here.
CREATE TABLE IF NOT EXISTS dtcl_history (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id            INTEGER REFERENCES alerts(id),
  attack_category     TEXT NOT NULL,
  previous_threshold  REAL NOT NULL,
  new_threshold       REAL NOT NULL,
  adjustment          REAL NOT NULL,
  reason              TEXT NOT NULL,
  feedback_type       TEXT,
  created_at          TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Current DTCL state per attack category (the "live" threshold table).
CREATE TABLE IF NOT EXISTS dtcl_state (
  attack_category   TEXT PRIMARY KEY,
  initial_threshold REAL NOT NULL,
  current_threshold REAL NOT NULL,
  true_positives    INTEGER NOT NULL DEFAULT 0,
  false_positives   INTEGER NOT NULL DEFAULT 0,
  total_feedback    INTEGER NOT NULL DEFAULT 0,
  updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Records dataset / model training runs for the evaluation page.
CREATE TABLE IF NOT EXISTS model_evaluations (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  model_name      TEXT NOT NULL, -- 'random_forest' | 'isolation_forest'
  dataset_name    TEXT,
  accuracy        REAL,
  precision_score REAL,
  recall          REAL,
  f1_score        REAL,
  false_positive_rate REAL,
  confusion_matrix TEXT, -- JSON
  trained_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Dataset ingestion batches (for the Demo/Dataset mode UI + reports).
CREATE TABLE IF NOT EXISTS ingestion_batches (
  id            TEXT PRIMARY KEY,
  filename      TEXT,
  data_source   TEXT NOT NULL, -- 'live' | 'dataset'
  record_count  INTEGER NOT NULL DEFAULT 0,
  status        TEXT NOT NULL DEFAULT 'processing', -- processing | complete | failed
  started_at    TEXT NOT NULL DEFAULT (datetime('now')),
  completed_at  TEXT
);
