# SentinelAI+ — Working Academic Prototype

**A Self-Adaptive Explainable Intrusion Detection Framework Using Dynamic Threat Confidence Learning (DTCL).**

This is a **working academic prototype**, not a production security product. Every dashboard value comes from the database, real ML predictions, or clearly-labelled dataset/simulation data.

## Pipeline

```
Traffic (live agent | dataset CSV) -> Feature extraction -> Preprocessing
 -> Random Forest + Isolation Forest -> Threat-intel enrichment -> SHAP explanation
 -> Threat score -> DTCL threshold check -> Alert -> SOC dashboard (Socket.IO)
 -> Analyst feedback -> DTCL update
```

## Stack
Node.js + Express + Socket.IO + SQLite (better-sqlite3) · Python scikit-learn + SHAP · vanilla HTML/CSS/JS frontend (no framework, no build step).

## Installation

Requirements: Node.js 18+ (20+ recommended), Python 3.9+.

```bash
# 1. Node dependencies
npm install

# 2. Environment
cp .env.example .env          # Windows: copy .env.example .env
#    then edit .env: set JWT_SECRET, AGENT_API_KEY, SEED_ADMIN_PASSWORD

# 3. Python ML environment
python3 -m venv ml/venv
ml/venv/bin/pip install -r ml/requirements.txt        # Windows: ml\venv\Scripts\pip ...
#    .env PYTHON_BIN must point to this interpreter
#    (Windows: PYTHON_BIN=./ml/venv/Scripts/python.exe)

# 4. Database
npm run migrate
npm run seed                  # creates admin@sentinel.ai using SEED_ADMIN_PASSWORD

# 5. Demo dataset (synthetic; already included in demo/) - regenerate if needed
ml/venv/bin/python ml/preprocessing/generate_demo_dataset.py --rows-per-category 500 --out demo/sample_traffic.csv

# 6. Start
npm start                     # http://localhost:4000
```

## Environment variables
| Variable | Purpose |
|---|---|
| `PORT` | Server port (default 4000) |
| `JWT_SECRET` | **Required.** Signs login tokens |
| `SEED_ADMIN_EMAIL` / `SEED_ADMIN_PASSWORD` | Demo admin created by `npm run seed` |
| `DB_PATH` | SQLite file location |
| `PYTHON_BIN` | Python interpreter with ML deps |
| `AGENT_API_KEY` | Shared secret the capture agent sends as `X-Agent-Key` |
| `ANTHROPIC_API_KEY` | Optional. Enables AI assistant; if empty the UI says "not configured" |
| `THREAT_INTEL_PROVIDER`, `IPINFO_TOKEN`, `ABUSEIPDB_API_KEY` | Threat intel (default: ip-api.com, no key) |

## Demo (Dataset / Simulation Mode)
1. `npm start`, open http://localhost:4000, sign in as `admin@sentinel.ai`.
2. **Dataset / Demo Mode** -> *Train on bundled demo dataset* (a few seconds).
3. Click *Use bundled demo dataset instead* (or upload your own CSV). Progress streams live; ingesting 5,000 rows takes roughly 1-2 minutes because each 150-row chunk spawns a Python process.
4. Watch **Overview**, **Threats**, **Analytics** fill in. Top bar shows `DATA SOURCE: DATASET / SIMULATION`.
5. Open an alert -> review SHAP features, threat intel, recommended action -> mark **True/False Positive**.
6. Open **DTCL Engine**: the category's threshold moved by +/-0.02 and the change is in the history table.

## Live capture
```bash
pip install -r agent/requirements.txt          # scapy (+ Npcap on Windows)
python agent/capture_agent.py --list-ifaces
sudo python agent/capture_agent.py --api-url http://localhost:4000 --api-key <AGENT_API_KEY> \
     --iface eth0 --duration 120 --sample-rate 1.0
```
Live capture usually needs root/Administrator; the dashboard and backend do not. The agent aggregates packets into flows, so live flows are scored by the same models. **Important:** the bundled models are trained on synthetic data, so their verdicts on real network traffic are for demonstration only. Train on a real dataset for meaningful results.

## Using CICIDS2017 / CICIDS2018 / UNSW-NB15
Map the CSV columns to: `source_ip, destination_ip, source_port, destination_port, protocol, packet_length, flow_duration, packet_count, byte_count, packet_rate, bytes_per_second, tcp_flags` plus an `attack_type` label column. Then:
```bash
ml/venv/bin/python ml/training/train_random_forest.py --data your.csv
ml/venv/bin/python ml/training/train_isolation_forest.py --data your.csv
```
Category names must match the DTCL categories (DoS, DDoS, Port Scan, Brute Force, Botnet, Web Attack, Infiltration); new labels get a DTCL row automatically on first feedback.

## API
All `/api` routes need `Authorization: Bearer <jwt>` except login and `/api/packets` (uses `X-Agent-Key`).

| Method & path | Purpose |
|---|---|
| `POST /api/auth/login` | email + password -> JWT |
| `POST /api/packets` | Agent ingestion `{packets:[...]}` |
| `POST /api/traffic` | Dataset CSV upload (multipart field `dataset`) |
| `GET /api/traffic/live`, `/api/traffic/batches` | Recent traffic, ingestion history |
| `GET /api/alerts`, `GET /api/alerts/:id` | List (filters: severity, status, attack_type, source_ip) / detail |
| `POST /api/alerts/:id/feedback` | `{decision, comment}` -> triggers DTCL |
| `GET /api/threat-intelligence/:ip` | Cached IP enrichment |
| `GET /api/dashboard/stats`, `GET /api/analytics` | Aggregates |
| `GET /api/dtcl/status`, `GET /api/dtcl/history` | DTCL state / log |
| `GET /api/ml/status`, `POST /api/ml/train` (admin), `POST /api/ml/predict` | ML management |
| `POST /api/ai/explain` | `{alertId}` -> AI explanation (needs key) |
| `GET /api/reports/alerts.csv` | CSV export |

## Threat score (implemented formula)
`score = 40*ML + 25*Anomaly + 20*ThreatIntel + 15*Historical + DTCL_adjustment`
ML = RF confidence (non-BENIGN only) · Anomaly = Isolation Forest score (0-1) · ThreatIntel = 1.0 malicious / 0.5 suspicious / 0.2 unavailable-or-unknown / 0 clean · Historical = min(alerts from same IP in 24h / 10, 1) · DTCL_adjustment = (initial - current threshold) x 100, clipped to +/-10. Severity: >=85 Critical, >=65 High, >=40 Medium, else Low. See `backend/services/threatScoring.js`.

## How DTCL works
Each attack category has a confidence threshold (start 0.70). An alert is raised when the Random Forest confidence for that category >= its threshold (or the Isolation Forest flags an anomaly the classifier calls BENIGN). Analyst **True Positive** lowers that category's threshold by 0.02 (more sensitive); **False Positive** raises it by 0.02. Thresholds are clamped to [0.40, 0.95], each change is written to `dtcl_history`, and the ML models are **never retrained** automatically. Benign / Needs-Investigation feedback is stored but doesn't move thresholds. See `backend/services/dtcl.js`.

## Known limitations (read before demoing)
- **Academic prototype.** No claims of production readiness, zero-day detection or guaranteed false-positive reduction.
- Bundled dataset is **synthetic**; ~99.6% RF accuracy is on that synthetic split and says little about real traffic. Isolation Forest recall is low (~0.21) on it - reported honestly in the UI.
- With the default 0.70 thresholds and synthetic data, nearly all attack flows alert (roughly 3,600 alerts from 5,000 rows in testing) - so DTCL effects are best shown via feedback on individual categories, not alert volume. Raising a threshold above a class's typical confidence is what suppresses alerts.
- Threat intel uses ip-api.com (geo/ISP/ASN only, no reputation feed) - reputation shows `unknown`/`unavailable` rather than invented values. It was **not live-tested** in the build sandbox (no outbound access).
- The AI assistant and live capture agent were **not exercised end-to-end** in the build sandbox (no API key / no capture privileges).
- Dataset ingestion is sequential (one Python process per 150 rows) - slow for very large files.
- Single-tenant, SQLite, JWT in localStorage - fine for a demo, not for deployment.
