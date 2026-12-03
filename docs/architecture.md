# Architecture
| Stage | Implementation |
|---|---|
| Packet ingestion | `agent/capture_agent.py` -> `POST /api/packets`; CSV -> `POST /api/traffic` (`backend/routes/traffic.js`) |
| Feature extraction | Agent computes flow features; stored in `traffic_events.extracted_features` |
| Preprocessing | `ml/preprocessing/preprocessing.py` (single shared schema for train + predict) |
| Hybrid detection | `ml/prediction/predict.py` - RandomForest (category) + IsolationForest (anomaly) |
| Threat intel | `backend/services/threatIntel.js` (cached in `threat_intelligence`) |
| XAI | SHAP TreeExplainer top-3 features per alert, human-readable summary |
| Scoring | `backend/services/threatScoring.js` |
| DTCL | `backend/services/dtcl.js`, tables `dtcl_state`, `dtcl_history` |
| Alerts + realtime | `backend/services/pipeline.js` + Socket.IO events |
| Dashboard | `frontend/` (vanilla JS SPA, hash router) |
| Feedback loop | `POST /api/alerts/:id/feedback` -> DTCL -> `dtcl:updated` event |

Socket.IO events: `traffic:ingested`, `alert:new`, `dashboard:stats_update`, `ingestion:progress|complete|error`, `feedback:submitted`, `dtcl:updated`, `ml:trained`.
