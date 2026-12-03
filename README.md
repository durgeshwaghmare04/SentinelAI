# SentinelAI+ 🛡️
### A Self-Adaptive Explainable Intrusion Detection Framework Using Dynamic Threat Confidence Learning (DTCL)

SentinelAI+ is an AI-powered, self-adaptive Intrusion Detection System (IDS) designed to identify suspicious network activities, detect anomalies, explain security threats, and dynamically adjust threat confidence thresholds using analyst feedback.

It combines Machine Learning, Explainable AI (XAI), Threat Intelligence, and adaptive learning to provide an interactive Security Operations Center (SOC) dashboard.

> **Project Status:** Working Academic Prototype — Not intended for production security deployment.

---

## 🚀 Key Features

- **Intelligent Threat Detection:** Combines Random Forest and Isolation Forest models.
- **Explainable AI:** Uses SHAP to explain ML-based threat predictions.
- **Dynamic Threat Confidence Learning (DTCL):** Automatically adjusts category-specific detection thresholds using analyst feedback.
- **Real-Time SOC Dashboard:** Displays security alerts, analytics, and threat information.
- **Threat Intelligence Integration:** Enriches suspicious IP addresses with available external information.
- **Live Network Monitoring:** Supports packet capture through a Python-based agent.
- **Dataset-Based Detection:** Supports CSV traffic ingestion and ML-based analysis.
- **Analyst Feedback:** Allows analysts to classify alerts as True Positive or False Positive.
- **Interactive Analytics:** Provides threat statistics, historical information, and CSV report exports.

## 🏗️ System Architecture

```text
Network Traffic / Dataset CSV
             |
             v
      Feature Extraction
             |
             v
       Preprocessing
             |
             v
   Machine Learning Models
    /                 \
Random Forest     Isolation Forest
    \                 /
             |
             v
     Threat Intelligence
             |
             v
       SHAP Explanation
             |
             v
       Threat Scoring
             |
             v
      DTCL Threshold Check
             |
             v
       Security Alerts
             |
             v
      SOC Dashboard
             |
             v
      Analyst Feedback
             |
             v
       DTCL Updates
```

## 🧰 Technology Stack

| Component | Technologies |
|---|---|
| Backend | Node.js, Express.js |
| Real-Time Communication | Socket.IO |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite, better-sqlite3 |
| Machine Learning | Python, Scikit-learn |
| Explainable AI | SHAP |
| Detection Algorithms | Random Forest, Isolation Forest |
| Network Monitoring | Scapy |
| Authentication | JWT |
| Threat Intelligence | ip-api.com, IPInfo, AbuseIPDB integration |

## 📂 Project Structure

```text
SentinelAI/
│
├── agent/              # Network traffic capture agent
├── backend/            # Express backend and API services
├── database/           # Database-related files
├── demo/               # Synthetic demo dataset
├── docs/               # Project documentation
├── frontend/           # SOC dashboard interface
├── ml/                 # ML models and preprocessing
│
├── .env.example        # Environment configuration template
├── .gitignore
├── package.json
├── package-lock.json
└── README.md
```

## ⚙️ Installation & Setup

### Prerequisites

- Node.js 18+ (Node.js 20+ recommended)
- Python 3.9+
- Git

### 1. Clone Repository

```bash
git clone https://github.com/durgeshwaghmare04/SentinelAI.git

cd SentinelAI
```

### 2. Install Node Dependencies

```bash
npm install
```

### 3. Configure Environment

```bash
copy .env.example .env
```

Edit `.env` and configure:

- JWT_SECRET
- AGENT_API_KEY
- SEED_ADMIN_PASSWORD

Configure other optional environment variables as required.

### 4. Setup Python Environment

```bash
python -m venv ml/venv
```

Windows:

```bash
ml\venv\Scripts\activate
pip install -r ml/requirements.txt
```

Configure `PYTHON_BIN` in `.env` to point to the Python interpreter inside `ml/venv`.

### 5. Initialize Database

```bash
npm run migrate
npm run seed
```

This creates the demo administrator account using the configured seed credentials.

Default demo email:

`admin@sentinel.ai`

### 6. Start Application

```bash
npm start
```

Open the application:

http://localhost:4000

---

## 🧪 Demo Mode

SentinelAI+ includes a synthetic network traffic dataset for demonstration and testing.

1. Start the application.
2. Sign in using the demo administrator credentials.
3. Navigate to **Dataset / Demo Mode**.
4. Select **Train on bundled demo dataset**.
5. Use the bundled dataset or upload your own CSV.
6. Monitor network traffic and generated alerts.
7. Open individual alerts to inspect SHAP explanations and threat intelligence.
8. Provide True Positive or False Positive feedback.
9. Navigate to the DTCL Engine to observe threshold adjustments and learning history.

The dashboard identifies dataset/simulation traffic through its data-source indicator.

## 🧠 Dynamic Threat Confidence Learning (DTCL)

DTCL is the adaptive component of SentinelAI+.

Each attack category starts with a confidence threshold of `0.70`.

| Analyst Feedback | Threshold Adjustment |
|---|---|
| True Positive | Decreases by 0.02 |
| False Positive | Increases by 0.02 |
| Benign / Needs Investigation | Stored without threshold adjustment |

Threshold boundaries:

- Minimum: 0.40
- Maximum: 0.95

The system records threshold modifications in the `dtcl_history` table.

**Important:** DTCL adjusts detection thresholds; it does not automatically retrain the ML models.

## 📊 Threat Scoring Mechanism

SentinelAI+ uses the following implemented threat-scoring formula:

```text
Score =
40 × ML Confidence
+ 25 × Anomaly Score
+ 20 × Threat Intelligence
+ 15 × Historical Activity
+ DTCL Adjustment
```

### Severity Classification

| Score | Severity |
|---|---|
| ≥ 85 | Critical |
| ≥ 65 | High |
| ≥ 40 | Medium |
| < 40 | Low |

The final threat score combines machine learning predictions, anomaly detection, threat intelligence, historical activity, and DTCL adjustments.

## 🌐 Live Network Monitoring

SentinelAI+ supports live traffic capture using its Python-based network monitoring agent.

The agent uses Scapy to capture packets and aggregate them into network flows.

Install agent dependencies:

```bash
pip install -r agent/requirements.txt
```

List available network interfaces:

```bash
python agent/capture_agent.py --list-ifaces
```

Start network capture:

```bash
python agent/capture_agent.py \
  --api-url http://localhost:4000 \
  --api-key YOUR_AGENT_API_KEY \
  --iface eth0 \
  --duration 120 \
  --sample-rate 1.0
```

Live capture may require Administrator/root privileges and Npcap on Windows.

## 📁 Supported Datasets

The framework supports preparing network traffic datasets such as:

- CICIDS2017
- CICIDS2018
- UNSW-NB15

Dataset columns should be mapped to the feature format expected by the preprocessing pipeline.

Train the models:

```bash
python ml/training/train_random_forest.py --data your.csv

python ml/training/train_isolation_forest.py --data your.csv
```

Supported DTCL attack categories:

- DoS
- DDoS
- Port Scan
- Brute Force
- Botnet
- Web Attack
- Infiltration

## 🔌 API Overview

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/auth/login` | User authentication |
| POST | `/api/packets` | Network agent ingestion |
| POST | `/api/traffic` | Dataset CSV upload |
| GET | `/api/traffic/live` | Recent network traffic |
| GET | `/api/alerts` | Security alert listing |
| GET | `/api/alerts/:id` | Alert details |
| POST | `/api/alerts/:id/feedback` | Analyst feedback |
| GET | `/api/dashboard/stats` | Dashboard statistics |
| GET | `/api/analytics` | Security analytics |
| GET | `/api/dtcl/status` | DTCL status |
| GET | `/api/dtcl/history` | DTCL learning history |
| GET | `/api/ml/status` | ML model status |
| POST | `/api/ml/train` | ML model training |
| POST | `/api/ml/predict` | ML prediction |
| GET | `/api/reports/alerts.csv` | Export alert reports |

Protected API routes require JWT authentication, except the login and agent-ingestion routes, which use their respective authentication mechanisms.

## ⚠️ Limitations & Future Scope

### Current Limitations

- This is an academic prototype, not a production-ready cybersecurity product.
- Bundled training data is synthetic.
- Reported Random Forest accuracy of approximately 99.6% applies to the synthetic dataset split and does not establish real-world performance.
- Isolation Forest recall is relatively low (approximately 0.21) on the synthetic dataset.
- Threat intelligence reputation information may be unavailable or unknown.
- Live capture and optional AI assistant functionality have not been fully validated end-to-end.
- Large dataset ingestion can be slow due to sequential processing.
- The current architecture uses a single-tenant SQLite database.

### Future Scope

Potential future improvements include:

- Training and validation using larger real-world network traffic datasets.
- Improved anomaly detection and false-positive analysis.
- Integration with additional threat intelligence providers.
- Scalable database and multi-user architecture.
- Enhanced real-time monitoring and alert prioritization.
- Further evaluation of adaptive threshold learning.

---

## 🔐 Security Notice

- Never upload `.env` files, API keys, passwords, or private credentials.
- Use `.env.example` as the configuration template.
- Configure your own secrets before running the application.
- Live network monitoring should only be performed on networks you are authorized to monitor.

## 👨‍💻 Developer

**Durgesh Waghmare**

Computer Science & Engineering Student

GitHub: [@durgeshwaghmare04](https://github.com/durgeshwaghmare04)

Project Repository: [SentinelAI+](https://github.com/durgeshwaghmare04/SentinelAI)

---

### Project Disclaimer

SentinelAI+ is developed as an academic project and research prototype to demonstrate machine learning-based intrusion detection, explainable threat analysis, and adaptive confidence threshold learning.

It is intended for educational, research, and demonstration purposes.