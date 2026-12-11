<div align="center">

# ThreatPulse

### AI-Powered Network Threat Detection & Intelligence Platform

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.28+-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io)
[![XGBoost](https://img.shields.io/badge/XGBoost-ML-blue?style=for-the-badge)](https://xgboost.readthedocs.io)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

**A production-grade cybersecurity platform that detects network anomalies using two-stage ML,
correlates findings with real threat intelligence (AlienVault OTX), computes composite risk scores,
and presents actionable insights via a professional dashboard with PDF incident reports.**

[Quick Start](#-quick-start) | [Architecture](#-architecture) | [Dashboard](#-dashboard) | [Tech Stack](#-tech-stack)

</div>

---

## Highlights

- **Two-Stage ML Detection** - Isolation Forest catches novel anomalies, XGBoost classifies 6 known attack types
- **Real Threat Intelligence** - AlienVault OTX integration with SQLite caching and graceful degradation
- **Composite Risk Scoring** - 4-signal weighted score (anomaly + classification + intel + frequency) mapped to SOC severity levels
- **Professional Dashboard** - Dark-themed Streamlit app with 5 interactive pages, Plotly visualizations, and real-time filters
- **PDF Incident Reports** - Executive summaries, full incident reports, and top threats reports for stakeholders
- **Demo Mode** - Works fully out of the box with synthetic data - no API keys or datasets required

---

## Architecture

```
                    ThreatPulse Detection Pipeline
  ============================================================

  Network Flows ──> Data Pipeline ──> ML Detection Engine
       │                 │                    │
   CSV/Live         Ingestion            ┌────┴────┐
   10,000+         Preprocessing         │ Stage 1 │  Isolation Forest
   flows/scan      Feature Eng.          │ Stage 2 │  XGBoost (6-class)
                   23 features           └────┬────┘
                                              │
                                              v
                   Threat Intel ──────> Risk Scoring Engine
                       │                      │
                   AlienVault OTX         4-Signal Composite
                   SQLite Cache           ┌─────────────────┐
                   IP Correlation         │ Anomaly    30%  │
                                          │ Classify   25%  │
                                          │ Intel      25%  │
                                          │ Frequency  20%  │
                                          └────────┬────────┘
                                                   │
                                                   v
                                          Alert Manager ──> Dashboard
                                          Deduplication     5 Pages
                                          Severity Map      PDF Reports
```

### Two-Stage Detection

| Stage | Model | Purpose | Output |
|-------|-------|---------|--------|
| **1. Anomaly Detection** | Isolation Forest (200 trees) | Catch novel/unknown threats | Anomaly score [0,1] |
| **2. Classification** | XGBoost (300 trees, depth 8) | Identify known attack types | Class + confidence |

### Attack Types Detected

| Attack | Description | Key Indicators |
|--------|------------|----------------|
| **DDoS** | Distributed Denial of Service | High fwd packets, short duration, SYN floods |
| **PortScan** | Network reconnaissance | Ultra-short flows, sequential ports, SYN-only |
| **BruteForce** | Credential stuffing | Auth ports (22/3389), repeated connections, RST flags |
| **Botnet** | C2 communication | Long duration, uncommon ports, periodic beaconing |
| **WebAttack** | SQLi/XSS/Path traversal | HTTP ports, high PSH flags, large payloads |

### Composite Risk Scoring

| Signal | Weight | Source | Description |
|--------|--------|--------|-------------|
| Anomaly Score | **30%** | Isolation Forest | How statistically unusual the flow is |
| Classification Confidence | **25%** | XGBoost | Model certainty in attack classification |
| Threat Intel Correlation | **25%** | AlienVault OTX | IP reputation from global threat feeds |
| Historical Frequency | **20%** | Internal tracking | Repeat offender escalation (log-scaled) |

**Severity Mapping:** Critical (85+) | High (70-84) | Medium (50-69) | Low (25-49) | Info (0-24)

---

## Quick Start

```bash
# Clone and install
git clone https://github.com/ankur794/threatpulse.git
cd threatpulse
pip install -e ".[dev]"

# Generate sample data (10,000 synthetic network flows)
python scripts/generate_sample_data.py

# Train ML models (Isolation Forest + XGBoost)
python scripts/train_models.py

# Run detection pipeline
python scripts/run_detection.py

# Launch the dashboard
streamlit run dashboard/app.py
```

**Or use the Makefile:**
```bash
make install generate train dashboard
```

### Configuration

Copy `.env.example` to `.env` for optional customization:

```env
# AlienVault OTX API key (optional - demo mode works without it)
OTX_API_KEY=your_key_here

# Risk scoring weights (must sum to 1.0)
RISK_WEIGHT_ANOMALY=0.30
RISK_WEIGHT_CLASSIFICATION=0.25
RISK_WEIGHT_INTEL=0.25
RISK_WEIGHT_FREQUENCY=0.20
```

---

## Dashboard

The dashboard provides 5 interactive pages with a dark cybersecurity theme:

### Overview
KPI cards with glow effects, threat timeline, severity donut chart, attack distribution, top threat source IPs

![Overview](docs/screenshots/overview.png)

### Detections
Risk score histogram with severity thresholds, sortable detection log, flow inspector with full risk signal breakdown

![Detections](docs/screenshots/detections.png)

### Threat Intel
IP reputation lookup with threat score bar, known threat indicators table, horizontal attack source distribution

![Threat Intel](docs/screenshots/threat_intel.png)

### Analytics
Per-class precision/recall/F1 table, confusion matrix heatmap, feature importance chart, SHAP values, ROC curves

![Analytics](docs/screenshots/analytics.png)

### Reports
PDF report generation (Executive Summary, Full Incident, Top Threats), report preview with filtered metrics

![Reports](docs/screenshots/reports.png)

---

## Tech Stack

| Category | Technologies |
|----------|-------------|
| **Machine Learning** | scikit-learn (Isolation Forest), XGBoost, SHAP |
| **Dashboard** | Streamlit, Plotly, custom CSS theme |
| **Threat Intelligence** | AlienVault OTX (OTXv2), SQLite TTL cache |
| **Reports** | fpdf2 (PDF generation) |
| **Data** | pandas, numpy, StandardScaler |
| **Configuration** | pydantic-settings, python-dotenv |
| **Logging** | loguru |
| **Testing** | pytest (41 tests) |

---

## Project Structure

```
threatpulse/
├── config/                    # Pydantic settings & loguru config
├── data/
│   ├── sample/                # Pre-generated demo data
│   ├── processed/             # Detection results (auto-generated)
│   └── cache/                 # SQLite intel cache
├── models/                    # ML model wrappers & registry
│   ├── anomaly_detector.py    # Isolation Forest wrapper
│   ├── threat_classifier.py   # XGBoost + SHAP integration
│   ├── risk_scorer.py         # 4-signal composite scoring
│   └── model_registry.py      # Joblib save/load/version
├── src/
│   ├── data_pipeline/         # Ingestion, preprocessing, feature engineering
│   ├── threat_intel/          # OTX client, SQLite cache, correlator
│   ├── detection/             # Detection orchestrator, alert manager
│   └── reporting/             # PDF report generator + templates
├── dashboard/                 # Streamlit app
│   ├── app.py                 # Entry point with branded sidebar
│   ├── views/                 # 5 dashboard pages
│   ├── components/            # KPI cards, charts, tables, filters
│   └── styles/                # Dark cyber theme + custom CSS
├── scripts/                   # CLI tools (generate, train, detect)
└── tests/                     # 41 unit tests across all modules
```

---

## Testing

```bash
pytest tests/ -v
# 41 passed, 0 failed
```

---

<div align="center">

**Built with Python, scikit-learn, XGBoost, Streamlit, and AlienVault OTX**

</div>
