# ThreatPulse — AI-Powered Network Threat Detection & Intelligence Platform

A professional cybersecurity platform that detects network anomalies using ML, correlates findings with real threat intelligence (AlienVault OTX), computes composite risk scores, and presents everything via a Streamlit dashboard with PDF incident reports.

## Architecture

```
Network Flows → Data Pipeline → ML Detection → Threat Intel → Risk Scoring → Dashboard
                     │                │              │              │
                Ingestion      Isolation Forest   OTX API     4-Signal Score
                Preprocessing  XGBoost Classifier  SQLite Cache  (0-100)
                Feature Eng.   SHAP Explanations   IP Correlation  Severity Map
```

### Two-Stage Detection
1. **Unsupervised** — Isolation Forest catches novel/unknown anomalies
2. **Supervised** — XGBoost classifies known attack types (DDoS, PortScan, BruteForce, Botnet, WebAttack)

### Composite Risk Scoring (4 Signals)
| Signal | Weight | Source |
|--------|--------|--------|
| Anomaly Score | 30% | Isolation Forest |
| Classification Confidence | 25% | XGBoost |
| Threat Intel Correlation | 25% | AlienVault OTX |
| Historical Frequency | 20% | Repeat offender tracking |

Severity: Critical (85+), High (70-84), Medium (50-69), Low (25-49), Info (0-24)

## Quick Start

```bash
# Install
cd threatpulse
pip install -e ".[dev]"

# Generate sample data
python scripts/generate_sample_data.py

# Train models
python scripts/train_models.py

# Run detection pipeline
python scripts/run_detection.py

# Launch dashboard
streamlit run dashboard/app.py
```

Or use the Makefile:
```bash
make install generate train dashboard
```

## Dashboard Pages

| Page | Description |
|------|-------------|
| **Overview** | KPI cards, threat timeline, severity donut, top attacking IPs |
| **Detections** | Sortable detection table, risk score histogram, detail drilldown |
| **Threat Intel** | IP lookup, known threat feed, attack source distribution |
| **Analytics** | Confusion matrix, feature importance, SHAP values, ROC curves |
| **Reports** | PDF report generation (Executive Summary, Full Incident, Top Threats) |

## Configuration

Copy `.env.example` to `.env` and configure:

```bash
# Optional: AlienVault OTX API key (works without it in demo mode)
OTX_API_KEY=your_key_here
```

## Tech Stack

- **ML**: scikit-learn (Isolation Forest), XGBoost, SHAP
- **Dashboard**: Streamlit + Plotly
- **Threat Intel**: AlienVault OTX (OTXv2)
- **Reports**: fpdf2
- **Config**: pydantic-settings
- **Cache**: SQLite
- **Logging**: loguru

## Testing

```bash
pytest tests/ -v
```

## Project Structure

```
threatpulse/
├── config/           # Settings & logging
├── data/             # Raw, processed, sample, cache
├── models/           # ML model wrappers & registry
├── src/
│   ├── data_pipeline/  # Ingestion, preprocessing, feature engineering
│   ├── threat_intel/   # OTX client, cache, correlator
│   ├── detection/      # Detection engine, alert manager
│   └── reporting/      # PDF report generation
├── dashboard/        # Streamlit app + pages + components
├── scripts/          # CLI tools
└── tests/            # Unit tests
```
