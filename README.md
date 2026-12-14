<div align="center">

# ThreatPulse

### Network threat detection with ML, tested honestly against real data, other datasets, and Suricata

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.28+-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io)
[![XGBoost](https://img.shields.io/badge/XGBoost-ML-blue?style=for-the-badge)](https://xgboost.readthedocs.io)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)
[![Tests](https://github.com/ankur794/threatpulse/actions/workflows/tests.yml/badge.svg)](https://github.com/ankur794/threatpulse/actions/workflows/tests.yml)

### Key Findings

- **UNSW-NB15:** [70.8% accuracy, macro F1 0.61](#results-unsw-nb15) on 82K test flows (7-class XGBoost)
- **Cross-dataset:** [89-99% in-domain drops to 36-45%](#cross-dataset-generalisation-unsw-nb15-vs-cic-ids2017) on another dataset (ROC-AUC < 0.5)
- **ML vs Suricata:** default ET rules caught [~0% of DDoS/PortScan](#ml-vs-rules-suricata-comparison), ML caught 99.5% (random split), but only 28% unseen attacks (temporal split)

![ML vs Rules](docs/screenshots/ml_vs_rules.png)

**An end-to-end prototype cybersecurity platform that detects network anomalies using two-stage ML,
correlates findings with real threat intelligence (AlienVault OTX), computes composite risk scores,
and presents actionable insights via a professional dashboard with PDF incident reports.**

[![Live Demo](https://img.shields.io/badge/Live_Demo-Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://threatpulse-mzcrf23h8uy2n34cqpvxs4.streamlit.app) | [Quick Start](#quick-start) | [Results](#results-unsw-nb15) | [Architecture](#architecture)

</div>

---

## Highlights

- **Two-Stage ML Detection** - Isolation Forest catches novel anomalies, XGBoost classifies attack types
- **Real Threat Intelligence** - AlienVault OTX integration with SQLite caching and graceful degradation
- **Composite Risk Scoring** - 4-signal weighted score (anomaly + classification + intel + frequency) mapped to SOC severity levels
- **Professional Dashboard** - Dark-themed Streamlit app with 7 interactive pages and Plotly visualizations
- **PDF Incident Reports** - Executive summaries, full incident reports, and top threats reports for stakeholders
- **Honest Evaluation** - Trained and tested on [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) with real metrics reported below
- **Cross-Dataset Generalisation** - Tests whether models trained on one dataset transfer to another (spoiler: they don't)
- **ML vs Suricata Comparison** - Side-by-side evaluation of ML detection vs signature-based IDS on the same traffic
- **Demo Mode** - Works out of the box with synthetic data for UI exploration (no downloads needed)

---

## Data Modes

ThreatPulse supports two data modes:

| Mode | Command | Purpose |
|------|---------|---------|
| **Demo (synthetic)** | `--data synthetic` | Pre-generated data for UI exploration. ML accuracy is artificially high (~100%) because synthetic features have no overlap between classes. **Not representative of real performance.** |
| **Real (UNSW-NB15)** | `--data unsw` | Official UNSW-NB15 dataset for honest model evaluation. Metrics in this README come from this mode. |

---

## Results (UNSW-NB15)

Evaluated on the official UNSW-NB15 test set (82,332 samples). The model was trained on the
official training set (175,341 samples) with no data leakage. Class imbalance was handled
with balanced sample weights (`sklearn.utils.class_weight`).

### Classification (XGBoost)

| Class | Precision | Recall | F1-Score | Support |
|-------|-----------|--------|----------|---------|
| DoS | 0.379 | 0.361 | 0.370 | 4,089 |
| Exploits | 0.760 | 0.647 | 0.699 | 11,132 |
| Fuzzers | 0.256 | 0.639 | 0.366 | 6,062 |
| Generic | 0.998 | 0.972 | 0.985 | 18,871 |
| Normal | 0.980 | 0.635 | 0.771 | 37,000 |
| Other | 0.124 | 0.601 | 0.205 | 1,682 |
| Reconnaissance | 0.881 | 0.840 | 0.860 | 3,496 |

**Overall accuracy: 0.7083** | **Macro F1: 0.6078** | **Weighted F1: 0.7525**

### Anomaly Detection (Isolation Forest)

- Trained on Normal flows only (semi-supervised)
- **ROC-AUC (Normal vs Attack): 0.7806**

### Confusion Matrix

![Confusion Matrix](docs/results/confusion_matrix.png)

---

## Cross-Dataset Generalisation (UNSW-NB15 vs CIC-IDS2017)

To test whether models trained on one dataset generalise to another, we run a cross-dataset
experiment using only the **11 features** that genuinely exist in both UNSW-NB15 and CIC-IDS2017.
Features without a true counterpart are excluded. The one approximation is jitter (UNSW) vs IAT std (CIC), noted in the mapping section below.

### Experiment Design

| Experiment | Train | Test | Purpose |
|-----------|-------|------|---------|
| In-domain UNSW | UNSW-NB15 train | UNSW-NB15 test | Baseline (same distribution) |
| Cross: UNSW->CIC | UNSW-NB15 train | CIC-IDS2017 | Does UNSW model generalise? |
| Reverse: CIC->UNSW | CIC-IDS2017 train | UNSW-NB15 test | Does CIC model generalise? |
| In-domain CIC | CIC-IDS2017 train | CIC-IDS2017 test | CIC baseline |

CIC-IDS2017 uses a stratified random sample of 200,000 rows (seed=42) from the full 2.8M-row
dataset. UNSW-NB15 uses the official train/test split (175,341 / 82,332 rows).

### Binary Results (Normal vs Attack)

| Experiment | Accuracy | Macro F1 | ROC-AUC | FPR on Normal |
|-----------|----------|----------|---------|---------------|
| In-domain UNSW | 0.8963 | 0.8940 | 0.9783 | 0.1678 |
| **Cross: UNSW->CIC** | **0.4354** | **0.3917** | **0.4320** | **0.5769** |
| **Reverse: CIC->UNSW** | **0.4494** | **0.3101** | **0.3934** | **0.0000** |
| In-domain CIC | 0.9953 | 0.9917 | 0.9994 | 0.0033 |

> FPR on Normal = proportion of benign traffic incorrectly flagged as an attack.
> The reverse CIC->UNSW model has 0% FPR because it classifies **everything** as Normal
> (0% attack recall) -- the worst possible outcome for a security tool.

### Multi-class Results (Normal / DoS / Reconnaissance)

| Experiment | Accuracy | Macro F1 | ROC-AUC |
|-----------|----------|----------|---------|
| In-domain UNSW | 0.9489 | 0.8806 | 0.9898 |
| **Cross: UNSW->CIC** | **0.3659** | **0.2208** | **0.4291** |
| **Reverse: CIC->UNSW** | **0.8299** | **0.3023** | **0.5704** |
| In-domain CIC | 0.9969 | 0.9933 | 0.9997 |

**Key takeaway:** In-domain models achieve 89-99% accuracy, but cross-domain drops to 36-45% --
below chance for binary detection (ROC-AUC < 0.5), meaning the learned patterns actively mislead on the other dataset. This is an honest finding that reflects
real-world distribution shift.

### Feature Distribution Shift

![Feature Distributions](docs/results/cross_dataset/feature_distributions.png)

The histograms show that the same features (e.g., flow duration, forward bytes) have very
different distributions between datasets, confirming the distribution shift that causes
cross-domain performance to collapse.

### Comparison Charts

| Binary Classification | Multi-class Classification |
|:-----:|:-----:|
| ![Binary](docs/results/cross_dataset/binary_comparison.png) | ![Multi-class](docs/results/cross_dataset/multiclass_comparison.png) |

<details>
<summary><b>Shared Feature Mapping (11 features)</b></summary>

| Canonical Name | UNSW-NB15 Column | CIC-IDS2017 Column | Conversion |
|---------------|------------------|---------------------|------------|
| `duration_s` | `dur` (seconds) | `Flow Duration` (us) | CIC / 1,000,000 |
| `fwd_packets` | `spkts` | `Total Fwd Packets` | none |
| `bwd_packets` | `dpkts` | `Total Backward Packets` | none |
| `fwd_bytes` | `sbytes` | `Total Length of Fwd Packets` | none |
| `bwd_bytes` | `dbytes` | `Total Length of Bwd Packets` | none |
| `fwd_iat_mean_ms` | `sinpkt` (ms) | `Fwd IAT Mean` (us) | CIC / 1,000 |
| `bwd_iat_mean_ms` | `dinpkt` (ms) | `Bwd IAT Mean` (us) | CIC / 1,000 |
| `fwd_iat_std_ms` | `sjit` (ms) | `Fwd IAT Std` (us) | CIC / 1,000 |
| `bwd_iat_std_ms` | `djit` (ms) | `Bwd IAT Std` (us) | CIC / 1,000 |
| `fwd_pkt_len_mean` | `smean` | `Fwd Packet Length Mean` | none |
| `bwd_pkt_len_mean` | `dmean` | `Bwd Packet Length Mean` | none |

**Why only 11:** UNSW's connection-tracking (`ct_*`), TTL, TCP window, and RTT features have no CIC
equivalent. CIC's flag counts, active/idle stats, and bulk metrics have no UNSW equivalent.
Approximating would confound the measurement. Jitter (UNSW `sjit`/`djit`) and IAT standard
deviation (CIC `Fwd IAT Std`/`Bwd IAT Std`) are closely related but not identical; we treat them
as equivalent, which is a known approximation.

</details>

<details>
<summary><b>Label Mapping</b></summary>

**Binary:** Normal/BENIGN -> 0, all attacks -> 1

**Multi-class (3 classes present in both datasets):**

| Canonical | UNSW-NB15 | CIC-IDS2017 |
|-----------|-----------|-------------|
| Normal | Normal | BENIGN |
| DoS | DoS | DoS Hulk, DoS GoldenEye, DoS slowloris, DoS Slowhttptest, DDoS |
| Reconnaissance | Reconnaissance | PortScan |

Dropped from UNSW: Generic, Exploits, Fuzzers, Other. Dropped from CIC: FTP-Patator, SSH-Patator,
Bot, Web Attack variants, Infiltration, Heartbleed.

</details>

<details>
<summary><b>Which Attack Types Transfer Better or Worse</b></summary>

Multi-class per-class F1 on the cross-domain experiments:

| Attack Type | In-domain UNSW | Cross UNSW->CIC | In-domain CIC |
|-------------|---------------|-----------------|---------------|
| Normal | 0.9753 | 0.5166 | 0.9981 |
| DoS | 0.8235 | 0.1227 | 0.9902 |
| Reconnaissance | 0.8430 | 0.0231 | 0.9915 |

Normal traffic transfers partially (F1=0.52), likely because "do nothing unusual" looks somewhat
similar across networks. DoS transfers poorly (F1=0.12) because UNSW's DoS uses different tools
than CIC's DoS Hulk/GoldenEye/slowloris/DDoS, producing very different traffic signatures.
Reconnaissance barely transfers at all (F1=0.02) -- UNSW's Reconnaissance and CIC's PortScan
share a name but differ in tooling and traffic patterns.

The CIC->UNSW reverse experiment is even worse: the model classifies 100% of UNSW samples as
Normal (F1=0 for DoS and Reconnaissance), showing complete failure to recognise UNSW attack
traffic.

</details>

<details>
<summary><b>Why Performance Drops (Expected)</b></summary>

Cross-dataset performance is expected to drop significantly. Here is why:

- **Different capture tools.** UNSW-NB15 uses Argus/Bro for flow extraction; CIC-IDS2017 uses
  CICFlowMeter. Even identical traffic would produce different feature distributions because the
  tools measure flows differently (e.g., how they define flow boundaries, timeouts, and aggregation).
- **Different network environments.** The datasets were generated in different lab networks with
  different topologies, background traffic patterns, and attack tools. The model learns
  environment-specific patterns that do not transfer.
- **Feature distribution shift.** The same canonical features (e.g., `duration_s`, `fwd_bytes`)
  have markedly different distributions between the two datasets, as shown in the feature
  distribution comparison charts. A model calibrated for one distribution will misclassify
  in the other.
- **Label semantics differ.** "DoS" in UNSW-NB15 uses different attack tools than "DoS Hulk" or
  "DDoS" in CIC-IDS2017. The traffic patterns for the same attack category are fundamentally
  different.
- **Only 11 of 40+ features are shared.** The reduced feature set limits the model's
  discriminative power compared to in-domain evaluation with full features.

</details>

### What This Means for Real Deployment

Network intrusion detection models are **not plug-and-play.** A model trained in one environment
will likely underperform when deployed in another without retraining or domain adaptation. This is a
well-known challenge in network security ML, and demonstrating it honestly is more valuable than
inflated cross-dataset numbers.

<details>
<summary><b>What Could Improve It</b></summary>

- **Domain adaptation** (e.g., CORAL, adversarial alignment) to reduce distribution shift
- **Transfer learning** with fine-tuning on a small labelled sample from the target environment
- **Feature engineering** focused on protocol-level invariants rather than tool-specific measurements
- **Ensemble methods** combining models trained on multiple datasets

</details>

To run the experiment:

```bash
make crossdataset   # requires both datasets in data/raw/
make dashboard      # view results on Analytics page
```

---

## ML vs Rules: Suricata Comparison

Most production networks already run signature-based IDS like Suricata. The practical question
is: **does ML catch anything the rules miss, and vice versa?** This experiment runs both
detectors on the exact same CIC-IDS2017 Friday traffic and measures the overlap.

### Setup

- **Dataset:** CIC-IDS2017 Friday GeneratedLabelledFlows (5-tuple + timestamps)
- **PCAP:** Friday-WorkingHours.pcap processed by Suricata in offline mode
- **Rules:** ET Open ruleset via `suricata-update`
- **ML:** Binary XGBoost (BENIGN=0, attack=1) using our 23-feature pipeline
- **Matching:** Suricata alerts matched to flows by 5-tuple (IPs, ports, protocol) + timestamp
  within flow window (60s tolerance; CIC has minute-precision timestamps). CIC timestamps are
  ADT (UTC-3) and use 12-hour format without AM/PM; both are corrected automatically.
- **Alert split:** Only ET Open security rules count for detection metrics. SURICATA-prefixed
  protocol anomaly alerts (invalid checksums, stream events) are reported separately as noise.
- **Split:** Stratified 70/30 train/test (seed=42). Both detectors evaluated on the same 30% test set.

### Results

#### Detection by Attack Type

![Detection by Attack Type](docs/results/ml_vs_rules/detection_by_attack.png)

#### Detection Overlap

![Overlap](docs/results/ml_vs_rules/overlap.png)

#### False Positive Rates

![False Positives](docs/results/ml_vs_rules/false_positives.png)

### Key Findings

**Bottom line:** On a random 70/30 split, ML catches 99.5% of attacks while default
Suricata ET Open rules catch ~0% of these volumetric attacks. But when trained on
Monday-Thursday and tested on Friday's unseen attack types, ML recall drops to 28.2%.
Neither approach is enough alone: signature rules miss volumetric and novel attacks
without custom tuning, and ML misses attack types it was not trained on.

Suricata metrics use **security alerts only** (ET Open ruleset rules). Protocol anomaly
alerts (SURICATA-prefixed decoder/stream events like invalid checksums) are reported
separately as noise and excluded from recall and FPR.

**Overall (210,814-flow test set: 86,636 attacks, 124,178 benign)**

| Detector | Attack Recall | FPR on Benign | ROC-AUC |
|----------|--------------|---------------|---------|
| **ML (XGBoost)** | **99.53%** | **0.02%** | **0.9999** |
| Suricata (ET rules) | 0.00% | 0.26% | -- |
| Combined (union) | 99.53% | 0.28% | -- |

**Per-Attack Recall (security alerts only)**

| Attack Type | Count | ML Recall | Suricata Recall | Combined |
|-------------|-------|-----------|-----------------|----------|
| DDoS | 38,272 | 99.91% | 0.00% | 99.91% |
| PortScan | 47,757 | 99.99% | 0.00% | 99.99% |
| Bot | 607 | 38.88% | 0.00% | 38.88% |

**What the numbers mean:**

1. **ML dominates on in-domain data.** On the same 30% test split it was trained on (same
   distribution), XGBoost catches 99.5% of attacks with almost zero false positives. This is
   expected -- the model has seen the feature distribution at training time.
   Random train/test splits on CIC-IDS2017 are known to be optimistic because
   similar flows from the same sessions appear in both train and test; the
   temporal split (28.2% recall) is the more realistic estimate of performance
   on new attacks.

2. **Default ET Open rules do not detect these attacks.** In the test set, only 2 of
   47,757 PortScan flows matched ET alerts (`ET SCAN Behavioral Unusual Port 1433/1434`;
   4 on the full Friday). DDoS and Bot had zero ET matches. The default ET Open rules look
   for payload signatures, and these CIC-IDS2017 attacks are volumetric or rate-based with
   normal-looking payloads. Suricata *can* detect scans and floods using
   `threshold`/`detection_filter` rules, but that requires custom rules, which this
   experiment did not use.

3. **Bot is the hardest class for ML.** At 38.9% recall, most Bot flows look too similar to
   benign traffic for the model to distinguish. Bot traffic in CIC-IDS2017 mimics normal HTTP
   browsing, which is inherently difficult for flow-level features.

4. **False positive analysis.** ML flagged 29 benign flows (0.02% FPR). Suricata ET rules
   flagged 317 benign flows (0.26% FPR), from DNS/TLS/NTLM informational signatures.
   Separately, Suricata's protocol anomaly alerts (mostly `TCPv4 invalid checksum`) hit
   30,039 benign flows (24.2%) -- this is PCAP-artefact noise, not security detections, and
   is excluded from the metrics above.

5. **Protocol anomaly noise.** 1,410,854 of 1,412,399 Suricata alerts (99.9%) are
   SURICATA-prefixed decoder/stream events, overwhelmingly invalid TCP checksums. These fire
   despite `-k none` because that flag disables checksum validation for packet processing, not
   the decoder-event alert rules themselves. Disabling SIDs 2200034-2200048 in
   `suricata.yaml` would suppress them.

**Temporal Split (Train Mon-Thu, Test All Friday)**

| Metric | Value |
|--------|-------|
| Accuracy | 69.68% |
| Attack Recall | 28.22% |
| Attack Precision | 93.43% |
| FPR | 1.38% |
| ROC-AUC | 0.8532 |

When the model has never seen Friday's attack types (DDoS, PortScan, Bot) during training,
recall drops from 99.5% to 28.2%. The model is precise when it does flag something (93.4%
precision), but it misses 72% of attacks. This demonstrates that ML detection requires
exposure to attack patterns during training -- it cannot reliably generalise to novel attack
types from flow-level features alone.

<details>
<summary><b>Alert Matching Stats</b></summary>

| Metric | Value |
|--------|-------|
| Total Suricata alerts | 1,412,399 |
| Matched to flows | 1,404,711 (99.5%) |
| Security (ET) alerts | 1,545 (1,467 matched) |
| Protocol anomaly alerts | 1,410,854 (1,403,244 matched) |
| Flows with any alert | 230,113 / 702,713 |
| Flows with security alert | 1,118 / 702,713 |
| Timezone offset | +3h (ADT verified) |
| Match tolerance | 60 seconds |

**Pipeline validation (full Friday, 702,713 flows):** The 99.5% alert-to-flow match rate
shows alerts map to flows. Per-label checks show they map to the *right* ones:

- **Timestamp windows:** PortScan 100% in 13:50-15:35 (158,797/158,804), DDoS 100% in
  15:56-16:16 (128,025/128,025), Bot 100% in 09:00-18:00 (1,956/1,956) -- all match
  the documented CIC-IDS2017 attack schedule.
- **Anomaly alert coverage:** DDoS 99.99% (128,008/128,025 flows triggered protocol-anomaly
  alerts), confirming Suricata processed the attack traffic. PortScan coverage is low
  (0.09%) because SYN scans are brief and rarely trigger decoder events. Bot is 7.98%
  (156/1,956).

</details>

### Limitations

- **ET Open 2026 rules on 2017 traffic.** The ruleset was written years after the dataset.
  Some 2017-era signatures may have been retired or refactored, while new signatures for
  now-known attack patterns may have been added. The net effect on Suricata's detection rate
  is unclear and could go either way.
- **Default rules miss volumetric attacks.** CIC-IDS2017's DDoS and PortScan are
  rate-based attacks with normal-looking payloads that the default ET Open rules do not
  match. Suricata can detect these using `threshold` and `detection_filter` rules, but
  that requires custom rule tuning, which this experiment did not perform.
- **Offline PCAP replay.** Suricata sees the full PCAP, not individual flows. Some alerts
  may be generated from reassembled streams that span multiple flows, making 5-tuple matching
  imperfect.
- **CIC-IDS2017 labelling accuracy.** The GeneratedLabelledFlows labels are from CICFlowMeter;
  some flows may be mislabelled (known issue in the literature).
- **12-hour timestamp correction.** CIC GeneratedLabelledFlows uses a 12-hour clock without
  AM/PM. We add 12 hours to timestamps with hour 1-7 based on the documented attack schedule.
  This heuristic is verified against the documented attack windows but may misclassify rare
  edge-case flows near midnight.
- **Single day of traffic.** Only Friday traffic is used, which includes DDoS, PortScan, and
  Bot attacks but not the full week's attack types.
- **No tuning.** ML uses a fixed 0.5 threshold and Suricata uses default ET Open rules
  with no custom tuning. Both could likely be improved with deployment-specific tuning.
- **Protocol anomaly noise.** Suricata's `-k none` flag disables checksum validation for
  processing but does not suppress decoder-event alert rules. The 1.39M invalid-checksum
  alerts are PCAP artefacts excluded from detection metrics.

<details>
<summary><b>How to Run</b></summary>

```bash
# 1. Place data files
#    data/raw/cic_pcap/Friday-WorkingHours.pcap
#    data/raw/cic_pcap/GeneratedLabelledFlows/  (unzipped CSVs)

# 2. Run Suricata on PCAP
bash scripts/run_suricata.sh

# 3. Run the comparison experiment
make ml-vs-rules

# 4. View results
make dashboard   # see ML vs Rules page
```

</details>

---

## Architecture

```
                    ThreatPulse Detection Pipeline
  ============================================================

  Network Flows --> Data Pipeline --> ML Detection Engine
       |                 |                    |
   CSV/Live         Ingestion            +----+----+
   10,000+         Preprocessing         | Stage 1 |  Isolation Forest
   flows/scan      Feature Eng.          | Stage 2 |  XGBoost (multi-class)
                                         +----+----+
                                              |
                                              v
                   Threat Intel -------> Risk Scoring Engine
                       |                      |
                   AlienVault OTX         4-Signal Composite
                   SQLite Cache           +-----------------+
                   IP Correlation         | Anomaly    30%  |
                                          | Classify   25%  |
                                          | Intel      25%  |
                                          | Frequency  20%  |
                                          +--------+--------+
                                                   |
                                                   v
                                          Alert Manager --> Dashboard
                                          Deduplication     7 Pages
                                          Severity Map      PDF Reports
```

### Two-Stage Detection

| Stage | Model | Purpose | Output |
|-------|-------|---------|--------|
| **1. Anomaly Detection** | Isolation Forest (200 trees) | Catch novel/unknown threats | Anomaly score [0,1] |
| **2. Classification** | XGBoost (300 trees, depth 8) | Identify known attack types | Class + confidence |

### UNSW-NB15 Attack Category Mapping

The [UNSW-NB15 dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset) has 9 attack
categories plus Normal traffic. We group the rare categories (each <2,700 samples) for
meaningful per-class metrics:

| UNSW-NB15 Category | Our Class | Training Samples (approx) |
|---------------------|-----------|---------------------------|
| Normal | Normal | ~56,000 |
| Generic | Generic | ~40,000 |
| Exploits | Exploits | ~33,000 |
| Fuzzers | Fuzzers | ~18,000 |
| DoS | DoS | ~12,000 |
| Reconnaissance | Reconnaissance | ~10,000 |
| Analysis | **Other** | ~2,000 |
| Backdoor | **Other** | ~1,700 |
| Shellcode | **Other** | ~1,100 |
| Worms | **Other** | ~130 |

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

### Demo Mode (no downloads needed)

```bash
git clone https://github.com/ankur794/threatpulse.git
cd threatpulse
pip install -e ".[dev]"

make demo        # generate synthetic data + train + detect
make dashboard   # launch at http://localhost:8501
```

### Real Evaluation (UNSW-NB15)

```bash
# 1. Get the data (see next section)
# 2. Train and evaluate
make unsw        # train on UNSW-NB15 + evaluate + save results
make dashboard   # view real metrics on Analytics page
```

### Get the Data

Download the UNSW-NB15 training and testing CSVs from the
[official source](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
or [Kaggle](https://www.kaggle.com/datasets/mrwellsdavid/unsw-nb15):

```bash
mkdir -p data/raw/unsw_nb15/
# Place these files:
#   data/raw/unsw_nb15/UNSW_NB15_training-set.csv
#   data/raw/unsw_nb15/UNSW_NB15_testing-set.csv
```

**CIC-IDS2017 (for cross-dataset experiment):**

```bash
mkdir -p data/raw/cic_ids2017/
# Download MachineLearningCVE CSVs from:
#   https://www.unb.ca/cic/datasets/ids-2017.html
# Place all CSV files in data/raw/cic_ids2017/
```

> `data/raw/` is in `.gitignore` - the dataset is not committed to this repo.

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

The dashboard provides 7 interactive pages with a dark cybersecurity theme:

### Findings (Landing Page)
Key results from all three experiments at a glance: UNSW-NB15 KPIs, cross-dataset grouped bar chart, ML vs Suricata recall comparison

### Overview
KPI cards with glow effects, threat timeline, severity donut chart, attack distribution, top threat source IPs

### Detections
Risk score histogram with severity thresholds, sortable detection log, flow inspector with full risk signal breakdown

### Threat Intel
IP reputation lookup with threat score bar, known threat indicators table, horizontal attack source distribution

### Analytics
Per-class precision/recall/F1 table, confusion matrix heatmap, feature importance chart, SHAP values, ROC curves.
If UNSW-NB15 evaluation results are available, they are displayed in a separate "Real Evaluation" section.

### Reports
PDF report generation (Executive Summary, Full Incident, Top Threats), report preview with filtered metrics

### ML vs Rules
Side-by-side comparison of ML (XGBoost) vs Suricata signature detection on CIC-IDS2017 traffic.
KPI cards, per-attack detection tables, overlap breakdown, false positive analysis. Loads from pre-computed results.

### Analyst-Ready Alerts (SHAP + MITRE ATT&CK)

Every flagged flow includes a **"Why was this flagged?"** panel with:

- **SHAP explanation** - plain-English summary of the top 3 features driving the classification, with a horizontal bar chart showing each feature's SHAP contribution
- **MITRE ATT&CK mapping** - clickable link to the relevant technique (e.g. T1498 Network Denial of Service) with tactic label
- **Risk breakdown table** - shows how the composite risk score was computed (anomaly 30%, classification 25%, threat intel 25%, frequency 20%)

**Example alert (synthetic demo data, Detections page):**

> This flow was classified as DDoS (confidence 100%). Key factors: Forward packets is 7,169 pkts, much higher than ~39 pkts for normal traffic; Forward bytes is 465.5 KB, much higher than ~7.5 KB for normal traffic; Fwd/Bwd packets ratio is 3,584.50, much higher than ~1.33 for normal traffic.
>
> MITRE ATT&CK: T1498 - Network Denial of Service (Impact)

**Example alert (UNSW-NB15 real model):**

> This flow was classified as Exploits (confidence 94%). Key factors: Flow duration is 0.02 ms, much lower than ~780.52 ms for normal traffic; Fwd inter-arrival time is 0 us, much lower than ~8,120 us for normal traffic; Total packets is 2 pkts, much lower than ~18 pkts for normal traffic.
>
> MITRE ATT&CK: T1190 - Exploit Public-Facing Application (Initial Access)

The same MITRE mapping and SHAP explanations appear in the **Full Incident Report** PDF for the top 5 highest-risk incidents.

<details>
<summary>MITRE ATT&CK Mapping Table</summary>

| Attack Class | Technique ID | Technique Name | Tactic |
|---|---|---|---|
| DDoS | T1498 | Network Denial of Service | Impact |
| DoS | T1498 | Network Denial of Service | Impact |
| Reconnaissance | T1046 | Network Service Discovery | Discovery |
| PortScan | T1046 | Network Service Discovery | Discovery |
| Exploits | T1190 | Exploit Public-Facing Application | Initial Access |
| WebAttack | T1190 | Exploit Public-Facing Application | Initial Access |
| BruteForce | T1110 | Brute Force | Credential Access |
| Botnet | T1071 | Application Layer Protocol | Command and Control |
| Generic | - | No direct mapping | - |
| Fuzzers | - | No direct mapping | - |
| Other | - | No direct mapping | - |

</details>

> **Limitation:** SHAP explains the model's reasoning, not ground truth. The MITRE mappings are at category level (one technique per class) and may not capture sub-technique nuances.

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
| **Testing** | pytest |

---

## Project Structure

```
threatpulse/
├── config/                    # Pydantic settings & loguru config
├── data/
│   ├── sample/                # Pre-generated synthetic demo data
│   ├── raw/unsw_nb15/         # UNSW-NB15 CSVs (not committed)
│   ├── raw/cic_ids2017/       # CIC-IDS2017 CSVs (not committed)
│   ├── raw/cic_pcap/          # Friday PCAP + GeneratedLabelledFlows (not committed)
│   ├── processed/             # Detection results (auto-generated)
│   └── cache/                 # SQLite intel cache
├── docs/results/              # Saved UNSW-NB15 metrics + plots
│   ├── cross_dataset/         # Cross-dataset experiment results
│   └── ml_vs_rules/           # ML vs Suricata comparison results
├── models/                    # ML model wrappers & registry
│   ├── anomaly_detector.py    # Isolation Forest wrapper
│   ├── threat_classifier.py   # XGBoost + SHAP integration
│   ├── risk_scorer.py         # 4-signal composite scoring
│   └── model_registry.py      # Joblib save/load/version
├── src/
│   ├── data_pipeline/         # Ingestion, preprocessing, feature engineering
│   │   ├── unsw_loader.py     # UNSW-NB15 dataset loader
│   │   ├── cic_loader.py      # CIC-IDS2017 dataset loader
│   │   └── feature_alignment.py # Cross-dataset feature mapping
│   ├── evaluation/            # ML vs Rules comparison experiment
│   │   ├── eve_parser.py      # Suricata eve.json parser
│   │   ├── cic_labelled_loader.py # GeneratedLabelledFlows loader
│   │   ├── alert_matcher.py   # 5-tuple + timestamp alert matching
│   │   ├── ml_binary_pipeline.py # Binary XGBoost on CIC features
│   │   ├── comparison.py      # Overlap & metrics computation
│   │   └── charts.py          # Matplotlib chart generation
│   ├── threat_intel/          # OTX client, SQLite cache, correlator
│   ├── detection/             # Detection orchestrator, alert manager
│   └── reporting/             # PDF report generator + templates
├── dashboard/                 # Streamlit app
│   ├── app.py                 # Entry point with branded sidebar
│   ├── views/                 # 7 dashboard pages
│   ├── components/            # KPI cards, charts, tables, filters
│   └── styles/                # Dark cyber theme + custom CSS
├── scripts/                   # CLI tools (generate, train, detect, evaluate)
└── tests/                     # Unit tests across all modules
```

---

## Testing

```bash
pytest tests/ -v
```

---

## Limitations

- **Synthetic demo mode is not realistic.** Synthetic data has non-overlapping feature ranges per class, so models achieve near-perfect accuracy. This is for UI demonstration only.
- **UNSW-NB15 is from 2015.** It captures traffic patterns from a decade ago. Modern network attacks (e.g., encrypted C2, cloud-based attacks) are not represented.
- **Rare attack classes have poor metrics.** The "Other" group (Analysis, Backdoor, Shellcode, Worms) has limited training samples, which reduces precision and recall for these classes.
- **Class imbalance.** Even with balanced sample weights, the model tends to bias toward majority classes (Normal, Generic). This is a known limitation of tree-based classifiers on imbalanced data.
- **No live traffic capture.** ThreatPulse currently processes CSV files only. Real-time packet capture (e.g., from pcap or NetFlow) is not implemented.
- **Cross-dataset generalisation is limited.** Models trained on one dataset lose significant accuracy on another due to distribution shift between capture tools and environments. See the [Cross-Dataset Generalisation](#cross-dataset-generalisation-unsw-nb15-vs-cic-ids2017) section for details.
- **High false-positive rate on normal traffic.** Normal recall is 0.635, so about 36% of benign flows are flagged as attacks. In a production SOC this would generate excessive alerts. Improving Normal recall (e.g., via threshold tuning, cost-sensitive learning, or a dedicated binary anomaly filter) is a priority for any real deployment.

---

## Deployment (Streamlit Community Cloud)

The app is configured for Streamlit Cloud deployment:

1. Push this repo to GitHub
2. Go to [share.streamlit.io](https://share.streamlit.io)
3. Select your repo, branch `main`, and file `dashboard/app.py`
4. (Optional) Add `OTX_API_KEY` in Streamlit Cloud Secrets
5. Deploy - the app runs in demo mode with synthetic data
6. UNSW-NB15 metrics are shown from pre-computed `docs/results/metrics.json`

---

<div align="center">

**Built with Python, scikit-learn, XGBoost, Streamlit, and AlienVault OTX**

</div>
