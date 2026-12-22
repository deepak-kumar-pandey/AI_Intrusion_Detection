# AI-Powered Network Intrusion Detection System (NIDS)

A hybrid, multi-class Network Intrusion Detection System that combines a leak-free **Random Forest Classifier** trained on **CICIDS2017** (2.52M flows, 52 statistical features) with a **bidirectional Scapy live packet monitor** reinforced by real-time behavioral rules and an interactive **Streamlit** dashboard.

## Problem Statement

Traditional signature-based IDS tools rely on static payload rules, which struggle with encrypted traffic, polymorphic attacks, and volumetric anomalies. This project classifies network traffic using bidirectional flow statistics (durations, packet sizes, inter-arrival times, TCP flags, window sizes, and rates) across seven categories, while adding lightweight real-time rules to catch unseen volumetric floods and port scans on live interfaces.

## System Architecture

```mermaid
flowchart TD
    A[Network Traffic Sources] --> B[Live Network Interface]
    A --> C[Batch CSV Flow Logs]
    B --> D[Scapy Packet Sniffer]
    D --> E["Bidirectional Flow Tracker (52 Features + 60s Timeout Eviction)"]
    E --> F[Inference Queue & Worker Thread]
    E --> R["Behavioral Rules (DoS Flood / Port Scan)"]
    C --> G["NaN/Inf Cleaning & Column Validation"]
    F --> H["StandardScaler (Fit Strictly on Train Split)"]
    G --> H
    H --> I["Random Forest Classifier (50 Trees, balanced_subsample)"]
    I --> J["Terminal Alerts (Label + Confidence % + ML/RULE Tag)"]
    R --> J
    I --> K["Streamlit Dashboard (Filter + Charts + CSV Export)"]
```

## Model Performance (Leak-Free Held-Out Evaluation)

Trained via `src/train_model.py` on `data/raw/cicids2017_cleaned.csv` (`2,520,751` total rows → `2,016,600` train / `504,151` unseen test, stratified 80/20 split). `StandardScaler` is fit **strictly on the training split** to prevent data leakage, and `class_weight="balanced_subsample"` is enabled to improve minority attack recall. Training completes in **1.47 minutes** on CPU.

- **Overall Accuracy:** **99.88%**
- **Macro F1-Score:** **0.9609** (Macro Precision: `0.9507`, Macro Recall: `0.9736`)
- **Weighted F1-Score:** **0.9988** (Weighted Precision: `0.9988`, Weighted Recall: `0.9988`)

| Traffic Class | Precision | Recall | F1-Score | Support (Test Rows) |
| :--- | :---: | :---: | :---: | :---: |
| Normal Traffic | 0.9997 | 0.9989 | 0.9993 | 419,012 |
| DoS | 0.9964 | 0.9989 | 0.9977 | 38,749 |
| DDoS | 1.0000 | 0.9996 | 0.9998 | 25,603 |
| Port Scanning | 0.9895 | 0.9987 | 0.9941 | 18,139 |
| Brute Force | 0.9995 | 0.9989 | 0.9992 | 1,830 |
| Web Attacks | 0.9858 | 0.9744 | 0.9801 | 429 |
| Bots | 0.6840 | 0.8458 | 0.7563 | 389 |

> **Why class balancing?** Without balancing, `Bots` recall was `0.71` because normal traffic makes up ~83% of the dataset. Using `balanced_subsample` lifts `Bots` recall to **`0.85`** (+0.14) while keeping all other classes between `0.97` and `1.00`.

## Dataset & Monitored Features

The classifier monitors **52 bidirectional statistical flow features** from the **CICIDS2017** benchmark:

- **Flow & Temporal Dynamics:** `Destination Port`, `Flow Duration`, `Flow IAT (Mean/Std/Max/Min)`, `Fwd IAT (Total/Mean/Std/Max/Min)`, `Bwd IAT (Total/Mean/Std/Max/Min)`, `Active (Mean/Max/Min)`, `Idle (Mean/Max/Min)`.
- **Volumetric & Rate Metrics:** `Total Fwd Packets`, `Total Length of Fwd Packets`, `Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s`, `Bwd Packets/s`, `Subflow Fwd Bytes`, `act_data_pkt_fwd`.
- **Packet & Header Sizes:** `Fwd Packet Length (Max/Min/Mean/Std)`, `Bwd Packet Length (Max/Min/Mean/Std)`, `Min/Max Packet Length`, `Packet Length (Mean/Std/Variance)`, `Average Packet Size`, `Fwd/Bwd Header Length`, `min_seg_size_forward`.
- **TCP Control & Window Semantics:** `FIN Flag Count`, `PSH Flag Count`, `ACK Flag Count`, `Init_Win_bytes_forward`, `Init_Win_bytes_backward`.

## Why Hybrid Live Detection?

During live testing, a pure CICIDS2017 ML model classifies a synthetic one-way UDP flood on port 8080 as `Normal Traffic` because the benchmark's DoS/DDoS attacks are primarily HTTP/TCP flows. `src/live_detector.py` solves this using a production-style **two-layer hybrid design**:

- **ML Layer (`ML` tag):** Extracts all 52 bidirectional flow features using a canonical sorted 5-tuple, evicts idle flows after 60s (cap: 10,000 flows), and runs Random Forest inference on a background `queue.Queue` worker thread.
- **Behavioral Rule Layer (`RULE` tag):**
  - **Volumetric DoS Flood:** Triggers `[ALERT - DOS]` when a flow reaches `>= 50` packets and `>= 500 pkt/s` with minimal backward response.
  - **Port Scan:** Triggers `[ALERT - PORT SCANNING]` when a single source IP probes `>= 15` distinct ports on the same destination within `10s`.

## Repository Structure

```text
AI_Intrusion_Detection/
├── data/
│   ├── raw/
│   │   └── cicids2017_cleaned.csv       # Benchmark training dataset (gitignored)
│   ├── demo_sample_traffic.csv          # Balanced held-out demo CSV (700 rows, 100/class)
│   └── CampusAttackSample.csv           # Sample 52-column campus flow CSV (700 rows)
├── models/
│   ├── random_forest_model.pkl          # Serialized Random Forest classifier (gitignored)
│   ├── scaler.pkl                       # Serialized StandardScaler (fit on train split)
│   ├── label_encoder.pkl                # Target class label encoder
│   ├── feature_names.pkl                # 52-feature column ordering
│   └── metrics.json                     # Verified held-out metrics & per-class report
├── notebooks/
│   └── 01_data_exploration.ipynb        # Original exploratory notebook
├── src/
│   ├── train_model.py                   # Reproducible, leak-free training pipeline
│   ├── app.py                           # Streamlit dashboard
│   ├── live_detector.py                 # Hybrid bidirectional live monitor (ML + rules)
│   ├── sniffer.py                       # Lightweight raw packet inspection utility
│   ├── simulate_dos.py                  # Safe localhost UDP flood & port scan simulator
│   └── test_attack_detection.py         # Held-out signature verification script
├── requirements.txt
└── readme.md
```

## Setup

### Prerequisites

- **OS:** Windows 10/11, Linux, or macOS.
- **Python:** 3.10+ (virtual environment in `venv/`).
- **Live Capture Driver:** [Npcap](https://npcap.com/) on Windows or `libpcap` on Linux.
- **Privileges:** Administrator/root privileges are required to capture live packets on physical adapters.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Usage & Quick Demo

### 1. Train the Model (Optional — Artifacts Included)

Reproduces the leak-free training run, writes `models/*.pkl` and `models/metrics.json`, and generates `data/demo_sample_traffic.csv`:

```powershell
python src\train_model.py
```

### 2. Verify Model on Held-Out Samples

```powershell
python src\test_attack_detection.py
```

Evaluates one unseen sample per attack class from `data/demo_sample_traffic.csv` (passes **7/7** categories with confidence percentages).

### 3. Launch the Streamlit Dashboard

```powershell
streamlit run src\app.py
```

- **Attack Signature Tester:** Evaluates one held-out sample per class instantaneously using cached `data/demo_sample_traffic.csv`.
- **Batch Traffic Analysis:** Upload `data/CampusAttackSample.csv` or `data/demo_sample_traffic.csv` to view KPI counters, leading `Prediction` & `Confidence (%)` columns, a **Filter by Prediction Class** dropdown, a full scrollable table view, a Plotly distribution chart, and filtered CSV export.
- **Model Details:** Displays live held-out metrics loaded from `models/metrics.json` and the 52 registered features.

### 4. Run Hybrid Live Monitoring (Administrator PowerShell)

```powershell
# List available capture interfaces
python src\live_detector.py --list-ifaces

# Monitor loopback for safe local demos
python src\live_detector.py --iface "\Device\NPF_Loopback"
```

### 5. Simulate Safe Local Attacks (Second Terminal)

Defaults to loopback (`127.0.0.1`):

```powershell
# Live UDP flood -> triggers red [ALERT - DOS]
python src\simulate_dos.py --mode udp-flood --target 127.0.0.1 --port 8080 --count 5000

# Live port scan -> triggers red [ALERT - PORT SCANNING]
python src\simulate_dos.py --mode port-scan --target 127.0.0.1 --port 8000 --ports 30
```

## Troubleshooting

- **`live_detector.py` only shows Loopback or misses packets:** Run PowerShell **as Administrator** so Npcap exposes your Wi-Fi/Ethernet adapters, and confirm the `--iface` matches the IP targeted by `simulate_dos.py`.
- **`Batch Traffic Analysis` rejects an uploaded CSV:** Uploaded CSVs must contain the 52 CICIDS2017 statistical flow columns (not raw Wireshark/TShark packet fields like `frame.number` or `tcp.flags`). Use `data/CampusAttackSample.csv` or `data/demo_sample_traffic.csv`.

## Limitations & Future Work

- **Throughput:** Python/Scapy live capture is suited for demos and moderate traffic, not multi-gigabit production links. A production architecture would pair a native flow exporter (CICFlowMeter, Zeek, or IPFIX/NetFlow) with an async inference API (e.g., FastAPI + Redis Queue).
- **Minority Class Precision:** Future iterations can benchmark XGBoost/LightGBM and threshold tuning to further improve `Bots` precision (`0.68`) alongside recall (`0.85`).
- **Dataset Coverage:** Adding newer datasets (e.g., CSE-CIC-IDS2018 or UNSW-NB15) would improve generalization to modern attack protocols and encrypted traffic patterns.

## Responsible Use

Intended strictly for defensive security research, education, and authorized testing. Do not run packet capture or synthetic traffic generation against unauthorized networks, hosts, or services.
