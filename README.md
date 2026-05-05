# NaviNet

A hybrid network intrusion detection system for macOS that combines rule-based pattern matching with a machine learning classifier. Watches inbound TCP traffic on 15 high-risk ports, flags scan activity in real time, and displays alerts in a native desktop dashboard.

Built as a personal project to learn how production IDS systems actually work under the hood.

<img width="2080" height="2484" alt="image" src="https://github.com/user-attachments/assets/fa51ba22-de86-4ea7-85eb-ed142916f130" />
<img width="2078" height="2492" alt="image" src="https://github.com/user-attachments/assets/a9118140-4577-4791-b8fb-d7c3599d9b2a" />


## What it does

- Captures live TCP SYN packets on a network interface using PyShark + BPF kernel-level filters
- Detects port scans through two paths:
  - **Rule-based:** breadth detection (3+ unique high-risk ports in 10s) and depth detection (3+ probes to a sensitive port)
  - **ML-based:** RandomForest classifier trained on the CIC-IDS2017 PortScan dataset, scores every alert with a confidence value
- Enriches every alert with GeoIP data (country, city, ISP) using ip-api.com
- Streams alerts as JSON to a Tauri desktop app written in Rust + TypeScript
- Logs everything to `logs/alerts.json` for later analysis

## Architecture

```
┌──────────────────────────────┐
│  Tauri Dashboard (frontend)  │  ← TypeScript + HTML/CSS
│  Live alert feed, stats      │
└──────────────┬───────────────┘
               │ Tauri events (cross-process IPC)
┌──────────────▼───────────────┐
│  Rust Backend                │  ← src-tauri/src/lib.rs
│  Spawns Python, streams I/O  │
└──────────────┬───────────────┘
               │ stdout (JSON alerts) + stderr (status)
┌──────────────▼───────────────┐
│  Python Detection Engine     │  ← files/high_risk_port_detector.py
│  PyShark capture + Flow      │
│  tracker + ML scoring        │
└──────────────────────────────┘
```

The detector runs as a separate process (needs root for packet capture). The Rust backend spawns it, feeds it the sudo password, and streams its output as Tauri events. The frontend listens for those events and renders alerts live.

## Repo layout

```
NaviNet/
├── files/                          # Python detection engine
│   ├── high_risk_port_detector.py  # Main detector
│   ├── train_model.py              # Trains the RandomForest from CIC-IDS2017 data
│   ├── model.pkl                   # Pre-trained model (regenerate with train_model.py)
│   ├── model_meta.json             # Feature names, accuracy, top features
│   ├── training_data.xlsx          # 1000 labeled flows from CIC-IDS2017
│   └── requirements.txt
├── MLEngine/
│   └── train_model.py              # Standalone training script
└── port-scan-dashbaord/            # Tauri desktop app
    ├── src/                        # TypeScript frontend
    │   ├── main.ts
    │   ├── styles.css
    │   └── assets/
    ├── src-tauri/                  # Rust backend
    │   ├── src/lib.rs              # Process management, event streaming
    │   ├── capabilities/
    │   ├── Cargo.toml
    │   └── tauri.conf.json
    └── index.html
```

## Setup

### Prerequisites

- macOS (tested on Apple Silicon, M3)
- Python 3.10+
- Wireshark (for `tshark`, the packet capture engine PyShark wraps): `brew install wireshark`
- Rust toolchain: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- Bun (for the dashboard): `curl -fsSL https://bun.sh/install | bash`

### 1. Install Python dependencies

```bash
cd files
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install pandas numpy scikit-learn openpyxl requests
```

### 2. Set up the dashboard

```bash
cd ../port-scan-dashbaord
bun install
```

### 3. (Optional) Retrain the ML model

```bash
cd ../files
python3 train_model.py --input training_data.xlsx --output ./
```

Outputs `model.pkl` and `model_meta.json`. Skip this if you want to use the pre-trained model.

## Usage

### Standalone CLI

```bash
cd files
sudo .venv/bin/python3 high_risk_port_detector.py -i en0
```

Add `--json` to emit JSON alerts on stdout (used by the dashboard).

Replace `en0` with your active network interface. Run `tshark -D` to list available interfaces.

### Dashboard (recommended)

```bash
cd port-scan-dashbaord
bun run tauri dev
```

A native macOS window opens. Type your Mac password into the dashboard (needed for sudo so PyShark can capture packets) and click **Start Detector**. Alerts appear live as your network gets scanned.

### Testing it

From another machine on the same network:

```bash
nmap -sS -p 21,22,23,80,443,445,3389 <your-mac-ip>
```

You should see a HIGH severity alert show up in the dashboard within a couple seconds.

## How the ML model works

The model is a `RandomForestClassifier` from scikit-learn trained on 1,000 labeled flows from CIC-IDS2017 (500 PortScan attacks + 500 benign traffic samples).

Features used:
- Destination port
- Flow duration
- Total forward packets
- Total backward packets
- Total length of backward packets
- SYN flag count

The detector captures live packets, aggregates them into flows by `(src_ip, dst_port)`, and scores each flow with the model. Every alert includes the model's confidence (`ml_confidence`) so you can see the rule and ML perspectives side by side.

The hybrid approach exists because rules catch fast, obvious scans well, while the model is better at recognizing patterns rules don't explicitly look for.

## Known limitations

- Rules-first design means rule-firing alerts always include an ML score, but ML-only alerts only fire when rules don't (by design)
- Model trained on completed flow records, so it under-scores very short live flows compared to a model trained on partial flows
- macOS only — uses `psutil`, BPF syntax that's slightly different on Linux, and Tauri/macOS APIs
- Read-only / passive — does not block IPs or modify firewall rules

## Possible next steps

- Capture custom training data on the host network and retrain
- Add UDP scan detection (currently TCP-only)
- Auto-blocking via PF firewall when ML confidence > threshold
- SQLite persistence for historical analysis
- IsolationForest for unsupervised anomaly detection

## License

MIT
