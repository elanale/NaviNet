# High-Risk Port Scan Detector for macOS

Read-only defensive monitor. Captures inbound TCP SYN packets to your Mac on a list of high-risk ports, tracks each source IP over a rolling 10-second window, and alerts when the pattern looks like a port scan or a targeted probe of a sensitive service.

The script does **not** block traffic, modify firewall rules, or change system state. It only observes and logs.

## Folder structure

```
high-risk-port-detector/
├── high_risk_port_detector.py   # main script
├── requirements.txt
├── README.md
└── logs/
    └── alerts.json              # newline-delimited JSON, auto-created
```

## macOS setup (M3 Max / Apple Silicon)

### 1. Install Wireshark / tshark

PyShark is a Python wrapper around `tshark`, the command-line capture tool that ships with Wireshark. The Wireshark GUI does not need to be open — `tshark` runs in the background.

```bash
brew install wireshark
tshark -v          # confirm tshark is on your PATH
```

If `tshark: command not found` after install, verify `/opt/homebrew/bin` is on your PATH (Apple Silicon default).

### 2. Allow non-root packet capture (optional)

By default macOS requires root for live capture on `/dev/bpf*`. The simplest approach is to run the script with `sudo`. If you want to avoid that, add yourself to the `access_bpf` group (Wireshark's installer offers this) and re-login.

### 3. Set up the Python environment

```bash
cd high-risk-port-detector
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 4. Find the right network interface

```bash
tshark -D
```

You'll see something like:

```
1. en0 (Wi-Fi)
2. en1
3. lo0 (Loopback)
4. utun0
...
```

For a Mac on Wi-Fi, `en0` is almost always correct. For wired Ethernet via a Thunderbolt adapter it may be `en6` or similar — match the interface that has your LAN IP.

### 5. Run the detector

```bash
sudo python3 high_risk_port_detector.py -i en0
```

To override auto-detected local IPs (useful on multi-homed setups):

```bash
sudo python3 high_risk_port_detector.py -i en0 --local-ip 192.168.1.42
```

## Safe testing from another device on your own network

**Only scan devices you own.** On your home LAN, from a second machine (laptop, Linux box, Raspberry Pi, etc.) target your Mac's LAN IP.

### Option A — `nc` (gentle, no install on macOS/Linux)

```bash
# Touch a few high-risk ports in quick succession
for p in 22 23 80 445 3389; do
    nc -vz -w 1 192.168.1.42 $p
done
```

The detector should fire a `MULTI-PORT SCAN` alert within a few seconds.

### Option B — `nmap` (more realistic)

```bash
nmap -sS -p 21,22,23,25,80,443,445,3306,3389 192.168.1.42
```

`-sS` is a SYN scan, exactly the pattern this detector is designed to catch.

### Option C — repeated probe of one sensitive port

```bash
for i in $(seq 1 5); do nc -vz -w 1 192.168.1.42 22; sleep 1; done
```

This should trigger a `REPEATED SENSITIVE PROBE` alert.

## How to quit safely

1. Press `Ctrl+C` in the terminal running the detector.
2. The script catches `KeyboardInterrupt` in `main()`.
3. The capture loop's `finally` block calls `capture.close()`, which signals tshark to exit.
4. You'll see `[*] Closing capture...` followed by `[*] Done.`

If something hangs and you suspect a leftover tshark process:

```bash
ps aux | grep tshark            # find its PID
kill <PID>                      # graceful
kill -9 <PID>                   # only if it ignored the first kill
```

## Common troubleshooting on macOS

| Symptom | Fix |
|---|---|
| `tshark: command not found` | `brew install wireshark`, then check `/opt/homebrew/bin` is on PATH. |
| `PermissionError` / "You don't have permission to capture on that device" | Run with `sudo`, or join the `access_bpf` group. |
| No alerts even when scanning | Wrong interface. Re-run `tshark -D` and confirm the IP shown matches your Mac's LAN IP. |
| Auto-detected IPs are wrong (VPN, multiple adapters) | Pass `--local-ip 192.168.x.y` explicitly. |
| Alerts fire from your own Mac | The script already filters out local IPs. If you still see this, your IP may be missing from the auto-detected set — pass `--local-ip` to add it. |
| `tshark` keeps running after Ctrl+C | `ps aux \| grep tshark`, then `kill <PID>`. PyShark + asyncio occasionally leaks the subprocess on shutdown. |
| `RuntimeError: Event loop is closed` on shutdown | Cosmetic, harmless. The capture has already closed. |
| Too many false positives from local services (e.g. AirPlay, mDNS) | mDNS is UDP, not captured. If a LAN device legitimately polls many ports, add its IP to a whitelist in `run()` (good first extension). |

## What the alerts mean

Two rules fire alerts:

1. **Breadth (multi-port scan):** one source IP touches `SCAN_PORT_THRESHOLD` (default 3) distinct high-risk ports inside the rolling window. Severity is **HIGH** if any of those ports are in `SENSITIVE_PORTS` (22, 445, 3306, 3389, 5900), otherwise **MEDIUM**.
2. **Depth (sensitive probe):** one source IP hits the same sensitive port `SENSITIVE_PROBE_THRESHOLD` (default 3) times in the window. Always **HIGH**.

Both rules respect a per-source-IP cooldown (default 30s) so a single attacker doesn't flood your terminal with duplicate alerts.

## Extending later

The code is intentionally modular for a future dashboard:

- `PortScanTracker` is the only stateful piece — swap the deque for Redis or SQLite to persist across restarts.
- `print_alert` and `log_alert` are the only output sinks — add a webhook, push notification, or websocket emitter alongside them.
- The BPF filter is built once in `build_bpf_filter()` — extend it to UDP services or add new ports by editing `HIGH_RISK_PORTS`.
- A read-only HTTP server reading `logs/alerts.json` is the simplest dashboard MVP.
