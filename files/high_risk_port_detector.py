#!/usr/bin/env python3
"""
High-Risk Port Scan Detector for macOS (Hybrid Rule + ML + GeoIP)
==================================================================
Defensive monitoring tool combining:
  - Rule-based detection (multi-port scans, sensitive port probes)
  - ML scoring (RandomForest trained on CIC-IDS2017)
  - GeoIP enrichment (country, city, ISP for each source IP)

Read-only: does NOT block IPs or modify firewall rules.

Usage:
    sudo python3 high_risk_port_detector.py -i en0
    sudo python3 high_risk_port_detector.py -i en0 --json    # for dashboards
"""

import argparse
import json
import pickle
import socket
import sys
import time
import warnings
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import psutil
import pyshark
import requests

# Suppress sklearn warnings
warnings.filterwarnings('ignore', category=UserWarning)


# ============================================================
# Configuration
# ============================================================
HIGH_RISK_PORTS = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    135:  "Windows RPC",
    139:  "NetBIOS",
    443:  "HTTPS",
    445:  "SMB",
    3306: "MySQL/MariaDB",
    3389: "Remote Desktop",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP-alt",
}

SENSITIVE_PORTS = {22, 445, 3306, 3389, 5900}

WINDOW_SECONDS           = 10
SCAN_PORT_THRESHOLD      = 3
SENSITIVE_PROBE_THRESHOLD = 3
ALERT_COOLDOWN           = 30

LOG_DIR    = Path(__file__).parent / "logs"
ALERT_LOG  = LOG_DIR / "alerts.json"
MODEL_PATH = Path(__file__).parent / "model.pkl"

# GeoIP cache (avoid repeated lookups)
GEO_CACHE = {}
GEO_CACHE_TTL = 3600  # 1 hour


# ============================================================
# ML Model
# ============================================================
ml_model = None
ml_enabled = False


def load_model():
    global ml_model, ml_enabled
    if MODEL_PATH.exists():
        try:
            with open(MODEL_PATH, 'rb') as f:
                ml_model = pickle.load(f)
            ml_enabled = True
            status(f"[OK] ML model loaded from {MODEL_PATH}")
        except Exception as e:
            status(f"[!] Failed to load model: {e}. Using rules only.")
            ml_enabled = False
    else:
        status(f"[*] No model found. Using rules only.")
        ml_enabled = False


def score_flow_with_ml(dst_port, flow_duration, fwd_packets, bwd_packets, bwd_bytes, syn_count):
    if not ml_enabled or not ml_model:
        return None
    try:
        features = [[
            float(dst_port),
            float(flow_duration),
            float(fwd_packets),
            float(bwd_packets),
            float(bwd_bytes),
            float(syn_count)
        ]]
        proba = ml_model.predict_proba(features)[0]
        return float(proba[1])
    except Exception:
        return None


# ============================================================
# GeoIP Lookup
# ============================================================
def is_private_ip(ip):
    """Skip private/local IPs - they won't have GeoIP data."""
    if ip.startswith("192.168.") or ip.startswith("10."):
        return True
    if ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
            if 16 <= second <= 31:
                return True
        except (ValueError, IndexError):
            pass
    if ip.startswith("169.254.") or ip.startswith("127."):
        return True
    return False


def geo_lookup(ip):
    """
    Look up country/city/ISP for an IP using ip-api.com (free, no key).
    Returns dict with geo info, or 'Local Network' for private IPs.
    """
    if is_private_ip(ip):
        return {
            "country": "Local Network",
            "country_code": "--",
            "city": "Private",
            "isp": "Local",
        }
    
    # Check cache
    cached = GEO_CACHE.get(ip)
    if cached and (time.time() - cached["ts"] < GEO_CACHE_TTL):
        return cached["data"]
    
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,countryCode,city,isp"},
            timeout=3
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                result = {
                    "country": data.get("country", "Unknown"),
                    "country_code": data.get("countryCode", "??"),
                    "city": data.get("city", "Unknown"),
                    "isp": data.get("isp", "Unknown"),
                }
                GEO_CACHE[ip] = {"ts": time.time(), "data": result}
                return result
    except Exception:
        pass
    
    return {
        "country": "Unknown",
        "country_code": "??",
        "city": "Unknown",
        "isp": "Unknown",
    }


# ============================================================
# Status messages (stderr)
# ============================================================
def status(msg):
    print(f"[*] {msg}", file=sys.stderr, flush=True)


def status_warn(msg):
    print(f"[!] {msg}", file=sys.stderr, flush=True)


# ============================================================
# Helpers
# ============================================================
def get_local_ips():
    ips = {"127.0.0.1"}
    for _iface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET:
                ips.add(addr.address)
    return ips


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def build_bpf_filter(ports):
    port_clauses = " or ".join(f"dst port {p}" for p in ports)
    return (
        f"tcp and ({port_clauses}) "
        f"and tcp[tcpflags] & tcp-syn != 0 "
        f"and tcp[tcpflags] & tcp-ack == 0"
    )


# ============================================================
# Flow Tracker
# ============================================================
class Flow:
    def __init__(self, src_ip, dst_ip, dst_port, first_packet_time):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.first_packet_time = first_packet_time
        self.last_packet_time = first_packet_time
        self.fwd_packets = 1
        self.bwd_packets = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0
        self.syn_count = 1
    
    def duration(self):
        return max(0.001, self.last_packet_time - self.first_packet_time)
    
    def update(self, is_forward, packet_size=0):
        self.last_packet_time = time.time()
        if is_forward:
            self.fwd_packets += 1
            self.fwd_bytes += packet_size
            self.syn_count += 1
        else:
            self.bwd_packets += 1
            self.bwd_bytes += packet_size


class FlowTracker:
    def __init__(self, window=WINDOW_SECONDS, cooldown=ALERT_COOLDOWN):
        self.window = window
        self.cooldown = cooldown
        self.flows = defaultdict(dict)
        self.last_alert = {}
    
    def record_packet(self, src_ip, dst_ip, dst_port, src_port, is_forward=True, packet_size=0):
        if dst_port not in self.flows[src_ip]:
            self.flows[src_ip][dst_port] = Flow(src_ip, dst_ip, dst_port, time.time())
        flow = self.flows[src_ip][dst_port]
        flow.update(is_forward, packet_size)
        return flow
    
    def prune_old_flows(self, now):
        for src_ip in list(self.flows.keys()):
            for dst_port in list(self.flows[src_ip].keys()):
                flow = self.flows[src_ip][dst_port]
                if now - flow.last_packet_time > self.window:
                    del self.flows[src_ip][dst_port]
            if not self.flows[src_ip]:
                del self.flows[src_ip]
    
    def evaluate(self, src_ip, dst_ip_hint):
        if self._on_cooldown(src_ip):
            return None
        
        if src_ip not in self.flows or not self.flows[src_ip]:
            return None
        
        ports_touched = list(self.flows[src_ip].keys())
        unique_ports = set(ports_touched)
        
        # Rule 1: Breadth (3+ unique high-risk ports in window)
        if len(unique_ports) >= SCAN_PORT_THRESHOLD:
            severity = "HIGH" if unique_ports & SENSITIVE_PORTS else "MEDIUM"
            ml_score = self._best_ml_score(src_ip, ports_touched)
            return self._build_alert(
                src_ip, unique_ports,
                sum(self.flows[src_ip][p].fwd_packets for p in unique_ports),
                severity,
                f"Multi-port scan: {len(unique_ports)} high-risk ports in {self.window}s",
                ml_score=ml_score,
                dst_ip=dst_ip_hint
            )
        
        # Rule 2: Depth (sensitive port hit 3+ times)
        for port in SENSITIVE_PORTS & unique_ports:
            flow = self.flows[src_ip][port]
            if flow.fwd_packets >= SENSITIVE_PROBE_THRESHOLD:
                ml_score = score_flow_with_ml(
                    dst_port=port,
                    flow_duration=flow.duration(),
                    fwd_packets=flow.fwd_packets,
                    bwd_packets=flow.bwd_packets,
                    bwd_bytes=flow.bwd_bytes,
                    syn_count=flow.syn_count
                )
                return self._build_alert(
                    src_ip, {port}, flow.fwd_packets, "HIGH",
                    f"Repeated sensitive probe: port {port} ({HIGH_RISK_PORTS[port]}) "
                    f"hit {flow.fwd_packets}x",
                    ml_score=ml_score,
                    dst_ip=dst_ip_hint
                )
        
        return None
    
    def _best_ml_score(self, src_ip, ports):
        if not ml_enabled:
            return None
        best = 0.0
        for port in ports:
            flow = self.flows[src_ip][port]
            score = score_flow_with_ml(
                dst_port=port,
                flow_duration=flow.duration(),
                fwd_packets=flow.fwd_packets,
                bwd_packets=flow.bwd_packets,
                bwd_bytes=flow.bwd_bytes,
                syn_count=flow.syn_count
            )
            if score is not None and score > best:
                best = score
        return best if best > 0 else None
    
    def _on_cooldown(self, src_ip):
        last = self.last_alert.get(src_ip)
        return last is not None and (time.time() - last) < self.cooldown
    
    def _build_alert(self, src_ip, ports, packet_count, severity, reason, ml_score=None, dst_ip=None):
        self.last_alert[src_ip] = time.time()
        
        if src_ip in self.flows:
            del self.flows[src_ip]

            
        # Look up GeoIP for the source
        geo = geo_lookup(src_ip)
        
        alert = {
            "timestamp": now_iso(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "ports": sorted(ports),
            "port_names": [HIGH_RISK_PORTS.get(p, "?") for p in sorted(ports)],
            "packet_count": packet_count,
            "severity": severity,
            "reason": reason,
            "geo": geo,  # <-- Country, city, ISP info
        }
        if ml_score is not None:
            alert["ml_confidence"] = round(ml_score, 4)
        return alert


# ============================================================
# Output
# ============================================================
def print_alert(alert, json_mode=False):
    if json_mode:
        print(json.dumps(alert), flush=True)
        return
    
    bar = "=" * 64
    print(f"\n{bar}")
    print(f"[!] {alert['severity']} ALERT  {alert['timestamp']}")
    print(f"    Source IP    : {alert['src_ip']}")
    print(f"    Destination  : {alert.get('dst_ip', '?')}")
    print(f"    Location     : {alert['geo']['city']}, {alert['geo']['country']}")
    print(f"    ISP          : {alert['geo']['isp']}")
    print(f"    Ports        : {alert['ports']}")
    print(f"    Port names   : {alert['port_names']}")
    print(f"    Packet count : {alert['packet_count']}")
    print(f"    Reason       : {alert['reason']}")
    if "ml_confidence" in alert:
        print(f"    ML confidence: {alert['ml_confidence']*100:.1f}%")
    print(bar, flush=True)


def log_alert(alert):
    LOG_DIR.mkdir(exist_ok=True)
    with ALERT_LOG.open("a") as f:
        f.write(json.dumps(alert) + "\n")


# ============================================================
# Capture loop
# ============================================================
def run(interface, local_ips, json_mode=False):
    if not json_mode:
        print(f"[*] High-Risk Port Scan Detector (Hybrid Rule + ML + GeoIP)")
        print(f"[*] Interface     : {interface}")
        print(f"[*] Local IPs     : {sorted(local_ips)}")
        print(f"[*] Watching ports: {sorted(HIGH_RISK_PORTS.keys())}")
        print(f"[*] Window {WINDOW_SECONDS}s | Threshold {SCAN_PORT_THRESHOLD} ports "
              f"| Cooldown {ALERT_COOLDOWN}s")
        print(f"[*] Press Ctrl+C to stop.\n", flush=True)
    
    status("Script is running")
    status(f"Listening on interface {interface}")
    status(f"Watching {len(HIGH_RISK_PORTS)} high-risk ports")
    load_model()
    status("GeoIP enrichment enabled (ip-api.com)")
    status("Detector is live. Waiting for activity...")
    
    bpf = build_bpf_filter(HIGH_RISK_PORTS.keys())
    capture = pyshark.LiveCapture(interface=interface, bpf_filter=bpf)
    tracker = FlowTracker()
    last_prune = time.time()
    
    try:
        for packet in capture.sniff_continuously():
            try:
                if not hasattr(packet, "ip") or not hasattr(packet, "tcp"):
                    continue
                
                src_ip   = packet.ip.src
                dst_ip   = packet.ip.dst
                dst_port = int(packet.tcp.dstport)
                src_port = int(packet.tcp.srcport)
                
                if dst_ip not in local_ips or src_ip in local_ips:
                    continue
                if dst_port not in HIGH_RISK_PORTS:
                    continue
                
                packet_size = int(packet.ip.len) if hasattr(packet.ip, 'len') else 0
                is_forward = src_port < 1024 or dst_port < 1024
                tracker.record_packet(src_ip, dst_ip, dst_port, src_port, is_forward, packet_size)
                
                now = time.time()
                if now - last_prune > 5:
                    tracker.prune_old_flows(now)
                    last_prune = now
                
                alert = tracker.evaluate(src_ip, dst_ip)
                if alert:
                    print_alert(alert, json_mode=json_mode)
                    log_alert(alert)
            
            except (AttributeError, ValueError, TypeError):
                continue
    
    finally:
        status("Stopping the scanner...")
        try:
            capture.close()
            status("Capture closed cleanly")
        except Exception as e:
            status_warn(f"capture.close() raised: {e}")


# ============================================================
# CLI
# ============================================================
def parse_args():
    parser = argparse.ArgumentParser(
        description="High-Risk Port Scan Detector for macOS (Hybrid)"
    )
    parser.add_argument("-i", "--interface", required=True,
                        help="Network interface to monitor (e.g. en0)")
    parser.add_argument("--local-ip", action="append", default=None,
                        help="Override local IP")
    parser.add_argument("--json", action="store_true",
                        help="Emit alerts as JSON lines (for dashboards)")
    return parser.parse_args()


def main():
    args = parse_args()
    local_ips = set(args.local_ip) if args.local_ip else get_local_ips()
    
    if not local_ips:
        status_warn("Could not determine local IPs. Use --local-ip to set them.")
        sys.exit(1)
    
    status(f"Detected local IPs: {sorted(local_ips)}")
    
    try:
        run(args.interface, local_ips, json_mode=args.json)
    except KeyboardInterrupt:
        status("Caught Ctrl+C -- shutting down")
    except PermissionError:
        status_warn("Permission denied. Try running with sudo.")
        sys.exit(1)
    except Exception as e:
        status_warn(f"Unexpected error: {e}")
        sys.exit(1)
    finally:
        status("Detector stopped. Goodbye.")
        sys.exit(0)


if __name__ == "__main__":
    main()
