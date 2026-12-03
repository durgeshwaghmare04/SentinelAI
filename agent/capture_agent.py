"""
SentinelAI+ — Live packet capture agent.

Captures packets with Scapy, aggregates them into flows over a time window,
computes the feature schema used by the ML models, and POSTs the flows to the
backend ingestion API (POST /api/packets) authenticated with X-Agent-Key.

PRIVILEGES: live capture normally needs elevated privileges
  - Linux/macOS:  sudo python agent/capture_agent.py ...
  - Windows:      run terminal as Administrator, install Npcap first
The web dashboard/backend do NOT need elevated privileges - only this agent.

Usage examples:
  python agent/capture_agent.py --api-url http://localhost:4000 --api-key <AGENT_API_KEY>
  sudo python agent/capture_agent.py --iface eth0 --duration 120 --sample-rate 0.5
  python agent/capture_agent.py --list-ifaces
"""
import argparse
import json
import os
import random
import sys
import time
import urllib.request
import urllib.error
from collections import defaultdict
from datetime import datetime, timezone

try:
    from scapy.all import sniff, get_if_list, IP, TCP, UDP, ICMP
except ImportError:
    print("Scapy is not installed. Run: pip install -r agent/requirements.txt", file=sys.stderr)
    sys.exit(1)

FLAG_MAP = {  # Scapy TCP flag string -> label used by ml/preprocessing
    "S": "SYN", "SA": "SYN-ACK", "A": "ACK", "F": "FIN", "FA": "FIN-ACK",
    "R": "RST", "RA": "RST", "PA": "PSH-ACK", "": "NONE",
}


class FlowTable:
    """Aggregates packets by 5-tuple; flushed every window into feature records."""

    def __init__(self):
        self.flows = {}

    def add(self, pkt):
        if IP not in pkt:
            return
        ip = pkt[IP]
        proto, sport, dport, flags = "OTHER", 0, 0, "NONE"
        if TCP in pkt:
            proto, sport, dport = "TCP", int(pkt[TCP].sport), int(pkt[TCP].dport)
            flags = FLAG_MAP.get(str(pkt[TCP].flags), "OTHER")
        elif UDP in pkt:
            proto, sport, dport = "UDP", int(pkt[UDP].sport), int(pkt[UDP].dport)
        elif ICMP in pkt:
            proto = "ICMP"
        key = (ip.src, ip.dst, sport, dport, proto)
        now = float(pkt.time)
        length = len(pkt)
        f = self.flows.get(key)
        if f is None:
            self.flows[key] = {"first": now, "last": now, "packets": 1, "bytes": length, "flags": flags}
        else:
            f["last"] = now
            f["packets"] += 1
            f["bytes"] += length
            f["flags"] = flags

    def flush(self):
        records = []
        for (src, dst, sport, dport, proto), f in self.flows.items():
            duration = max(f["last"] - f["first"], 0.001)
            records.append({
                "timestamp": datetime.fromtimestamp(f["last"], tz=timezone.utc).isoformat(),
                "source_ip": src, "destination_ip": dst,
                "source_port": sport, "destination_port": dport, "protocol": proto,
                "packet_length": round(f["bytes"] / f["packets"], 2),
                "flow_duration": round(duration, 4),
                "packet_count": f["packets"], "byte_count": f["bytes"],
                "packet_rate": round(f["packets"] / duration, 3),
                "bytes_per_second": round(f["bytes"] / duration, 3),
                "tcp_flags": f["flags"],
            })
        self.flows = {}
        return records


def send_batch(api_url, api_key, records, retries=3):
    body = json.dumps({"packets": records}).encode()
    req = urllib.request.Request(
        api_url.rstrip("/") + "/api/packets", data=body, method="POST",
        headers={"Content-Type": "application/json", "X-Agent-Key": api_key},
    )
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            print(f"[agent] backend rejected batch: HTTP {e.code} {e.read().decode()[:200]}", file=sys.stderr)
            if e.code in (400, 401):
                return None  # retrying will not help
        except Exception as e:
            print(f"[agent] send failed (attempt {attempt}/{retries}): {e}", file=sys.stderr)
        time.sleep(2 * attempt)
    return None


def main():
    p = argparse.ArgumentParser(description="SentinelAI+ live capture agent")
    p.add_argument("--api-url", default=os.getenv("SENTINEL_API_URL", "http://localhost:4000"))
    p.add_argument("--api-key", default=os.getenv("AGENT_API_KEY", ""))
    p.add_argument("--iface", default=None, help="Network interface (default: Scapy default)")
    p.add_argument("--duration", type=int, default=60, help="Total capture seconds (0 = until Ctrl+C)")
    p.add_argument("--window", type=int, default=5, help="Seconds per flow-aggregation window")
    p.add_argument("--sample-rate", type=float, default=1.0, help="Fraction of packets kept, 0-1")
    p.add_argument("--list-ifaces", action="store_true")
    a = p.parse_args()

    if a.list_ifaces:
        print("\n".join(get_if_list()))
        return
    if not a.api_key:
        print("No API key. Pass --api-key or set AGENT_API_KEY (must match backend .env).", file=sys.stderr)
        sys.exit(2)
    if not 0 < a.sample_rate <= 1:
        print("--sample-rate must be in (0, 1]", file=sys.stderr)
        sys.exit(2)

    print(f"[agent] iface={a.iface or 'default'} duration={a.duration}s window={a.window}s "
          f"sample_rate={a.sample_rate} -> {a.api_url}")
    table = FlowTable()
    start = time.time()
    try:
        while a.duration == 0 or time.time() - start < a.duration:
            try:
                sniff(iface=a.iface, timeout=a.window, store=False,
                      prn=lambda pkt: table.add(pkt) if random.random() <= a.sample_rate else None)
            except PermissionError:
                print("[agent] Permission denied - run with sudo / as Administrator.", file=sys.stderr)
                sys.exit(3)
            records = table.flush()
            if not records:
                print("[agent] no packets in window")
                continue
            result = send_batch(a.api_url, a.api_key, records)
            if result:
                print(f"[agent] sent {len(records)} flows -> alerts: {result.get('alerts')}")
    except KeyboardInterrupt:
        print("\n[agent] stopped")


if __name__ == "__main__":
    main()
