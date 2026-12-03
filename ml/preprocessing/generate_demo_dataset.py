"""
SentinelAI+ — Demo dataset generator.

IMPORTANT / ACADEMIC INTEGRITY NOTE:
This script generates a SYNTHETIC labeled network-flow dataset for local
demonstration only. It is NOT CICIDS2017, CICIDS2018, or UNSW-NB15.

Real network intrusion datasets (CICIDS2017 etc.) are multi-GB downloads
distributed by the University of New Brunswick / UNSW that require going to
their site directly — they are not fetchable from this build environment's
restricted network egress. `ml/train_random_forest.py` and
`train_isolation_forest.py` both accept ANY CSV that matches the feature
schema in `preprocessing.py`, so swapping in a real CICIDS/UNSW-NB15 CSV
(after mapping their columns to this schema) is a drop-in replacement —
no code changes required.

The distributions below are hand-designed to reflect textbook
characteristics of each attack category (e.g. port scans touch many
distinct destination ports with tiny payloads; DoS/DDoS floods show
extreme packet rate; brute force repeatedly hits one auth port) so the
resulting classifier learns real, explainable structure rather than noise.
Every row is clearly attributable to this generator via `data_source`.
"""
import argparse
import numpy as np
import pandas as pd


def _ip(rng, private=False):
    if private:
        return f"192.168.1.{rng.integers(2, 254)}"
    return f"{rng.integers(1, 223)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}"


def gen_benign(n, rng):
    rows = []
    common_ports = [80, 443, 22, 53, 25, 110, 143, 3306]
    for _ in range(n):
        rows.append(dict(
            source_ip=_ip(rng, private=True), destination_ip=_ip(rng),
            source_port=int(rng.integers(1024, 65535)),
            destination_port=int(rng.choice(common_ports)),
            protocol=rng.choice(["TCP", "UDP"], p=[0.8, 0.2]),
            packet_length=float(np.clip(rng.normal(600, 200), 40, 1500)),
            flow_duration=float(np.clip(rng.normal(3.5, 1.5), 0.05, 30)),
            packet_count=int(np.clip(rng.normal(25, 10), 1, 100)),
            byte_count=int(np.clip(rng.normal(15000, 6000), 100, 60000)),
            packet_rate=float(np.clip(rng.normal(8, 3), 0.5, 30)),
            bytes_per_second=float(np.clip(rng.normal(4000, 1500), 50, 15000)),
            tcp_flags=rng.choice(["ACK", "SYN-ACK", "FIN-ACK", "PSH-ACK"]),
            attack_type="BENIGN",
        ))
    return rows


def gen_dos(n, rng):
    rows = []
    for _ in range(n):
        target_port = int(rng.choice([80, 443, 8080]))
        rows.append(dict(
            source_ip=_ip(rng), destination_ip=_ip(rng, private=True),
            source_port=int(rng.integers(1024, 65535)),
            destination_port=target_port,
            protocol="TCP",
            packet_length=float(np.clip(rng.normal(60, 15), 20, 200)),
            flow_duration=float(rng.uniform(0.01, 0.5)),
            packet_count=int(np.clip(rng.normal(2000, 600), 500, 6000)),
            byte_count=int(np.clip(rng.normal(120000, 40000), 20000, 400000)),
            packet_rate=float(np.clip(rng.normal(1500, 400), 400, 5000)),
            bytes_per_second=float(np.clip(rng.normal(90000, 25000), 20000, 300000)),
            tcp_flags=rng.choice(["SYN", "RST"]),
            attack_type="DoS",
        ))
    return rows


def gen_ddos(n, rng):
    rows = []
    victim = _ip(rng, private=True)
    for _ in range(n):
        rows.append(dict(
            source_ip=_ip(rng), destination_ip=victim,
            source_port=int(rng.integers(1024, 65535)),
            destination_port=int(rng.choice([80, 443, 53])),
            protocol=rng.choice(["TCP", "UDP"]),
            packet_length=float(np.clip(rng.normal(70, 20), 20, 300)),
            flow_duration=float(rng.uniform(0.005, 0.2)),
            packet_count=int(np.clip(rng.normal(4000, 1200), 800, 12000)),
            byte_count=int(np.clip(rng.normal(300000, 90000), 50000, 900000)),
            packet_rate=float(np.clip(rng.normal(4000, 1000), 1000, 12000)),
            bytes_per_second=float(np.clip(rng.normal(250000, 70000), 40000, 800000)),
            tcp_flags=rng.choice(["SYN", "NONE"]),
            attack_type="DDoS",
        ))
    return rows


def gen_port_scan(n, rng):
    rows = []
    scanner = _ip(rng)
    for _ in range(n):
        rows.append(dict(
            source_ip=scanner, destination_ip=_ip(rng, private=True),
            source_port=int(rng.integers(1024, 65535)),
            destination_port=int(rng.integers(1, 65535)),
            protocol="TCP",
            packet_length=float(np.clip(rng.normal(48, 8), 40, 80)),
            flow_duration=float(rng.uniform(0.001, 0.05)),
            packet_count=int(rng.integers(1, 4)),
            byte_count=int(np.clip(rng.normal(96, 30), 40, 300)),
            packet_rate=float(np.clip(rng.normal(300, 100), 50, 900)),
            bytes_per_second=float(np.clip(rng.normal(2000, 800), 100, 6000)),
            tcp_flags=rng.choice(["SYN", "RST"]),
            attack_type="Port Scan",
        ))
    return rows


def gen_brute_force(n, rng):
    rows = []
    for _ in range(n):
        rows.append(dict(
            source_ip=_ip(rng), destination_ip=_ip(rng, private=True),
            source_port=int(rng.integers(1024, 65535)),
            destination_port=int(rng.choice([22, 3389, 21, 23])),
            protocol="TCP",
            packet_length=float(np.clip(rng.normal(120, 30), 60, 300)),
            flow_duration=float(rng.uniform(0.2, 1.5)),
            packet_count=int(np.clip(rng.normal(12, 4), 4, 30)),
            byte_count=int(np.clip(rng.normal(1800, 600), 400, 5000)),
            packet_rate=float(np.clip(rng.normal(40, 12), 10, 100)),
            bytes_per_second=float(np.clip(rng.normal(3000, 900), 500, 8000)),
            tcp_flags=rng.choice(["PSH-ACK", "SYN-ACK"]),
            attack_type="Brute Force",
        ))
    return rows


def gen_botnet(n, rng):
    rows = []
    for _ in range(n):
        rows.append(dict(
            source_ip=_ip(rng, private=True), destination_ip=_ip(rng),
            source_port=int(rng.integers(1024, 65535)),
            destination_port=int(rng.choice([443, 8080, 6667])),
            protocol="TCP",
            packet_length=float(np.clip(rng.normal(300, 60), 100, 600)),
            flow_duration=float(np.clip(rng.normal(60, 20), 5, 180)),
            packet_count=int(np.clip(rng.normal(6, 2), 2, 15)),
            byte_count=int(np.clip(rng.normal(2200, 500), 500, 6000)),
            packet_rate=float(np.clip(rng.normal(0.4, 0.15), 0.05, 1.2)),
            bytes_per_second=float(np.clip(rng.normal(120, 40), 20, 400)),
            tcp_flags=rng.choice(["PSH-ACK", "ACK"]),
            attack_type="Botnet",
        ))
    return rows


def gen_web_attack(n, rng):
    rows = []
    for _ in range(n):
        rows.append(dict(
            source_ip=_ip(rng), destination_ip=_ip(rng, private=True),
            source_port=int(rng.integers(1024, 65535)),
            destination_port=int(rng.choice([80, 443])),
            protocol="TCP",
            packet_length=float(np.clip(rng.normal(1400, 400), 200, 4000)),
            flow_duration=float(np.clip(rng.normal(2, 1), 0.1, 8)),
            packet_count=int(np.clip(rng.normal(18, 6), 5, 50)),
            byte_count=int(np.clip(rng.normal(20000, 8000), 2000, 60000)),
            packet_rate=float(np.clip(rng.normal(15, 6), 3, 40)),
            bytes_per_second=float(np.clip(rng.normal(9000, 3000), 500, 25000)),
            tcp_flags=rng.choice(["PSH-ACK", "ACK"]),
            attack_type="Web Attack",
        ))
    return rows


def gen_infiltration(n, rng):
    rows = []
    for _ in range(n):
        rows.append(dict(
            source_ip=_ip(rng, private=True), destination_ip=_ip(rng),
            source_port=int(rng.integers(1024, 65535)),
            destination_port=int(rng.integers(40000, 65000)),
            protocol=rng.choice(["TCP", "UDP"]),
            packet_length=float(np.clip(rng.normal(900, 300), 100, 3000)),
            flow_duration=float(np.clip(rng.normal(45, 20), 2, 120)),
            packet_count=int(np.clip(rng.normal(9, 3), 2, 25)),
            byte_count=int(np.clip(rng.normal(8000, 3000), 500, 20000)),
            packet_rate=float(np.clip(rng.normal(1.2, 0.5), 0.1, 4)),
            bytes_per_second=float(np.clip(rng.normal(400, 150), 20, 1200)),
            tcp_flags=rng.choice(["ACK", "NONE"]),
            attack_type="Infiltration",
        ))
    return rows


GENERATORS = {
    "BENIGN": gen_benign, "DoS": gen_dos, "DDoS": gen_ddos,
    "Port Scan": gen_port_scan, "Brute Force": gen_brute_force,
    "Botnet": gen_botnet, "Web Attack": gen_web_attack,
    "Infiltration": gen_infiltration,
}


def generate(rows_per_category=400, seed=42):
    rng = np.random.default_rng(seed)
    all_rows = []
    for category, fn in GENERATORS.items():
        n = rows_per_category * 3 if category == "BENIGN" else rows_per_category
        all_rows.extend(fn(n, rng))
    df = pd.DataFrame(all_rows)
    df = df.sample(frac=1, random_state=seed).reset_index(drop=True)  # shuffle
    df.insert(0, "timestamp", pd.Timestamp.now("UTC"))
    df["data_source"] = "dataset"
    df["dataset_label"] = "SYNTHETIC_DEMO_v1"
    return df


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows-per-category", type=int, default=400)
    parser.add_argument("--out", type=str, default="demo/sample_traffic.csv")
    args = parser.parse_args()
    df = generate(args.rows_per_category)
    df.to_csv(args.out, index=False)
    print(f"Wrote {len(df)} synthetic demo rows to {args.out}")
    print(df["attack_type"].value_counts())
