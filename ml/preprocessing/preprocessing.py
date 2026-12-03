"""
SentinelAI+ — Shared preprocessing.

This module is imported by BOTH the training scripts and the prediction
service. That is deliberate: if the feature schema drifts between training
and inference, the model's predictions become meaningless. There is exactly
one place feature engineering happens.

Feature schema (matches docs/architecture.md and the traffic_events table):
  protocol, source_port, destination_port, packet_length, flow_duration,
  packet_count, byte_count, packet_rate, bytes_per_second, tcp_flags
"""
import numpy as np
import pandas as pd

FEATURE_COLUMNS = [
    "protocol_enc",
    "source_port",
    "destination_port",
    "packet_length",
    "flow_duration",
    "packet_count",
    "byte_count",
    "packet_rate",
    "bytes_per_second",
    "tcp_flags_enc",
]

PROTOCOL_MAP = {"TCP": 0, "UDP": 1, "ICMP": 2, "OTHER": 3}

# Common TCP flag combinations seen in flow-based NIDS datasets (CICIDS-style).
# Anything unrecognised maps to the same bucket as OTHER so unseen flags don't
# crash inference — they just look "unusual" to the model, which is honest.
TCP_FLAGS_MAP = {
    "SYN": 0, "ACK": 1, "SYN-ACK": 2, "FIN": 3, "RST": 4,
    "PSH-ACK": 5, "FIN-ACK": 6, "NONE": 7, "OTHER": 8,
}


def _encode_protocol(series):
    return series.fillna("OTHER").str.upper().map(PROTOCOL_MAP).fillna(PROTOCOL_MAP["OTHER"])


def _encode_flags(series):
    return series.fillna("NONE").str.upper().map(TCP_FLAGS_MAP).fillna(TCP_FLAGS_MAP["OTHER"])


def build_feature_matrix(df: pd.DataFrame) -> pd.DataFrame:
    """
    Takes a raw traffic dataframe (one row per flow/packet) and returns a
    numeric feature dataframe with columns == FEATURE_COLUMNS, in order.
    Missing numeric fields are imputed with 0 rather than dropped, since a
    single malformed field should not throw away an entire flow's evidence.
    """
    out = pd.DataFrame(index=df.index)
    out["protocol_enc"] = _encode_protocol(df.get("protocol", pd.Series(dtype=str)))
    out["source_port"] = pd.to_numeric(df.get("source_port"), errors="coerce").fillna(0)
    out["destination_port"] = pd.to_numeric(df.get("destination_port"), errors="coerce").fillna(0)
    out["packet_length"] = pd.to_numeric(df.get("packet_length"), errors="coerce").fillna(0)
    out["flow_duration"] = pd.to_numeric(df.get("flow_duration"), errors="coerce").fillna(0)
    out["packet_count"] = pd.to_numeric(df.get("packet_count"), errors="coerce").fillna(0)
    out["byte_count"] = pd.to_numeric(df.get("byte_count"), errors="coerce").fillna(0)
    out["packet_rate"] = pd.to_numeric(df.get("packet_rate"), errors="coerce").fillna(0)
    out["bytes_per_second"] = pd.to_numeric(df.get("bytes_per_second"), errors="coerce").fillna(0)
    out["tcp_flags_enc"] = _encode_flags(df.get("tcp_flags", pd.Series(dtype=str)))
    return out[FEATURE_COLUMNS]
