"""
SentinelAI+ — Prediction service.

Reads a JSON array of raw traffic records from stdin, runs them through the
SAME preprocessing used at training time, applies both the Random Forest
classifier and the Isolation Forest anomaly detector, computes a SHAP-based
explanation for each record, and writes a JSON array of results to stdout.

This is invoked by the Node backend (backend/services/mlService.js) via
child_process so the Node process never has to reimplement ML logic.

If models are not trained yet, every record comes back with an explicit
"model_not_trained" flag rather than a fabricated prediction.
"""
import sys
import os
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import numpy as np
import pandas as pd

from preprocessing.preprocessing import build_feature_matrix, FEATURE_COLUMNS
from prediction.model_manager import (
    RF_MODEL_PATH, RF_LABELS_PATH, IF_MODEL_PATH, load_model, models_exist,
)

_rf_explainer_cache = {"explainer": None}


def get_shap_explainer(rf_model):
    if _rf_explainer_cache["explainer"] is None:
        import shap
        _rf_explainer_cache["explainer"] = shap.TreeExplainer(rf_model)
    return _rf_explainer_cache["explainer"]


def top_features_from_shap(shap_row, feature_names, k=3):
    """shap_row: array of shap values for the predicted class, one per feature."""
    idx = np.argsort(-np.abs(shap_row))[:k]
    return [
        {
            "feature": feature_names[i],
            "contribution": float(shap_row[i]),
            "direction": "increases" if shap_row[i] > 0 else "decreases",
        }
        for i in idx
    ]


def human_summary(attack_type, top_feats):
    if not top_feats:
        return f"Classified as {attack_type}; no dominant feature identified."
    readable = {
        "packet_rate": "packet rate", "byte_count": "byte volume",
        "bytes_per_second": "throughput", "flow_duration": "flow duration",
        "packet_length": "packet size", "packet_count": "packet count",
        "destination_port": "destination port", "source_port": "source port",
        "protocol_enc": "protocol", "tcp_flags_enc": "TCP flag pattern",
    }
    parts = []
    for f in top_feats:
        name = readable.get(f["feature"], f["feature"])
        parts.append(f"{'high' if f['direction'] == 'increases' else 'low'} {name}")
    return f"Classified as {attack_type}; driven mainly by " + ", ".join(parts) + "."


def main():
    raw = sys.stdin.read()
    records = json.loads(raw)
    if isinstance(records, dict):
        records = [records]

    if not models_exist():
        out = [{"error": "model_not_trained", "index": i} for i in range(len(records))]
        print(json.dumps(out))
        return

    df = pd.DataFrame(records)
    X = build_feature_matrix(df)

    rf_model = load_model(RF_MODEL_PATH)
    rf_labels = load_model(RF_LABELS_PATH)
    if_model = load_model(IF_MODEL_PATH)

    rf_pred_enc = rf_model.predict(X)
    rf_proba = rf_model.predict_proba(X)
    rf_pred_labels = rf_labels.inverse_transform(rf_pred_enc)

    if_raw = if_model.predict(X)               # 1 normal, -1 anomaly
    if_scores = if_model.decision_function(X)   # higher = more normal

    try:
        explainer = get_shap_explainer(rf_model)
        shap_values = explainer.shap_values(X)
        # shap_values can be a list (per-class) or a 3D array depending on sklearn/shap version
        if isinstance(shap_values, list):
            per_class = shap_values
        else:
            per_class = [shap_values[:, :, c] for c in range(shap_values.shape[2])]
        shap_available = True
    except Exception:
        shap_available = False
        per_class = None

    results = []
    for i in range(len(df)):
        pred_class_idx = int(rf_pred_enc[i])
        confidence = float(rf_proba[i][pred_class_idx])
        attack_type = str(rf_pred_labels[i])
        is_anomaly = bool(if_raw[i] == -1)
        # Normalise IF's decision_function (roughly -0.5..0.5) to an intuitive 0..1 anomaly score
        anomaly_score = float(np.clip(0.5 - if_scores[i], 0, 1))

        if shap_available:
            row_shap = per_class[pred_class_idx][i]
            top_feats = top_features_from_shap(row_shap, FEATURE_COLUMNS)
        else:
            # Fall back to global feature importances if SHAP fails for any reason —
            # still real model information, just less specific to this one record.
            importances = rf_model.feature_importances_
            idx = np.argsort(-importances)[:3]
            top_feats = [
                {"feature": FEATURE_COLUMNS[j], "contribution": float(importances[j]), "direction": "increases"}
                for j in idx
            ]

        results.append({
            "index": i,
            "rf_prediction": attack_type,
            "rf_confidence": confidence,
            "anomaly_score": anomaly_score,
            "is_anomaly": is_anomaly,
            "top_features": top_feats,
            "explanation_summary": human_summary(attack_type, top_feats),
            "shap_available": shap_available,
        })

    print(json.dumps(results))


if __name__ == "__main__":
    main()
