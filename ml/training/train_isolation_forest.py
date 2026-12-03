"""
SentinelAI+ — Isolation Forest training.

Trains an unsupervised IsolationForest for anomaly detection. It is fit on
the feature distribution of (mostly) BENIGN traffic so that it learns what
"normal" looks like, then flags flows whose feature vector is easy to
isolate (few splits needed) as anomalous — this is the standard Isolation
Forest formulation, not a bespoke scoring trick.

If the dataset carries an `attack_type`/label column, we still use it only
to report an evaluation (precision/recall of anomaly vs BENIGN) — the
Isolation Forest itself never sees the label during fitting, consistent
with it being an unsupervised detector for traffic the labeled classifier
does not recognise.

Usage:
  python ml/training/train_isolation_forest.py --data demo/sample_traffic.csv
"""
import argparse
import json
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split

from preprocessing.preprocessing import build_feature_matrix
from evaluation.evaluation import false_positive_rate
from prediction.model_manager import IF_MODEL_PATH, IF_EVAL_PATH, save_model


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True)
    parser.add_argument("--label-col", default="attack_type")
    parser.add_argument("--contamination", type=float, default=0.15)
    parser.add_argument("--test-size", type=float, default=0.25)
    args = parser.parse_args()

    df = pd.read_csv(args.data)
    X = build_feature_matrix(df)

    has_labels = args.label_col in df.columns
    if has_labels:
        y_binary = (df[args.label_col].astype(str) != "BENIGN").astype(int)
        X_train, X_test, y_train_ignored, y_test = train_test_split(
            X, y_binary, test_size=args.test_size, random_state=42, stratify=y_binary
        )
    else:
        X_train, X_test = train_test_split(X, test_size=args.test_size, random_state=42)
        y_test = None

    clf = IsolationForest(
        n_estimators=200,
        contamination=args.contamination,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train)

    raw_pred = clf.predict(X_test)  # 1 = normal, -1 = anomaly
    pred_binary = (raw_pred == -1).astype(int)

    metrics = {
        "model_name": "isolation_forest",
        "dataset_name": os.path.basename(args.data),
        "n_train": int(len(X_train)),
        "n_test": int(len(X_test)),
        "contamination": args.contamination,
    }

    if has_labels:
        from sklearn.metrics import precision_score, recall_score, f1_score
        metrics["precision"] = float(precision_score(y_test, pred_binary, zero_division=0))
        metrics["recall"] = float(recall_score(y_test, pred_binary, zero_division=0))
        metrics["f1_score"] = float(f1_score(y_test, pred_binary, zero_division=0))
        fpr = false_positive_rate(y_test, pred_binary)
        metrics["false_positive_rate"] = fpr
    else:
        metrics["note"] = "No label column in dataset — precision/recall not computable, only trained the detector."

    save_model(clf, IF_MODEL_PATH)
    with open(IF_EVAL_PATH, "w") as f:
        json.dump(metrics, f, indent=2)

    print(json.dumps(metrics))


if __name__ == "__main__":
    main()
