"""
SentinelAI+ — Random Forest training.

Trains a supervised RandomForestClassifier to classify traffic flows into
attack categories (BENIGN / DoS / DDoS / Port Scan / Brute Force / Botnet /
Web Attack / Infiltration). Requires a labeled CSV with an `attack_type`
column matching preprocessing.FEATURE_COLUMNS' source fields.

Usage:
  python ml/training/train_random_forest.py --data demo/sample_traffic.csv
"""
import argparse
import json
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from preprocessing.preprocessing import build_feature_matrix
from evaluation.evaluation import evaluate_classifier
from prediction.model_manager import (
    RF_MODEL_PATH, RF_LABELS_PATH, RF_EVAL_PATH, save_model,
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True, help="Path to labeled CSV")
    parser.add_argument("--label-col", default="attack_type")
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--test-size", type=float, default=0.25)
    args = parser.parse_args()

    df = pd.read_csv(args.data)
    if args.label_col not in df.columns:
        print(json.dumps({"error": f"Label column '{args.label_col}' not found in dataset"}))
        sys.exit(1)

    X = build_feature_matrix(df)
    y = df[args.label_col].astype(str)

    encoder = LabelEncoder()
    y_enc = encoder.fit_transform(y)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y_enc, test_size=args.test_size, random_state=42, stratify=y_enc
    )

    clf = RandomForestClassifier(
        n_estimators=args.n_estimators,
        max_depth=None,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    y_true_labels = encoder.inverse_transform(y_test)
    y_pred_labels = encoder.inverse_transform(y_pred)

    metrics = evaluate_classifier(y_true_labels, y_pred_labels, labels=list(encoder.classes_))
    metrics["model_name"] = "random_forest"
    metrics["dataset_name"] = os.path.basename(args.data)
    metrics["n_train"] = int(len(X_train))
    metrics["n_test"] = int(len(X_test))
    metrics["feature_importances"] = dict(zip(X.columns.tolist(), clf.feature_importances_.tolist()))

    save_model(clf, RF_MODEL_PATH)
    save_model(encoder, RF_LABELS_PATH)
    with open(RF_EVAL_PATH, "w") as f:
        json.dump(metrics, f, indent=2)

    print(json.dumps(metrics))


if __name__ == "__main__":
    main()
