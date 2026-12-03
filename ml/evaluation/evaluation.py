"""
SentinelAI+ — Evaluation.

Computes real classification metrics from actual predictions on a held-out
test split. Nothing here is invented: if a model hasn't been trained /
evaluated, callers must show "Not evaluated" rather than call this module.
"""
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix,
)
import numpy as np


def evaluate_classifier(y_true, y_pred, labels=None):
    labels = labels if labels is not None else sorted(set(y_true) | set(y_pred))
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, average="weighted", zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, average="weighted", zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "confusion_matrix": {
            "labels": list(labels),
            "matrix": cm.tolist(),
        },
    }


def false_positive_rate(y_true_binary, y_pred_binary):
    """
    y_true_binary / y_pred_binary: 1 = attack/anomaly, 0 = benign.
    FPR = FP / (FP + TN) — how often we cry wolf on genuinely benign traffic.
    """
    y_true_binary = np.asarray(y_true_binary)
    y_pred_binary = np.asarray(y_pred_binary)
    tn = int(np.sum((y_true_binary == 0) & (y_pred_binary == 0)))
    fp = int(np.sum((y_true_binary == 0) & (y_pred_binary == 1)))
    if fp + tn == 0:
        return None
    return fp / (fp + tn)
