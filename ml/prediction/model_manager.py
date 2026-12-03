"""
SentinelAI+ — Model manager.

Centralises where trained models live on disk and how they are
loaded/saved, so training scripts and the prediction service never
disagree about paths.
"""
import os
import joblib

MODELS_DIR = os.path.join(os.path.dirname(__file__), "..", "models")
os.makedirs(MODELS_DIR, exist_ok=True)

RF_MODEL_PATH = os.path.join(MODELS_DIR, "random_forest.joblib")
RF_LABELS_PATH = os.path.join(MODELS_DIR, "rf_label_encoder.joblib")
IF_MODEL_PATH = os.path.join(MODELS_DIR, "isolation_forest.joblib")
RF_EVAL_PATH = os.path.join(MODELS_DIR, "rf_evaluation.json")
IF_EVAL_PATH = os.path.join(MODELS_DIR, "if_evaluation.json")


def models_exist():
    return os.path.exists(RF_MODEL_PATH) and os.path.exists(IF_MODEL_PATH)


def save_model(model, path):
    joblib.dump(model, path)


def load_model(path):
    if not os.path.exists(path):
        return None
    return joblib.load(path)
