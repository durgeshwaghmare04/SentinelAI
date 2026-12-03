# Methodology
**Models.** RandomForestClassifier (200 trees, balanced class weights) for known categories; IsolationForest (200 trees, contamination 0.15) for anomalies. Held-out 25% split; metrics (accuracy, weighted precision/recall/F1, confusion matrix; IF precision/recall/FPR vs BENIGN) are computed by `ml/evaluation/evaluation.py` and saved to `ml/models/*_evaluation.json`. Nothing is reported unless training actually ran ("Not evaluated" otherwise).

**Data.** `demo/sample_traffic.csv` is SYNTHETIC (generator: `ml/preprocessing/generate_demo_dataset.py`, seed 42), with hand-designed per-category distributions. It is not CICIDS2017/2018 or UNSW-NB15; results on it must not be presented as results on those datasets. To run on real data, map columns to the schema and retrain.

**DTCL.** Bounded additive threshold adaptation per attack category: t' = clip(t -/+ 0.02, 0.40, 0.95). TP -> decrease, FP -> increase. Logged to `dtcl_history`. Models are not retrained. A suggested experiment for the paper: replay a labelled dataset with simulated analyst feedback and compare FPR/recall with DTCL on vs fixed thresholds.

**Threat score.** Fixed weighted sum (see README). Weights are design choices, not learned.
