/**
 * SentinelAI+ — Threat scoring.
 *
 * The composite threat score (0-100) is a WEIGHTED SUM of four evidence
 * signals plus a small, bounded DTCL adjustment. Weights are fixed and
 * documented here — there is no hidden "black box" formula.
 *
 *   threat_score = 40 * ML_evidence
 *                + 25 * Anomaly_evidence
 *                + 20 * ThreatIntel_evidence
 *                + 15 * Historical_evidence
 *                + DTCL_adjustment            (bounded to [-10, +10])
 *
 * - ML_evidence          = RF confidence if predicted class != BENIGN, else 0
 * - Anomaly_evidence     = Isolation Forest anomaly_score (already 0..1)
 * - ThreatIntel_evidence = 1.0 malicious / 0.5 suspicious / 0.2 unavailable / 0.0 clean
 * - Historical_evidence  = min(alerts_from_same_source_ip_last_24h / 10, 1)
 * - DTCL_adjustment      = (initial_threshold - current_threshold) * 100, clipped to [-10,10]
 *     i.e. if DTCL has LOWERED the bar for this attack category (analysts keep
 *     confirming true positives), new detections in that category get a small
 *     score boost; if DTCL has RAISED the bar (too many false positives),
 *     new detections get slightly dampened. This never overrides the primary
 *     evidence — it is capped at +/-10 points out of 100.
 */
const db = require('../db/database');

const WEIGHTS = { ml: 40, anomaly: 25, intel: 20, historical: 15 };

function tiEvidence(reputation) {
  switch ((reputation || '').toLowerCase()) {
    case 'malicious': return 1.0;
    case 'suspicious': return 0.5;
    case 'unavailable':
    case 'unknown':
    case undefined:
    case '': return 0.2;
    default: return 0.0; // 'clean'
  }
}

function historicalEvidence(sourceIp) {
  const row = db.prepare(`
    SELECT COUNT(*) AS c FROM alerts
    WHERE source_ip = ? AND created_at >= datetime('now', '-1 day')
  `).get(sourceIp);
  return Math.min((row?.c || 0) / 10, 1);
}

function dtclAdjustment(attackCategory) {
  const row = db.prepare(
    'SELECT initial_threshold, current_threshold FROM dtcl_state WHERE attack_category = ?'
  ).get(attackCategory);
  if (!row) return 0;
  const raw = (row.initial_threshold - row.current_threshold) * 100;
  return Math.max(-10, Math.min(10, raw));
}

function severityFromScore(score) {
  if (score >= 85) return 'Critical';
  if (score >= 65) return 'High';
  if (score >= 40) return 'Medium';
  return 'Low';
}

/**
 * @param {Object} params
 * @param {string} params.sourceIp
 * @param {string} params.rfPrediction
 * @param {number} params.rfConfidence
 * @param {number} params.anomalyScore  0..1
 * @param {string} params.reputation    from threat intel lookup
 * @returns {{score:number, severity:string, breakdown:Object}}
 */
function computeThreatScore({ sourceIp, rfPrediction, rfConfidence, anomalyScore, reputation }) {
  const mlEvidence = rfPrediction && rfPrediction !== 'BENIGN' ? (rfConfidence ?? 0) : 0;
  const anomEvidence = anomalyScore ?? 0;
  const intelEvidence = tiEvidence(reputation);
  const histEvidence = historicalEvidence(sourceIp);
  const adjustment = dtclAdjustment(rfPrediction && rfPrediction !== 'BENIGN' ? rfPrediction : 'UNKNOWN ANOMALY');

  const base =
    WEIGHTS.ml * mlEvidence +
    WEIGHTS.anomaly * anomEvidence +
    WEIGHTS.intel * intelEvidence +
    WEIGHTS.historical * histEvidence;

  const score = Math.max(0, Math.min(100, base + adjustment));

  return {
    score: Number(score.toFixed(2)),
    severity: severityFromScore(score),
    breakdown: {
      ml_evidence: mlEvidence,
      anomaly_evidence: anomEvidence,
      threat_intel_evidence: intelEvidence,
      historical_evidence: histEvidence,
      dtcl_adjustment: Number(adjustment.toFixed(2)),
      weights: WEIGHTS,
    },
  };
}

module.exports = { computeThreatScore, severityFromScore, WEIGHTS };
