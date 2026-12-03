/**
 * SentinelAI+ — Dynamic Threat Confidence Learning (DTCL).
 *
 * This is the central research mechanism. Each supported attack category
 * has a live "confidence threshold" in dtcl_state. Analyst feedback nudges
 * that threshold:
 *
 *   TRUE POSITIVE  -> threshold decreases slightly (system was right to be
 *                      suspicious; be a little more sensitive next time)
 *   FALSE POSITIVE -> threshold increases slightly (system cried wolf;
 *                      require more evidence next time)
 *
 * Safeguards (all enforced here, not just documented):
 *   - Bounded step size per feedback event (STEP = 0.02, i.e. 2 percentage points)
 *   - Hard floor/ceiling: threshold always stays in [MIN_THRESHOLD, MAX_THRESHOLD]
 *   - The underlying Random Forest / Isolation Forest models are NEVER
 *     retrained by this function — DTCL only recalibrates the confidence
 *     bar used for scoring/alerting, matching the "no automatic retraining"
 *     requirement.
 *   - Every change is written to dtcl_history with before/after values and a reason.
 */
const db = require('../db/database');

const STEP = 0.02;
const MIN_THRESHOLD = 0.40;
const MAX_THRESHOLD = 0.95;

/**
 * @param {number} alertId
 * @param {'true_positive'|'false_positive'|'benign'|'needs_investigation'} decision
 * @returns {Object|null} the dtcl_history row written, or null if this decision
 *   type doesn't move the threshold (benign / needs_investigation are logged
 *   as feedback but do not adjust DTCL — only confirmed TP/FP do).
 */
function updateConfidence(alertId, decision) {
  const alert = db.prepare('SELECT * FROM alerts WHERE id = ?').get(alertId);
  if (!alert) throw new Error(`Alert ${alertId} not found`);

  if (decision !== 'true_positive' && decision !== 'false_positive') {
    return null; // benign / needs_investigation: recorded as feedback, no DTCL move
  }

  const category = alert.attack_type && alert.attack_type !== 'BENIGN'
    ? alert.attack_type
    : 'UNKNOWN ANOMALY';

  let state = db.prepare('SELECT * FROM dtcl_state WHERE attack_category = ?').get(category);
  if (!state) {
    db.prepare(`
      INSERT INTO dtcl_state (attack_category, initial_threshold, current_threshold)
      VALUES (?, 0.70, 0.70)
    `).run(category);
    state = db.prepare('SELECT * FROM dtcl_state WHERE attack_category = ?').get(category);
  }

  const previous = state.current_threshold;
  let next;
  let reason;

  if (decision === 'true_positive') {
    next = previous - STEP; // more sensitive
    reason = `Analyst confirmed TRUE POSITIVE for ${category} — lowering threshold to increase sensitivity.`;
  } else {
    next = previous + STEP; // less sensitive
    reason = `Analyst marked FALSE POSITIVE for ${category} — raising threshold to reduce noisy alerts.`;
  }
  next = Math.max(MIN_THRESHOLD, Math.min(MAX_THRESHOLD, next));
  next = Number(next.toFixed(4));

  const tx = db.transaction(() => {
    db.prepare(`
      UPDATE dtcl_state
      SET current_threshold = ?,
          true_positives = true_positives + ?,
          false_positives = false_positives + ?,
          total_feedback = total_feedback + 1,
          updated_at = datetime('now')
      WHERE attack_category = ?
    `).run(
      next,
      decision === 'true_positive' ? 1 : 0,
      decision === 'false_positive' ? 1 : 0,
      category
    );

    db.prepare(`
      INSERT INTO dtcl_history
        (alert_id, attack_category, previous_threshold, new_threshold, adjustment, reason, feedback_type)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(alertId, category, previous, next, next - previous, reason, decision);
  });
  tx();

  return {
    attack_category: category,
    previous_threshold: previous,
    new_threshold: next,
    adjustment: Number((next - previous).toFixed(4)),
    reason,
  };
}

function getStatus() {
  return db.prepare('SELECT * FROM dtcl_state ORDER BY attack_category').all();
}

function getHistory(limit = 100) {
  return db.prepare('SELECT * FROM dtcl_history ORDER BY created_at DESC LIMIT ?').all(limit);
}

module.exports = { updateConfidence, getStatus, getHistory, STEP, MIN_THRESHOLD, MAX_THRESHOLD };
