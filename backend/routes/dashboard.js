const express = require('express');
const db = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const { modelsExist } = require('../services/mlService');

const router = express.Router();

// GET /api/dashboard/stats — every field here is a real query, never a random number.
router.get('/dashboard/stats', requireAuth, (req, res) => {
  const totalPackets = db.prepare('SELECT COUNT(*) AS c FROM traffic_events').get().c;
  const totalAlerts = db.prepare('SELECT COUNT(*) AS c FROM alerts').get().c;
  const activeThreats = db.prepare(`SELECT COUNT(*) AS c FROM alerts WHERE status = 'open'`).get().c;
  const criticalThreats = db.prepare(`SELECT COUNT(*) AS c FROM alerts WHERE severity = 'Critical'`).get().c;

  const feedbackCounts = db.prepare(`
    SELECT decision, COUNT(*) AS c FROM analyst_feedback GROUP BY decision
  `).all();
  const fbMap = Object.fromEntries(feedbackCounts.map((r) => [r.decision, r.c]));
  const tp = fbMap.true_positive || 0;
  const fp = fbMap.false_positive || 0;
  const totalFeedback = tp + fp + (fbMap.benign || 0) + (fbMap.needs_investigation || 0);

  const detectionRate = (tp + fp) > 0 ? tp / (tp + fp) : null;
  const falsePositiveRate = (tp + fp) > 0 ? fp / (tp + fp) : null;

  const dtclCategories = db.prepare('SELECT attack_category, current_threshold FROM dtcl_state').all();
  const avgThreshold = dtclCategories.length
    ? dtclCategories.reduce((s, r) => s + r.current_threshold, 0) / dtclCategories.length
    : null;

  const alertsOverTime = db.prepare(`
    SELECT date(created_at) AS day, COUNT(*) AS count
    FROM alerts
    WHERE created_at >= datetime('now', '-14 days')
    GROUP BY day ORDER BY day
  `).all();

  const dataSourceBreakdown = db.prepare(`
    SELECT data_source, COUNT(*) AS c FROM traffic_events GROUP BY data_source
  `).all();

  res.json({
    total_packets: totalPackets,
    total_alerts: totalAlerts,
    active_threats: activeThreats,
    critical_threats: criticalThreats,
    detection_rate: detectionRate,          // null until analysts have given feedback
    false_positive_rate: falsePositiveRate, // null until analysts have given feedback
    total_analyst_feedback: totalFeedback,
    current_dtcl_avg_threshold: avgThreshold,
    alerts_over_time: alertsOverTime,
    data_source_breakdown: dataSourceBreakdown,
    models_trained: modelsExist(),
  });
});

module.exports = router;
