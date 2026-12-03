const express = require('express');
const db = require('../db/database');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.get('/analytics', requireAuth, (req, res) => {
  const attacksByType = db.prepare(`
    SELECT attack_type, COUNT(*) AS count FROM alerts GROUP BY attack_type ORDER BY count DESC
  `).all();

  const attacksBySeverity = db.prepare(`
    SELECT severity, COUNT(*) AS count FROM alerts GROUP BY severity
  `).all();

  const alertsOverTime = db.prepare(`
    SELECT date(created_at) AS day, COUNT(*) AS count FROM alerts
    WHERE created_at >= datetime('now', '-30 days') GROUP BY day ORDER BY day
  `).all();

  const topSourceIps = db.prepare(`
    SELECT source_ip, COUNT(*) AS count FROM alerts
    GROUP BY source_ip ORDER BY count DESC LIMIT 10
  `).all();

  const protocolDistribution = db.prepare(`
    SELECT COALESCE(protocol, 'UNKNOWN') AS protocol, COUNT(*) AS count
    FROM traffic_events GROUP BY protocol
  `).all();

  const anomalyDistribution = db.prepare(`
    SELECT is_anomaly, COUNT(*) AS count FROM alerts GROUP BY is_anomaly
  `).all();

  const feedbackBreakdown = db.prepare(`
    SELECT decision, COUNT(*) AS count FROM analyst_feedback GROUP BY decision
  `).all();

  const dtclThresholdHistory = db.prepare(`
    SELECT attack_category, previous_threshold, new_threshold, adjustment, created_at
    FROM dtcl_history ORDER BY created_at DESC LIMIT 200
  `).all();

  const evaluations = db.prepare(`
    SELECT * FROM model_evaluations ORDER BY trained_at DESC LIMIT 10
  `).all();

  res.json({
    attacks_by_type: attacksByType,
    attacks_by_severity: attacksBySeverity,
    alerts_over_time: alertsOverTime,
    top_source_ips: topSourceIps,
    protocol_distribution: protocolDistribution,
    anomaly_distribution: anomalyDistribution,
    true_positive_vs_false_positive: feedbackBreakdown,
    dtcl_threshold_history: dtclThresholdHistory,
    model_evaluations: evaluations,
  });
});

module.exports = router;
