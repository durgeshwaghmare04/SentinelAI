const express = require('express');
const db = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const { updateConfidence } = require('../services/dtcl');
const { enrichIp } = require('../services/threatIntel');

const router = express.Router();

// GET /api/alerts?severity=&status=&attack_type=&source_ip=&limit=&offset=
router.get('/alerts', requireAuth, (req, res) => {
  const { severity, status, attack_type, source_ip, data_source } = req.query;
  const limit = Math.min(parseInt(req.query.limit, 10) || 50, 500);
  const offset = parseInt(req.query.offset, 10) || 0;

  const clauses = [];
  const params = {};
  if (severity) { clauses.push('severity = @severity'); params.severity = severity; }
  if (status) { clauses.push('status = @status'); params.status = status; }
  if (attack_type) { clauses.push('attack_type = @attack_type'); params.attack_type = attack_type; }
  if (source_ip) { clauses.push('source_ip = @source_ip'); params.source_ip = source_ip; }
  if (data_source) { clauses.push('data_source = @data_source'); params.data_source = data_source; }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';

  const rows = db.prepare(`
    SELECT * FROM alerts ${where} ORDER BY created_at DESC LIMIT @limit OFFSET @offset
  `).all({ ...params, limit, offset });

  const total = db.prepare(`SELECT COUNT(*) AS c FROM alerts ${where}`).get(params).c;

  res.json({ total, limit, offset, alerts: rows });
});

// GET /api/alerts/:id — full alert detail: network context, threat intel, explainability
router.get('/alerts/:id', requireAuth, async (req, res) => {
  const alert = db.prepare('SELECT * FROM alerts WHERE id = ?').get(req.params.id);
  if (!alert) return res.status(404).json({ error: 'Alert not found' });

  const trafficEvent = alert.traffic_event_id
    ? db.prepare('SELECT * FROM traffic_events WHERE id = ?').get(alert.traffic_event_id)
    : null;

  let intel = db.prepare('SELECT * FROM threat_intelligence WHERE ip = ?').get(alert.source_ip);
  if (!intel) {
    try { intel = await enrichIp(alert.source_ip); } catch { intel = null; }
  }

  const feedback = db.prepare(`
    SELECT f.*, u.email AS analyst_email FROM analyst_feedback f
    JOIN users u ON u.id = f.analyst_id
    WHERE f.alert_id = ? ORDER BY f.created_at DESC
  `).all(alert.id);

  const dtclHistory = db.prepare(
    'SELECT * FROM dtcl_history WHERE alert_id = ? ORDER BY created_at DESC'
  ).all(alert.id);

  let explanation = null;
  try { explanation = JSON.parse(alert.explanation); } catch { /* leave null */ }

  const recommendedAction = recommendAction(alert);

  res.json({
    ...alert,
    explanation,
    traffic_event: trafficEvent,
    threat_intelligence: intel,
    feedback,
    dtcl_history: dtclHistory,
    recommended_action: recommendedAction,
  });
});

function recommendAction(alert) {
  // Presented as a RECOMMENDATION only — nothing here executes automatically.
  if (alert.severity === 'Critical') return 'Escalate / Isolate host';
  if (alert.severity === 'High') return 'Investigate and consider blocking source IP';
  if (alert.severity === 'Medium') return 'Investigate';
  return 'Monitor';
}

// POST /api/alerts/:id/feedback  { decision, comment? }
router.post('/alerts/:id/feedback', requireAuth, (req, res) => {
  const alertId = Number(req.params.id);
  const { decision, comment } = req.body || {};
  const valid = ['true_positive', 'false_positive', 'benign', 'needs_investigation'];
  if (!valid.includes(decision)) {
    return res.status(400).json({ error: `decision must be one of: ${valid.join(', ')}` });
  }

  const alert = db.prepare('SELECT * FROM alerts WHERE id = ?').get(alertId);
  if (!alert) return res.status(404).json({ error: 'Alert not found' });

  const insertFeedback = db.prepare(`
    INSERT INTO analyst_feedback (alert_id, analyst_id, decision, comment)
    VALUES (?, ?, ?, ?)
  `);
  const updateStatus = db.prepare(`UPDATE alerts SET status = ? WHERE id = ?`);

  let dtclResult = null;
  const tx = db.transaction(() => {
    insertFeedback.run(alertId, req.user.id, decision, comment || null);
    const newStatus = decision === 'needs_investigation' ? 'investigating' : 'resolved';
    updateStatus.run(newStatus, alertId);
    dtclResult = updateConfidence(alertId, decision);
  });
  tx();

  const io = req.app.get('io');
  if (io) {
    io.emit('feedback:submitted', { alertId, decision });
    if (dtclResult) io.emit('dtcl:updated', dtclResult);
    io.emit('dashboard:stats_update');
  }

  res.json({ ok: true, dtcl: dtclResult });
});

module.exports = router;
