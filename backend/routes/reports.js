const express = require('express');
const db = require('../db/database');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

function toCsvValue(v) {
  if (v === null || v === undefined) return '';
  const s = String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

// GET /api/reports/alerts.csv — exports real stored alert data, nothing fabricated.
router.get('/reports/alerts.csv', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT id, created_at, source_ip, destination_ip, attack_type, confidence,
           threat_score, severity, status, data_source
    FROM alerts ORDER BY created_at DESC
  `).all();

  const headers = ['id', 'created_at', 'source_ip', 'destination_ip', 'attack_type',
    'confidence', 'threat_score', 'severity', 'status', 'data_source'];

  const lines = [headers.join(',')];
  for (const r of rows) {
    lines.push(headers.map((h) => toCsvValue(r[h])).join(','));
  }

  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="sentinelai_alerts_report.csv"');
  res.send(lines.join('\n'));
});

module.exports = router;
