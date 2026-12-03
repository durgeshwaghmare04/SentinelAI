const express = require('express');
const db = require('../db/database');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

const SYSTEM_PROMPT = `You are the SentinelAI+ SOC assistant embedded in an academic intrusion
detection prototype. You will be given the REAL stored context for one alert
(detection result, confidence, threat intelligence, explainability features,
and any analyst feedback/DTCL history). Explain it clearly to a security
analyst: what was detected, why the model believes this, what the threat
intelligence shows, and a recommended NEXT STEP (never say you performed an
action — only recommend one, e.g. "Investigate" / "Consider blocking IP" /
"Escalate"). If a field in the context is null/missing/"unavailable", say
so plainly — do NOT invent IP reputation, geography, or detection details
that are not present in the provided context. Keep the answer under 180 words.`;

// POST /api/ai/explain  { alertId }
router.post('/ai/explain', requireAuth, async (req, res) => {
  const { alertId } = req.body || {};
  if (!alertId) return res.status(400).json({ error: 'alertId is required' });

  const alert = db.prepare('SELECT * FROM alerts WHERE id = ?').get(alertId);
  if (!alert) return res.status(404).json({ error: 'Alert not found' });

  const intel = db.prepare('SELECT * FROM threat_intelligence WHERE ip = ?').get(alert.source_ip);
  const feedback = db.prepare('SELECT decision, comment, created_at FROM analyst_feedback WHERE alert_id = ?').all(alertId);
  const dtclHistory = db.prepare('SELECT * FROM dtcl_history WHERE alert_id = ?').all(alertId);

  let explanation = null;
  try { explanation = JSON.parse(alert.explanation); } catch { /* leave null */ }

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    return res.json({
      configured: false,
      message: 'AI assistant not configured — set ANTHROPIC_API_KEY in .env to enable natural-language alert explanations. Showing the raw stored alert context instead.',
      alert_context: { alert, threat_intelligence: intel || null, explainability: explanation, feedback, dtcl_history: dtclHistory },
    });
  }

  const context = {
    alert: {
      attack_type: alert.attack_type, confidence: alert.confidence, threat_score: alert.threat_score,
      severity: alert.severity, source_ip: alert.source_ip, destination_ip: alert.destination_ip,
      status: alert.status, created_at: alert.created_at, data_source: alert.data_source,
    },
    explainability: explanation,
    threat_intelligence: intel
      ? { country: intel.country, city: intel.city, isp: intel.isp, asn: intel.asn, reputation: intel.reputation, source: intel.source }
      : 'No intelligence available',
    analyst_feedback: feedback,
    dtcl_history: dtclHistory,
  };

  try {
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: 'claude-sonnet-4-6',
        max_tokens: 400,
        system: SYSTEM_PROMPT,
        messages: [{ role: 'user', content: `Alert context (JSON):\n${JSON.stringify(context, null, 2)}` }],
      }),
    });

    if (!response.ok) {
      const errText = await response.text();
      return res.status(502).json({ configured: true, error: `AI provider error: ${response.status} ${errText}` });
    }

    const data = await response.json();
    const text = (data.content || []).filter((b) => b.type === 'text').map((b) => b.text).join('\n');
    res.json({ configured: true, explanation: text, alert_context: context });
  } catch (err) {
    res.status(500).json({ configured: true, error: `AI request failed: ${err.message}` });
  }
});

module.exports = router;
