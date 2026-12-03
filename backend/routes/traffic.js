const express = require('express');
const crypto = require('crypto');
const multer = require('multer');
const db = require('../db/database');
const { requireAuth, requireAgentKey } = require('../middleware/auth');
const { parseCsv } = require('../services/csvParser');
const { processTrafficBatch } = require('../services/pipeline');

const router = express.Router();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 50 * 1024 * 1024 } });

const CHUNK_SIZE = 150; // records per ML prediction call — keeps each python process short-lived

function getIo(req) {
  return req.app.get('io');
}

// ---- Mode A: Live capture agent ingestion -----------------------------
// POST /api/packets  { packets: [ {source_ip, destination_ip, ...}, ... ] }
// Auth: X-Agent-Key header (shared secret, see agent/capture_agent.py)
router.post('/packets', requireAgentKey, async (req, res) => {
  const packets = req.body?.packets;
  if (!Array.isArray(packets) || packets.length === 0) {
    return res.status(400).json({ error: 'Body must include a non-empty "packets" array' });
  }

  const batchId = `live_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  db.prepare(`
    INSERT INTO ingestion_batches (id, filename, data_source, record_count, status)
    VALUES (?, NULL, 'live', ?, 'processing')
  `).run(batchId, packets.length);

  try {
    const result = await processTrafficBatch(packets, 'live', batchId, getIo(req));
    db.prepare(`UPDATE ingestion_batches SET status='complete', completed_at=datetime('now') WHERE id=?`).run(batchId);
    res.json({ batchId, ...result });
  } catch (err) {
    db.prepare(`UPDATE ingestion_batches SET status='failed', completed_at=datetime('now') WHERE id=?`).run(batchId);
    res.status(500).json({ error: err.message });
  }
});

// ---- Mode B: Dataset / Simulation mode ---------------------------------
// POST /api/traffic  (multipart file upload, field name "dataset")
// Auth: analyst/admin JWT
router.post('/traffic', requireAuth, upload.single('dataset'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded (field name must be "dataset")' });

  let records;
  try {
    const text = req.file.buffer.toString('utf8');
    records = parseCsv(text);
  } catch (err) {
    return res.status(400).json({ error: `Failed to parse CSV: ${err.message}` });
  }
  if (records.length === 0) {
    return res.status(400).json({ error: 'CSV parsed to zero usable rows — check headers/format' });
  }

  const requiredCols = ['source_ip', 'destination_ip'];
  const missing = requiredCols.filter((c) => !(c in records[0]));
  if (missing.length) {
    return res.status(400).json({ error: `CSV is missing required column(s): ${missing.join(', ')}` });
  }

  const batchId = `dataset_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  db.prepare(`
    INSERT INTO ingestion_batches (id, filename, data_source, record_count, status)
    VALUES (?, ?, 'dataset', ?, 'processing')
  `).run(batchId, req.file.originalname, records.length);

  const io = getIo(req);
  // Respond immediately with the batch id; process asynchronously and
  // stream progress + alerts over Socket.IO so the UI doesn't need to poll
  // a 5,000-row upload synchronously.
  res.status(202).json({ batchId, recordCount: records.length, status: 'processing' });

  (async () => {
    let totalAlerts = 0;
    try {
      for (let i = 0; i < records.length; i += CHUNK_SIZE) {
        const chunk = records.slice(i, i + CHUNK_SIZE);
        const result = await processTrafficBatch(chunk, 'dataset', batchId, io);
        totalAlerts += result.alerts;
        if (io) {
          io.emit('ingestion:progress', {
            batchId, processed: Math.min(i + CHUNK_SIZE, records.length),
            total: records.length, alertsSoFar: totalAlerts,
          });
        }
      }
      db.prepare(`UPDATE ingestion_batches SET status='complete', completed_at=datetime('now') WHERE id=?`).run(batchId);
      if (io) io.emit('ingestion:complete', { batchId, totalAlerts, recordCount: records.length });
    } catch (err) {
      console.error('Dataset ingestion failed:', err);
      db.prepare(`UPDATE ingestion_batches SET status='failed', completed_at=datetime('now') WHERE id=?`).run(batchId);
      if (io) io.emit('ingestion:error', { batchId, error: err.message });
    }
  })();
});

// GET /api/traffic/batches — ingestion history for the Reports/Demo UI
router.get('/traffic/batches', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM ingestion_batches ORDER BY started_at DESC LIMIT 50').all();
  res.json(rows);
});

// GET /api/traffic/live — most recent traffic events for the Live Monitoring page
router.get('/traffic/live', requireAuth, (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 50, 500);
  const rows = db.prepare(`
    SELECT id, timestamp, source_ip, destination_ip, protocol, destination_port,
           packet_length, data_source, processed
    FROM traffic_events ORDER BY id DESC LIMIT ?
  `).all(limit);
  res.json(rows);
});

module.exports = router;
