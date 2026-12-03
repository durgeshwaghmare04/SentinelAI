const express = require('express');
const path = require('path');
const fs = require('fs');
const db = require('../db/database');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const { predictBatch, runPythonScript, modelsExist } = require('../services/mlService');

const router = express.Router();

const RF_TRAIN = path.join(__dirname, '..', '..', 'ml', 'training', 'train_random_forest.py');
const IF_TRAIN = path.join(__dirname, '..', '..', 'ml', 'training', 'train_isolation_forest.py');
const GEN_DATA = path.join(__dirname, '..', '..', 'ml', 'preprocessing', 'generate_demo_dataset.py');
const DEMO_CSV = path.join(__dirname, '..', '..', 'demo', 'sample_traffic.csv');
const RF_EVAL = path.join(__dirname, '..', '..', 'ml', 'models', 'rf_evaluation.json');
const IF_EVAL = path.join(__dirname, '..', '..', 'ml', 'models', 'if_evaluation.json');

router.get('/ml/status', requireAuth, (req, res) => {
  const trained = modelsExist();
  let rfEval = null, ifEval = null;
  try { rfEval = JSON.parse(fs.readFileSync(RF_EVAL, 'utf8')); } catch { /* not trained */ }
  try { ifEval = JSON.parse(fs.readFileSync(IF_EVAL, 'utf8')); } catch { /* not trained */ }
  res.json({
    models_trained: trained,
    random_forest: rfEval || { status: 'Not evaluated' },
    isolation_forest: ifEval || { status: 'Not evaluated' },
  });
});

// POST /api/ml/train — admin only. Trains both models against the demo
// dataset (or an uploaded one at the given path). Synchronous: for the
// dataset sizes this prototype uses this typically finishes in a few
// seconds, so a simple request/response is honest and simple to demo.
router.post('/ml/train', requireAuth, requireAdmin, async (req, res) => {
  try {
    if (!fs.existsSync(DEMO_CSV)) {
      await runPythonScript(GEN_DATA, ['--rows-per-category', '500', '--out', DEMO_CSV]);
    }
    const rfMetrics = await runPythonScript(RF_TRAIN, ['--data', DEMO_CSV]);
    const ifMetrics = await runPythonScript(IF_TRAIN, ['--data', DEMO_CSV]);

    const insertEval = db.prepare(`
      INSERT INTO model_evaluations
        (model_name, dataset_name, accuracy, precision_score, recall, f1_score, false_positive_rate, confusion_matrix)
      VALUES (@model_name, @dataset_name, @accuracy, @precision_score, @recall, @f1_score, @false_positive_rate, @confusion_matrix)
    `);
    insertEval.run({
      model_name: 'random_forest', dataset_name: rfMetrics.dataset_name,
      accuracy: rfMetrics.accuracy, precision_score: rfMetrics.precision,
      recall: rfMetrics.recall, f1_score: rfMetrics.f1_score,
      false_positive_rate: null,
      confusion_matrix: JSON.stringify(rfMetrics.confusion_matrix),
    });
    insertEval.run({
      model_name: 'isolation_forest', dataset_name: ifMetrics.dataset_name,
      accuracy: null, precision_score: ifMetrics.precision ?? null,
      recall: ifMetrics.recall ?? null, f1_score: ifMetrics.f1_score ?? null,
      false_positive_rate: ifMetrics.false_positive_rate ?? null,
      confusion_matrix: null,
    });

    const io = req.app.get('io');
    if (io) io.emit('ml:trained', { random_forest: rfMetrics, isolation_forest: ifMetrics });

    res.json({ ok: true, random_forest: rfMetrics, isolation_forest: ifMetrics });
  } catch (err) {
    res.status(500).json({ error: `Training failed: ${err.message}` });
  }
});

// POST /api/ml/predict — ad-hoc prediction for a single feature record, useful for testing/demo.
router.post('/ml/predict', requireAuth, async (req, res) => {
  const record = req.body;
  if (!record || typeof record !== 'object') {
    return res.status(400).json({ error: 'Body must be a single traffic feature record' });
  }
  try {
    const [result] = await predictBatch([record]);
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
