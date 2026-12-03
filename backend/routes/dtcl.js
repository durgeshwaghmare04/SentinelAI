const express = require('express');
const { requireAuth } = require('../middleware/auth');
const dtcl = require('../services/dtcl');

const router = express.Router();

router.get('/dtcl/status', requireAuth, (req, res) => {
  res.json({
    step_size: dtcl.STEP,
    min_threshold: dtcl.MIN_THRESHOLD,
    max_threshold: dtcl.MAX_THRESHOLD,
    categories: dtcl.getStatus(),
  });
});

router.get('/dtcl/history', requireAuth, (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 100, 500);
  res.json(dtcl.getHistory(limit));
});

module.exports = router;
