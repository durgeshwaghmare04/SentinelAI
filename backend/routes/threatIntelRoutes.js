const express = require('express');
const { requireAuth } = require('../middleware/auth');
const { enrichIp } = require('../services/threatIntel');

const router = express.Router();

router.get('/threat-intelligence/:ip', requireAuth, async (req, res) => {
  try {
    const result = await enrichIp(req.params.ip);
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
