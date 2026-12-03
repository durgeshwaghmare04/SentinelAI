const jwt = require('jsonwebtoken');

const SECRET = process.env.JWT_SECRET;
if (!SECRET) {
  throw new Error('JWT_SECRET is not set. Copy .env.example to .env and set a real secret.');
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing or invalid Authorization header' });

  try {
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function requireAdmin(req, res, next) {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Admin role required' });
  }
  next();
}

/** For the packet ingestion endpoint — the live capture agent authenticates
 * with a shared API key instead of a user JWT. */
function requireAgentKey(req, res, next) {
  const key = req.headers['x-agent-key'];
  if (!process.env.AGENT_API_KEY || key !== process.env.AGENT_API_KEY) {
    return res.status(401).json({ error: 'Invalid or missing agent API key' });
  }
  next();
}

module.exports = { requireAuth, requireAdmin, requireAgentKey, SECRET };
