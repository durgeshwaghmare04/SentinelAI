require('dotenv').config();
const path = require('path');
const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const http = require('http');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });
app.set('io', io);

app.use(cors());
app.use(express.json({ limit: '2mb' }));

// General API rate limit (separate, stricter limit on /auth/login is applied there)
app.use('/api', rateLimit({ windowMs: 60 * 1000, max: 1500 }));

// --- Static frontend (vanilla HTML/CSS/JS) ---
app.use(express.static(path.join(__dirname, '..', 'frontend')));
// Bundled demo dataset (for the "use bundled demo dataset" button)
app.use('/demo', express.static(path.join(__dirname, '..', 'demo')));

// --- API routes ---
app.use('/api/auth', require('./routes/auth'));
app.use('/api', require('./routes/traffic'));
app.use('/api', require('./routes/alerts'));
app.use('/api', require('./routes/dashboard'));
app.use('/api', require('./routes/analytics'));
app.use('/api', require('./routes/dtcl'));
app.use('/api', require('./routes/threatIntelRoutes'));
app.use('/api', require('./routes/ml'));
app.use('/api', require('./routes/ai'));
app.use('/api', require('./routes/reports'));

app.get('/api/health', (req, res) => res.json({ ok: true, service: 'SentinelAI+', time: new Date().toISOString() }));

// SPA fallback for the vanilla frontend's client-side routed pages
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  res.sendFile(path.join(__dirname, '..', 'frontend', 'index.html'));
});

// Centralised error handler — never leaks stack traces / secrets to the client
app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({ error: err.expose ? err.message : 'Internal server error' });
});

io.on('connection', (socket) => {
  socket.emit('connected', { message: 'Connected to SentinelAI+ real-time feed' });
});

const PORT = process.env.PORT || 4000;
server.listen(PORT, () => {
  console.log(`SentinelAI+ backend listening on http://localhost:${PORT}`);
});
