'use strict';

const path = require('path');
const express = require('express');
const cors = require('cors');
const { analyzeText } = require('./src/rules');
const { geminiExplain } = require('./src/gemini');
const { SAMPLES } = require('./src/samples');

const app = express();
app.use(cors());
app.use(express.json({ limit: '64kb' }));

app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'scamshield-backend',
    aiEnabled: Boolean(process.env.GEMINI_API_KEY),
    timestamp: new Date().toISOString(),
  });
});

app.get('/api/samples', (req, res) => res.json({ samples: SAMPLES }));

app.post('/api/analyze', async (req, res) => {
  const text = typeof req.body?.text === 'string' ? req.body.text.trim() : '';
  if (text.length < 10) {
    return res.status(400).json({ error: 'Paste at least a short message (10+ characters) to analyze.' });
  }
  if (text.length > 10000) {
    return res.status(400).json({ error: 'Message is too long. Paste up to 10,000 characters.' });
  }
  const result = analyzeText(text);
  const ai = await geminiExplain(text, result);
  return res.json({ ...result, ai, aiUsed: Boolean(ai) });
});

// In production the backend also serves the built frontend (single deploy).
const frontendDist = path.join(__dirname, '..', 'frontend', 'dist');
app.use(express.static(frontendDist));
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  return res.sendFile(path.join(frontendDist, 'index.html'), (err) => {
    if (err) next();
  });
});

const PORT = process.env.PORT || 5000;
if (require.main === module) {
  app.listen(PORT, () => console.log(`ScamShield backend listening on ${PORT}`));
}

module.exports = app;
