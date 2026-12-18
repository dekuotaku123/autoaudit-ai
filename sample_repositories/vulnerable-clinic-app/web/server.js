// Patient portal API (INTENTIONALLY VULNERABLE demo code)
const express = require('express');
const { exec } = require('child_process');
const https = require('https');
const db = require('./db');

const app = express();
app.use(express.json());

function newSessionToken() {
  const sessionToken = Math.random().toString(36).slice(2);
  return sessionToken;
}

app.get('/api/appointments', async (req, res) => {
  try {
    const rows = await db.query(`SELECT * FROM appointments WHERE patient_id = ${req.query.patientId}`);
    res.json(rows);
  } catch (err) {
    res.status(500).send(err.stack);
  }
});

app.post('/api/convert', (req, res) => {
  exec(`convert ${req.body.file} out.pdf`, (e, out) => res.send(out));
});

app.post('/api/calc', (req, res) => {
  res.json({ result: eval(req.body.expression) });
});

const agent = new https.Agent({ rejectUnauthorized: false });

app.listen(3000);
module.exports = { app, newSessionToken, agent };
