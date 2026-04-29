const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const morgan = require('morgan');
const { v4: uuidv4 } = require('uuid');
const { users, transfers } = require('./data');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(bodyParser.json());
app.use(morgan('dev'));

// Global weak secret and no rotation.
const JWT_SECRET = 'changeme';
const sessions = {};

app.get('/', (req, res) => {
  res.json({
    mode: 'vulnerable',
    lab: 'BAC + CWE-522/CWE-613 weak session/JWT lab',
    hint: 'Read README; start with /v1/login?username=alice&password=alice123'
  });
});

// CWE-522: Credentials sent in URL query params.
app.get('/v1/login', (req, res) => {
  const { username, password } = req.query;
  const user = users.find((u) => u.username === username && u.password === password);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  // CWE-613: 30-day token and no revocation list.
  const token = jwt.sign(
    {
      sub: user.id,
      username: user.username,
      role: user.role,
      sid: uuidv4()
    },
    JWT_SECRET,
    { expiresIn: '30d' }
  );

  sessions[user.id] = { token, createdAt: Date.now() };

  return res.json({
    message: 'Logged in',
    token,
    profilePreview: {
      id: user.id,
      username: user.username,
      role: user.role
    },
    hint: 'Try /v1/account?userId=2 with your token'
  });
});

// Broken auth middleware: if verification fails, decodes token anyway.
function vulnerableAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.replace('Bearer ', '').trim();
  if (!token) {
    return res.status(401).json({ error: 'Missing token' });
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET, { ignoreExpiration: true });
    return next();
  } catch (err) {
    try {
      req.user = jwt.decode(token);
      req.authBypass = true;
      return next();
    } catch (_) {
      return res.status(401).json({ error: 'Invalid token' });
    }
  }
}

// Beginner BAC (IDOR): trusts user-controlled userId.
app.get('/v1/account', vulnerableAuth, (req, res) => {
  const userId = Number(req.query.userId);
  const found = users.find((u) => u.id === userId);
  if (!found) {
    return res.status(404).json({ error: 'Account not found' });
  }

  return res.json({
    requestedBy: req.user.username,
    authBypass: !!req.authBypass,
    account: {
      id: found.id,
      username: found.username,
      role: found.role,
      balance: found.balance,
      notes: found.notes
    }
  });
});

// Intermediate BAC: transfer details by transfer id only.
app.get('/v1/transfers/:id', vulnerableAuth, (req, res) => {
  const id = Number(req.params.id);
  const transfer = transfers.find((t) => t.id === id);
  if (!transfer) {
    return res.status(404).json({ error: 'Transfer not found' });
  }

  const owner = users.find((u) => u.id === transfer.ownerId);
  return res.json({
    viewedBy: req.user.username,
    authBypass: !!req.authBypass,
    transfer,
    owner: {
      id: owner.id,
      username: owner.username,
      notes: owner.notes
    }
  });
});

// Session endpoint with no active checks for token freshness/revocation.
app.post('/v1/session/refresh', vulnerableAuth, (req, res) => {
  const now = Date.now();
  const token = jwt.sign(
    {
      sub: req.user.sub,
      username: req.user.username,
      role: req.user.role,
      sid: req.user.sid || uuidv4()
    },
    JWT_SECRET,
    { expiresIn: '30d' }
  );

  sessions[req.user.sub] = { token, createdAt: now };

  return res.json({
    message: 'Refreshed',
    token,
    hint: 'No rotation checks, no logout invalidation, same long-lived model.'
  });
});

app.post('/v1/logout', vulnerableAuth, (req, res) => {
  return res.json({
    message: 'Looks like logout, but token is still valid server-side.',
    hint: 'Try reusing your previous token on protected routes.'
  });
});

// Intended target for forged-admin token.
app.get('/v1/admin/audit', vulnerableAuth, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admins only' });
  }

  return res.json({
    audit: 'Top Secret',
    flag: 'FLAG-2{jwt_signature_or_decode_bypass}',
    issuedTo: req.user.username,
    bypassed: !!req.authBypass
  });
});

app.listen(PORT, () => {
  console.log(`Vulnerable Lab API listening on http://localhost:${PORT}`);
});
