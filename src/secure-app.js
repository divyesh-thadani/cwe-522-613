const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const morgan = require('morgan');
const crypto = require('crypto');
const { users, transfers } = require('./data');

const app = express();
const PORT = process.env.SECURE_PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

const ACCESS_TTL = '10m';
const REFRESH_TTL_MS = 1000 * 60 * 60 * 8; // 8h

app.use(bodyParser.json());
app.use(morgan('dev'));

const refreshStore = new Map();
const revokedJti = new Set();

function issueAccessToken(user) {
  const jti = crypto.randomUUID();
  const token = jwt.sign(
    {
      sub: user.id,
      username: user.username,
      role: user.role,
      jti
    },
    JWT_SECRET,
    { expiresIn: ACCESS_TTL, issuer: 'secure-lab', audience: 'lab-ui' }
  );
  return { token, jti };
}

function issueRefreshToken(userId) {
  const refreshToken = crypto.randomBytes(48).toString('hex');
  refreshStore.set(refreshToken, {
    userId,
    expiresAt: Date.now() + REFRESH_TTL_MS
  });
  return refreshToken;
}

function authRequired(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.replace('Bearer ', '').trim();
  if (!token) {
    return res.status(401).json({ error: 'Missing token' });
  }

  try {
    const claims = jwt.verify(token, JWT_SECRET, {
      issuer: 'secure-lab',
      audience: 'lab-ui'
    });

    if (revokedJti.has(claims.jti)) {
      return res.status(401).json({ error: 'Token revoked' });
    }

    req.user = claims;
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

app.get('/', (req, res) => {
  res.json({
    mode: 'secure',
    message: 'Secure API running. Use POST /v2/login with JSON body.'
  });
});

app.post('/v2/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: 'username and password required' });
  }

  const user = users.find((u) => u.username === username && u.password === password);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const access = issueAccessToken(user);
  const refreshToken = issueRefreshToken(user.id);

  return res.json({
    message: 'Logged in (secure flow)',
    accessToken: access.token,
    refreshToken,
    accessTtl: ACCESS_TTL,
    profilePreview: {
      id: user.id,
      username: user.username,
      role: user.role
    }
  });
});

app.post('/v2/session/refresh', (req, res) => {
  const { refreshToken } = req.body || {};
  const record = refreshStore.get(refreshToken);
  if (!record) {
    return res.status(401).json({ error: 'Invalid refresh token' });
  }

  if (record.expiresAt < Date.now()) {
    refreshStore.delete(refreshToken);
    return res.status(401).json({ error: 'Refresh token expired' });
  }

  const user = users.find((u) => u.id === record.userId);
  if (!user) {
    refreshStore.delete(refreshToken);
    return res.status(401).json({ error: 'User no longer valid' });
  }

  refreshStore.delete(refreshToken);
  const newRefreshToken = issueRefreshToken(user.id);
  const access = issueAccessToken(user);

  return res.json({
    message: 'Refreshed (rotation complete)',
    accessToken: access.token,
    refreshToken: newRefreshToken,
    accessTtl: ACCESS_TTL
  });
});

app.post('/v2/logout', authRequired, (req, res) => {
  revokedJti.add(req.user.jti);

  const { refreshToken } = req.body || {};
  if (refreshToken) {
    refreshStore.delete(refreshToken);
  }

  return res.json({ message: 'Logged out and token revoked' });
});

app.get('/v2/account', authRequired, (req, res) => {
  const requestedId = Number(req.query.userId);
  const targetId = Number.isNaN(requestedId) ? req.user.sub : requestedId;

  if (req.user.role !== 'admin' && targetId !== req.user.sub) {
    return res.status(403).json({ error: 'Forbidden: object ownership enforced' });
  }

  const found = users.find((u) => u.id === targetId);
  if (!found) {
    return res.status(404).json({ error: 'Account not found' });
  }

  return res.json({
    requestedBy: req.user.username,
    account: {
      id: found.id,
      username: found.username,
      role: found.role,
      balance: found.balance,
      notes: found.role === 'admin' ? 'redacted' : found.notes
    }
  });
});

app.get('/v2/transfers/:id', authRequired, (req, res) => {
  const id = Number(req.params.id);
  const transfer = transfers.find((t) => t.id === id);
  if (!transfer) {
    return res.status(404).json({ error: 'Transfer not found' });
  }

  if (req.user.role !== 'admin' && transfer.ownerId !== req.user.sub) {
    return res.status(403).json({ error: 'Forbidden: not your transfer' });
  }

  return res.json({
    viewedBy: req.user.username,
    transfer
  });
});

app.get('/v2/admin/audit', authRequired, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admins only' });
  }

  return res.json({
    audit: 'Secure Admin Audit',
    status: 'No training flags exposed in secure mode.'
  });
});

app.listen(PORT, () => {
  console.log(`Secure Lab API listening on http://localhost:${PORT}`);
});
