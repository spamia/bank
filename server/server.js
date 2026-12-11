// Spamia National Bank - ledger-based banking server for Buckaroos.
// Buckaroos are a virtual currency: this app does NOT move real money.
// The web page (site/) can live anywhere (e.g. GitHub Pages); this server holds all accounts and balances.
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const PORT = process.env.PORT || 3000;
const SESSION_HOURS = 8;
// Web pages allowed to talk to this server. Add your GitHub Pages address here.
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS ||
  'https://8493834.github.io,http://localhost:3000,http://127.0.0.1:3000, spamia.github.io')
  .split(',').map((s) => s.trim()).filter(Boolean);
// Inside a GitHub Codespace, also allow the page when it is opened from the forwarded port.
if (process.env.CODESPACE_NAME && process.env.GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN) {
  ALLOWED_ORIGINS.push(`https://${process.env.CODESPACE_NAME}-${PORT}.${process.env.GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}`);
}

const db = new Database(process.env.DB_FILE || path.join(__dirname, 'spamia.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  full_name TEXT NOT NULL,
  pass_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY,
  user_id INTEGER REFERENCES users(id),
  number TEXT UNIQUE NOT NULL,
  type TEXT NOT NULL,
  balance INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY,
  from_account INTEGER NOT NULL REFERENCES accounts(id),
  to_account INTEGER NOT NULL REFERENCES accounts(id),
  amount INTEGER NOT NULL CHECK (amount > 0),
  memo TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL
);
`);

// The Treasury is the only account allowed to go negative; minting = Treasury -> user.
if (!db.prepare('SELECT 1 FROM accounts WHERE type = ?').get('treasury')) {
  db.prepare('INSERT INTO accounts (user_id, number, type) VALUES (NULL, ?, ?)').run('SP-TREASURY', 'treasury');
}

const app = express();
app.set('trust proxy', 1);
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'"], styleSrc: ["'self'", "'unsafe-inline'"],
      connectSrc: ["'self'"]
    }
  }
}));

// CORS: only the listed web pages may call the API from a browser.
app.use('/api', (req, res, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Private-Network', 'true'); // lets an https page reach a server on your own computer
    res.setHeader('Access-Control-Max-Age', '600');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.use(express.json({ limit: '10kb' }));
app.use('/api', (req, res, next) => {
  if (req.method !== 'GET' && !req.is('application/json')) return res.status(415).json({ error: 'JSON required' });
  next();
});

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });

// ---------- helpers ----------
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

function parseAmount(v) {
  const s = String(v ?? '').trim();
  if (!/^\d{1,9}(\.\d{1,2})?$/.test(s)) return null;
  const [w, f = ''] = s.split('.');
  const cents = parseInt(w, 10) * 100 + parseInt(f.padEnd(2, '0'), 10);
  return cents > 0 ? cents : null;
}

function newAccountNumber() {
  for (;;) {
    const n = 'SP' + String(crypto.randomInt(0, 1e10)).padStart(10, '0');
    if (!db.prepare('SELECT 1 FROM accounts WHERE number = ?').get(n)) return n;
  }
}

// Sessions use a random bearer token (stored hashed here), sent in the Authorization header.
function startSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions VALUES (?, ?, ?)').run(sha(token), userId, Date.now() + SESSION_HOURS * 3600e3);
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());
  return token;
}

const bearer = (req) => {
  const m = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization || '');
  return m ? m[1] : null;
};

function auth(req, res, next) {
  const token = bearer(req);
  if (!token) return res.status(401).json({ error: 'Not signed in' });
  const row = db.prepare(`SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
                          WHERE s.token_hash = ? AND s.expires_at > ?`).get(sha(token), Date.now());
  if (!row) return res.status(401).json({ error: 'Session expired' });
  req.user = row;
  next();
}

const admin = (req, res, next) => (req.user.is_admin ? next() : res.status(403).json({ error: 'Admins only' }));
const money = (c) => (c / 100).toFixed(2);

function userAccounts(userId) {
  return db.prepare('SELECT id, number, type, balance FROM accounts WHERE user_id = ? ORDER BY id').all(userId)
    .map((a) => ({ ...a, balance: money(a.balance) }));
}

// ---------- auth routes ----------
app.post('/api/register', authLimiter, (req, res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const fullName = String(req.body.fullName || '').trim();
  const password = String(req.body.password || '');
  if (!/^[a-z0-9_]{3,24}$/.test(username)) return res.status(400).json({ error: 'Username: 3-24 letters, numbers or _' });
  if (fullName.length < 2 || fullName.length > 80) return res.status(400).json({ error: 'Enter your full name' });
  if (password.length < 10 || password.length > 128) return res.status(400).json({ error: 'Password must be 10-128 characters' });
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) return res.status(409).json({ error: 'Username taken' });

  const hash = bcrypt.hashSync(password, 12);
  const isFirst = db.prepare('SELECT COUNT(*) c FROM users').get().c === 0;
  const userId = db.transaction(() => {
    const id = db.prepare('INSERT INTO users (username, full_name, pass_hash, is_admin) VALUES (?, ?, ?, ?)')
      .run(username, fullName, hash, isFirst ? 1 : 0).lastInsertRowid;
    db.prepare('INSERT INTO accounts (user_id, number, type) VALUES (?, ?, ?)').run(id, newAccountNumber(), 'checking');
    return id;
  })();
  res.json({ ok: true, token: startSession(userId) });
});

app.post('/api/login', authLimiter, (req, res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  const ok = bcrypt.compareSync(String(req.body.password || ''), user ? user.pass_hash : '$2a$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvali');
  if (!user || !ok) return res.status(401).json({ error: 'Wrong username or password' });
  res.json({ ok: true, token: startSession(user.id) });
});

app.post('/api/logout', (req, res) => {
  const token = bearer(req);
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha(token));
  res.json({ ok: true });
});

app.get('/api/me', auth, (req, res) => {
  res.json({ username: req.user.username, fullName: req.user.full_name, isAdmin: !!req.user.is_admin, accounts: userAccounts(req.user.id) });
});

// ---------- banking routes ----------
app.post('/api/accounts', auth, (req, res) => {
  const type = req.body.type === 'savings' ? 'savings' : 'checking';
  const count = db.prepare('SELECT COUNT(*) c FROM accounts WHERE user_id = ?').get(req.user.id).c;
  if (count >= 5) return res.status(400).json({ error: 'Account limit reached (5)' });
  db.prepare('INSERT INTO accounts (user_id, number, type) VALUES (?, ?, ?)').run(req.user.id, newAccountNumber(), type);
  res.json({ accounts: userAccounts(req.user.id) });
});

app.get('/api/accounts/:id/transactions', auth, (req, res) => {
  const acct = db.prepare('SELECT * FROM accounts WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!acct) return res.status(404).json({ error: 'Account not found' });
  const rows = db.prepare(`
    SELECT t.id, t.amount, t.memo, t.created_at, t.from_account, t.to_account,
           f.number AS from_number, d.number AS to_number
    FROM transactions t JOIN accounts f ON f.id = t.from_account JOIN accounts d ON d.id = t.to_account
    WHERE t.from_account = ? OR t.to_account = ? ORDER BY t.id DESC LIMIT 100`).all(acct.id, acct.id);
  res.json(rows.map((r) => ({
    id: r.id, date: r.created_at, memo: r.memo,
    direction: r.to_account === acct.id ? 'in' : 'out',
    counterparty: r.to_account === acct.id ? r.from_number : r.to_number,
    amount: money(r.amount)
  })));
});

app.post('/api/transfer', auth, (req, res) => {
  const amount = parseAmount(req.body.amount);
  if (!amount) return res.status(400).json({ error: 'Enter a valid amount (e.g. 25.50)' });
  const memo = String(req.body.memo || '').slice(0, 140);
  try {
    db.transaction(() => {
      const from = db.prepare('SELECT * FROM accounts WHERE id = ? AND user_id = ?').get(Number(req.body.fromAccountId), req.user.id);
      if (!from) throw new Error('Source account not found');
      const to = db.prepare('SELECT * FROM accounts WHERE number = ?').get(String(req.body.toAccountNumber || '').trim().toUpperCase());
      if (!to || to.type === 'treasury') throw new Error('Destination account not found');
      if (to.id === from.id) throw new Error('Cannot transfer to the same account');
      if (from.balance < amount) throw new Error('Insufficient funds');
      db.prepare('UPDATE accounts SET balance = balance - ? WHERE id = ?').run(amount, from.id);
      db.prepare('UPDATE accounts SET balance = balance + ? WHERE id = ?').run(amount, to.id);
      db.prepare('INSERT INTO transactions (from_account, to_account, amount, memo) VALUES (?, ?, ?, ?)').run(from.id, to.id, amount, memo);
    })();
    res.json({ ok: true, accounts: userAccounts(req.user.id) });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

// ---------- treasury (admin) ----------
app.post('/api/admin/mint', auth, admin, (req, res) => {
  const amount = parseAmount(req.body.amount);
  if (!amount) return res.status(400).json({ error: 'Invalid amount' });
  const to = db.prepare('SELECT * FROM accounts WHERE number = ?').get(String(req.body.toAccountNumber || '').trim().toUpperCase());
  if (!to || to.type === 'treasury') return res.status(404).json({ error: 'Account not found' });
  const treasury = db.prepare('SELECT id FROM accounts WHERE type = ?').get('treasury');
  db.transaction(() => {
    db.prepare('UPDATE accounts SET balance = balance - ? WHERE id = ?').run(amount, treasury.id);
    db.prepare('UPDATE accounts SET balance = balance + ? WHERE id = ?').run(amount, to.id);
    db.prepare('INSERT INTO transactions (from_account, to_account, amount, memo) VALUES (?, ?, ?, ?)')
      .run(treasury.id, to.id, amount, String(req.body.memo || 'Treasury issue').slice(0, 140));
  })();
  res.json({ ok: true });
});

app.get('/api/admin/stats', auth, admin, (req, res) => {
  const s = db.prepare(`SELECT
    (SELECT COUNT(*) FROM users) users,
    (SELECT COUNT(*) FROM transactions) txs,
    (SELECT COALESCE(SUM(balance),0) FROM accounts WHERE type != 'treasury') circulation`).get();
  res.json({ users: s.users, transactions: s.txs, inCirculation: money(s.circulation) });
});

// Optional: also serve the web page from here (http://localhost:3000) if the docs/ folder sits next to server/.
const siteDir = path.join(__dirname, '..', 'docs');
if (fs.existsSync(siteDir)) app.use(express.static(siteDir));

app.listen(PORT, () => console.log(`Spamia National Bank server on http://localhost:${PORT}\nAllowed web pages: ${ALLOWED_ORIGINS.join(', ')}`));
