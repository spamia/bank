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
  'https://spamia.github.io,https://8493834.github.io,http://localhost:3000,http://127.0.0.1:3000')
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
  business_name TEXT,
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
CREATE TABLE IF NOT EXISTS reset_codes (
  user_id INTEGER PRIMARY KEY REFERENCES users(id),
  code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL
);
`);

// Databases made before business accounts existed get the new column.
if (!db.prepare("SELECT 1 FROM pragma_table_info('accounts') WHERE name = 'business_name'").get()) {
  db.exec('ALTER TABLE accounts ADD COLUMN business_name TEXT');
}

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
      defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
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

// Money is kept as whole hundredths in BigInt. A normal JS number can't hold 900 trillion Buckaroos exactly.
const MAX_ISSUE = 900_000_000_000_000n * 100n;      // the Treasury can issue up to 900 trillion Buckaroos at a time
const MAX_SUPPLY = 9_000_000_000_000_000n * 100n;   // and no more than 9 quadrillion can exist in total

function parseAmount(v, max = MAX_SUPPLY) {
  const s = String(v ?? '').replace(/[,\s_]/g, '');
  if (!/^\d{1,16}(\.\d{1,2})?$/.test(s)) return null;
  const [w, f = ''] = s.split('.');
  const cents = BigInt(w) * 100n + BigInt(f.padEnd(2, '0'));
  return cents > 0n && cents <= max ? cents : null;
}

// Account numbers: SP + 10 digits for personal accounts; SBBN (Spamia Business Banking Number) + 10 digits for business accounts.
function newAccountNumber(type = 'checking') {
  const prefix = type === 'business' ? 'SBBN' : 'SP';
  for (;;) {
    const n = prefix + String(crypto.randomInt(0, 1e10)).padStart(10, '0');
    if (!db.prepare('SELECT 1 FROM accounts WHERE number = ?').get(n)) return n;
  }
}
const normNumber = (v) => String(v || '').toUpperCase().replace(/[\s-]/g, '');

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
function money(c) {
  const n = BigInt(c), a = n < 0n ? -n : n;
  return `${n < 0n ? '-' : ''}${a / 100n}.${String(a % 100n).padStart(2, '0')}`;
}

// Statements that read money use safeIntegers() so SQLite's 64-bit values arrive as exact BigInts.
const listAccounts = db.prepare('SELECT id, number, type, business_name, balance FROM accounts WHERE user_id = ? ORDER BY id').safeIntegers();
const ownedAccount = db.prepare('SELECT id, type, balance FROM accounts WHERE id = ? AND user_id = ?').safeIntegers();
const accountByNumber = db.prepare('SELECT id, type, balance FROM accounts WHERE number = ?').safeIntegers();
const circulationNow = db.prepare("SELECT COALESCE(SUM(balance), 0) AS c FROM accounts WHERE type != 'treasury'").safeIntegers();

function userAccounts(userId) {
  return listAccounts.all(userId).map((a) => ({
    id: Number(a.id), number: a.number, type: a.type, businessName: a.business_name, balance: money(a.balance)
  }));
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

// ---------- password reset & change ----------
// No email: an admin (or the server owner via `npm run reset-password -- <username>`) creates a one-time code.
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const cleanCode = (v) => String(v || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
function makeResetCode(userId) {
  let raw = '';
  for (let i = 0; i < 10; i++) raw += CODE_CHARS[crypto.randomInt(CODE_CHARS.length)];
  db.prepare('INSERT OR REPLACE INTO reset_codes (user_id, code_hash, expires_at, attempts) VALUES (?, ?, ?, 0)')
    .run(userId, sha(raw), Date.now() + 30 * 60e3);
  return raw.slice(0, 5) + '-' + raw.slice(5);
}
const validNewPassword = (p) => p.length >= 10 && p.length <= 128;

app.post('/api/admin/reset-code', auth, admin, (req, res) => {
  const user = db.prepare('SELECT id, username FROM users WHERE username = ?')
    .get(String(req.body.username || '').trim().toLowerCase());
  if (!user) return res.status(404).json({ error: 'No customer has that username' });
  res.json({ username: user.username, code: makeResetCode(user.id), validMinutes: 30 });
});

app.post('/api/reset-password', authLimiter, (req, res) => {
  const bad = () => res.status(400).json({ error: 'That reset code is wrong or has expired. Ask the bank admin for a new one.' });
  const newPassword = String(req.body.newPassword || '');
  if (!validNewPassword(newPassword)) return res.status(400).json({ error: 'New password must be 10-128 characters' });
  const user = db.prepare('SELECT id FROM users WHERE username = ?').get(String(req.body.username || '').trim().toLowerCase());
  if (!user) return bad();
  const row = db.prepare('SELECT * FROM reset_codes WHERE user_id = ?').get(user.id);
  if (!row) return bad();
  if (row.expires_at < Date.now() || row.attempts >= 5) {
    db.prepare('DELETE FROM reset_codes WHERE user_id = ?').run(user.id);
    return bad();
  }
  const given = Buffer.from(sha(cleanCode(req.body.code)));
  if (!crypto.timingSafeEqual(given, Buffer.from(row.code_hash))) {
    db.prepare('UPDATE reset_codes SET attempts = attempts + 1 WHERE user_id = ?').run(user.id);
    return bad();
  }
  const hash = bcrypt.hashSync(newPassword, 12);
  db.transaction(() => {
    db.prepare('UPDATE users SET pass_hash = ? WHERE id = ?').run(hash, user.id);
    db.prepare('DELETE FROM reset_codes WHERE user_id = ?').run(user.id);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
  })();
  res.json({ ok: true });
});

app.post('/api/change-password', authLimiter, auth, (req, res) => {
  const current = String(req.body.currentPassword || '');
  const next = String(req.body.newPassword || '');
  if (!bcrypt.compareSync(current, req.user.pass_hash)) return res.status(400).json({ error: 'Your current password is wrong' });
  if (!validNewPassword(next)) return res.status(400).json({ error: 'New password must be 10-128 characters' });
  if (next === current) return res.status(400).json({ error: 'Choose a password you have not used just now' });
  db.transaction(() => {
    db.prepare('UPDATE users SET pass_hash = ? WHERE id = ?').run(bcrypt.hashSync(next, 12), req.user.id);
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(req.user.id, sha(bearer(req)));
  })();
  res.json({ ok: true });
});

// ---------- banking routes ----------
app.post('/api/accounts', auth, (req, res) => {
  const type = ['savings', 'business'].includes(req.body.type) ? req.body.type : 'checking';
  let businessName = null;
  if (type === 'business') {
    businessName = String(req.body.businessName || '').trim().replace(/\s+/g, ' ');
    if (businessName.length < 2 || businessName.length > 60) return res.status(400).json({ error: 'Enter the business name (2-60 characters)' });
  }
  const count = db.prepare('SELECT COUNT(*) c FROM accounts WHERE user_id = ?').get(req.user.id).c;
  if (count >= 5) return res.status(400).json({ error: 'Account limit reached (5)' });
  db.prepare('INSERT INTO accounts (user_id, number, type, business_name) VALUES (?, ?, ?, ?)')
    .run(req.user.id, newAccountNumber(type), type, businessName);
  res.json({ accounts: userAccounts(req.user.id) });
});

app.get('/api/accounts/:id/transactions', auth, (req, res) => {
  const acct = db.prepare('SELECT * FROM accounts WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!acct) return res.status(404).json({ error: 'Account not found' });
  const rows = db.prepare(`
    SELECT t.id, t.amount, t.memo, t.created_at, t.from_account, t.to_account,
           f.number AS from_number, d.number AS to_number, f.business_name AS from_biz, d.business_name AS to_biz
    FROM transactions t JOIN accounts f ON f.id = t.from_account JOIN accounts d ON d.id = t.to_account
    WHERE t.from_account = ? OR t.to_account = ? ORDER BY t.id DESC LIMIT 100`).safeIntegers().all(acct.id, acct.id);
  res.json(rows.map((r) => {
    const incoming = Number(r.to_account) === acct.id;
    return {
      id: Number(r.id), date: r.created_at, memo: r.memo,
      direction: incoming ? 'in' : 'out',
      counterparty: incoming ? r.from_number : r.to_number,
      counterpartyName: (incoming ? r.from_biz : r.to_biz) || null,
      amount: money(r.amount)
    };
  }));
});

app.post('/api/transfer', auth, (req, res) => {
  const amount = parseAmount(req.body.amount);
  if (!amount) return res.status(400).json({ error: 'Enter a valid amount (e.g. 25.50)' });
  const memo = String(req.body.memo || '').slice(0, 140);
  try {
    db.transaction(() => {
      const from = ownedAccount.get(Number(req.body.fromAccountId), req.user.id);
      if (!from) throw new Error('Source account not found');
      const to = accountByNumber.get(normNumber(req.body.toAccountNumber));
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
  const amount = parseAmount(req.body.amount, MAX_ISSUE);
  if (!amount) return res.status(400).json({ error: 'Enter an amount from 0.01 up to 900,000,000,000,000 (900 trillion) Buckaroos' });
  const to = accountByNumber.get(normNumber(req.body.toAccountNumber));
  if (!to || to.type === 'treasury') return res.status(404).json({ error: 'No account has that number' });
  const treasury = db.prepare('SELECT id FROM accounts WHERE type = ?').get('treasury');
  try {
    db.transaction(() => {
      if (circulationNow.get().c + amount > MAX_SUPPLY) throw new Error('That would take the total past 9 quadrillion Buckaroos in circulation');
      db.prepare('UPDATE accounts SET balance = balance - ? WHERE id = ?').run(amount, treasury.id);
      db.prepare('UPDATE accounts SET balance = balance + ? WHERE id = ?').run(amount, to.id);
      db.prepare('INSERT INTO transactions (from_account, to_account, amount, memo) VALUES (?, ?, ?, ?)')
        .run(treasury.id, to.id, amount, String(req.body.memo || 'Treasury issue').slice(0, 140));
    })();
    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

app.get('/api/admin/stats', auth, admin, (req, res) => {
  const s = db.prepare('SELECT (SELECT COUNT(*) FROM users) users, (SELECT COUNT(*) FROM transactions) txs').get();
  const circulation = circulationNow.get().c;
  res.json({
    users: s.users, transactions: s.txs, inCirculation: money(circulation),
    maxIssue: money(MAX_ISSUE), maxSupply: money(MAX_SUPPLY), roomToIssue: money(MAX_SUPPLY - circulation)
  });
});

// ---------- accept payments: merchant API ----------
// A business owner creates a secret key. Their website calls POST /api/v1/payments to start a payment,
// sends the customer to the returned payUrl, the customer signs in and approves, and the money moves
// from the customer's account to the business account. The website then checks GET /api/v1/payments/:id.
const CHECKOUT_BASE_URL = process.env.CHECKOUT_BASE_URL || 'https://spamia.github.io/bank/pay.html';
const PAYMENT_MINUTES = 30;

db.exec(`
CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  key_hash TEXT UNIQUE NOT NULL,
  last4 TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  amount INTEGER NOT NULL CHECK (amount > 0),
  description TEXT NOT NULL,
  reference TEXT NOT NULL DEFAULT '',
  return_url TEXT NOT NULL,
  cancel_url TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at INTEGER NOT NULL,
  paid_at TEXT,
  payer_user_id INTEGER,
  transaction_id INTEGER
);
`);

class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }
const sendError = (res, e) => (e instanceof HttpError
  ? res.status(e.status).json({ error: e.message })
  : (console.error(e), res.status(500).json({ error: 'Something went wrong on the bank server' })));

// Web addresses the customer is sent back to. https only (http is fine for localhost testing).
function cleanUrl(v, required) {
  const raw = String(v || '').trim();
  if (!raw) return required ? null : '';
  if (raw.length > 500) return null;
  let u;
  try { u = new URL(raw); } catch { return null; }
  const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  if (!(u.protocol === 'https:' || (u.protocol === 'http:' && local))) return null;
  if (u.username || u.password) return null;
  return u.toString();
}
function redirectWith(url, params) {
  const u = new URL(url);
  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  return u.toString();
}

const readPayment = db.prepare(`SELECT p.*, a.business_name, a.number AS account_number
  FROM payments p JOIN accounts a ON a.id = p.account_id WHERE p.id = ?`).safeIntegers();
function getPayment(id) {
  db.prepare("UPDATE payments SET status = 'expired' WHERE id = ? AND status = 'pending' AND expires_at < ?").run(id, Date.now());
  return readPayment.get(id);
}
const isoFromDb = (s) => (s ? s.replace(' ', 'T') + 'Z' : null);
function paymentJson(p) {
  return {
    id: p.id, status: p.status, amount: money(p.amount), currency: 'Buckaroos',
    description: p.description, reference: p.reference, business: p.business_name,
    payUrl: `${CHECKOUT_BASE_URL}?id=${p.id}`,
    createdAt: isoFromDb(p.created_at), expiresAt: new Date(Number(p.expires_at)).toISOString(),
    paidAt: isoFromDb(p.paid_at), transactionId: p.transaction_id == null ? null : Number(p.transaction_id)
  };
}

const merchantLimiter = rateLimit({ windowMs: 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false });
const payLimiter = rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });

function merchantAuth(req, res, next) {
  const m = /^Bearer (sk_[a-f0-9]{48})$/.exec(req.headers.authorization || '');
  if (!m) return res.status(401).json({ error: 'Send your secret key as: Authorization: Bearer sk_...' });
  const row = db.prepare(`SELECT k.id AS key_id, a.id AS account_id, a.business_name
    FROM api_keys k JOIN accounts a ON a.id = k.account_id
    WHERE k.key_hash = ? AND k.revoked_at IS NULL AND a.type = 'business'`).get(sha(m[1]));
  if (!row) return res.status(401).json({ error: 'That secret key is not valid' });
  req.merchant = row;
  next();
}

// Merchant: start a payment
app.post('/api/v1/payments', merchantLimiter, merchantAuth, (req, res) => {
  const amount = parseAmount(req.body.amount);
  if (!amount) return res.status(400).json({ error: 'amount must be text like "25.00" (0.01 or more, at most 2 decimals)' });
  const description = String(req.body.description || '').trim().slice(0, 140);
  if (!description) return res.status(400).json({ error: 'description is required (what the customer is paying for)' });
  const reference = String(req.body.reference || '').trim().slice(0, 100);
  const returnUrl = cleanUrl(req.body.returnUrl, true);
  if (!returnUrl) return res.status(400).json({ error: 'returnUrl must be an https address (http is allowed only for localhost)' });
  const cancelUrl = cleanUrl(req.body.cancelUrl, false);
  if (cancelUrl === null) return res.status(400).json({ error: 'cancelUrl must be an https address (http is allowed only for localhost)' });
  const id = 'pay_' + crypto.randomBytes(16).toString('hex');
  db.prepare(`INSERT INTO payments (id, account_id, amount, description, reference, return_url, cancel_url, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(id, req.merchant.account_id, amount, description, reference, returnUrl, cancelUrl, Date.now() + PAYMENT_MINUTES * 60e3);
  res.status(201).json(paymentJson(getPayment(id)));
});

// Merchant: check one payment (always check this, never trust the redirect alone)
app.get('/api/v1/payments/:id', merchantLimiter, merchantAuth, (req, res) => {
  const p = getPayment(String(req.params.id).slice(0, 60));
  if (!p || Number(p.account_id) !== req.merchant.account_id) return res.status(404).json({ error: 'No payment with that id' });
  res.json(paymentJson(p));
});

// Merchant: latest payments
app.get('/api/v1/payments', merchantLimiter, merchantAuth, (req, res) => {
  const rows = db.prepare('SELECT id FROM payments WHERE account_id = ? ORDER BY rowid DESC LIMIT 50').all(req.merchant.account_id);
  res.json(rows.map((r) => paymentJson(getPayment(r.id))));
});

// Customer: what am I being asked to pay? (no sign-in needed to look)
app.get('/api/v1/checkout/:id', payLimiter, (req, res) => {
  const p = getPayment(String(req.params.id).slice(0, 60));
  if (!p) return res.status(404).json({ error: 'This payment link is not valid' });
  const out = {
    id: p.id, status: p.status, amount: money(p.amount), description: p.description, reference: p.reference,
    business: p.business_name, returnHost: new URL(p.return_url).host,
    expiresAt: new Date(Number(p.expires_at)).toISOString(),
    cancelRedirect: redirectWith(p.cancel_url || p.return_url, { spamia_payment: p.id, status: 'cancelled' })
  };
  if (p.status === 'paid') out.redirectUrl = redirectWith(p.return_url, { spamia_payment: p.id, status: 'paid' });
  res.json(out);
});

// Customer: approve and pay from one of their own accounts
app.post('/api/v1/checkout/:id/pay', payLimiter, auth, (req, res) => {
  try {
    const redirectUrl = db.transaction(() => {
      const p = getPayment(String(req.params.id).slice(0, 60));
      if (!p) throw new HttpError(404, 'This payment link is not valid');
      if (p.status === 'paid') throw new HttpError(409, 'This payment has already been paid');
      if (p.status !== 'pending') throw new HttpError(410, 'This payment link has expired. Go back to the shop and start again.');
      const from = ownedAccount.get(Number(req.body.fromAccountId), req.user.id);
      if (!from) throw new HttpError(400, 'Choose one of your own accounts to pay from');
      if (from.id === p.account_id) throw new HttpError(400, 'A business cannot pay itself. Choose another account.');
      if (from.balance < p.amount) throw new HttpError(400, 'That account does not have enough Buckaroos');
      const memo = `${p.business_name}: ${p.description}${p.reference ? ' (ref ' + p.reference + ')' : ''}`.slice(0, 140);
      db.prepare('UPDATE accounts SET balance = balance - ? WHERE id = ?').run(p.amount, from.id);
      db.prepare('UPDATE accounts SET balance = balance + ? WHERE id = ?').run(p.amount, p.account_id);
      const tx = db.prepare('INSERT INTO transactions (from_account, to_account, amount, memo) VALUES (?, ?, ?, ?)')
        .run(from.id, p.account_id, p.amount, memo).lastInsertRowid;
      const done = db.prepare("UPDATE payments SET status = 'paid', paid_at = datetime('now'), payer_user_id = ?, transaction_id = ? WHERE id = ? AND status = 'pending'")
        .run(req.user.id, tx, p.id);
      if (done.changes !== 1) throw new HttpError(409, 'This payment has already been paid');
      return redirectWith(p.return_url, { spamia_payment: p.id, status: 'paid' });
    })();
    res.json({ ok: true, redirectUrl, accounts: userAccounts(req.user.id) });
  } catch (e) { sendError(res, e); }
});

// Business owner: manage secret keys and see payments
const ownedBusiness = (req) => db.prepare("SELECT id, business_name FROM accounts WHERE id = ? AND user_id = ? AND type = 'business'")
  .get(Number(req.params.accountId), req.user.id);

app.get('/api/business/:accountId/keys', auth, (req, res) => {
  if (!ownedBusiness(req)) return res.status(404).json({ error: 'Business account not found' });
  const rows = db.prepare('SELECT id, last4, created_at, revoked_at FROM api_keys WHERE account_id = ? ORDER BY id DESC').all(Number(req.params.accountId));
  res.json(rows.map((k) => ({ id: k.id, last4: k.last4, createdAt: isoFromDb(k.created_at), revokedAt: isoFromDb(k.revoked_at) })));
});

app.post('/api/business/:accountId/keys', auth, (req, res) => {
  if (!ownedBusiness(req)) return res.status(404).json({ error: 'Business account not found' });
  const active = db.prepare('SELECT COUNT(*) c FROM api_keys WHERE account_id = ? AND revoked_at IS NULL').get(Number(req.params.accountId)).c;
  if (active >= 5) return res.status(400).json({ error: 'You already have 5 active keys. Revoke one first.' });
  const key = 'sk_' + crypto.randomBytes(24).toString('hex');
  const id = db.prepare('INSERT INTO api_keys (account_id, key_hash, last4) VALUES (?, ?, ?)')
    .run(Number(req.params.accountId), sha(key), key.slice(-4)).lastInsertRowid;
  res.json({ id: Number(id), key, last4: key.slice(-4) }); // the only time the full key is shown
});

app.post('/api/business/:accountId/keys/:keyId/revoke', auth, (req, res) => {
  if (!ownedBusiness(req)) return res.status(404).json({ error: 'Business account not found' });
  const r = db.prepare("UPDATE api_keys SET revoked_at = datetime('now') WHERE id = ? AND account_id = ? AND revoked_at IS NULL")
    .run(Number(req.params.keyId), Number(req.params.accountId));
  if (!r.changes) return res.status(404).json({ error: 'Key not found' });
  res.json({ ok: true });
});

app.get('/api/business/:accountId/payments', auth, (req, res) => {
  if (!ownedBusiness(req)) return res.status(404).json({ error: 'Business account not found' });
  const rows = db.prepare('SELECT id FROM payments WHERE account_id = ? ORDER BY rowid DESC LIMIT 20').all(Number(req.params.accountId));
  res.json(rows.map((r) => paymentJson(getPayment(r.id))));
});

// Optional: also serve the web page from here (http://localhost:3000) if the docs/ folder sits next to server/.
const siteDir = path.join(__dirname, '..', 'docs');
if (fs.existsSync(siteDir)) app.use(express.static(siteDir));

app.listen(PORT, () => console.log(`Spamia National Bank server on http://localhost:${PORT}\nAllowed web pages: ${ALLOWED_ORIGINS.join(', ')}`));
