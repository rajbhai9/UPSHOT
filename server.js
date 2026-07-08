// Upshot backend — full API server (SQLite-backed).
// Handles: OTP login, Instagram handle, wallet, orders, API keys, and an
// AI comment-suggestion proxy that keeps the Gemini key server-side only.

const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const Razorpay = require('razorpay');
const db = require('./db');

const app = express();
app.use(cors());
app.use(express.json());

const GEMINI_API_KEY = process.env.GEMINI_API_KEY;
const GEMINI_URL = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-latest:generateContent';

const razorpay = new Razorpay({
  key_id: process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET
});

function randomToken(prefix, length) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  let s = prefix;
  for (let i = 0; i < length; i++) s += chars.charAt(Math.floor(Math.random() * chars.length));
  return s;
}

// ---------- Auth middleware ----------
function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Missing token' });

  const session = db.prepare('SELECT * FROM sessions WHERE token = ?').get(token);
  if (!session) return res.status(401).json({ error: 'Invalid or expired token' });

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(session.user_id);
  if (!user) return res.status(401).json({ error: 'User not found' });

  req.user = user;
  next();
}

// POST /api/auth/verify-widget-token { accessToken }
// Re-verifies the MSG91 widget token server-side (never trust the browser alone).
// Requires MSG91_AUTH_KEY in .env — this is the account's real Auth Key from
// MSG91 dashboard > Settings > API Keys (different from the widget's tokenAuth).
app.post('/api/auth/verify-widget-token', async (req, res) => {
  const { accessToken } = req.body;
  if (!accessToken) return res.status(400).json({ error: 'accessToken required' });
  if (!process.env.MSG91_AUTH_KEY) return res.status(500).json({ error: 'Server missing MSG91_AUTH_KEY' });

  try {
    const verifyRes = await fetch('https://control.msg91.com/api/v5/widget/verifyAccessToken', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ authkey: process.env.MSG91_AUTH_KEY, 'access-token': accessToken })
    });
    const verifyData = await verifyRes.json();

    if (verifyData.type !== 'success') {
      return res.status(400).json({ error: 'Invalid or expired verification token' });
    }

    // MSG91 returns the verified phone number in verifyData.message
    const phone = String(verifyData.message).replace(/^\+?91/, '').trim();

    let user = db.prepare('SELECT * FROM users WHERE phone = ?').get(phone);
    if (!user) {
      const apiKey = randomToken('ups_live_', 32);
      const info = db.prepare('INSERT INTO users (phone, api_key) VALUES (?, ?)').run(phone, apiKey);
      user = db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
    }

    const token = randomToken('sess_', 40);
    db.prepare('INSERT INTO sessions (token, user_id) VALUES (?, ?)').run(token, user.id);

    res.json({ token, user: { id: user.id, phone: user.phone, igHandle: user.ig_handle, needsIgHandle: !user.ig_handle } });
  } catch (err) {
    console.error('MSG91 verification failed:', err);
    res.status(500).json({ error: 'Could not verify with MSG91' });
  }
});

// POST /api/auth/set-instagram { igHandle }  (requires auth)
app.post('/api/auth/set-instagram', requireAuth, (req, res) => {
  const { igHandle } = req.body;
  if (!igHandle || !igHandle.trim()) return res.status(400).json({ error: 'igHandle required' });
  db.prepare('UPDATE users SET ig_handle = ? WHERE id = ?').run(igHandle.trim().replace('@',''), req.user.id);
  res.json({ ok: true });
});

// ---------- Wallet ----------
// GET /api/wallet
app.get('/api/wallet', requireAuth, (req, res) => {
  const txns = db.prepare('SELECT * FROM wallet_transactions WHERE user_id = ? ORDER BY id DESC').all(req.user.id);
  res.json({ balance: req.user.wallet_balance, transactions: txns });
});

// POST /api/wallet/create-order { amount }
// Step 1 of real payment: creates a Razorpay order. No wallet credit happens here.
app.post('/api/wallet/create-order', requireAuth, async (req, res) => {
  const amount = parseInt(req.body.amount, 10);
  if (!amount || amount <= 0) return res.status(400).json({ error: 'Valid amount required' });

  try {
    const order = await razorpay.orders.create({
      amount: amount * 100, // Razorpay expects paise
      currency: 'INR',
      receipt: `wallet_${req.user.id}_${Date.now()}`
    });
    res.json({ orderId: order.id, amount: order.amount, currency: order.currency, keyId: process.env.RAZORPAY_KEY_ID });
  } catch (err) {
    console.error('Razorpay order creation failed:', err);
    res.status(500).json({ error: 'Could not create payment order' });
  }
});

// POST /api/wallet/verify-payment { razorpay_order_id, razorpay_payment_id, razorpay_signature, amount }
// Step 2: verifies the payment signature. Wallet is credited ONLY if this check passes —
// this is what stops someone from faking a "successful payment" from the browser.
app.post('/api/wallet/verify-payment', requireAuth, (req, res) => {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature, amount } = req.body;
  if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature || !amount) {
    return res.status(400).json({ error: 'Missing payment verification fields' });
  }

  const expectedSignature = crypto
    .createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
    .update(`${razorpay_order_id}|${razorpay_payment_id}`)
    .digest('hex');

  if (expectedSignature !== razorpay_signature) {
    console.error('Razorpay signature mismatch — possible tampered/fake payment attempt');
    return res.status(400).json({ error: 'Payment verification failed' });
  }

  db.prepare('UPDATE users SET wallet_balance = wallet_balance + ? WHERE id = ?').run(amount, req.user.id);
  db.prepare('INSERT INTO wallet_transactions (user_id, type, amount, reason) VALUES (?, ?, ?, ?)')
    .run(req.user.id, 'credit', amount, 'razorpay_' + razorpay_payment_id);

  const updated = db.prepare('SELECT wallet_balance FROM users WHERE id = ?').get(req.user.id);
  res.json({ ok: true, balance: updated.wallet_balance });
});

// ---------- Orders ----------
// POST /api/orders { service, quantity, price, targetHandle }
app.post('/api/orders', requireAuth, (req, res) => {
  const { service, quantity, price, targetHandle } = req.body;
  if (!service || !quantity || !price || !targetHandle) {
    return res.status(400).json({ error: 'service, quantity, price, targetHandle required' });
  }
  if (req.user.wallet_balance < price) {
    return res.status(400).json({ error: 'Insufficient wallet balance' });
  }

  db.prepare('UPDATE users SET wallet_balance = wallet_balance - ? WHERE id = ?').run(price, req.user.id);
  db.prepare('INSERT INTO wallet_transactions (user_id, type, amount, reason) VALUES (?, ?, ?, ?)')
    .run(req.user.id, 'debit', price, 'order');

  const info = db.prepare(
    'INSERT INTO orders (user_id, service, quantity, price, target_handle, status) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(req.user.id, service, quantity, price, targetHandle.replace('@',''), 'pending');

  const orderId = info.lastInsertRowid;

  // DEMO fulfillment simulation. In production, replace this with a real call
  // to your upstream SMM provider API, and update status from their webhook/callback.
  setTimeout(() => db.prepare('UPDATE orders SET status = ? WHERE id = ?').run('processing', orderId), 2000);
  setTimeout(() => db.prepare('UPDATE orders SET status = ? WHERE id = ?').run('completed', orderId), 5000);

  res.json({ ok: true, orderId });
});

// GET /api/orders
app.get('/api/orders', requireAuth, (req, res) => {
  const orders = db.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC').all(req.user.id);
  res.json({ orders });
});

// ---------- API key ----------
// POST /api/apikey/regenerate
app.post('/api/apikey/regenerate', requireAuth, (req, res) => {
  const newKey = randomToken('ups_live_', 32);
  db.prepare('UPDATE users SET api_key = ? WHERE id = ?').run(newKey, req.user.id);
  res.json({ apiKey: newKey });
});

// GET /api/me  (basic profile + api key, for dashboard load)
app.get('/api/me', requireAuth, (req, res) => {
  res.json({
    phone: req.user.phone,
    igHandle: req.user.ig_handle,
    walletBalance: req.user.wallet_balance,
    apiKey: req.user.api_key
  });
});

// ---------- AI comment suggestions (Gemini proxy) ----------
app.post('/api/suggest-comments', async (req, res) => {
  try {
    const { topic } = req.body;
    if (!topic || typeof topic !== 'string') {
      return res.status(400).json({ error: 'topic is required' });
    }
    if (!GEMINI_API_KEY) {
      return res.status(500).json({ error: 'Server not configured with GEMINI_API_KEY' });
    }

    const prompt = `Suggest 5 short, natural, friendly Instagram comments (max 8 words each) for a post about: ${topic}. Return only the 5 comments, one per line, no numbering.`;

    const response = await fetch(GEMINI_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-goog-api-key': GEMINI_API_KEY },
      body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] })
    });

    if (!response.ok) {
      console.error('Gemini API error:', await response.text());
      return res.status(502).json({ error: 'Upstream AI request failed' });
    }

    const data = await response.json();
    const text = data.candidates?.[0]?.content?.parts?.[0]?.text || '';
    const comments = text.split('\n').map(l => l.trim()).filter(Boolean).slice(0, 5);
    res.json({ comments });
  } catch (err) {
    console.error('Server error:', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`Upshot backend running on port ${PORT}`));
