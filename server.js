// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  VakilAI Backend — Express + Supabase + Groq Proxy
//  AI Model: llama-3.3-70b-versatile via Groq API
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
require('dotenv').config();
const express    = require('express');
const cors       = require('cors');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');
const Razorpay   = require('razorpay');
const crypto     = require('crypto');

const app  = express();
const PORT = process.env.PORT || 4000;

// ── Supabase client ──────────────────────────────────
console.log('SUPABASE_URL:', process.env.SUPABASE_URL ? process.env.SUPABASE_URL.slice(0,30)+'...' : 'MISSING');
console.log('SERVICE_KEY set:', !!process.env.SUPABASE_SERVICE_KEY);
console.log('GROQ_KEY set:', !!process.env.GROQ_API_KEY);
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// ── Razorpay client ──────────────────────────────────
const razorpay = new Razorpay({
  key_id:     process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET,
});

// ── Middleware ───────────────────────────────────────
const allowedOrigins = [
  process.env.FRONTEND_URL,
  'http://localhost:3000',
  'http://localhost:5500',
  'http://127.0.0.1:5500',
].filter(Boolean);

app.use(cors({
  origin: function(origin, callback) {
    if (!origin) return callback(null, true);
    if (origin.endsWith('.vercel.app')) return callback(null, true);
    if (origin.endsWith('.railway.app')) return callback(null, true);
    if (allowedOrigins.includes(origin)) return callback(null, true);
    if (process.env.NODE_ENV !== 'production') return callback(null, true);
    return callback(new Error('Not allowed by CORS'));
  },
  credentials: true
}));
app.use(express.json({ limit: '2mb' }));

// ── JWT helper ───────────────────────────────────────
const JWT_SECRET = process.env.JWT_SECRET || 'change_me_in_production';

function signToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '30d' });
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token  = header.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  AUTH ROUTES
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ error: 'Name, email and password required' });
  if (password.length < 6)
    return res.status(400).json({ error: 'Password must be at least 6 characters' });

  // Check duplicate
  const { data: existing, error: checkErr } = await supabase
    .from('users').select('id').eq('email', email).single();
  console.log('CHECK EXISTING:', JSON.stringify({ existing, checkErr }));
  if (existing) return res.status(409).json({ error: 'Email already registered' });

  const hash = await bcrypt.hash(password, 10);
  const { data: user, error } = await supabase.from('users').insert({
    name, email, password_hash: hash,
    plan: 'free', free_uses_today: 0,
    free_uses_reset_at: new Date().toISOString()
  }).select().single();

  console.log('INSERT RESULT:', JSON.stringify({ user: !!user, error }));
  if (error) {
    console.error('REGISTER ERROR:', JSON.stringify(error));
    return res.status(500).json({
      error: error.message || 'Could not create account',
      code: error.code,
      details: error.details,
      hint: error.hint
    });
  }

  const token = signToken({ id: user.id, email: user.email, plan: user.plan });
  res.json({ token, user: safeUser(user) });
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'Email and password required' });

  const { data: user } = await supabase
    .from('users').select('*').eq('email', email).single();
  if (!user) return res.status(401).json({ error: 'Invalid email or password' });

  const valid = await bcrypt.compare(password, user.password_hash);
  if (!valid) return res.status(401).json({ error: 'Invalid email or password' });

  const token = signToken({ id: user.id, email: user.email, plan: user.plan });
  res.json({ token, user: safeUser(user) });
});

// GET /api/auth/me
app.get('/api/auth/me', authMiddleware, async (req, res) => {
  const { data: user } = await supabase
    .from('users').select('*').eq('id', req.user.id).single();
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ user: safeUser(user) });
});

function safeUser(u) {
  return { id: u.id, name: u.name, email: u.email, plan: u.plan,
           free_uses_today: u.free_uses_today, created_at: u.created_at };
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  CLAUDE PROXY (secure — API key never reaches frontend)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

// POST /api/analyse
app.post('/api/analyse', authMiddleware, async (req, res) => {
  const { text, lang, docType } = req.body;
  if (!text || text.trim().length < 50)
    return res.status(400).json({ error: 'Document text too short' });

  // Fetch fresh user
  const { data: user } = await supabase
    .from('users').select('*').eq('id', req.user.id).single();
  if (!user) return res.status(404).json({ error: 'User not found' });

  // Reset daily free uses if needed
  const resetAt  = new Date(user.free_uses_reset_at);
  const now      = new Date();
  const daysPassed = (now - resetAt) / (1000 * 60 * 60 * 24);
  let freeUsesToday = user.free_uses_today;

  if (daysPassed >= 1) {
    freeUsesToday = 0;
    await supabase.from('users').update({
      free_uses_today: 0, free_uses_reset_at: now.toISOString()
    }).eq('id', user.id);
  }

  // Check quota
  const FREE_LIMIT = 3;
  if (user.plan === 'free' && freeUsesToday >= FREE_LIMIT) {
    return res.status(402).json({ error: 'Free limit reached', code: 'UPGRADE_REQUIRED' });
  }

  // Call Groq API — key stays securely on server
  const prompt = `You are VakilAI, a legal document simplifier for common people in India.
Analyse this document and return ONLY a valid JSON object. No markdown, no extra text.

Language: ${lang || 'English'}
Document type hint: ${docType || 'auto'}

Document:
"""
${text.slice(0, 4500)}
"""

Return exactly this JSON:
{
  "docType": "string — what type of document this is",
  "verdict": "safe|risky|danger",
  "verdictText": "one clear sentence verdict in ${lang || 'English'}",
  "summary": [{"title": "string", "text": "plain language explanation in ${lang || 'English'}"}],
  "flags": [{"type": "danger|warning|safe", "label": "clause name", "text": "plain explanation in ${lang || 'English'}"}]
}

Rules:
- summary: 4-5 points covering parties, duration, obligations, termination, rights
- flags: 6-8 clauses mixing danger/warning/safe, specific to this document
- Explain as if talking to a school-educated person, not a lawyer`;

  let claudeResult;
  try {
    const groqRes = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type':  'application/json',
        'Authorization': `Bearer ${process.env.GROQ_API_KEY}`
      },
      body: JSON.stringify({
        model: 'llama-3.3-70b-versatile',
        max_tokens: 1200,
        temperature: 0.3,
        response_format: { type: 'json_object' },
        messages: [
          { role: 'system', content: 'You are a legal document analyser. Always respond with valid JSON only.' },
          { role: 'user', content: prompt }
        ]
      })
    });
    const data = await groqRes.json();
    const raw  = data.choices?.[0]?.message?.content || '';
    claudeResult = JSON.parse(raw.replace(/```json|```/g,'').trim());
  } catch (e) {
    return res.status(500).json({ error: 'AI analysis failed. Please try again.' });
  }

  // Increment free use counter
  if (user.plan === 'free') {
    await supabase.from('users').update({ free_uses_today: freeUsesToday + 1 }).eq('id', user.id);
  }

  // Save analysis to history
  await supabase.from('analyses').insert({
    user_id:  user.id,
    doc_type: claudeResult.docType,
    verdict:  claudeResult.verdict,
    summary:  claudeResult.summary,
    flags:    claudeResult.flags,
    text_snippet: text.slice(0, 200)
  });

  res.json({ result: claudeResult, freeUsesLeft: Math.max(0, FREE_LIMIT - freeUsesToday - 1) });
});

// POST /api/ask  (Q&A on a document)
app.post('/api/ask', authMiddleware, async (req, res) => {
  const { text, question, lang } = req.body;
  if (!text || !question) return res.status(400).json({ error: 'Missing text or question' });

  const { data: user } = await supabase
    .from('users').select('plan').eq('id', req.user.id).single();
  if (!user) return res.status(404).json({ error: 'User not found' });

  try {
    const groqRes = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type':  'application/json',
        'Authorization': `Bearer ${process.env.GROQ_API_KEY}`
      },
      body: JSON.stringify({
        model: 'llama-3.3-70b-versatile',
        max_tokens: 400,
        temperature: 0.4,
        messages: [
          { role: 'system', content: 'You are a helpful legal assistant. Answer questions about legal documents simply and clearly.' },
          { role: 'user', content: `Legal document:\n"""\n${text.slice(0,3000)}\n"""\n\nQuestion: ${question}\n\nAnswer in simple ${lang || 'English'}. Max 3 sentences. Be direct and specific.` }
        ]
      })
    });
    const data = await groqRes.json();
    const answer = data.choices?.[0]?.message?.content || 'Could not get answer.';
    res.json({ answer });
  } catch {
    res.status(500).json({ error: 'Could not get answer. Try again.' });
  }
});

// GET /api/history  (user's past analyses)
app.get('/api/history', authMiddleware, async (req, res) => {
  const { data, error } = await supabase
    .from('analyses')
    .select('id, doc_type, verdict, text_snippet, created_at')
    .eq('user_id', req.user.id)
    .order('created_at', { ascending: false })
    .limit(20);
  if (error) return res.status(500).json({ error: 'Could not fetch history' });
  res.json({ history: data });
});

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  RAZORPAY ROUTES
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

// POST /api/payment/create-order
app.post('/api/payment/create-order', authMiddleware, async (req, res) => {
  const { plan } = req.body; // 'single' | 'monthly'
  const amounts  = { single: 4900, monthly: 19900 }; // paise
  const amount   = amounts[plan];
  if (!amount) return res.status(400).json({ error: 'Invalid plan' });

  try {
    const order = await razorpay.orders.create({
      amount, currency: 'INR',
      receipt: `rcpt_${req.user.id}_${Date.now()}`,
      notes: { user_id: req.user.id, plan }
    });
    res.json({ orderId: order.id, amount, currency: 'INR', key: process.env.RAZORPAY_KEY_ID });
  } catch (e) {
    res.status(500).json({ error: 'Could not create payment order' });
  }
});

// POST /api/payment/verify
app.post('/api/payment/verify', authMiddleware, async (req, res) => {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature, plan } = req.body;

  // Verify signature
  const body = razorpay_order_id + '|' + razorpay_payment_id;
  const expectedSig = crypto
    .createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
    .update(body).digest('hex');

  if (expectedSig !== razorpay_signature)
    return res.status(400).json({ error: 'Payment verification failed' });

  // Update user plan
  const planExpiry = plan === 'monthly'
    ? new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString()
    : null;

  await supabase.from('users').update({
    plan: plan === 'monthly' ? 'monthly' : 'paid_single',
    plan_expires_at: planExpiry,
    free_uses_today: 0
  }).eq('id', req.user.id);

  // Record payment
  await supabase.from('payments').insert({
    user_id: req.user.id,
    razorpay_order_id, razorpay_payment_id,
    plan, amount: plan === 'monthly' ? 199 : 49,
    status: 'success'
  });

  res.json({ success: true, plan });
});

// ── Health check ─────────────────────────────────────
app.get('/api/health', (_, res) => res.json({ status: 'ok', time: new Date() }));

app.listen(PORT, () => console.log(`VakilAI backend running on port ${PORT}`));
