/* =============================================================================
   أوزيريس ERP — سيرفر Node/Express + Postgres (Neon)
   Osiris ERP server: Express + Postgres
   -----------------------------------------------------------------------------
   الملف ده فيه:
   1) الاتصال بقاعدة البيانات (Neon) وتهيئة السكيما أول ما السيرفر يقوم
   2) تسجيل الدخول والجلسات (الجلسات في الداتابيز مش في الذاكرة)
   3) المستخدمين والأدوار والصلاحيات
   4) سجل الحركات (audit log)
   5) واجهة /api للعملاء والشحنات والفواتير
   6) تقديم شاشات أوسيريس من فولدر public
   ============================================================================= */

const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;

/* ---------------------------------------------------------------- الداتابيز */
// Neon محتاج SSL. لو DATABASE_URL مش موجود السيرفر بيقف ويقول السبب.
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && process.env.DATABASE_URL.includes('neon.tech')
    ? { rejectUnauthorized: false }
    : false,
  max: 5,                        // باقة Neon المجانية: اتصالات قليلة
  idleTimeoutMillis: 20000,
});

async function q(sql, params) { return pool.query(sql, params); }

/* ---------------------------------------------------------------- كلمات السر */
// scrypt من غير أي مكتبة خارجية (crypto المدمجة)
function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(plain, salt, 64).toString('hex');
  return salt + ':' + hash;
}
function checkPassword(plain, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hash] = stored.split(':');
  const test = crypto.scryptSync(plain, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(test, 'hex'));
}

/* ---------------------------------------------------------------- الصلاحيات */
// كل دور بيشوف إيه. الأدوار الأربعة اللي اتفقنا عليها.
const ROLES = {
  admin:      { ar: 'مدير',        modules: ['*'] },
  accountant: { ar: 'محاسب',       modules: ['dashboard', 'invoices', 'customers', 'reports', 'journal'] },
  shipping:   { ar: 'موظف شحن',    modules: ['dashboard', 'shipments', 'customers', 'quotes', 'rfqs'] },
  viewer:     { ar: 'مشاهدة فقط',  modules: ['dashboard'] },
};
function can(role, moduleName) {
  const r = ROLES[role];
  if (!r) return false;
  return r.modules.includes('*') || r.modules.includes(moduleName);
}

/* ---------------------------------------------------------------- تهيئة الداتابيز */
async function initDb() {
  // السكيما المحوّلة من db/SCHEMA.sql بتاع أوسيريس (٤٠ جدول)
  const schemaPath = path.join(__dirname, 'schema.postgres.sql');
  if (fs.existsSync(schemaPath)) {
    let sql = fs.readFileSync(schemaPath, 'utf8');
    // نشيل خيارات MySQL الزايدة (COMMENT) اللي Postgres مايفهمهاش
    sql = sql.replace(/^[ \t]*COMMENT='[^']*';[ \t]*$/gm, ';');
    // DEFAULT 1/0 على أعمدة BOOLEAN لازم تبقى TRUE/FALSE في Postgres
    sql = sql.split('\n').map(function (l) { return /BOOLEAN/i.test(l) ? l.replace(/DEFAULT\s+1\b/i, 'DEFAULT TRUE').replace(/DEFAULT\s+0\b/i, 'DEFAULT FALSE') : l; }).join('\n');
    const stmts = sql.split(/;\s*\n/).map(function (x) { return x.trim(); }).filter(Boolean); let made = 0, skipped = 0; for (const st of stmts) { try { await q(st); made++; } catch (e) { if (['42710','42P07','42701','42P16','42P06','42P10'].indexOf(e.code) >= 0) { skipped++; continue; } throw new Error(e.message + ' || ' + st.slice(0, 90)); } } console.log('تم تنفيذ السكيما: ' + made + ' أمر، اتخطى ' + skipped);
    console.log('تم تنفيذ السكيما');
  }
  // مستخدم مدير افتراضي لو مفيش مستخدمين
  const n = Number((await q('SELECT count(*)::int AS c FROM users')).rows[0].c);
  if (n === 0) {
    const email = process.env.ADMIN_EMAIL || 'admin@osiris.local';
    const pass = process.env.ADMIN_PASSWORD || 'Osiris@2027';
    await q(
      `INSERT INTO users (email, name, password_hash, role, status)
       VALUES ($1,$2,$3,'admin','active')`,
      [email, 'مدير النظام', hashPassword(pass)]
    );
    console.log('تم إنشاء مستخدم مدير:', email);
  }
}

/* ---------------------------------------------------------------- Middleware */
app.use(express.json({ limit: '1mb' }));

// نجيب المستخدم من كوكي الجلسة
app.use(async (req, res, next) => {
  try {
    const token = (req.headers.cookie || '')
      .split(';').map(s => s.trim())
      .find(s => s.startsWith('osiris_sid='));
    if (!token) return next();
    const sid = decodeURIComponent(token.split('=')[1] || '');
    const r = await q(
      `SELECT s.token_hash AS token, u.id, u.email, u.name AS full_name, u.role, u.status
         FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = $1 AND s.ended_at IS NULL AND s.started_at > now() - interval '7 days'`, [sid]);
    if (r.rows.length && r.rows[0].status === 'active') {
      req.user = r.rows[0];
    }
    next();
  } catch (e) { next(e); }
});

function needAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'unauthorized' });
  next();
}
function needAdmin(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'unauthorized' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' });
  next();
}
async function audit(req, action, entity, entityId, details) {
  try {
    await q(`INSERT INTO audit_log (user_id, user_name, action, entity, entity_id, note)
             VALUES ($1,$2,$3,$4,$5,$6)`,
      [req.user ? req.user.id : null, req.user ? req.user.email : null,
       action, entity, entityId ? String(entityId) : null, details || null]);
  } catch (e) { console.error('audit', e.message); }
}

/* ---------------------------------------------------------------- الدخول */
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'missing_fields' });
  const r = await q('SELECT * FROM users WHERE lower(email) = lower($1)', [email]);
  const u = r.rows[0];
  if (!u || u.status !== 'active' || !checkPassword(password, u.password_hash)) {
    return res.status(401).json({ error: 'wrong_credentials' });
  }
  const token = crypto.randomBytes(32).toString('hex');
  const days = 7;
  await q(`INSERT INTO sessions (token_hash, user_id, started_at, last_seen_at, ip, user_agent) VALUES ($1,$2, now(), now(), $3, $4)`,
    [token, u.id, req.ip || null, (req.headers['user-agent'] || '').slice(0, 250)]);
  res.setHeader('Set-Cookie',
    `osiris_sid=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${days * 86400}`);
  req.user = u;
  await audit(req, 'login', 'users', u.id, 'تسجيل دخول');
  res.json({ ok: true, user: { id: u.id, email: u.email, full_name: u.name, role: u.role } });
});

app.post('/api/logout', async (req, res) => {
  const token = (req.headers.cookie || '').split(';').map(s => s.trim())
    .find(s => s.startsWith('osiris_sid='));
  if (token) {
    const sid = decodeURIComponent(token.split('=')[1] || '');
    await q('UPDATE sessions SET ended_at = now() WHERE token_hash = $1', [sid]);
  }
  res.setHeader('Set-Cookie', 'osiris_sid=; Path=/; Max-Age=0');
  res.json({ ok: true });
});

app.get('/api/me', needAuth, (req, res) => {
  res.json({
    user: req.user,
    role_ar: (ROLES[req.user.role] || {}).ar || req.user.role,
    modules: (ROLES[req.user.role] || {}).modules || [],
    roles: Object.entries(ROLES).map(([k, v]) => ({ key: k, ar: v.ar })),
  });
});

/* ---------------------------------------------------------------- المستخدمون */
app.get('/api/users', needAuth, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' });
  const r = await q(`SELECT id, email, full_name, role, is_active, created_at
                       FROM users ORDER BY id`);
  res.json({ users: r.rows, roles: Object.entries(ROLES).map(([k, v]) => ({ key: k, ar: v.ar })) });
});

app.post('/api/users', needAdmin, async (req, res) => {
  const { email, full_name, password, role } = req.body || {};
  if (!email || !full_name || !password) return res.status(400).json({ error: 'missing_fields' });
  if (!ROLES[role]) return res.status(400).json({ error: 'bad_role' });
  if (String(password).length < 8) return res.status(400).json({ error: 'weak_password' });
  try {
    const r = await q(
      `INSERT INTO users (email, full_name, password_hash, role, is_active)
       VALUES ($1,$2,$3,$4,true) RETURNING id, email, full_name, role, is_active`,
      [email, full_name, hashPassword(password), role]);
    await audit(req, 'create', 'users', r.rows[0].id, 'إضافة مستخدم ' + email);
    res.json({ ok: true, user: r.rows[0] });
  } catch (e) {
    if (String(e.message).includes('duplicate')) return res.status(409).json({ error: 'email_exists' });
    throw e;
  }
});

app.patch('/api/users/:id', needAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const { full_name, role, is_active, password } = req.body || {};
  const sets = [], vals = [];
  let i = 1;
  if (full_name) { sets.push(`full_name = $${i++}`); vals.push(full_name); }
  if (role) {
    if (!ROLES[role]) return res.status(400).json({ error: 'bad_role' });
    sets.push(`role = $${i++}`); vals.push(role);
  }
  if (typeof is_active === 'boolean') { sets.push(`is_active = $${i++}`); vals.push(is_active); }
  if (password) {
    if (String(password).length < 8) return res.status(400).json({ error: 'weak_password' });
    sets.push(`password_hash = $${i++}`); vals.push(hashPassword(password));
  }
  if (!sets.length) return res.status(400).json({ error: 'nothing_to_update' });
  sets.push('updated_at = now()');
  vals.push(id);
  await q(`UPDATE users SET ${sets.join(', ')} WHERE id = $${i}`, vals);
  await audit(req, 'update', 'users', id, Object.keys(req.body || {}).join(','));
  res.json({ ok: true });
});

app.delete('/api/users/:id', needAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (id === req.user.id) return res.status(400).json({ error: 'cannot_delete_self' });
  await q('UPDATE users SET is_active = false, updated_at = now() WHERE id = $1', [id]);
  await audit(req, 'delete', 'users', id, 'تعطيل مستخدم');
  res.json({ ok: true });
});

/* ---------------------------------------------------------------- العملاء */
app.get('/api/customers', needAuth, async (req, res) => {
  if (!can(req.user.role, 'customers')) return res.status(403).json({ error: 'forbidden' });
  const r = await q(`SELECT * FROM customers ORDER BY id DESC LIMIT 500`);
  res.json({ customers: r.rows });
});

app.post('/api/customers', needAuth, async (req, res) => {
  if (!can(req.user.role, 'customers')) return res.status(403).json({ error: 'forbidden' });
  const { name, phone, email, tax_number, address, notes } = req.body || {};
  if (!name) return res.status(400).json({ error: 'missing_name' });
  const r = await q(
    `INSERT INTO customers (code, name, phone, email, tax_no, address, notes)
     VALUES (COALESCE($7, 'C-' || lpad((COALESCE((SELECT max(id) FROM customers),0)+1)::text, 4, '0')), $1,$2,$3,$4,$5,$6) RETURNING *`,
    [name, phone || null, email || null, tax_number || null, address || null, notes || null, (req.body || {}).code || null]);
  await audit(req, 'create', 'customers', r.rows[0].id, name);
  res.json({ ok: true, customer: r.rows[0] });
});

/* ---------------------------------------------------------------- الشحنات */
app.get('/api/shipments', needAuth, async (req, res) => {
  if (!can(req.user.role, 'shipments')) return res.status(403).json({ error: 'forbidden' });
  const r = await q(`
    SELECT s.*, c.name AS customer_name
      FROM shipments s LEFT JOIN customers c ON c.id = s.customer_id
     ORDER BY s.id DESC LIMIT 500`);
  res.json({ shipments: r.rows });
});

app.post('/api/shipments', needAuth, async (req, res) => {
  if (!can(req.user.role, 'shipments')) return res.status(403).json({ error: 'forbidden' });
  const b = req.body || {};
  if (!b.file_no) return res.status(400).json({ error: 'missing_file_no' });
  const r = await q(
    `INSERT INTO shipments (no, customer_id, bl_no, pol, pod,
                            goods_description, weight_kg, eta, status, sell_price, profit, remarks, created_by)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`,
    [b.file_no, b.customer_id || null, b.container_no || null, b.bl_no || null,
     b.origin || null, b.port || null, b.goods_desc || null, b.weight_kg || null,
     b.eta || null, b.status || 'open', b.charges || 0, b.profit || 0,
     b.notes || null, req.user.id]);
  await audit(req, 'create', 'shipments', r.rows[0].id, b.file_no);
  res.json({ ok: true, shipment: r.rows[0] });
});

/* ---------------------------------------------------------------- الفواتير */
app.get('/api/invoices', needAuth, async (req, res) => {
  if (!can(req.user.role, 'invoices')) return res.status(403).json({ error: 'forbidden' });
  const r = await q(`
    SELECT i.*, c.name AS customer_name, s.no AS file_no
      FROM invoices i
      LEFT JOIN customers c ON c.id = i.customer_id
      LEFT JOIN shipments s ON s.id = i.shipment_id
     ORDER BY i.id DESC LIMIT 500`);
  res.json({ invoices: r.rows });
});

app.post('/api/invoices', needAuth, async (req, res) => {
  if (!can(req.user.role, 'invoices')) return res.status(403).json({ error: 'forbidden' });
  const b = req.body || {};
  const subtotal = Number(b.subtotal || 0);
  const taxRate = Number(b.tax_rate != null ? b.tax_rate : 14);
  const tax = +(subtotal * taxRate / 100).toFixed(2);
  const total = +(subtotal + tax).toFixed(2);
  // رقم الفاتورة: INV-0001 وهكذا (من عداد في الداتابيز)
  const seq = Number((await q(`SELECT COALESCE(MAX(id),0)+1 AS n FROM invoices`)).rows[0].n);
  const number = (b.number || 'INV-' + String(seq).padStart(4, '0'));
  const r = await q(
    `INSERT INTO invoices (number, customer_id, shipment_id, issue_date, due_date, currency,
                           subtotal, tax_rate, tax_amount, total, notes, created_by)
     VALUES ($1,$2,$3,COALESCE($4,CURRENT_DATE),$5,COALESCE($6,'EGP'),$7,$8,$9,$10,$11,$12) RETURNING *`,
    [number, b.customer_id || null, b.shipment_id || null, b.issue_date || null,
     b.due_date || null, b.currency || 'EGP', subtotal, taxRate, tax, total,
     b.notes || null, req.user.id]);
  await audit(req, 'create', 'invoices', r.rows[0].id, number);
  res.json({ ok: true, invoice: r.rows[0] });
});

/* ---------------------------------------------------------------- لوحة المعلومات */
app.get('/api/stats', needAuth, async (req, res) => {
  const s = await q(`
    SELECT
      (SELECT count(*)::int FROM shipments)                          AS shipments_total,
      (SELECT count(*)::int FROM shipments WHERE status <> 'closed') AS shipments_open,
      (SELECT COALESCE(sum(total),0)::numeric FROM invoices)         AS invoices_total,
      (SELECT count(*)::int FROM invoices WHERE status = 'unpaid')   AS invoices_unpaid,
      (SELECT count(*)::int FROM customers)                          AS customers_total,
      (SELECT count(*)::int FROM users WHERE status = 'active')              AS users_total`);
  res.json(s.rows[0]);
});

/* ---------------------------------------------------------------- سجل الحركات */
app.get('/api/audit', needAdmin, async (req, res) => {
  const r = await q(`SELECT * FROM audit_log ORDER BY id DESC LIMIT 200`);
  res.json({ log: r.rows });
});

/* ---------------------------------------------------------------- الصفحات */
// الشاشات نفسها (نسخة أوسيريس) — محتاجة تسجيل دخول
app.get('/', (req, res) => {
  if (!req.user) return res.redirect('/login.html');
  res.sendFile(path.join(__dirname, 'index.html'));
});
app.get('/login.html', (req, res) => res.sendFile(path.join(__dirname, 'login.html')));
app.get('/login', (req, res) => res.redirect('/login.html'));
app.get('/healthz', async (req, res) => {
  try { await q('SELECT 1'); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});

/* ---------------------------------------------------------------- التشغيل */
(async () => {
  if (!process.env.DATABASE_URL) {
    console.error('مفيش DATABASE_URL — حط رابط قاعدة Neon في متغيرات البيئة.');
    process.exit(1);
  }
  await initDb();
  app.listen(PORT, () => console.log('أوزيريس شغال على بورت ' + PORT));
})().catch(e => { console.error('مش قادر يبدأ:', e.message); process.exit(1); });
