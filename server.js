// سيرفر طربوشة — Express + Postgres (Neon)
const express = require('express');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const DB = require('./db');
const BACKUP = require('./backup');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '14mb' }));
app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'] }));

/* ---------- sessions (in memory) ---------- */
const TOKENS = new Map();
const TOKEN_TTL = 12 * 60 * 60 * 1000;
function newToken() {
  const t = crypto.randomBytes(24).toString('hex');
  TOKENS.set(t, Date.now() + TOKEN_TTL);
  return t;
}
function isAdmin(req) {
  const t = req.get('x-token') || (req.body && req.body.token) || '';
  const exp = TOKENS.get(t);
  if (!exp || exp < Date.now()) { TOKENS.delete(t); return false; }
  return true;
}
function needAdmin(req, res) {
  if (!isAdmin(req)) { res.status(401).json({ error: 'unauthorized' }); return false; }
  return true;
}
const wrap = fn => (req, res) => Promise.resolve(fn(req, res)).catch(e => {
  console.error(e);
  if (!res.headersSent) res.status(500).json({ error: 'server_error', message: String(e.message || e).slice(0, 200) });
});

/* ---------- state ---------- */
// الموقع العام بياخد المنيو بس — من غير طلبات ولا بيانات عملاء
app.get('/api/menu', wrap(async (req, res) => {
  res.json(await DB.publicState());
}));

// الحالة الكاملة (طلبات + عملاء) للوحة المحل بس
app.get('/api/state', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  res.json(await DB.exportState());
  BACKUP.maybeDaily().catch(() => {});
}));

app.post('/api/login', wrap(async (req, res) => {
  const pin = String((req.body && req.body.pin) || '').trim();
  if (!(await DB.checkPin(pin))) return res.status(401).json({ error: 'wrong_pin' });
  res.json({ token: newToken() });
}));

app.post('/api/state', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  const { key, value } = req.body || {};
  if (key === 'menu') await DB.saveMenu(value || []);
  else if (key === 'offers') await DB.saveRows('offers', value || []);
  else if (key === 'jobs') await DB.saveRows('jobs', value || []);
  else if (key === 'shop') await DB.kvSet('shop', value || {});
  else if (key === 'theme') await DB.kvSet('theme', value || {});
  else if (key === 'imgs') await DB.kvSet('imgs', value || { items: {}, offers: {} });
  else if (key === 'couriers') await DB.setCouriers(value || []);
  else return res.status(400).json({ error: 'unknown_key' });
  res.json({ ok: true });
}));

app.post('/api/pin', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  const pin = String((req.body && req.body.pin) || '').trim();
  if (!/^\d{4,8}$/.test(pin)) return res.status(400).json({ error: 'bad_pin' });
  await DB.setPin(pin);
  res.json({ ok: true });
}));

/* ---------- public writes ---------- */
app.post('/api/orders', wrap(async (req, res) => {
  const o = req.body && req.body.order;
  if (!o || !o.id) return res.status(400).json({ error: 'bad_order' });
  const saved = await DB.addOrder(o);
  // بنرجّع رقم الطلب كمان عشان صفحة العملاء تعرضه في الفاتورة ورسالة واتساب
  res.json({ ok: true, id: o.id, num: (saved && saved.num) || null });
}));

app.post('/api/orders/status', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  const id = String((req.body && req.body.id) || '');
  const status = String((req.body && req.body.status) || '');
  if (!id) return res.status(400).json({ error: 'bad_id' });
  const n = await DB.setOrderStatus(id, status);
  res.json({ ok: true, updated: n });
}));

app.post('/api/orders/delete', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  const id = String((req.body && req.body.id) || '');
  if (!id) return res.status(400).json({ error: 'bad_id' });
  const n = await DB.deleteOrder(id);
  res.json({ ok: true, deleted: n });
}));

app.post('/api/orders/courier', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  const id = String((req.body && req.body.id) || '');
  const courier = String((req.body && req.body.courier) || '');
  if (!id) return res.status(400).json({ error: 'bad_id' });
  const n = await DB.setOrderCourier(id, courier);
  res.json({ ok: true, updated: n });
}));

app.post('/api/orders/courier-rename', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  const from = String((req.body && req.body.from) || '');
  const to = String((req.body && req.body.to) || '');
  if (!from || !to) return res.status(400).json({ error: 'bad_name' });
  const n = await DB.renameCourier(from, to);
  res.json({ ok: true, updated: n });
}));

app.post('/api/customers', wrap(async (req, res) => {
  const c = req.body && req.body.customer;
  if (!c || !c.id) return res.status(400).json({ error: 'bad_customer' });
  await DB.addCustomer(c);
  res.json({ ok: true, id: c.id });
}));

/* ---------- backups ---------- */
app.get('/api/backup/status', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  res.json(await BACKUP.status());
}));

app.post('/api/backup/now', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  const r = await BACKUP.run(true);
  res.json(Object.assign({ ok: true }, r, await BACKUP.status()));
}));

app.get('/api/backup', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  const st = await DB.exportState();
  const name = 'tarbousha-' + new Date().toISOString().slice(0, 10) + '.json';
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="' + name + '"');
  res.send(JSON.stringify({ at: new Date().toISOString(), app: 'tarbousha', data: st }, null, 1));
}));

app.post('/api/restore', express.json({ limit: '40mb' }), wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { return res.status(400).json({ error: 'bad_json' }); } }
  const st = body && body.data ? body.data : body;
  if (!st || typeof st !== 'object' || (!st.menu && !st.orders)) return res.status(400).json({ error: 'not_a_backup' });
  await BACKUP.run(true);            // نسخة أمان قبل الاسترجاع
  await DB.importState(st);
  res.json({ ok: true });
}));

app.post('/api/restore-snapshot', wrap(async (req, res) => {
  if (!needAdmin(req, res)) return;
  const id = String((req.body && req.body.id) || '');
  const snap = await DB.getSnapshot(id);
  if (!snap) return res.status(404).json({ error: 'not_found' });
  await BACKUP.run(true);
  await DB.importState(JSON.parse(snap.data));
  res.json({ ok: true, at: snap.at });
}));

/* ---------- misc ---------- */
app.get('/api/health', wrap(async (req, res) => {
  const c = await DB.pool.query('SELECT 1 AS ok');
  res.json({ ok: c.rows[0].ok === 1, uptime: Math.round(process.uptime()) });
}));
app.post('/api/smtp', (req, res) => res.status(410).json({ error: 'smtp_unavailable' }));

/* ---------- pages ---------- */
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

(async () => {
  if (!process.env.DATABASE_URL && !global.__PG_POOL__) {
    console.error('مفيش DATABASE_URL — حط رابط قاعدة بيانات Neon في متغيرات البيئة.');
    process.exit(1);
  }
  await DB.init();
  const seedPath = path.join(__dirname, 'seed.json');
  if (fs.existsSync(seedPath)) {
    const seeded = await DB.seedIfEmpty(JSON.parse(fs.readFileSync(seedPath, 'utf8')));
    if (seeded) console.log('تم تهيئة قاعدة البيانات بالمنيو الافتراضي');
  }
  BACKUP.schedule();
  app.listen(PORT, () => console.log('طربوشة شغال على http://localhost:' + PORT));
})().catch(e => { console.error('مش قادر يبدأ:', e.message); process.exit(1); });
