'use strict';
require('dotenv').config();

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const session = require('express-session');
const MySQLStore = require('express-mysql-session')(session);
const mysql = require('mysql2/promise');
const mysqlCallback = require('mysql2');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');

const app = express();
app.set('trust proxy', 1);
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: '30kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const required = ['DB_HOST','DB_NAME','DB_USER','DB_PASSWORD','SESSION_SECRET','DATA_ENCRYPTION_KEY'];
for (const key of required) if (!process.env[key]) console.error('Missing environment variable:', key);

const pool = mysql.createPool({
  host: process.env.DB_HOST, port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER, password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME, waitForConnections: true,
  connectionLimit: 8, charset: 'utf8mb4'
});
const sessionPool = mysqlCallback.createPool({
  host: process.env.DB_HOST, port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER, password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME, connectionLimit: 4
});
const sessionStore = new MySQLStore({}, sessionPool);
app.use(session({
  key: 'kadad.sid', secret: process.env.SESSION_SECRET || 'development-only-change-this',
  store: sessionStore, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7 * 86400000 }
}));

const otpLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 3, standardHeaders: true, legacyHeaders: false });
const verifyLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });

function csrf(req, res, next) {
  if (!req.session.csrf) req.session.csrf = crypto.randomBytes(32).toString('hex');
  res.locals.csrf = req.session.csrf;
  next();
}
function checkCsrf(req, res, next) {
  const sent = String(req.body.csrf || '');
  if (!req.session.csrf || sent.length !== req.session.csrf.length || !crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(req.session.csrf))) {
    return res.status(403).send('درخواست نامعتبر است. صفحه را تازه‌سازی کنید.');
  }
  next();
}
app.use(csrf);
app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  res.locals.appName = process.env.APP_NAME || 'کلاس کاداد';
  next();
});
function normalizePhone(input) {
  let phone = String(input || '').replace(/[\s-]/g, '');
  if (phone.startsWith('+98')) phone = '0' + phone.slice(3);
  if (phone.startsWith('0098')) phone = '0' + phone.slice(4);
  return phone;
}
function dataKey() {
  const raw = process.env.DATA_ENCRYPTION_KEY || '';
  if (Buffer.from(raw).length < 32) throw new Error('DATA_ENCRYPTION_KEY must be at least 32 bytes');
  return crypto.createHash('sha256').update(raw).digest();
}
function encryptText(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dataKey(), iv);
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64');
}
function idHash(value) {
  return crypto.createHmac('sha256', process.env.DATA_ENCRYPTION_KEY).update(value).digest('hex');
}
async function sendSms(phone, code) {
  if (!process.env.SMSIR_API_KEY || !process.env.SMSIR_TEMPLATE_ID) throw new Error('SMS.ir settings are missing');
  const response = await fetch(process.env.SMSIR_VERIFY_URL || 'https://api.sms.ir/v1/send/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'x-api-key': process.env.SMSIR_API_KEY },
    body: JSON.stringify({
      mobile: phone,
      templateId: Number(process.env.SMSIR_TEMPLATE_ID),
      parameters: [{ name: process.env.SMSIR_OTP_PARAMETER || 'Code', value: code }]
    })
  });
  if (!response.ok) throw new Error('SMS.ir rejected the request (' + response.status + ')');
}
async function currentUser(req) {
  if (!req.session.userId) return null;
  const [rows] = await pool.execute('SELECT id, phone, full_name, role, profile_completed FROM users WHERE id=?', [req.session.userId]);
  return rows[0] || null;
}
async function requireUser(req, res, next) {
  try {
    const user = await currentUser(req);
    if (!user) return res.redirect('/login');
    if (!user.profile_completed) return res.redirect('/profile');
    req.user = user; next();
  } catch (e) { next(e); }
}

app.get('/', requireUser, async (req, res, next) => {
  try {
    const sql = req.user.role === 'teacher'
      ? 'SELECT id,title,join_code FROM classes WHERE teacher_id=? ORDER BY id DESC'
      : 'SELECT c.id,c.title,c.join_code FROM classes c JOIN class_members m ON m.class_id=c.id WHERE m.student_id=? ORDER BY c.id DESC';
    const [classes] = await pool.execute(sql, [req.user.id]);
    res.render('dashboard', { user: req.user, classes, error: null });
  } catch (e) { next(e); }
});
app.get('/landing', (req, res) => res.render('landing'));
app.get('/login', (req, res) => res.render('login', { stage: 'phone', error: null }));
app.post('/login/send-code', otpLimiter, checkCsrf, async (req, res) => {
  const phone = normalizePhone(req.body.phone);
  if (!/^09\d{9}$/.test(phone)) return res.status(400).render('login', { stage: 'phone', error: 'شماره موبایل معتبر نیست.' });
  try {
    const [recent] = await pool.execute('SELECT COUNT(*) AS n FROM otp_codes WHERE phone=? AND created_at > DATE_SUB(NOW(), INTERVAL 10 MINUTE)', [phone]);
    if (recent[0].n >= 3) return res.status(429).render('login', { stage: 'phone', error: 'تعداد درخواست زیاد است؛ بعداً تلاش کنید.' });
    const code = String(crypto.randomInt(100000, 1000000));
    const hash = crypto.createHmac('sha256', process.env.SESSION_SECRET).update(phone + ':' + code).digest('hex');
    await pool.execute('INSERT INTO otp_codes(phone,code_hash,expires_at) VALUES(?,?,DATE_ADD(NOW(), INTERVAL 3 MINUTE))', [phone, hash]);
    await sendSms(phone, code);
    req.session.pendingPhone = phone;
    res.render('login', { stage: 'code', error: null });
  } catch (e) {
    console.error('OTP send error:', e.message);
    res.status(502).render('login', { stage: 'phone', error: 'ارسال پیامک ناموفق بود. تنظیمات SMS.ir را بررسی کنید.' });
  }
});
app.post('/login/verify', verifyLimiter, checkCsrf, async (req, res, next) => {
  try {
    const phone = req.session.pendingPhone;
    const code = String(req.body.code || '').replace(/\D/g, '');
    if (!phone || !/^\d{6}$/.test(code)) return res.status(400).render('login', { stage: 'phone', error: 'ابتدا شماره موبایل را وارد کنید.' });
    const [rows] = await pool.execute('SELECT * FROM otp_codes WHERE phone=? AND consumed_at IS NULL AND expires_at>NOW() ORDER BY id DESC LIMIT 1', [phone]);
    const otp = rows[0];
    if (!otp || otp.attempts >= 5) return res.status(400).render('login', { stage: 'code', error: 'کد منقضی شده است؛ دوباره درخواست بدهید.' });
    const expected = crypto.createHmac('sha256', process.env.SESSION_SECRET).update(phone + ':' + code).digest('hex');
    if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(otp.code_hash))) {
      await pool.execute('UPDATE otp_codes SET attempts=attempts+1 WHERE id=?', [otp.id]);
      return res.status(400).render('login', { stage: 'code', error: 'کد واردشده صحیح نیست.' });
    }
    await pool.execute('UPDATE otp_codes SET consumed_at=NOW() WHERE id=?', [otp.id]);
    const [users] = await pool.execute('SELECT id,profile_completed FROM users WHERE phone=?', [phone]);
    let user = users[0];
    if (!user) {
      const [created] = await pool.execute('INSERT INTO users(phone) VALUES(?)', [phone]);
      user = { id: created.insertId, profile_completed: 0 };
    }
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.userId = user.id;
      req.session.save(err2 => err2 ? next(err2) : res.redirect(user.profile_completed ? '/' : '/profile'));
    });
  } catch (e) { next(e); }
});
app.get('/profile', async (req, res) => {
  const user = await currentUser(req);
  if (!user) return res.redirect('/login');
  if (user.profile_completed) return res.redirect('/');
  res.render('profile', { error: null });
});
app.post('/profile', checkCsrf, async (req, res, next) => {
  try {
    const user = await currentUser(req);
    if (!user) return res.redirect('/login');
    if (user.profile_completed) return res.redirect('/');
    const name = String(req.body.full_name || '').trim();
    const nationalId = String(req.body.national_id || '').replace(/\D/g, '');
    const birthDate = String(req.body.birth_date || '');
    const role = ['teacher', 'student'].includes(req.body.role) ? req.body.role : 'student';
    if (name.length < 2 || !/^\d{10}$/.test(nationalId) || !/^\d{4}-\d{2}-\d{2}$/.test(birthDate)) {
      return res.status(400).render('profile', { error: 'اطلاعات واردشده معتبر نیست.' });
    }
    await pool.execute('UPDATE users SET full_name=?,national_id_enc=?,national_id_hash=?,birth_date=?,role=?,profile_completed=1 WHERE id=?',
      [name, encryptText(nationalId), idHash(nationalId), birthDate, role, user.id]);
    res.redirect('/');
  } catch (e) {
    if (e.code === 'ER_DUP_ENTRY') return res.status(400).render('profile', { error: 'این کد ملی قبلاً ثبت شده است.' });
    next(e);
  }
});
app.post('/classes', requireUser, checkCsrf, async (req, res, next) => {
  try {
    if (req.user.role !== 'teacher') return res.sendStatus(403);
    const title = String(req.body.title || '').trim().slice(0, 120);
    if (!title) return res.redirect('/');
    const joinCode = crypto.randomBytes(5).toString('hex').toUpperCase();
    await pool.execute('INSERT INTO classes(teacher_id,title,join_code) VALUES(?,?,?)', [req.user.id, title, joinCode]);
    res.redirect('/');
  } catch (e) { next(e); }
});
app.post('/classes/join', requireUser, checkCsrf, async (req, res, next) => {
  try {
    if (req.user.role !== 'student') return res.sendStatus(403);
    const code = String(req.body.join_code || '').trim().toUpperCase();
    const [rows] = await pool.execute('SELECT id FROM classes WHERE join_code=?', [code]);
    if (!rows[0]) return res.status(404).send('کد کلاس پیدا نشد.');
    await pool.execute('INSERT IGNORE INTO class_members(class_id,student_id) VALUES(?,?)', [rows[0].id, req.user.id]);
    res.redirect('/');
  } catch (e) { next(e); }
});
app.post('/logout', checkCsrf, (req, res) => req.session.destroy(() => res.redirect('/login')));

app.use((req, res) => res.status(404).send('صفحه پیدا نشد.'));
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send(process.env.NODE_ENV === 'production' ? 'خطای داخلی سرور' : err.stack);
});

const port = Number(process.env.PORT || 3000);
app.listen(port, '0.0.0.0', () => console.log('Kadad Offline listening on ' + port));
