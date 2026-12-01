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
  if (!process.env.SMSIR_API_KEY || !process.env.SMSIR_LINE_NUMBER) throw new Error('SMS.ir API key or sending line is missing');
  const response = await fetch('https://api.sms.ir/v1/send/bulk', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-API-KEY': process.env.SMSIR_API_KEY },
    body: JSON.stringify({
      lineNumber: Number(process.env.SMSIR_LINE_NUMBER),
      messageText: 'کد ورود شما به کلاس کاداد: ' + code + '\nاین کد تا ۳ دقیقه معتبر است.',
      mobiles: [phone],
      sendDateTime: null
    })
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok || ![1, 200].includes(Number(result.status))) {
    throw new Error('SMS.ir send failed: ' + (result.message || response.status));
  }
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
    const requestedRole = ['teacher', 'student'].includes(req.body.role) ? req.body.role : 'student';
    if (requestedRole === 'teacher' && (!process.env.TEACHER_INVITE_CODE || String(req.body.teacher_code || '') !== process.env.TEACHER_INVITE_CODE)) {
      return res.status(403).render('profile', { error: 'کد فعال‌سازی حساب معلم معتبر نیست.' });
    }
    const role = requestedRole;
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

function safeUrl(value) {
  try { const u = new URL(String(value)); return ['http:', 'https:'].includes(u.protocol) ? u.toString() : null; }
  catch { return null; }
}
async function classAccess(classId, user) {
  const [rows] = await pool.execute(
    'SELECT c.* FROM classes c LEFT JOIN class_members m ON m.class_id=c.id AND m.student_id=? WHERE c.id=? AND (c.teacher_id=? OR m.student_id=?) LIMIT 1',
    [user.id, classId, user.id, user.id]
  );
  return rows[0] || null;
}
function workspace(res, data) { return res.render('workspace', data); }

app.get('/classes/:id/assignments', requireUser, async (req,res,next)=>{
  try {
    const cls=await classAccess(req.params.id,req.user); if(!cls) return res.sendStatus(403);
    const [assignments]=await pool.execute('SELECT a.*,u.full_name AS teacher_name FROM assignments a JOIN users u ON u.id=a.teacher_id WHERE a.class_id=? ORDER BY a.created_at DESC',[cls.id]);
    workspace(res,{title:'تکالیف',user:req.user,cls,kind:'assignments',assignments,error:null});
  } catch(e){next(e);}
});
app.post('/classes/:id/assignments', requireUser, checkCsrf, async(req,res,next)=>{
  try {
    const cls=await classAccess(req.params.id,req.user); if(!cls || cls.teacher_id!==req.user.id) return res.sendStatus(403);
    const title=String(req.body.title||'').trim().slice(0,180), instructions=String(req.body.instructions||'').trim().slice(0,10000);
    const due=req.body.due_at ? new Date(req.body.due_at) : null;
    if(!title) return res.status(400).send('عنوان تکلیف الزامی است.');
    await pool.execute('INSERT INTO assignments(class_id,teacher_id,title,instructions,due_at) VALUES(?,?,?,?,?)',[cls.id,req.user.id,title,instructions||null,due && !Number.isNaN(due.getTime()) ? due : null]);
    res.redirect('/classes/'+cls.id+'/assignments');
  }catch(e){next(e);}
});
app.get('/classes/:id/previous', requireUser, async(req,res,next)=>{
  try{
    const cls=await classAccess(req.params.id,req.user); if(!cls) return res.sendStatus(403);
    const [assignments]=await pool.execute('SELECT a.*,u.full_name AS teacher_name FROM assignments a JOIN users u ON u.id=a.teacher_id WHERE a.class_id=? AND (a.due_at < NOW() OR a.created_at < DATE_SUB(NOW(), INTERVAL 14 DAY)) ORDER BY a.created_at DESC',[cls.id]);
    workspace(res,{title:'تکالیف قبلی',user:req.user,cls,kind:'previous',assignments,error:null});
  }catch(e){next(e);}
});
app.get('/classes/:id/students', requireUser, async(req,res,next)=>{
  try{
    const cls=await classAccess(req.params.id,req.user); if(!cls || cls.teacher_id!==req.user.id) return res.sendStatus(403);
    const [students]=await pool.execute('SELECT u.id,u.full_name,u.phone,m.joined_at FROM class_members m JOIN users u ON u.id=m.student_id WHERE m.class_id=? ORDER BY u.full_name',[cls.id]);
    workspace(res,{title:'دانش‌آموزان',user:req.user,cls,kind:'students',students,error:null});
  }catch(e){next(e);}
});
app.post('/classes/:id/students', requireUser, checkCsrf, async(req,res,next)=>{
  try{
    const cls=await classAccess(req.params.id,req.user); if(!cls || cls.teacher_id!==req.user.id) return res.sendStatus(403);
    const nid=String(req.body.national_id||'').replace(/\D/g,'');
    if(!/^\d{10}$/.test(nid)) return res.status(400).send('کد ملی باید ۱۰ رقم باشد.');
    const [rows]=await pool.execute('SELECT id,role,profile_completed FROM users WHERE national_id_hash=?',[idHash(nid)]);
    if(!rows[0] || rows[0].role!=='student' || !rows[0].profile_completed) return res.status(404).send('دانش‌آموزی با این کد ملی پیدا نشد.');
    await pool.execute('INSERT IGNORE INTO class_members(class_id,student_id) VALUES(?,?)',[cls.id,rows[0].id]);
    res.redirect('/classes/'+cls.id+'/students');
  }catch(e){next(e);}
});
app.get('/classes/:id/lesson', requireUser, async(req,res,next)=>{
  try{
    const cls=await classAccess(req.params.id,req.user); if(!cls) return res.sendStatus(403);
    const [resources]=await pool.execute('SELECT * FROM lesson_resources WHERE class_id=? ORDER BY created_at DESC',[cls.id]);
    workspace(res,{title:'کلاس امروز',user:req.user,cls,kind:'lesson',resources,error:null});
  }catch(e){next(e);}
});
app.post('/classes/:id/lesson', requireUser, checkCsrf, async(req,res,next)=>{
  try{
    const cls=await classAccess(req.params.id,req.user); if(!cls || cls.teacher_id!==req.user.id) return res.sendStatus(403);
    const title=String(req.body.title||'').trim().slice(0,180), url=safeUrl(req.body.resource_url);
    const type=['video','pdf','image','audio','other'].includes(req.body.resource_type)?req.body.resource_type:'other';
    if(!title || !url) return res.status(400).send('عنوان و لینک معتبر http/https لازم است.');
    await pool.execute('INSERT INTO lesson_resources(class_id,teacher_id,title,resource_type,resource_url) VALUES(?,?,?,?,?)',[cls.id,req.user.id,title,type,url]);
    res.redirect('/classes/'+cls.id+'/lesson');
  }catch(e){next(e);}
});
app.get('/classes/:id/submissions', requireUser, async(req,res,next)=>{
  try{
    const cls=await classAccess(req.params.id,req.user); if(!cls || cls.teacher_id!==req.user.id) return res.sendStatus(403);
    const [submissions]=await pool.execute('SELECT s.*,a.title AS assignment_title,u.full_name AS student_name FROM submissions s JOIN assignments a ON a.id=s.assignment_id JOIN users u ON u.id=s.student_id WHERE a.class_id=? ORDER BY s.submitted_at DESC',[cls.id]);
    workspace(res,{title:'تکالیف ارسال‌شده',user:req.user,cls,kind:'submissions',submissions,error:null});
  }catch(e){next(e);}
});
app.post('/assignments/:id/submit', requireUser, checkCsrf, async(req,res,next)=>{
  try{
    if(req.user.role!=='student') return res.sendStatus(403);
    const [rows]=await pool.execute('SELECT a.id,a.class_id FROM assignments a JOIN class_members m ON m.class_id=a.class_id AND m.student_id=? WHERE a.id=?',[req.user.id,req.params.id]);
    if(!rows[0]) return res.sendStatus(404);
    const answer=String(req.body.answer_text||'').trim().slice(0,10000), url=req.body.attachment_url ? safeUrl(req.body.attachment_url) : null;
    if(!answer && !url) return res.status(400).send('پاسخ متنی یا لینک فایل وارد کنید.');
    await pool.execute('INSERT INTO submissions(assignment_id,student_id,answer_text,attachment_url) VALUES(?,?,?,?)',[rows[0].id,req.user.id,answer||null,url]);
    res.redirect('/classes/'+rows[0].class_id+'/assignments');
  }catch(e){next(e);}
});
app.get('/classes/:id/messages', requireUser, async(req,res,next)=>{
  try{
    const cls=await classAccess(req.params.id,req.user); if(!cls) return res.sendStatus(403);
    let peers;
    if(req.user.role==='teacher'){
      const [p]=await pool.execute('SELECT u.id,u.full_name FROM class_members m JOIN users u ON u.id=m.student_id WHERE m.class_id=? ORDER BY u.full_name',[cls.id]); peers=p;
    }else peers=[{id:cls.teacher_id,full_name:'معلم کلاس'}];
    const recipientId=Number(req.query.to||peers[0]?.id||0);
    if(!peers.some(p=>p.id===recipientId)) return res.sendStatus(403);
    const [messages]=await pool.execute('SELECT m.*,u.full_name AS sender_name FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.class_id=? AND ((m.sender_id=? AND m.recipient_id=?) OR (m.sender_id=? AND m.recipient_id=?)) ORDER BY m.created_at ASC LIMIT 200',[cls.id,req.user.id,recipientId,recipientId,req.user.id]);
    workspace(res,{title:'گفت‌وگو',user:req.user,cls,kind:'messages',peers,recipientId,messages,error:null});
  }catch(e){next(e);}
});
app.post('/classes/:id/messages', requireUser, checkCsrf, async(req,res,next)=>{
  try{
    const cls=await classAccess(req.params.id,req.user); if(!cls) return res.sendStatus(403);
    const recipientId=Number(req.body.recipient_id);
    let valid=false;
    if(req.user.id===cls.teacher_id){
      const [p]=await pool.execute('SELECT student_id FROM class_members WHERE class_id=? AND student_id=?',[cls.id,recipientId]); valid=!!p[0];
    }else valid=recipientId===cls.teacher_id;
    const body=String(req.body.body||'').trim().slice(0,4000);
    if(!valid || !body) return res.status(400).send('گیرنده یا متن پیام معتبر نیست.');
    await pool.execute('INSERT INTO messages(class_id,sender_id,recipient_id,body) VALUES(?,?,?,?)',[cls.id,req.user.id,recipientId,body]);
    res.redirect('/classes/'+cls.id+'/messages?to='+recipientId);
  }catch(e){next(e);}
});
\napp.post('/logout', checkCsrf, (req, res) => req.session.destroy(() => res.redirect('/login')));

app.use((req, res) => res.status(404).send('صفحه پیدا نشد.'));
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send(process.env.NODE_ENV === 'production' ? 'خطای داخلی سرور' : err.stack);
});

const port = Number(process.env.PORT || 3000);
app.listen(port, '0.0.0.0', () => console.log('Kadad Offline listening on ' + port));
