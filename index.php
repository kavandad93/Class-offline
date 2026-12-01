<?php
declare(strict_types=1);

session_name('kadad_session');
session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS']!=='off','httponly'=>true,'samesite'=>'Lax']);
session_start();

$configFile = __DIR__ . '/config.php';
if (!is_file($configFile)) { http_response_code(500); exit('ابتدا config.php را از روی config.example.php بسازید.'); }
$config = require $configFile;
date_default_timezone_set($config['timezone'] ?? 'Asia/Tehran');

function db(): PDO {
    static $pdo = null;
    global $config;
    if ($pdo instanceof PDO) return $pdo;
    $dsn = 'mysql:host='.$config['db_host'].';port='.($config['db_port'] ?? 3306).';dbname='.$config['db_name'].';charset=utf8mb4';
    $pdo = new PDO($dsn, $config['db_user'], $config['db_password'], [
        PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES=>false
    ]);
    return $pdo;
}
function e($v): string { return htmlspecialchars((string)($v ?? ''), ENT_QUOTES|ENT_SUBSTITUTE, 'UTF-8'); }
function go(string $url): never { header('Location: '.$url, true, 303); exit; }
function csrf_token(): string { if (empty($_SESSION['csrf'])) $_SESSION['csrf']=bin2hex(random_bytes(32)); return $_SESSION['csrf']; }
function verify_csrf(): void {
    $sent=(string)($_POST['csrf'] ?? '');
    if (!$sent || !hash_equals((string)($_SESSION['csrf'] ?? ''),$sent)) { http_response_code(403); exit('درخواست نامعتبر است؛ صفحه را تازه‌سازی کنید.'); }
}
function form_token(): string { return '<input type="hidden" name="csrf" value="'.e(csrf_token()).'">'; }
function flash(string $message): void { $_SESSION['flash']=$message; }
function take_flash(): string { $m=(string)($_SESSION['flash'] ?? ''); unset($_SESSION['flash']); return $m; }
function page_start(string $title): void {
    echo '<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'.e($title).' | کلاس کاداد</title><link rel="stylesheet" href="/public/css/app.css"></head><body>';
}
function brand(): string { return '<div class="brand"><b>کلاس کاداد</b><span>آفلاین</span></div>'; }
function page_end(): void { echo '<footer>کلاس کاداد [آفلاین]</footer></body></html>'; }
function alert_box(string $message): void { if ($message!=='') echo '<div class="alert">'.e($message).'</div>'; }
function post_only(): void { if ($_SERVER['REQUEST_METHOD']!=='POST') { http_response_code(405); exit('Method Not Allowed'); } verify_csrf(); }
function phone_normalize(string $p): string {
    $p=preg_replace('/[\s-]+/u','',$p) ?? '';
    if (str_starts_with($p,'+98')) $p='0'.substr($p,3);
    if (str_starts_with($p,'0098')) $p='0'.substr($p,4);
    return $p;
}
function data_key(): string {
    global $config;
    $raw=(string)($config['data_encryption_key'] ?? '');
    if (strlen($raw)<32) throw new RuntimeException('data_encryption_key باید حداقل ۳۲ کاراکتر باشد.');
    return hash('sha256',$raw,true);
}
function encrypt_nid(string $value): string {
    $iv=random_bytes(12); $tag='';
    $cipher=openssl_encrypt($value,'aes-256-gcm',data_key(),OPENSSL_RAW_DATA,$iv,$tag);
    if ($cipher===false) throw new RuntimeException('خطا در رمزنگاری.');
    return base64_encode($iv.$tag.$cipher);
}
function nid_hash(string $value): string {
    global $config;
    return hash_hmac('sha256',$value,(string)$config['data_encryption_key']);
}
function send_sms(string $phone,string $code): void {
    global $config;
    if (empty($config['smsir_api_key']) || empty($config['smsir_line_number'])) throw new RuntimeException('تنظیمات SMS.ir کامل نیست.');
    if (!function_exists('curl_init')) throw new RuntimeException('افزونه cURL در PHP فعال نیست.');
    $payload=json_encode(['lineNumber'=>(int)$config['smsir_line_number'],'messageText'=>"کد ورود شما به کلاس کاداد: ".$code."\nاین کد تا ۳ دقیقه معتبر است.",'mobiles'=>[$phone],'sendDateTime'=>null],JSON_UNESCAPED_UNICODE);
    $ch=curl_init('https://api.sms.ir/v1/send/bulk');
    curl_setopt_array($ch,[CURLOPT_POST=>true,CURLOPT_RETURNTRANSFER=>true,CURLOPT_HTTPHEADER=>['Content-Type: application/json','Accept: application/json','X-API-KEY: '.$config['smsir_api_key']],CURLOPT_POSTFIELDS=>$payload,CURLOPT_CONNECTTIMEOUT=>10,CURLOPT_TIMEOUT=>20]);
    $body=curl_exec($ch); $status=(int)curl_getinfo($ch,CURLINFO_HTTP_CODE); $err=curl_error($ch); curl_close($ch);
    $result=json_decode((string)$body,true);
    if ($body===false || $status<200 || $status>=300 || !in_array((int)($result['status'] ?? 0),[1,200],true)) {
        error_log('SMS.ir error: '.$err.' HTTP '.$status.' '.substr((string)$body,0,500));
        throw new RuntimeException('ارسال پیامک ناموفق بود. تنظیمات SMS.ir را بررسی کنید.');
    }
}
function current_user(): ?array {
    if (empty($_SESSION['user_id'])) return null;
    $q=db()->prepare('SELECT id,phone,full_name,role,profile_completed FROM users WHERE id=?');
    $q->execute([$_SESSION['user_id']]); $u=$q->fetch();
    return $u ?: null;
}
function need_user(): array {
    $u=current_user();
    if (!$u) go('/login');
    if (!(int)$u['profile_completed']) go('/profile');
    return $u;
}
function class_access(int $id,array $u): ?array {
    $q=db()->prepare('SELECT c.* FROM classes c LEFT JOIN class_members m ON m.class_id=c.id AND m.student_id=? WHERE c.id=? AND (c.teacher_id=? OR m.student_id=?) LIMIT 1');
    $q->execute([$u['id'],$id,$u['id'],$u['id']]); return $q->fetch() ?: null;
}
function safe_url(string $value): ?string {
    $v=filter_var($value,FILTER_VALIDATE_URL);
    if (!$v) return null;
    $scheme=strtolower((string)parse_url($v,PHP_URL_SCHEME));
    return in_array($scheme,['http','https'],true) ? $v : null;
}
function render_login(string $stage='phone',string $error=''): never {
    page_start('ورود'); echo '<main class="auth-card">'.brand().'<h1>'.($stage==='phone'?'ورود به کلاس':'تأیید شماره موبایل').'</h1><p>'.($stage==='phone'?'شماره موبایلت را وارد کن تا کد ورود پیامک شود.':'کد شش‌رقمی پیامک‌شده را وارد کن.').'</p>'; alert_box($error);
    if ($stage==='phone') echo '<form method="post" action="/login/send-code">'.form_token().'<label>شماره موبایل</label><input name="phone" inputmode="tel" placeholder="09123456789" required><button>دریافت کد ورود</button></form>';
    else echo '<form method="post" action="/login/verify">'.form_token().'<label>کد تأیید</label><input name="code" inputmode="numeric" maxlength="6" required><button>تأیید و ادامه</button></form><a class="muted-link" href="/login">تغییر شماره</a>';
    echo '</main>'; page_end(); exit;
}
function render_profile(string $error=''): never {
    page_start('تکمیل مشخصات'); echo '<main class="auth-card">'.brand().'<h1>تکمیل حساب کاربری</h1><p>این فرم فقط در اولین ورود نمایش داده می‌شود.</p>'; alert_box($error);
    echo '<form method="post" action="/profile">'.form_token().'<label>نام و نام خانوادگی</label><input name="full_name" required minlength="2"><label>کد ملی</label><input name="national_id" inputmode="numeric" maxlength="10" required><label>تاریخ تولد</label><input type="date" name="birth_date" required><label>نوع حساب</label><select name="role" required><option value="student">دانش‌آموز</option><option value="teacher">معلم</option></select><button>ذخیره و ورود به پنل</button></form><small>اطلاعات هویتی باید با رضایت و فقط در حد نیاز سامانه دریافت شود.</small></main>'; page_end(); exit;
}
function render_dashboard(array $u): never {
    $sql=$u['role']==='teacher'?'SELECT id,title,join_code FROM classes WHERE teacher_id=? ORDER BY id DESC':'SELECT c.id,c.title,c.join_code FROM classes c JOIN class_members m ON m.class_id=c.id WHERE m.student_id=? ORDER BY c.id DESC';
    $q=db()->prepare($sql); $q->execute([$u['id']]); $classes=$q->fetchAll();
    page_start('پنل'); echo '<main class="shell"><header class="top">'.brand().'<form method="post" action="/logout">'.form_token().'<button class="ghost">خروج</button></form></header><h1>سلام '.e($u['full_name']).'</h1><p class="muted">نقش: '.($u['role']==='teacher'?'معلم':'دانش‌آموز').'</p><section class="classbar"><h2>کلاس فعال</h2>';
    if ($classes) {
        echo '<select id="activeClass" aria-label="انتخاب کلاس">';
        foreach($classes as $i=>$c) echo '<option value="'.(int)$c['id'].'"'.($i===0?' selected':'').'>'.e($c['title']).'</option>';
        echo '</select>';
        if ($u['role']==='teacher') foreach($classes as $c) echo '<small><strong>'.e($c['title']).':</strong> کد عضویت <bdi>'.e($c['join_code']).'</bdi></small>';
    } else echo '<p class="muted">هنوز کلاسی ثبت نشده است.</p>';
    if ($u['role']==='teacher') echo '<form class="inline-form" method="post" action="/classes">'.form_token().'<input name="title" placeholder="نام کلاس جدید" required><button>＋ ساخت کلاس</button></form>';
    else echo '<form class="inline-form" method="post" action="/classes/join">'.form_token().'<input name="join_code" placeholder="کد عضویت کلاس" required><button>عضویت در کلاس</button></form>';
    echo '</section><h2>ابزارهای کلاس</h2><section class="grid">';
    $tiles=$u['role']==='teacher'?[['assignments','لیست تکالیف','M4 5h16v2H4zm0 6h16v2H4zm0 6h10v2H4z'],['students','دانش‌آموزان','M16 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6M8 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6M2 19c0-3 3-5 6-5s6 2 6 5v1H2zm12 1v-1c0-2-1-3-2-4 1-.7 2-1 4-1 3 0 6 2 6 5v1z'],['previous','تکالیف قبلی','M12 3a9 9 0 1 0 9 9h-2a7 7 0 1 1-2-5l-3 3h7V3l-3 3a9 9 0 0 0-6-3'],['submissions','تکالیف حل‌شده','M5 3h14v18H5zm3 5 2 2 4-4 1 1-5 5-3-3z'],['messages','حرف زدن با دانش‌آموز','M3 4h18v13H8l-5 4zm4 4v2h10V8zm0 4v2h7v-2z'],['lesson','برگزاری کلاس امروز','M8 5v14l11-7z']]:[['assignments','تکالیف','M4 5h16v2H4zm0 6h16v2H4zm0 6h10v2H4z'],['messages','حرف زدن با معلم','M3 4h18v13H8l-5 4zm4 4v2h10V8zm0 4v2h7v-2z'],['assignments','فرستادن تکالیف','M5 3h14v18H5zm7 3v8m-3-3 3 3 3-3'],['lesson','باز کردن کلاس امروز','M8 5v14l11-7z']];
    foreach($tiles as $t) echo '<a class="tile action-tile" data-target="'.e($t[0]).'" href="'.($classes?'/classes/'.(int)$classes[0]['id'].'/'.e($t[0]):'#').'"'.(!$classes?' aria-disabled="true"':'').'><svg viewBox="0 0 24 24" aria-hidden="true"><path d="'.e($t[2]).'"/></svg><strong>'.e($t[1]).'</strong></a>';
    echo '</section><footer>کلاس کاداد [آفلاین]</footer></main>';
    if($classes) echo '<script>(()=>{const s=document.getElementById("activeClass");if(!s)return;document.querySelectorAll("[data-target]").forEach(a=>a.href="/classes/"+encodeURIComponent(s.value)+"/"+a.dataset.target);s.addEventListener("change",()=>document.querySelectorAll("[data-target]").forEach(a=>a.href="/classes/"+encodeURIComponent(s.value)+"/"+a.dataset.target));})();</script>';
    page_end(); exit;
}
function workspace_header(string $title,array $cls): void { page_start($title); echo '<main class="shell"><header class="top"><div>'.brand().'<p class="muted">'.e($cls['title']).'</p></div><a class="button secondary-link" href="/">بازگشت به پنل</a></header><h1>'.e($title).'</h1>'; }
function class_post_guard(array $u,int $classId,bool $teacherOnly=false): array {
    $c=class_access($classId,$u);
    if (!$c || ($teacherOnly && (int)$c['teacher_id']!==(int)$u['id'])) { http_response_code(403); exit('دسترسی غیرمجاز'); }
    return $c;
}

$path=parse_url($_SERVER['REQUEST_URI'] ?? '/',PHP_URL_PATH) ?: '/';
$method=$_SERVER['REQUEST_METHOD'] ?? 'GET';

try {
    if ($path==='/' && $method==='GET') { render_dashboard(need_user()); }
    if ($path==='/landing' && $method==='GET') { page_start('کلاس کاداد [آفلاین]'); echo '<main class="shell"><section class="hero">'.brand().'<h1>یادگیری، حتی بعد از پایان کلاس</h1><p>معلم محتوا و تکالیف را قرار می‌دهد و دانش‌آموز هر زمان فرصت داشت آن‌ها را می‌بیند و پاسخ می‌دهد.</p><a class="button" href="/login">ورود به پنل</a></section></main>'; page_end(); exit; }
    if ($path==='/login' && $method==='GET') render_login('phone');
    if ($path==='/login/send-code' && $method==='POST') {
        post_only(); $phone=phone_normalize((string)($_POST['phone'] ?? ''));
        if (!preg_match('/^09\d{9}$/',$phone)) render_login('phone','شماره موبایل معتبر نیست.');
        $q=db()->prepare('SELECT COUNT(*) FROM otp_codes WHERE phone=? AND created_at>DATE_SUB(NOW(),INTERVAL 10 MINUTE)'); $q->execute([$phone]);
        if ((int)$q->fetchColumn()>=3) render_login('phone','تعداد درخواست زیاد است؛ بعداً تلاش کنید.');
        $code=(string)random_int(100000,999999); $hash=hash_hmac('sha256',$phone.':'.$code,(string)$config['session_secret']);
        $q=db()->prepare('INSERT INTO otp_codes(phone,code_hash,expires_at) VALUES(?,?,DATE_ADD(NOW(),INTERVAL 3 MINUTE))'); $q->execute([$phone,$hash]);
        try { send_sms($phone,$code); } catch(Throwable $ex) { error_log($ex->getMessage()); render_login('phone','ارسال پیامک ناموفق بود. تنظیمات SMS.ir را بررسی کنید.'); }
        $_SESSION['pending_phone']=$phone; render_login('code');
    }
    if ($path==='/login/verify' && $method==='POST') {
        post_only(); $phone=(string)($_SESSION['pending_phone'] ?? ''); $code=preg_replace('/\D/','',(string)($_POST['code'] ?? ''));
        if (!$phone || !preg_match('/^\d{6}$/',$code)) render_login('phone','ابتدا شماره موبایل را وارد کنید.');
        $q=db()->prepare('SELECT * FROM otp_codes WHERE phone=? AND consumed_at IS NULL AND expires_at>NOW() ORDER BY id DESC LIMIT 1'); $q->execute([$phone]); $otp=$q->fetch();
        if (!$otp || (int)$otp['attempts']>=5) render_login('code','کد منقضی شده است؛ دوباره درخواست بدهید.');
        $expected=hash_hmac('sha256',$phone.':'.$code,(string)$config['session_secret']);
        if (!hash_equals($otp['code_hash'],$expected)) { db()->prepare('UPDATE otp_codes SET attempts=attempts+1 WHERE id=?')->execute([$otp['id']]); render_login('code','کد واردشده صحیح نیست.'); }
        db()->prepare('UPDATE otp_codes SET consumed_at=NOW() WHERE id=?')->execute([$otp['id']]);
        $q=db()->prepare('SELECT id,profile_completed FROM users WHERE phone=?'); $q->execute([$phone]); $user=$q->fetch();
        if (!$user) { db()->prepare('INSERT INTO users(phone) VALUES(?)')->execute([$phone]); $user=['id'=>(int)db()->lastInsertId(),'profile_completed'=>0]; }
        session_regenerate_id(true); $_SESSION['user_id']=(int)$user['id']; unset($_SESSION['pending_phone']); go(!empty($user['profile_completed'])?'/':'/profile');
    }
    if ($path==='/profile' && $method==='GET') { $u=current_user(); if(!$u)go('/login'); if($u['profile_completed'])go('/'); render_profile(); }
    if ($path==='/profile' && $method==='POST') {
        post_only(); $u=current_user(); if(!$u)go('/login'); if($u['profile_completed'])go('/');
        $name=trim((string)($_POST['full_name'] ?? '')); $nid=preg_replace('/\D/','',(string)($_POST['national_id'] ?? '')); $birth=(string)($_POST['birth_date'] ?? ''); $role=(string)($_POST['role'] ?? 'student');
        if(!in_array($role,['teacher','student'],true))$role='student';
        $date=DateTime::createFromFormat('!Y-m-d',$birth);
        if(mb_strlen($name)<2 || !preg_match('/^\d{10}$/',$nid) || !$date || $date->format('Y-m-d')!==$birth) render_profile('اطلاعات واردشده معتبر نیست.');
        try { $q=db()->prepare('UPDATE users SET full_name=?,national_id_enc=?,national_id_hash=?,birth_date=?,role=?,profile_completed=1 WHERE id=?'); $q->execute([$name,encrypt_nid($nid),nid_hash($nid),$birth,$role,$u['id']]); }
        catch(PDOException $ex) { if($ex->getCode()==='23000')render_profile('این کد ملی قبلاً ثبت شده است.'); throw $ex; }
        go('/');
    }
    if ($path==='/logout' && $method==='POST') { post_only(); $_SESSION=[]; session_destroy(); go('/login'); }
    if ($path==='/classes' && $method==='POST') {
        post_only(); $u=need_user(); if($u['role']!=='teacher'){http_response_code(403);exit('دسترسی غیرمجاز');}
        $title=mb_substr(trim((string)($_POST['title'] ?? '')),0,120); if($title!==''){ $q=db()->prepare('INSERT INTO classes(teacher_id,title,join_code) VALUES(?,?,?)'); $q->execute([$u['id'],$title,strtoupper(bin2hex(random_bytes(5)))]); } go('/');
    }
    if ($path==='/classes/join' && $method==='POST') {
        post_only(); $u=need_user(); if($u['role']!=='student'){http_response_code(403);exit('دسترسی غیرمجاز');}
        $q=db()->prepare('SELECT id FROM classes WHERE join_code=?'); $q->execute([strtoupper(trim((string)($_POST['join_code'] ?? '')))]); $c=$q->fetch(); if(!$c){http_response_code(404);exit('کد کلاس پیدا نشد.');}
        db()->prepare('INSERT IGNORE INTO class_members(class_id,student_id) VALUES(?,?)')->execute([$c['id'],$u['id']]); go('/');
    }

    if (preg_match('#^/classes/(\d+)/(assignments|previous|students|lesson|submissions|messages)$#',$path,$m) && $method==='GET') {
        $u=need_user(); $cid=(int)$m[1]; $kind=$m[2]; $cls=class_post_guard($u,$cid,$kind==='students'||$kind==='submissions');
        $titles=['assignments'=>'تکالیف','previous'=>'تکالیف قبلی','students'=>'دانش‌آموزان','lesson'=>'کلاس امروز','submissions'=>'تکالیف ارسال‌شده','messages'=>'گفت‌وگو'];
        workspace_header($titles[$kind],$cls);
        if($kind==='assignments'||$kind==='previous'){
            if($kind==='assignments'&&$u['role']==='teacher') echo '<section class="panel"><h2>ساخت تکلیف جدید</h2><form method="post" action="/classes/'.$cid.'/assignments">'.form_token().'<label>عنوان تکلیف</label><input name="title" maxlength="180" required><label>توضیحات و دستورالعمل</label><textarea name="instructions" rows="4"></textarea><label>مهلت (اختیاری)</label><input type="datetime-local" name="due_at"><button>ثبت تکلیف</button></form></section>';
            $sql='SELECT a.*,u.full_name AS teacher_name FROM assignments a JOIN users u ON u.id=a.teacher_id WHERE a.class_id=?';
            if($kind==='previous')$sql.=' AND (a.due_at<NOW() OR a.created_at<DATE_SUB(NOW(),INTERVAL 14 DAY))';
            $sql.=' ORDER BY a.created_at DESC'; $q=db()->prepare($sql);$q->execute([$cid]);$rows=$q->fetchAll();echo '<div class="stack">';
            foreach($rows as $a){echo '<article class="panel"><h2>'.e($a['title']).'</h2><p>'.nl2br(e($a['instructions'] ?: 'بدون توضیحات')).'</p><small>ایجاد: '.e($a['created_at']).($a['due_at']?' · مهلت: '.e($a['due_at']):'').'</small>';
                if($u['role']==='student')echo '<form method="post" action="/assignments/'.(int)$a['id'].'/submit">'.form_token().'<label>پاسخ شما</label><textarea name="answer_text" rows="3" placeholder="پاسخ را بنویسید"></textarea><label>لینک فایل پاسخ (اختیاری)</label><input name="attachment_url" type="url" placeholder="https://..."><a class="muted-link" href="https://picofile.com" target="_blank" rel="noopener">بارگذاری فایل در Picofile</a><button>ارسال پاسخ</button></form>';
                echo '</article>';}
            if(!$rows)echo '<p class="muted">هنوز تکلیفی ثبت نشده است.</p>';echo '</div>';
        } elseif($kind==='students'){
            $q=db()->prepare('SELECT u.id,u.full_name,u.phone,m.joined_at FROM class_members m JOIN users u ON u.id=m.student_id WHERE m.class_id=? ORDER BY u.full_name');$q->execute([$cid]);$rows=$q->fetchAll();
            echo '<section class="panel"><h2>افزودن دانش‌آموز</h2><p class="muted">دانش‌آموز باید قبلاً حساب کاربری ساخته و پروفایلش را تکمیل کرده باشد.</p><form method="post" action="/classes/'.$cid.'/students">'.form_token().'<label>کد ملی دانش‌آموز</label><input name="national_id" inputmode="numeric" maxlength="10" required><button>افزودن به کلاس</button></form></section><section class="panel"><h2>فهرست دانش‌آموزان ('.count($rows).')</h2><div class="table-wrap"><table><thead><tr><th>نام</th><th>شماره موبایل</th><th>تاریخ عضویت</th></tr></thead><tbody>';
            foreach($rows as $s)echo '<tr><td>'.e($s['full_name']).'</td><td>'.e($s['phone']).'</td><td>'.e($s['joined_at']).'</td></tr>';echo '</tbody></table></div></section>';
        } elseif($kind==='lesson'){
            if($u['role']==='teacher')echo '<section class="panel"><h2>افزودن محتوای جلسه</h2><p class="muted">فایل را در Picofile بارگذاری کنید و لینک قابل‌دسترسی آن را اینجا قرار دهید.</p><a class="button secondary-link" href="https://picofile.com" target="_blank" rel="noopener">رفتن به Picofile برای آپلود فایل</a><form method="post" action="/classes/'.$cid.'/lesson">'.form_token().'<label>عنوان</label><input name="title" required><label>نوع محتوا</label><select name="resource_type"><option value="video">ویدئو</option><option value="pdf">PDF</option><option value="image">عکس</option><option value="audio">صوت</option><option value="other">سایر</option></select><label>لینک فایل</label><input type="url" name="resource_url" placeholder="https://..." required><button>افزودن به کلاس امروز</button></form></section>';
            $q=db()->prepare('SELECT * FROM lesson_resources WHERE class_id=? ORDER BY created_at DESC');$q->execute([$cid]);$rows=$q->fetchAll();echo '<div class="resource-grid">';
            foreach($rows as $r){$url=e($r['resource_url']);echo '<article class="panel"><h2>'.e($r['title']).'</h2>';
                if($r['resource_type']==='video')echo '<video controls preload="metadata" src="'.$url.'"></video>';
                elseif($r['resource_type']==='audio')echo '<audio controls preload="none" src="'.$url.'"></audio>';
                elseif($r['resource_type']==='image')echo '<a href="'.$url.'" target="_blank" rel="noopener"><img class="resource-image" src="'.$url.'" alt="'.e($r['title']).'"></a>';
                elseif($r['resource_type']==='pdf')echo '<iframe class="pdf-frame" src="'.$url.'" title="'.e($r['title']).'"></iframe>';
                echo '<a class="button" href="'.$url.'" target="_blank" rel="noopener">باز کردن / دانلود فایل</a></article>';}
            if(!$rows)echo '<p class="muted">هنوز محتوایی برای این جلسه قرار نگرفته است.</p>';echo '</div>';
        } elseif($kind==='submissions'){
            $q=db()->prepare('SELECT s.*,a.title AS assignment_title,u.full_name AS student_name FROM submissions s JOIN assignments a ON a.id=s.assignment_id JOIN users u ON u.id=s.student_id WHERE a.class_id=? ORDER BY s.submitted_at DESC');$q->execute([$cid]);$rows=$q->fetchAll();echo '<section class="panel"><h2>پاسخ‌های دریافت‌شده</h2>';
            foreach($rows as $s)echo '<article class="submission"><strong>'.e($s['student_name']).'</strong> · '.e($s['assignment_title']).'<p>'.nl2br(e($s['answer_text'] ?: 'پاسخ متنی ندارد.')).'</p>'.($s['attachment_url']?'<a href="'.e($s['attachment_url']).'" target="_blank" rel="noopener">مشاهده فایل پیوست</a>':'').'<small>'.e($s['submitted_at']).'</small></article>';
            if(!$rows)echo '<p class="muted">هنوز پاسخی ارسال نشده است.</p>';echo '</section>';
        } elseif($kind==='messages'){
            if($u['role']==='teacher'){$q=db()->prepare('SELECT u.id,u.full_name FROM class_members m JOIN users u ON u.id=m.student_id WHERE m.class_id=? ORDER BY u.full_name');$q->execute([$cid]);$peers=$q->fetchAll();}
            else{$q=db()->prepare('SELECT id,full_name FROM users WHERE id=?');$q->execute([$cls['teacher_id']]);$peers=$q->fetchAll();}
            $to=(int)($_GET['to'] ?? ($peers[0]['id'] ?? 0));if(!array_filter($peers,fn($p)=>(int)$p['id']===$to)){http_response_code(403);exit('گیرنده نامعتبر است.');}
            echo '<section class="panel"><div class="peer-list">';foreach($peers as $p)echo '<a class="'.((int)$p['id']===$to?'active':'').'" href="/classes/'.$cid.'/messages?to='.(int)$p['id'].'">'.e($p['full_name']).'</a>';echo '</div>';
            $q=db()->prepare('SELECT m.*,u.full_name AS sender_name FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.class_id=? AND ((m.sender_id=? AND m.recipient_id=?) OR (m.sender_id=? AND m.recipient_id=?)) ORDER BY m.created_at ASC LIMIT 200');$q->execute([$cid,$u['id'],$to,$to,$u['id']]);$msgs=$q->fetchAll();echo '<div class="chat">';
            foreach($msgs as $msg)echo '<div class="bubble '.((int)$msg['sender_id']===(int)$u['id']?'mine':'').'"><strong>'.e($msg['sender_name']).'</strong><p>'.nl2br(e($msg['body'])).'</p><small>'.e($msg['created_at']).'</small></div>';
            if(!$msgs)echo '<p class="muted">هنوز پیامی در این گفت‌وگو نیست.</p>';echo '</div><form method="post" action="/classes/'.$cid.'/messages">'.form_token().'<input type="hidden" name="recipient_id" value="'.$to.'"><label>پیام جدید</label><textarea name="body" rows="3" maxlength="4000" required></textarea><button>ارسال پیام</button></form></section>';
        }
        page_end();exit;
    }

    if (preg_match('#^/classes/(\d+)/(assignments|students|lesson|messages)$#',$path,$m) && $method==='POST') {
        post_only();$u=need_user();$cid=(int)$m[1];$kind=$m[2];$cls=class_post_guard($u,$cid,in_array($kind,['assignments','students','lesson'],true));
        if($kind==='assignments'){
            $title=mb_substr(trim((string)($_POST['title']??'')),0,180);$instructions=mb_substr(trim((string)($_POST['instructions']??'')),0,10000);$due=trim((string)($_POST['due_at']??''));$dueAt=$due?str_replace('T',' ',$due).':00':null;
            if($title===''){http_response_code(400);exit('عنوان تکلیف الزامی است.');}
            db()->prepare('INSERT INTO assignments(class_id,teacher_id,title,instructions,due_at) VALUES(?,?,?,?,?)')->execute([$cid,$u['id'],$title,$instructions?:null,$dueAt]);go('/classes/'.$cid.'/assignments');
        }
        if($kind==='students'){
            $nid=preg_replace('/\D/','',(string)($_POST['national_id']??''));if(!preg_match('/^\d{10}$/',$nid)){http_response_code(400);exit('کد ملی باید ۱۰ رقم باشد.');}
            $q=db()->prepare('SELECT id,role,profile_completed FROM users WHERE national_id_hash=?');$q->execute([nid_hash($nid)]);$s=$q->fetch();
            if(!$s||$s['role']!=='student'||!(int)$s['profile_completed']){http_response_code(404);exit('دانش‌آموزی با این کد ملی پیدا نشد.');}
            db()->prepare('INSERT IGNORE INTO class_members(class_id,student_id) VALUES(?,?)')->execute([$cid,$s['id']]);go('/classes/'.$cid.'/students');
        }
        if($kind==='lesson'){
            $title=mb_substr(trim((string)($_POST['title']??'')),0,180);$url=safe_url((string)($_POST['resource_url']??''));$type=(string)($_POST['resource_type']??'other');if(!in_array($type,['video','pdf','image','audio','other'],true))$type='other';
            if(!$title||!$url){http_response_code(400);exit('عنوان و لینک معتبر http/https لازم است.');}
            db()->prepare('INSERT INTO lesson_resources(class_id,teacher_id,title,resource_type,resource_url) VALUES(?,?,?,?,?)')->execute([$cid,$u['id'],$title,$type,$url]);go('/classes/'.$cid.'/lesson');
        }
        if($kind==='messages'){
            $to=(int)($_POST['recipient_id']??0);$valid=false;
            if((int)$u['id']===(int)$cls['teacher_id']){$q=db()->prepare('SELECT 1 FROM class_members WHERE class_id=? AND student_id=?');$q->execute([$cid,$to]);$valid=(bool)$q->fetchColumn();}
            else $valid=$to===(int)$cls['teacher_id'];
            $body=mb_substr(trim((string)($_POST['body']??'')),0,4000);if(!$valid||!$body){http_response_code(400);exit('گیرنده یا متن پیام معتبر نیست.');}
            db()->prepare('INSERT INTO messages(class_id,sender_id,recipient_id,body) VALUES(?,?,?,?)')->execute([$cid,$u['id'],$to,$body]);go('/classes/'.$cid.'/messages?to='.$to);
        }
    }
    if (preg_match('#^/assignments/(\d+)/submit$#',$path,$m) && $method==='POST') {
        post_only();$u=need_user();if($u['role']!=='student'){http_response_code(403);exit('دسترسی غیرمجاز');}
        $q=db()->prepare('SELECT a.id,a.class_id FROM assignments a JOIN class_members m ON m.class_id=a.class_id AND m.student_id=? WHERE a.id=?');$q->execute([$u['id'],(int)$m[1]]);$a=$q->fetch();if(!$a){http_response_code(404);exit('تکلیف پیدا نشد.');}
        $answer=mb_substr(trim((string)($_POST['answer_text']??'')),0,10000);$url=trim((string)($_POST['attachment_url']??''))?safe_url((string)$_POST['attachment_url']):null;
        if(!$answer&&!$url){http_response_code(400);exit('پاسخ متنی یا لینک فایل وارد کنید.');}
        db()->prepare('INSERT INTO submissions(assignment_id,student_id,answer_text,attachment_url) VALUES(?,?,?,?)')->execute([$a['id'],$u['id'],$answer?:null,$url]);go('/classes/'.$a['class_id'].'/assignments');
    }
    http_response_code(404);echo 'صفحه پیدا نشد.';
} catch(Throwable $ex) {
    error_log((string)$ex);http_response_code(500);
    echo (!empty($config['debug'])?'خطای برنامه: '.e($ex->getMessage()):'خطای داخلی سرور');
}
