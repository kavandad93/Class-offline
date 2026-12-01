<?php
declare(strict_types=1);
require __DIR__ . '/app/bootstrap.php';
$page = $_GET['page'] ?? 'dashboard';
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (($_POST['action'] ?? '') === 'send_otp') {
        $phone = normalize_phone((string)($_POST['phone'] ?? ''));
        $error = request_otp($phone);
        if ($error === '') redirect('/?page=verify');
    } elseif (($_POST['action'] ?? '') === 'verify_otp') {
        $phone = normalize_phone((string)($_POST['phone'] ?? ''));
        if (verify_otp($phone, trim((string)($_POST['code'] ?? '')))) {
            $q = db()->prepare('INSERT INTO users(phone) VALUES(?) ON DUPLICATE KEY UPDATE phone=VALUES(phone)');
            $q->execute([$phone]);
            $q = db()->prepare('SELECT id,profile_completed FROM users WHERE phone=?');
            $q->execute([$phone]); $u = $q->fetch();
            session_regenerate_id(true); $_SESSION['user_id'] = $u['id'];
            redirect((int)$u['profile_completed'] ? '/' : '/?page=profile');
        }
        $error = 'کد واردشده نادرست یا منقضی شده است.';
    } elseif (($_POST['action'] ?? '') === 'save_profile') {
        $user = current_user();
        if (!$user) redirect('/?page=login');
        $name = trim((string)($_POST['full_name'] ?? ''));
        $nid = preg_replace('/\D/', '', (string)($_POST['national_id'] ?? ''));
        $birth = (string)($_POST['birth_date'] ?? '');
        $role = in_array($_POST['role'] ?? '', ['teacher','student'], true) ? $_POST['role'] : 'student';
        if (mb_strlen($name) < 2 || !preg_match('/^\d{10}$/', $nid) || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $birth)) {
            $error = 'اطلاعات واردشده معتبر نیست.';
        } else {
            $q = db()->prepare('UPDATE users SET full_name=?,national_id_enc=?,national_id_hash=?,birth_date=?,role=?,profile_completed=1 WHERE id=?');
            try { $q->execute([$name, encrypt_value($nid), national_id_hash($nid), $birth, $role, $user['id']]); redirect('/'); }
            catch (PDOException $ex) { $error = 'این کد ملی قبلاً در سامانه ثبت شده است.'; }
        }
    }
}
$user = current_user();
if ($page === 'logout') { $_SESSION = []; session_destroy(); redirect('/?page=login'); }
function header_ui(string $title): void { echo '<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'.e($title).' | کلاس کاداد</title><link rel="stylesheet" href="/assets/css/app.css"></head><body><main class="shell">'; }
function footer_ui(): void { echo '</main></body></html>'; }
if (!$user && !in_array($page, ['login','verify'], true)) redirect('/?page=login');
if ($user && (int)$user['profile_completed'] && in_array($page,['login','verify'],true)) redirect('/');
if ($page === 'login') {
 header_ui('ورود'); echo '<section class="auth"><div class="brand"><b>کلاس کاداد</b><span>آفلاین</span></div><h1>ورود به کلاس</h1><p>شماره موبایلت را وارد کن تا کد ورود برایت پیامک شود.</p>';
 if($error) echo '<div class="alert">'.e($error).'</div>';
 echo '<form method="post"><input type="hidden" name="csrf" value="'.e(csrf_token()).'"><input type="hidden" name="action" value="send_otp"><label>شماره موبایل</label><input name="phone" inputmode="tel" placeholder="09123456789" required><button>دریافت کد ورود</button></form></section>';
} elseif ($page === 'verify') {
 header_ui('تأیید شماره'); echo '<section class="auth"><h1>تأیید شماره موبایل</h1><p>کد پیامک‌شده را وارد کن.</p>';
 if($error) echo '<div class="alert">'.e($error).'</div>';
 echo '<form method="post"><input type="hidden" name="csrf" value="'.e(csrf_token()).'"><input type="hidden" name="action" value="verify_otp"><input type="hidden" name="phone" value="'.e($_SESSION['otp_phone'] ?? '').'"><label>کد شش‌رقمی</label><input name="code" inputmode="numeric" maxlength="6" required><button>تأیید و ادامه</button></form></section>';
} elseif ($page === 'profile') {
 $u = current_user(); if (!$u) redirect('/?page=login');
 header_ui('تکمیل مشخصات'); echo '<section class="auth"><h1>تکمیل حساب کاربری</h1><p>این مرحله فقط در اولین ورود انجام می‌شود.</p>';
 if($error) echo '<div class="alert">'.e($error).'</div>';
 echo '<form method="post"><input type="hidden" name="csrf" value="'.e(csrf_token()).'"><input type="hidden" name="action" value="save_profile"><label>نام و نام خانوادگی</label><input name="full_name" required><label>کد ملی</label><input name="national_id" inputmode="numeric" maxlength="10" required><label>تاریخ تولد</label><input type="date" name="birth_date" required><label>نوع حساب</label><select name="role" required><option value="student">دانش‌آموز</option><option value="teacher">معلم</option></select><button>ذخیره و ورود به پنل</button></form><small>اطلاعات هویتی فقط برای اهداف ضروری سامانه نگهداری می‌شود.</small></section>';
} else {
 $u = require_login(); header_ui('پنل اصلی');
 echo '<header class="top"><div class="brand"><b>کلاس کاداد</b><span>آفلاین</span></div><div>'.e($u['full_name']).' · <a href="/?page=logout">خروج</a></div></header>';
 echo '<h1>پنل اصلی</h1><p class="muted">برای شروع، کلاس موردنظر را انتخاب کن.</p><section class="classbar"><label for="class">کلاس فعال</label><select id="class"><option>هنوز کلاسی عضو نیستی</option></select><button class="secondary" type="button" onclick="alert(\'بخش مدیریت کلاس در مرحله بعد فعال می‌شود.\')">＋ ایجاد / عضویت در کلاس</button></section>';
 $tiles = (($u['role'] ?? 'student') === 'teacher') ? [['assignments','لیست تکالیف','▤'],['students','دانش‌آموزان','♙'],['previous','تکالیف قبلی','◷'],['solved','تکالیف حل‌شده','✓'],['messages','حرف زدن با دانش‌آموز','✉'],['lesson','برگزاری کلاس امروز','▶']] : [['assignments','تکالیف','▤'],['messages','حرف زدن با معلم','✉'],['submit','فرستادن تکالیف','⇧'],['lesson','باز کردن کلاس امروز','▶']];
 echo '<section class="grid">';
 foreach($tiles as [$key,$label,$icon]) echo '<a class="tile" href="#" onclick="alert(\'این بخش در مرحله بعد پیاده‌سازی می‌شود.\');return false;"><span class="tile-icon">'.$icon.'</span><strong>'.$label.'</strong></a>';
 echo '</section><footer>کلاس کاداد [آفلاین] · نسخه آغازین</footer>';
}
footer_ui();
