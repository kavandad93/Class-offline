<?php
declare(strict_types=1);

function send_smsir_otp(string $phone, string $code): bool {
    global $config;
    $sms = $config['smsir'];
    if (empty($sms['api_key']) || empty($sms['template_id'])) return false;
    $payload = json_encode([
        'mobile' => $phone,
        'templateId' => (int)$sms['template_id'],
        'parameters' => [['name' => 'Code', 'value' => $code]],
    ], JSON_UNESCAPED_UNICODE);
    $ch = curl_init($sms['verify_url']);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => $payload,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json', 'x-api-key: ' . $sms['api_key']],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 8,
        CURLOPT_TIMEOUT => 15,
    ]);
    $response = curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    return $response !== false && $status >= 200 && $status < 300;
}
function request_otp(string $phone): string {
    if (!preg_match('/^09\d{9}$/', $phone)) return 'شماره موبایل معتبر نیست.';
    $pdo = db();
    $q = $pdo->prepare('SELECT COUNT(*) FROM otp_codes WHERE phone=? AND created_at > DATE_SUB(NOW(), INTERVAL 10 MINUTE)');
    $q->execute([$phone]);
    if ((int)$q->fetchColumn() >= 3) return 'تعداد درخواست زیاد است؛ کمی بعد دوباره تلاش کنید.';
    $code = (string)random_int(100000, 999999);
    $hash = hash_hmac('sha256', $phone . ':' . $code, $_SESSION['otp_secret'] ?? session_id());
    $q = $pdo->prepare('INSERT INTO otp_codes(phone,code_hash,expires_at) VALUES(?,?,DATE_ADD(NOW(), INTERVAL 3 MINUTE))');
    $q->execute([$phone, $hash]);
    if (!send_smsir_otp($phone, $code)) return 'ارسال پیامک انجام نشد. تنظیمات SMS.ir را بررسی کنید.';
    $_SESSION['otp_phone'] = $phone;
    return '';
}
function verify_otp(string $phone, string $code): bool {
    $pdo = db();
    $q = $pdo->prepare('SELECT * FROM otp_codes WHERE phone=? AND consumed_at IS NULL AND expires_at>NOW() ORDER BY id DESC LIMIT 1');
    $q->execute([$phone]);
    $row = $q->fetch();
    if (!$row || (int)$row['attempts'] >= 5) return false;
    $hash = hash_hmac('sha256', $phone . ':' . $code, $_SESSION['otp_secret'] ?? session_id());
    if (!hash_equals($row['code_hash'], $hash)) {
        $pdo->prepare('UPDATE otp_codes SET attempts=attempts+1 WHERE id=?')->execute([$row['id']]);
        return false;
    }
    $pdo->prepare('UPDATE otp_codes SET consumed_at=NOW() WHERE id=?')->execute([$row['id']]);
    return true;
}
function current_user(): ?array {
    if (empty($_SESSION['user_id'])) return null;
    $q = db()->prepare('SELECT id,phone,full_name,role,profile_completed FROM users WHERE id=?');
    $q->execute([$_SESSION['user_id']]);
    return $q->fetch() ?: null;
}
function require_login(): array {
    $user = current_user();
    if (!$user) redirect('/?page=login');
    if (!(int)$user['profile_completed']) redirect('/?page=profile');
    return $user;
}
