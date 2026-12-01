<?php
declare(strict_types=1);

function db(): PDO {
    static $pdo = null;
    global $config;
    if ($pdo instanceof PDO) return $pdo;
    $d = $config['db'];
    $dsn = "mysql:host={$d['host']};port={$d['port']};dbname={$d['name']};charset={$d['charset']}";
    $pdo = new PDO($dsn, $d['user'], $d['pass'], [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
    return $pdo;
}
function e(?string $value): string { return htmlspecialchars($value ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function csrf_token(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}
function csrf_check(): void {
    if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) {
        http_response_code(419); exit('درخواست نامعتبر است؛ صفحه را تازه‌سازی کنید.');
    }
}
function redirect(string $to): never { header('Location: ' . $to); exit; }
function normalize_phone(string $phone): string {
    $phone = preg_replace('/[\s\-]/u', '', $phone);
    if (str_starts_with($phone, '+98')) $phone = '0' . substr($phone, 3);
    if (str_starts_with($phone, '0098')) $phone = '0' . substr($phone, 4);
    return $phone;
}
function national_id_hash(string $value): string {
    global $config;
    return hash_hmac('sha256', $value, $config['app']['lookup_key']);
}
function encrypt_value(string $value): string {
    global $config;
    $key = hash('sha256', $config['app']['app_key'], true);
    $iv = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($value, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    if ($cipher === false) throw new RuntimeException('Encryption failed');
    return base64_encode($iv . $tag . $cipher);
}
