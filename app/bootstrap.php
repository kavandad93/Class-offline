<?php
declare(strict_types=1);

$configPath = dirname(__DIR__) . '/config/config.php';
if (!is_file($configPath)) {
    http_response_code(500);
    exit('ابتدا config/config.example.php را به config/config.php کپی و تنظیم کنید.');
}
$config = require $configPath;

if (($config['app']['env'] ?? 'production') === 'production') {
    ini_set('display_errors', '0');
    error_reporting(E_ALL);
}
session_name($config['app']['session_name'] ?? 'KADAD_OFFLINE');
session_set_cookie_params([
    'lifetime' => 0, 'path' => '/', 'secure' => true,
    'httponly' => true, 'samesite' => 'Lax'
]);
if (session_status() !== PHP_SESSION_ACTIVE) session_start();

require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/auth.php';
