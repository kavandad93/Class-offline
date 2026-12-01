<?php
declare(strict_types=1);

return [
    'app' => [
        'name' => 'کلاس کاداد',
        'env' => 'production',
        'base_url' => 'https://example.com',
        // Generate two independent random 32+ byte secrets. Never commit real values.
        'app_key' => 'REPLACE_WITH_RANDOM_SECRET_FOR_ENCRYPTION',
        'lookup_key' => 'REPLACE_WITH_ANOTHER_RANDOM_SECRET_FOR_HMAC',
        'session_name' => 'KADAD_OFFLINE',
    ],
    'db' => [
        'host' => '127.0.0.1',
        'port' => 3306,
        'name' => 'class_offline',
        'user' => 'DB_USER',
        'pass' => 'DB_PASSWORD',
        'charset' => 'utf8mb4',
    ],
    'smsir' => [
        'api_key' => 'SMSIR_API_KEY',
        'template_id' => 0,
        'verify_url' => 'https://api.sms.ir/v1/send/verify',
    ],
];
