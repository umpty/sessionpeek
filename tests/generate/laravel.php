<?php
$out = $argv[1];
chdir('/app');
require '/app/vendor/autoload.php';

$keyBytes = random_bytes(32);
$key = 'base64:' . base64_encode($keyBytes);
putenv("APP_KEY=$key");
$_ENV['APP_KEY'] = $key;
$_SERVER['APP_KEY'] = $key;
putenv('SESSION_DRIVER=file');
$_ENV['SESSION_DRIVER'] = 'file';

$app = require '/app/bootstrap/app.php';
$kernel = $app->make(Illuminate\Contracts\Http\Kernel::class);

$rows = [];
for ($i = 0; $i < 30; $i++) {
    $response = $kernel->handle(Illuminate\Http\Request::create('/', 'GET'));
    foreach ($response->headers->getCookies() as $cookie) {
        $line = (string) $cookie;
        $rows[] = ['format' => 'laravel', 'name' => $cookie->getName(), 'value' => $line, 'cipher' => 'aes-256-cbc'];
    }
    $kernel->terminate(Illuminate\Http\Request::create('/'), $response);
}

foreach (['aes-256-gcm', 'aes-128-cbc'] as $cipher) {
    $bytes = random_bytes($cipher === 'aes-128-cbc' ? 16 : 32);
    $crypt = new Illuminate\Encryption\Encrypter($bytes, $cipher);
    for ($i = 0; $i < 10; $i++) {
        $rows[] = ['format' => 'laravel', 'name' => 'prefs', 'cipher' => $cipher,
            'value' => 'prefs=' . rawurlencode($crypt->encrypt('theme-' . $i, false))];
    }
}
file_put_contents("$out/laravel.jsonl", implode("\n", array_map(fn($r) => json_encode($r, JSON_UNESCAPED_SLASHES), $rows)) . "\n");
echo "written " . count($rows) . " " . $app->version() . "\n";
