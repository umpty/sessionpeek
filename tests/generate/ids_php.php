<?php
$rows = [];
foreach ([[26, 5], [32, 4]] as [$length, $bits]) {
    ini_set('session.sid_length', (string) $length);
    ini_set('session.sid_bits_per_character', (string) $bits);
    for ($i = 0; $i < 500; $i++) {
        $rows[] = json_encode(['format' => 'id-php', 'value' => session_create_id()]);
    }
}
file_put_contents($argv[1] . '/ids-php.jsonl', implode("\n", $rows) . "\n");
echo 'written ' . count($rows) . "\n";
