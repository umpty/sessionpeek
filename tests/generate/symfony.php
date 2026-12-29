<?php
require '/app/vendor/autoload.php';

use Symfony\Component\Security\Core\Signature\SignatureHasher;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Http\RememberMe\RememberMeDetails;
use Symfony\Component\PropertyAccess\PropertyAccess;

$rows = [];
for ($i = 0; $i < 20; $i++) {
    $secret = $i % 5 === 0 ? 'secret' : "fake-symfony-key-$i";
    $user = new InMemoryUser("user$i", "fake-password-$i", ['ROLE_USER']);
    $hasher = new SignatureHasher(PropertyAccess::createPropertyAccessor(), ['password'], $secret);
    $expires = time() + 86400 * 30;
    $hash = $hasher->computeSignatureHash($user, $expires);
    $details = new RememberMeDetails($user->getUserIdentifier(), $expires, $hash);
    $rows[] = ['format' => 'symfony', 'value' => $details->toString(), 'secret' => $secret];
}
file_put_contents($argv[1] . '/symfony.jsonl', implode("\n", array_map(fn ($r) => json_encode($r), $rows)) . "\n");
echo 'written ' . count($rows) . "\n";
