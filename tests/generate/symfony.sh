set -e
cd / && composer create-project symfony/skeleton /app --no-interaction --no-progress --prefer-dist 2>&1 | tail -2
cd /app && composer require --no-interaction --no-progress symfony/security-http symfony/security-core symfony/http-foundation 2>&1 | tail -2
composer show symfony/security-http | grep versions
php /gen/symfony.php /out
