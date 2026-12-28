set -e
cd / && composer create-project laravel/laravel /app --no-interaction --no-progress --prefer-dist 2>&1 | tail -3
php /gen/laravel.php /out
