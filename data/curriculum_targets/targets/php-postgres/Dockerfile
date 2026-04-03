FROM php:8.1-apache
RUN apt-get update && apt-get install -y libpq-dev && docker-php-ext-install pgsql pdo_pgsql
COPY sqli_pg.php /var/www/html/sqli.php
COPY index.html /var/www/html/index.html
