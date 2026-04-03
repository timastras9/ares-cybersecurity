FROM php:8.1-apache
RUN docker-php-ext-install mysqli pdo pdo_mysql
RUN a2enmod rewrite
COPY . /var/www/html/
RUN chmod -R 755 /var/www/html && chmod 666 /var/www/html/flag.txt
