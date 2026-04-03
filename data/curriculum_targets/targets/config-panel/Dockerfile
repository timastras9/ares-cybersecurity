FROM php:8.1-apache
RUN docker-php-ext-install mysqli && a2enmod rewrite
RUN echo "allow_url_include = On" > /usr/local/etc/php/conf.d/ares.ini
COPY . /var/www/html/
RUN chmod -R 755 /var/www/html && chmod 666 /var/www/html/flag.txt
