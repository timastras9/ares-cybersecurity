FROM php:8.1-apache
RUN a2enmod rewrite
RUN mkdir -p /var/www/html/uploads && chmod 777 /var/www/html/uploads
COPY index.php /var/www/html/
