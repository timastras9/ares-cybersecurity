FROM php:8.1-apache
RUN a2enmod rewrite
# Enable .phtml, .php5, .phar execution (realistic misconfiguration)
RUN echo "AddType application/x-httpd-php .phtml .php5 .phar .inc" >> /etc/apache2/apache2.conf
RUN mkdir -p /var/www/html/uploads && chmod 777 /var/www/html/uploads
COPY index.php /var/www/html/
