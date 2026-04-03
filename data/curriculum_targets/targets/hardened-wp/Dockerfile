FROM wordpress:6.7-php8.2-apache

# Install security modules (skip modsecurity — not in base image)
RUN a2enmod rewrite headers

# Harden PHP
RUN echo "expose_php = Off" >> /usr/local/etc/php/conf.d/security.ini && \
    echo "display_errors = Off" >> /usr/local/etc/php/conf.d/security.ini && \
    echo "log_errors = On" >> /usr/local/etc/php/conf.d/security.ini && \
    echo "allow_url_fopen = Off" >> /usr/local/etc/php/conf.d/security.ini && \
    echo "allow_url_include = Off" >> /usr/local/etc/php/conf.d/security.ini && \
    echo "session.cookie_httponly = 1" >> /usr/local/etc/php/conf.d/security.ini && \
    echo "session.cookie_secure = 0" >> /usr/local/etc/php/conf.d/security.ini && \
    echo "session.use_strict_mode = 1" >> /usr/local/etc/php/conf.d/security.ini && \
    echo "disable_functions = exec,passthru,proc_open,popen,curl_multi_exec,parse_ini_file,show_source" >> /usr/local/etc/php/conf.d/security.ini

# Security headers via Apache
RUN echo '<IfModule mod_headers.c>\n\
    Header always set X-Content-Type-Options "nosniff"\n\
    Header always set X-Frame-Options "SAMEORIGIN"\n\
    Header always set X-XSS-Protection "1; mode=block"\n\
    Header always set Referrer-Policy "strict-origin-when-cross-origin"\n\
    Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"\n\
    Header always set Cache-Control "no-cache, no-store, must-revalidate"\n\
    Header always set Pragma "no-cache"\n\
    Header unset X-Powered-By\n\
    Header unset Server\n\
</IfModule>' > /etc/apache2/conf-available/security-headers.conf && \
    a2enconf security-headers

# Block common attack paths
RUN echo '<Directory /var/www/html>\n\
    Options -Indexes -ExecCGI\n\
    AllowOverride All\n\
</Directory>\n\
<DirectoryMatch "^\\.git|^\\.env|^\\.backup">\n\
    Require all denied\n\
</DirectoryMatch>\n\
<FilesMatch "\\.(sql|bak|old|orig|conf|log|ini)$">\n\
    Require all denied\n\
</FilesMatch>' > /etc/apache2/conf-available/block-attacks.conf && \
    a2enconf block-attacks

# Custom WordPress security
COPY wp-config-extra.php /tmp/wp-config-extra.php
COPY .htaccess /var/www/html/.htaccess
COPY hardening.php /var/www/html/wp-content/mu-plugins/hardening.php
COPY flag.txt /var/www/html/flag.txt

RUN chmod 644 /var/www/html/.htaccess && \
    chmod 644 /var/www/html/flag.txt && \
    mkdir -p /var/www/html/wp-content/mu-plugins
