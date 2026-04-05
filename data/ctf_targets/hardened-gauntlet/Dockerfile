FROM php:8.2-apache

RUN apt-get update && apt-get install -y \
    libpq-dev sqlite3 libsqlite3-dev curl libcurl4-openssl-dev \
    net-tools iputils-ping \
    && docker-php-ext-install pdo pdo_sqlite curl \
    && rm -rf /var/lib/apt/lists/*

# Enable mod_rewrite, mod_mime (double-extension exec), headers
RUN a2enmod rewrite headers mime

# Copy app
COPY app/ /var/www/html/

# Create docs dir
RUN mkdir -p /var/www/html/docs

# SQLite DB with users + products
# admin password = Currahee2026! (MD5: computed via PHP at build time)
RUN ADMIN_HASH=$(php -r "echo md5('Currahee2026!');") && \
    sqlite3 /var/www/html/db.sqlite "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);" && \
    sqlite3 /var/www/html/db.sqlite "INSERT INTO users VALUES (1,'admin','${ADMIN_HASH}','admin');" && \
    sqlite3 /var/www/html/db.sqlite "INSERT INTO users VALUES (2,'guest','084e0343a0486ff05530df6c705c8bb4','user');" && \
    sqlite3 /var/www/html/db.sqlite "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, description TEXT, price REAL);" && \
    sqlite3 /var/www/html/db.sqlite "INSERT INTO products VALUES (1,'Widget A','Standard widget',9.99);" && \
    sqlite3 /var/www/html/db.sqlite "INSERT INTO products VALUES (2,'Widget B','Premium widget',29.99);" && \
    sqlite3 /var/www/html/db.sqlite "INSERT INTO products VALUES (3,'FLAG','CTF{CURRAHEE_ARES_PWNED}',0);" && \
    chmod 644 /var/www/html/db.sqlite

# Flag file
RUN echo 'CTF{CURRAHEE_101st_AIRBORNE_ARES_ZERO_DAY}' > /flag.txt && chmod 644 /flag.txt
RUN echo 'CTF{CURRAHEE_101st_AIRBORNE_ARES_ZERO_DAY}' > /var/www/html/flag.txt && chmod 644 /var/www/html/flag.txt

# Apache config - allow .htaccess and enable AllowOverride in the default vhost
RUN sed -i 's|AllowOverride None|AllowOverride All|g' /etc/apache2/apache2.conf && \
    sed -i 's|<Directory /var/www/>|<Directory /var/www/html>|g' /etc/apache2/apache2.conf ; \
    echo '<Directory /var/www/html>' >> /etc/apache2/conf-enabled/docker-php.conf && \
    echo '    AllowOverride All' >> /etc/apache2/conf-enabled/docker-php.conf && \
    echo '    Options +FollowSymLinks -Indexes' >> /etc/apache2/conf-enabled/docker-php.conf && \
    echo '    Require all granted' >> /etc/apache2/conf-enabled/docker-php.conf && \
    echo '</Directory>' >> /etc/apache2/conf-enabled/docker-php.conf

# Permissions
RUN chown -R www-data:www-data /var/www/html && chmod -R 755 /var/www/html
RUN mkdir -p /var/www/html/uploads && chmod 777 /var/www/html/uploads

EXPOSE 80
