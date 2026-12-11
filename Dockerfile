FROM php:8.2-apache

# Installation des extensions PHP nécessaires pour MySQL et SQLite
RUN docker-php-ext-install pdo pdo_mysql mysqli

# Activation de mod_rewrite pour .htaccess et configuration du DocumentRoot sur /public
RUN a2enmod rewrite \
    && sed -i 's!/var/www/html!/var/www/html/public!g' /etc/apache2/sites-available/000-default.conf \
    && sed -i 's!/var/www/!/var/www/html/public!g' /etc/apache2/apache2.conf \
    && printf '<Directory /var/www/html/public>\n    Options Indexes FollowSymLinks\n    AllowOverride All\n    Require all granted\n</Directory>\n' > /etc/apache2/conf-available/sqli-lab.conf \
    && a2enconf sqli-lab

WORKDIR /var/www/html

# Copie des fichiers applicatifs (sans node_modules ni php.ini Windows)
COPY public/ /var/www/html/public/
COPY src/ /var/www/html/src/
COPY database/init.sql /var/www/html/database/init.sql

RUN chown -R www-data:www-data /var/www/html

EXPOSE 80
