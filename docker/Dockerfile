# Образ DVWA для ізольованого стенда РГР (варіант 2) з НАШОГО виправленого коду.
# Контекст складання — корінь репозиторію.
FROM php:8.3-apache

# Розширення PHP, потрібні DVWA, і ping для модуля Command Injection.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      libpng-dev libjpeg-dev libfreetype6-dev iputils-ping \
 && docker-php-ext-configure gd --with-jpeg --with-freetype \
 && docker-php-ext-install gd mysqli pdo pdo_mysql \
 && a2enmod rewrite \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

# Наш застосунок (із виправленнями) і конфігурація, що вказує на сервіс БД 'db'.
COPY --chown=www-data:www-data app/ /var/www/html/
COPY docker/config.container.inc.php /var/www/html/config/config.inc.php
COPY docker/php-rgr.ini /usr/local/etc/php/conf.d/rgr.ini
EXPOSE 80
