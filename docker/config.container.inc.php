<?php
# Конфігурація DVWA для Docker Compose-стенда РГР (БД — сервіс 'db').
# ТЕСТОВИЙ КЛЮЧ — не використовувати поза стендом.
# ТЕСТОВИЙ КЛЮЧ — не використовувати поза стендом.
$DBMS = 'MySQL';
$_DVWA = array();
$_DVWA[ 'db_server' ]   = 'db';
$_DVWA[ 'db_database' ] = 'dvwa';
$_DVWA[ 'db_user' ]     = 'dvwa';
$_DVWA[ 'db_password' ] = 'p@ssw0rd';
$_DVWA[ 'db_port']      = '3306';
$_DVWA[ 'recaptcha_public_key' ]  = '';
$_DVWA[ 'recaptcha_private_key' ] = '';
$_DVWA[ 'ai_models' ] = [];          # модуль ШІ поза межами аудиту, вимкнено
$_DVWA[ 'default_security_level' ] = 'low';
$_DVWA[ 'default_locale' ] = 'en';
$_DVWA[ 'disable_authentication' ] = false;
define ('MYSQL', 'mysql');
define ('SQLITE', 'sqlite');
$_DVWA['SQLI_DB'] = MYSQL;
?>
