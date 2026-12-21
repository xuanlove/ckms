<?php
/**
 * Router for PHP's built-in web server:
 *   php -S 0.0.0.0:8080 -t /path/to/web /path/to/web/router.php
 *
 * Blocks direct access to the data/ directory (API keys, admin password hash,
 * whitelist/blacklist) and to internal include files. Apache uses
 * data/.htaccess instead; nginx needs an equivalent rule:
 *   location ^~ /ckms/web/data/ { deny all; }
 */
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$path = '/' . ltrim((string)$path, '/');
if (preg_match('#/data(/|$)#', $path) || preg_match('#/router\.php$#', $path) || preg_match('#/api/_lock\.php$#', $path)) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Forbidden';
    return true;
}
return false;
