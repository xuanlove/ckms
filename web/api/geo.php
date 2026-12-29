<?php
/**
 * CKMS Geo IP Lookup — local MaxMind MMDB database (no external API)
 * GET ?ip=1.1.1.1
 *
 * Place a GeoLite2-City/Country or DB-IP Country/City Lite .mmdb file in
 * web/data/ as geoip.mmdb (or GeoLite2-City.mmdb / GeoLite2-Country.mmdb /
 * dbip-city-lite.mmdb / dbip-country-lite.mmdb).
 */
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');

require_once __DIR__ . '/_geoip.php';

$ip = isset($_GET['ip']) ? trim($_GET['ip']) : '';
$p = strpos($ip, ':');
if ($p !== false) $ip = substr($ip, 0, $p);
if (!$ip || !filter_var($ip, FILTER_VALIDATE_IP)) {
    die(json_encode(array('ip' => $ip, 'location' => '-')));
}

$geo = ckms_geoip_lookup($ip);
if ($geo) {
    echo json_encode(array(
        'ip' => $ip,
        'location' => $geo['location'],
        'country_code' => $geo['country_code'],
    ), JSON_UNESCAPED_UNICODE);
} else {
    echo json_encode(array(
        'ip' => $ip,
        'location' => '未知',
        'country_code' => '',
    ), JSON_UNESCAPED_UNICODE);
}
