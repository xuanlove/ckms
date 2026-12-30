<?php
/**
 * CKMS Geo IP Lookup — local MaxMind MMDB database (no external API)
 * GET ?ip=1.1.1.1            -> single
 * GET ?ip=1.1.1.1,8.8.8.8    -> batch {"results":{"1.1.1.1":{...},...}}
 *
 * Database search paths: web/data/ (geoip.mmdb / Merged-IP.mmdb / GeoLite2 /
 * DB-IP), /opt/ckmsd/, C:\ckmsd\, CKMS_GEOIP_DB env or web/data/geoip_path.txt.
 */
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');

require_once __DIR__ . '/_geoip.php';

$raw = isset($_GET['ip']) ? trim($_GET['ip']) : '';

/* Batch mode: comma-separated IPv4 list */
if (strpos($raw, ',') !== false) {
    $items = array_slice(explode(',', $raw), 0, 500);
    $ips = array();
    foreach ($items as $it) {
        $it = trim($it);
        if ($it === '') continue;
        $p = strpos($it, ':');
        if ($p !== false) $it = substr($it, 0, $p);
        if (filter_var($it, FILTER_VALIDATE_IP)) $ips[$it] = true;
    }
    $list = array_keys($ips);
    $res = $list ? ckms_geoip_lookup_batch($list) : array();
    $out = array();
    foreach ($list as $ip) {
        if (isset($res[$ip])) {
            $out[$ip] = array(
                'location' => $res[$ip]['location'],
                'country_code' => $res[$ip]['country_code'],
            );
        } else {
            $out[$ip] = array('location' => '未知', 'country_code' => '');
        }
    }
    echo json_encode(array('results' => $out), JSON_UNESCAPED_UNICODE);
    exit;
}

$ip = $raw;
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
