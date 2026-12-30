<?php
/**
 * CKMS API - Server Status (public, no auth)
 *
 * Anonymous callers only receive the data the admin enabled on the public
 * status page (show_blocked / show_hostname / show_whitelist / ...).
 * A logged-in admin session (same origin) receives the full data set.
 */
define('DATA_DIR', __DIR__ . '/../data');

require_once __DIR__ . '/_lock.php';

$is_admin = false;
if (session_status() === PHP_SESSION_NONE) {
    if (PHP_VERSION_ID >= 70000) @session_start(array('read_and_close' => true));
    else @session_start();
}
if (!empty($_SESSION['admin_logged_in'])) {
    /* Enforce the same inactivity timeout as the admin panel. This endpoint is
     * read-only and does not refresh last_activity, so an abandoned session
     * stops granting admin-level data after CKMS_SESSION_TIMEOUT seconds. */
    $last = isset($_SESSION['last_activity']) ? (int)$_SESSION['last_activity'] : 0;
    if ($last > 0 && (time() - $last) <= CKMS_SESSION_TIMEOUT) $is_admin = true;
}
if (PHP_VERSION_ID < 70000 && session_status() === PHP_SESSION_ACTIVE) session_write_close();

$admin_cfg = array();
if (file_exists(DATA_DIR . '/admin.json')) {
    $raw = file_get_contents(DATA_DIR . '/admin.json');
    if ($raw !== false) $admin_cfg = json_decode($raw, true) ?: array();
}
$tz = isset($admin_cfg['timezone']) ? $admin_cfg['timezone'] : 'Asia/Shanghai';
$hb_timeout = isset($admin_cfg['heartbeat_timeout']) ? (int)$admin_cfg['heartbeat_timeout'] : 360;
date_default_timezone_set($tz);

$show_blocked = isset($admin_cfg['show_blocked']) ? (int)$admin_cfg['show_blocked'] : 1;
$show_hostname = isset($admin_cfg['show_hostname']) ? (int)$admin_cfg['show_hostname'] : 0;

$servers = array('servers' => array());
if (file_exists(DATA_DIR . '/servers.json')) {
    $raw = file_get_contents(DATA_DIR . '/servers.json');
    if ($raw !== false) {
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) $servers = $decoded;
    }
}

$light = !empty($_GET['light']); /* omit blocked_ips arrays (fetched on demand) */
$now = time();
$result = array('now' => date('Y-m-d H:i:s'), 'servers' => array(), 'total' => 0, 'online' => 0, 'offline' => 0);

foreach ((isset($servers['servers']) ? $servers['servers'] : array()) as $srv) {
    $online = (isset($srv['last_heartbeat']) && $srv['last_heartbeat'] > 0 && ($now - $srv['last_heartbeat']) <= $hb_timeout);
    $ago = isset($srv['last_heartbeat']) ? ($now - $srv['last_heartbeat']) : -1;
    $can_see_blocked = ($is_admin || $show_blocked);
    $can_see_hostname = ($is_admin || $show_hostname);
    $blocked = (isset($srv['blocked_ips']) && is_array($srv['blocked_ips'])) ? $srv['blocked_ips'] : array();
    $ip = '';
    if (isset($srv['hostname']) && preg_match('/^(\d{1,3}(?:\.\d{1,3}){3})/', (string)$srv['hostname'], $m)) {
        if (filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) $ip = $m[1];
    }
    $result['servers'][] = array(
        'name' => isset($srv['name']) ? $srv['name'] : 'Unnamed',
        'version' => isset($srv['version']) ? $srv['version'] : '',
        'online' => $online,
        'last_heartbeat' => (isset($srv['last_heartbeat']) && $srv['last_heartbeat']) ? date('Y-m-d H:i:s', $srv['last_heartbeat']) : '',
        'ago' => $ago,
        'hostname' => $can_see_hostname && isset($srv['hostname']) ? $srv['hostname'] : '',
        'blocked_count' => $can_see_blocked ? count($blocked) : 0,
        'blocked_ips' => ($can_see_blocked && !$light) ? $blocked : array(),
        '_geo_ip' => $ip,
        'location' => '',
    );
}

/* Resolve node regions server-side (works for anonymous viewers too and
 * avoids one geo.php request per server in the browser). */
require_once __DIR__ . '/_geoip.php';
$geo_ips = array();
foreach ($result['servers'] as $s) {
    if ($s['_geo_ip'] !== '') $geo_ips[] = $s['_geo_ip'];
}
$geo_res = $geo_ips ? ckms_geoip_lookup_batch($geo_ips) : array();
foreach ($result['servers'] as &$s) {
    $ip = $s['_geo_ip'];
    unset($s['_geo_ip']);
    if ($ip !== '' && isset($geo_res[$ip])) $s['location'] = $geo_res[$ip]['location'];
}
unset($s);

$result['total'] = count($result['servers']);
foreach ($result['servers'] as $s) { if ($s['online']) $result['online']++; else $result['offline']++; }

$result['show_blocked'] = $show_blocked;
$result['show_whitelist'] = isset($admin_cfg['show_whitelist']) ? (int)$admin_cfg['show_whitelist'] : 0;
$result['show_blacklist'] = isset($admin_cfg['show_blacklist']) ? (int)$admin_cfg['show_blacklist'] : 0;
$result['show_strategy'] = isset($admin_cfg['show_strategy']) ? (int)$admin_cfg['show_strategy'] : 0;
$result['max_requests'] = isset($admin_cfg['max_requests']) ? (int)$admin_cfg['max_requests'] : 20;
$result['window_minutes'] = isset($admin_cfg['window_minutes']) ? (int)$admin_cfg['window_minutes'] : 1;

$wl_file = DATA_DIR . '/whitelist.txt';
$bl_file = DATA_DIR . '/blacklist.txt';
$result['whitelist'] = ($result['show_whitelist'] && file_exists($wl_file)) ? file_get_contents($wl_file) : '';
$result['blacklist'] = ($result['show_blacklist'] && file_exists($bl_file)) ? file_get_contents($bl_file) : '';

header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');
echo json_encode($result, JSON_UNESCAPED_UNICODE);
