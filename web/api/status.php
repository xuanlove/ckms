<?php
/**
 * CKMS API - Server Status (public, no auth)
 */
define('DATA_DIR', __DIR__ . '/../data');

$admin_cfg = array();
if (file_exists(DATA_DIR . '/admin.json')) {
    $raw = file_get_contents(DATA_DIR . '/admin.json');
    if ($raw !== false) $admin_cfg = json_decode($raw, true) ?: array();
}
$tz = isset($admin_cfg['timezone']) ? $admin_cfg['timezone'] : 'Asia/Shanghai';
$hb_timeout = isset($admin_cfg['heartbeat_timeout']) ? (int)$admin_cfg['heartbeat_timeout'] : 360;
date_default_timezone_set($tz);

$servers = array('servers' => array());
if (file_exists(DATA_DIR . '/servers.json')) {
    $raw = file_get_contents(DATA_DIR . '/servers.json');
    if ($raw !== false) {
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) $servers = $decoded;
    }
}

$now = time();
$result = array('now' => date('Y-m-d H:i:s'), 'servers' => array(), 'total' => 0, 'online' => 0, 'offline' => 0);

foreach ((isset($servers['servers']) ? $servers['servers'] : array()) as $srv) {
    $online = (isset($srv['last_heartbeat']) && $srv['last_heartbeat'] > 0 && ($now - $srv['last_heartbeat']) <= $hb_timeout);
    $ago = isset($srv['last_heartbeat']) ? ($now - $srv['last_heartbeat']) : -1;
    $result['servers'][] = array(
        'name' => isset($srv['name']) ? $srv['name'] : 'Unnamed',
        'version' => isset($srv['version']) ? $srv['version'] : '',
        'online' => $online,
        'last_heartbeat' => (isset($srv['last_heartbeat']) && $srv['last_heartbeat']) ? date('Y-m-d H:i:s', $srv['last_heartbeat']) : '',
        'ago' => $ago,
        'hostname' => isset($srv['hostname']) ? $srv['hostname'] : '',
        'blocked_count' => isset($srv['blocked_ips']) && is_array($srv['blocked_ips']) ? count($srv['blocked_ips']) : 0,
        'blocked_ips' => (isset($srv['blocked_ips']) && is_array($srv['blocked_ips'])) ? $srv['blocked_ips'] : array(),
    );
}
$result['total'] = count($result['servers']);
foreach ($result['servers'] as $s) { if ($s['online']) $result['online']++; else $result['offline']++; }

$result['show_blocked'] = isset($admin_cfg['show_blocked']) ? (int)$admin_cfg['show_blocked'] : 1;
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
