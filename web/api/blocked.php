<?php
/**
 * CKMS API - Blocked IP list for one server (loaded on demand by the status
 * pages so the 5s status polling payload stays small).
 * GET ?idx=0
 */
define('DATA_DIR', __DIR__ . '/../data');

require_once __DIR__ . '/_lock.php';

$is_admin = false;
if (session_status() === PHP_SESSION_NONE) {
    if (PHP_VERSION_ID >= 70000) @session_start(array('read_and_close' => true));
    else @session_start();
}
if (!empty($_SESSION['admin_logged_in'])) {
    $last = isset($_SESSION['last_activity']) ? (int)$_SESSION['last_activity'] : 0;
    if ($last > 0 && (time() - $last) <= CKMS_SESSION_TIMEOUT) $is_admin = true;
}
if (PHP_VERSION_ID < 70000 && session_status() === PHP_SESSION_ACTIVE) session_write_close();

header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');

$admin_cfg = array();
if (file_exists(DATA_DIR . '/admin.json')) {
    $raw = @file_get_contents(DATA_DIR . '/admin.json');
    if ($raw !== false) $admin_cfg = json_decode($raw, true) ?: array();
}
$show_blocked = isset($admin_cfg['show_blocked']) ? (int)$admin_cfg['show_blocked'] : 1;
if (!$is_admin && !$show_blocked) {
    http_response_code(403);
    die(json_encode(array('error' => 'forbidden')));
}

$idx = isset($_GET['idx']) ? (int)$_GET['idx'] : -1;
$servers = array('servers' => array());
if (file_exists(DATA_DIR . '/servers.json')) {
    $raw = @file_get_contents(DATA_DIR . '/servers.json');
    if ($raw !== false) {
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) $servers = $decoded;
    }
}
if ($idx < 0 || !isset($servers['servers'][$idx])) {
    http_response_code(404);
    die(json_encode(array('error' => 'server not found')));
}
$srv = $servers['servers'][$idx];
$blocked = (isset($srv['blocked_ips']) && is_array($srv['blocked_ips'])) ? array_values($srv['blocked_ips']) : array();

echo json_encode(array('blocked_ips' => $blocked), JSON_UNESCAPED_UNICODE);
