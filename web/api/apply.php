<?php
/**
 * CKMS API - Whitelist Application
 */
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    die(json_encode(array('error' => 'POST required')));
}

require_once __DIR__ . '/_lock.php';

/* Use the admin panel's configured timezone so timestamps are consistent */
$adm_cfg = atomic_json_read(__DIR__ . '/../data/admin.json', array());
if (!empty($adm_cfg['timezone'])) date_default_timezone_set($adm_cfg['timezone']);

$raw = file_get_contents('php://input');
$input = $raw !== false ? json_decode($raw, true) : array();
if (!is_array($input)) $input = $_POST;

$ip = trim(isset($input['ip']) ? $input['ip'] : '');
$remark = trim(isset($input['remark']) ? $input['remark'] : '');
$email = trim(isset($input['email']) ? $input['email'] : '');

if (!$ip || !$remark) {
    die(json_encode(array('error' => 'IP 和备注不能为空')));
}
if ($email && strpos($email, '@') === false) {
    die(json_encode(array('error' => '邮箱格式不正确')));
}
if (strlen($ip) > 64 || strlen($remark) > 200 || strlen($email) > 128) {
    die(json_encode(array('error' => '内容过长')));
}

define('MAX_APPLICATIONS', 500);
define('APPLY_COOLDOWN_SECONDS', 60);

$file = __DIR__ . '/../data/applications.json';
$now = time();
$error = '';

$ok = atomic_json_update($file, array(), function(&$apps) use ($ip, $remark, $email, $now, &$error) {
    if (!is_array($apps)) $apps = array();
    /* Cap the total number of stored applications */
    if (count($apps) >= MAX_APPLICATIONS) { $error = '申请数量已达上限'; return false; }
    /* Per-IP cooldown to prevent spam */
    foreach ($apps as $a) {
        if (isset($a['ip']) && $a['ip'] === $ip && isset($a['ts']) && ($now - (int)$a['ts']) < APPLY_COOLDOWN_SECONDS) {
            $error = '提交过于频繁，请稍后再试';
            return false;
        }
    }
    $apps[] = array(
        'ip' => $ip,
        'remark' => $remark,
        'email' => $email,
        'time' => date('Y-m-d H:i:s'),
        'ts' => $now,
    );
    return true;
});

if ($error !== '') die(json_encode(array('error' => $error)));
if (!$ok) die(json_encode(array('error' => '提交失败，请稍后再试')));
echo json_encode(array('ok' => 1));
