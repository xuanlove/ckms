<?php
/**
 * CKMS API - Whitelist Application
 */
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    die(json_encode(array('error' => 'POST required')));
}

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

$dir = __DIR__ . '/../data';
if (!file_exists($dir)) mkdir($dir, 0755, true);

$file = $dir . '/applications.json';
$apps = file_exists($file) ? json_decode(file_get_contents($file), true) : array();
if (!is_array($apps)) $apps = array();
$apps[] = array(
    'ip' => $ip,
    'remark' => $remark,
    'email' => $email,
    'time' => date('Y-m-d H:i:s'),
);
file_put_contents($file, json_encode($apps, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
echo json_encode(array('ok' => 1));
