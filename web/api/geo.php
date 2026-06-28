<?php
/**
 * CKMS Geo IP Lookup — ip-api.xuanlove.host
 * GET ?ip=1.1.1.1
 */
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');

$ip = isset($_GET['ip']) ? trim($_GET['ip']) : '';
$p = strpos($ip, ':');
if ($p !== false) $ip = substr($ip, 0, $p);
if (!$ip || !filter_var($ip, FILTER_VALIDATE_IP)) {
    die(json_encode(array('ip' => $ip, 'location' => '-')));
}

$ctx = stream_context_create(array('http' => array('timeout' => 3, 'header' => "User-Agent: CKMS/1.0\r\n")));
$data = @file_get_contents("https://ip-api.xuanlove.host/?ip=$ip", false, $ctx);

$loc = '未知';
if ($data !== false) {
    $j = json_decode($data, true);
    if (is_array($j)) {
        $d = isset($j['data']) && is_array($j['data']) ? $j['data'] : $j;
        $parts = array();
        $c = isset($d['country']) ? $d['country'] : (isset($d['Country']) ? $d['Country'] : '');
        $r = isset($d['province']) ? $d['province'] : (isset($d['region']) ? $d['region'] : (isset($d['Region']) ? $d['Region'] : ''));
        $ci = isset($d['city']) ? $d['city'] : (isset($d['City']) ? $d['City'] : '');
        if ($c) $parts[] = $c; if ($r) $parts[] = $r; if ($ci) $parts[] = $ci;
        $loc = $parts ? implode(' ', $parts) : '未知';
    }
}
echo json_encode(array('ip' => $ip, 'location' => $loc), JSON_UNESCAPED_UNICODE);
