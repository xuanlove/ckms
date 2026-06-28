<?php
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');

$headers = function_exists('getallheaders') ? array_change_key_case(getallheaders() ?: array(), CASE_LOWER) : array();
$api_key = isset($headers['x-api-key']) ? $headers['x-api-key'] : (isset($_GET['apikey']) ? $_GET['apikey'] : '');
if (!$api_key) { http_response_code(401); die(json_encode(array('error' => 'missing api key'))); }

require_once __DIR__ . '/_lock.php';

$data_file = __DIR__ . '/../data/servers.json';
$found = false;

atomic_json_update($data_file, array('servers' => array()), function(&$data) use ($api_key, $headers, &$found) {
    foreach ($data['servers'] as &$srv) {
        if (!isset($srv['api_key'])) continue;
        if ($srv['api_key'] === $api_key) {
            $nonce = isset($headers['x-nonce']) ? $headers['x-nonce'] : '';
            $timestamp = isset($headers['x-timestamp']) ? $headers['x-timestamp'] : '';
            $client_sig = isset($headers['x-signature']) ? $headers['x-signature'] : '';
            if ($nonce && $timestamp && $client_sig) {
                $expected = hash_hmac('sha256', parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) . '|' . $nonce . '|' . $timestamp, $api_key);
                if (!hash_equals($expected, $client_sig)) return false;
            }
            $srv['last_heartbeat'] = time();
            $found = true;
            break;
        }
    }
    return $found;
});

if (!$found) { http_response_code(403); die(json_encode(array('error' => 'invalid api key'))); }

$adm_file = __DIR__ . '/../data/admin.json';
$adm_cfg = atomic_json_read($adm_file, array());
$wl_file = __DIR__ . '/../data/whitelist.txt';
$bl_file = __DIR__ . '/../data/blacklist.txt';

echo json_encode(array(
    'whitelist' => file_exists($wl_file) ? file_get_contents($wl_file) : '',
    'blacklist' => file_exists($bl_file) ? file_get_contents($bl_file) : '',
    'max_requests' => isset($adm_cfg['max_requests']) ? (int)$adm_cfg['max_requests'] : 20,
    'window_minutes' => isset($adm_cfg['window_minutes']) ? (int)$adm_cfg['window_minutes'] : 1,
    'log_retention_days' => isset($adm_cfg['log_retention']) ? (int)$adm_cfg['log_retention'] : 30,
    'geo_filter_enabled' => isset($adm_cfg['geo_filter_enabled']) ? (int)$adm_cfg['geo_filter_enabled'] : 0,
    'geo_allow_countries' => isset($adm_cfg['geo_allow_countries']) ? $adm_cfg['geo_allow_countries'] : '',
));
