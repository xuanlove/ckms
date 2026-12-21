<?php
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');

$headers = function_exists('getallheaders') ? array_change_key_case(getallheaders() ?: array(), CASE_LOWER) : array();
$api_key = isset($headers['x-api-key']) ? $headers['x-api-key'] : (isset($_GET['apikey']) ? $_GET['apikey'] : '');
if (!$api_key) { http_response_code(401); die(json_encode(array('error' => 'missing api key'))); }

require_once __DIR__ . '/_lock.php';

/* Verify the optional request signature (HMAC-SHA256 + timestamp freshness + replay protection) */
$sig = ckms_verify_signature($api_key, $headers);
if ($sig === -1) { http_response_code(401); die(json_encode(array('error' => 'stale timestamp'))); }
if ($sig === -2) { http_response_code(401); die(json_encode(array('error' => 'replayed request'))); }
if ($sig === 0) { http_response_code(403); die(json_encode(array('error' => 'invalid signature'))); }

$data_file = __DIR__ . '/../data/servers.json';
$found = false;

atomic_json_update($data_file, array('servers' => array()), function(&$data) use ($api_key, &$found) {
    foreach ($data['servers'] as &$srv) {
        if (!isset($srv['api_key'])) continue;
        if ($srv['api_key'] === $api_key) {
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
), JSON_UNESCAPED_UNICODE);
