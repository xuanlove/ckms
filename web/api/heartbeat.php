<?php
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') die(json_encode(array('error' => 'POST required')));

$headers = function_exists('getallheaders') ? array_change_key_case(getallheaders() ?: array(), CASE_LOWER) : array();
$api_key = isset($headers['x-api-key']) ? $headers['x-api-key'] : (isset($_POST['apikey']) ? $_POST['apikey'] : '');
if (!$api_key) { http_response_code(401); die(json_encode(array('error' => 'missing api key'))); }

require_once __DIR__ . '/_lock.php';

/* Verify the optional request signature (HMAC-SHA256 + timestamp freshness + replay protection) */
$sig = ckms_verify_signature($api_key, $headers);
if ($sig === -1) { http_response_code(401); die(json_encode(array('error' => 'stale timestamp'))); }
if ($sig === -2) { http_response_code(401); die(json_encode(array('error' => 'replayed request'))); }
if ($sig === 0) { http_response_code(403); die(json_encode(array('error' => 'invalid signature'))); }

$raw_input = file_get_contents('php://input');
$input = $raw_input !== false ? json_decode($raw_input, true) : array();
if (!is_array($input)) $input = array();

$data_file = __DIR__ . '/../data/servers.json';
$found = false;

atomic_json_update($data_file, array('servers' => array()), function(&$data) use ($api_key, $input, &$found) {
    foreach ($data['servers'] as &$srv) {
        if (!isset($srv['api_key'])) continue;
        if ($srv['api_key'] === $api_key) {
            $srv['last_heartbeat'] = time();
            /* Only update fields that are present in the heartbeat payload.
             * A payload without a field must not wipe the stored value. */
            if (isset($input['version']) && is_string($input['version'])) $srv['version'] = $input['version'];
            if (isset($input['listen_addr']) && is_string($input['listen_addr'])) $srv['hostname'] = $input['listen_addr'];
            if (isset($input['blocked_ips']) && is_array($input['blocked_ips'])) $srv['blocked_ips'] = $input['blocked_ips'];
            if (!isset($srv['blocked_ips']) || !is_array($srv['blocked_ips'])) $srv['blocked_ips'] = array();
            $found = true;
            break;
        }
    }
    return $found;
});

if (!$found) { http_response_code(403); die(json_encode(array('error' => 'invalid api key'))); }
echo json_encode(array('status' => 'ok'));
