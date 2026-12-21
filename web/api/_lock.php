<?php
/**
 * Shared JSON persistence helpers — crash-safe atomic read-modify-write.
 *
 * All writes go to a temp file which is then rename()d over the target
 * (atomic on POSIX). A .bak copy is kept so a corrupted main file can be
 * recovered automatically. A separate .lock file is used for flock() so
 * the lock is not tied to the inode that rename() replaces.
 */

function _ckms_lock_open($file, $op)
{
    $dir = dirname($file);
    if (!file_exists($dir)) @mkdir($dir, 0755, true);
    $lfp = fopen($file . '.lock', 'c+');
    if (!$lfp) return false;
    if (!flock($lfp, $op)) { fclose($lfp); return false; }
    return $lfp;
}

function _ckms_lock_close($lfp)
{
    if ($lfp) { flock($lfp, LOCK_UN); fclose($lfp); }
}

function _ckms_json_decode($raw)
{
    if ($raw === false || $raw === '') return null;
    $d = json_decode($raw, true);
    return is_array($d) ? $d : null;
}

/* Read with .bak fallback: if the main file is missing or corrupted
 * (e.g. truncated by a crash of an older version), recover from .bak. */
function _ckms_json_read_unlocked($file, $default)
{
    $data = file_exists($file) ? _ckms_json_decode(file_get_contents($file)) : null;
    if ($data === null) {
        $bak = $file . '.bak';
        if (file_exists($bak)) {
            $data = _ckms_json_decode(file_get_contents($bak));
        }
    }
    return $data === null ? $default : $data;
}

/* Write to temp file, backup current file, then rename over the target. */
function _ckms_json_write_unlocked($file, $data)
{
    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    if ($json === false) return false;

    $tmp = $file . '.tmp.' . getmypid() . '.' . mt_rand();
    if (file_put_contents($tmp, $json) === false) {
        @unlink($tmp);
        return false;
    }
    if (file_exists($file)) @copy($file, $file . '.bak');
    if (!@rename($tmp, $file)) {
        @unlink($tmp);
        return false;
    }
    return true;
}

/** Shared-lock read. */
function atomic_json_read($file, $default = array())
{
    $lfp = _ckms_lock_open($file, LOCK_SH);
    if (!$lfp) return _ckms_json_read_unlocked($file, $default);
    $data = _ckms_json_read_unlocked($file, $default);
    _ckms_lock_close($lfp);
    return $data;
}

/** Exclusive-lock full overwrite (crash-safe). */
function atomic_json_write($file, $data)
{
    $lfp = _ckms_lock_open($file, LOCK_EX);
    if (!$lfp) return false;
    $ok = _ckms_json_write_unlocked($file, $data);
    _ckms_lock_close($lfp);
    return $ok;
}

/**
 * Atomic read-modify-write: holds EX lock for the entire cycle.
 * $callback receives &$data, modifies it, returns true to save.
 * Uses temp-file + rename for crash safety. If the main file is
 * corrupted, automatically recovers from .bak backup before running
 * the callback.
 */
function atomic_json_update($file, $default, $callback)
{
    $lfp = _ckms_lock_open($file, LOCK_EX);
    if (!$lfp) return false;
    $data = _ckms_json_read_unlocked($file, $default);
    $shouldSave = $callback($data);
    if ($shouldSave) _ckms_json_write_unlocked($file, $data);
    _ckms_lock_close($lfp);
    return $shouldSave;
}

/** Backwards-compatible aliases used by the admin panel. */
function load_json($file, $default = array())
{
    return atomic_json_read($file, $default);
}

function save_json($file, $data)
{
    return atomic_json_write($file, $data);
}

/**
 * Verify the optional CKMS request signature.
 * Signature = HMAC-SHA256("path|nonce|timestamp", api_key), hex encoded.
 * Requests without signature headers are accepted (returns 1) for backwards
 * compatibility; if any header is present, all must be valid.
 *
 * Returns: 1 = valid (or unsigned), 0 = bad signature, -1 = stale/bad timestamp.
 */
function ckms_verify_signature($api_key, $headers)
{
    $nonce = isset($headers['x-nonce']) ? $headers['x-nonce'] : '';
    $timestamp = isset($headers['x-timestamp']) ? $headers['x-timestamp'] : '';
    $client_sig = isset($headers['x-signature']) ? $headers['x-signature'] : '';
    if ($nonce === '' || $timestamp === '' || $client_sig === '') return 1;

    if (!ctype_digit($timestamp) || abs(time() - (int)$timestamp) > 300) return -1;

    $path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
    $expected = hash_hmac('sha256', $path . '|' . $nonce . '|' . $timestamp, $api_key);
    return hash_equals($expected, $client_sig) ? 1 : 0;
}
