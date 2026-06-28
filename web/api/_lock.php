<?php
/**
 * Shared file locking — atomic read-modify-write on JSON files.
 */
function atomic_json_read($file, $default = array()) {
    if (!file_exists($file)) return $default;
    $fp = fopen($file, 'r');
    if (!$fp) return $default;
    if (!flock($fp, LOCK_SH)) { fclose($fp); return $default; }
    $raw = stream_get_contents($fp);
    flock($fp, LOCK_UN);
    fclose($fp);
    if ($raw === false || $raw === '') return $default;
    $data = json_decode($raw, true);
    return is_array($data) ? $data : $default;
}
function atomic_json_write($file, $data) {
    $dir = dirname($file);
    if (!file_exists($dir)) @mkdir($dir, 0755, true);
    $fp = fopen($file, 'c+');
    if (!$fp) return;
    if (!flock($fp, LOCK_EX)) { fclose($fp); return; }
    ftruncate($fp, 0); rewind($fp);
    fwrite($fp, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
    fflush($fp);
    flock($fp, LOCK_UN); fclose($fp);
}

/**
 * Atomic read-modify-write: holds EX lock for entire cycle.
 * $callback receives &$data, modifies it, returns true to save.
 */
function atomic_json_update($file, $default, $callback) {
    $dir = dirname($file);
    if (!file_exists($dir)) @mkdir($dir, 0755, true);
    $fp = fopen($file, 'c+');
    if (!$fp) return false;
    if (!flock($fp, LOCK_EX)) { fclose($fp); return false; }
    $raw = stream_get_contents($fp);
    $data = $default;
    if ($raw !== false && $raw !== '') {
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) $data = $decoded;
    }
    $shouldSave = $callback($data);
    if ($shouldSave) {
        ftruncate($fp, 0); rewind($fp);
        fwrite($fp, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
        fflush($fp);
    }
    flock($fp, LOCK_UN); fclose($fp);
    return $shouldSave;
}
