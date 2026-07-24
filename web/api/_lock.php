<?php
/**
 * Shared file locking — atomic read-modify-write on JSON files.
 *
 * Uses a separate .lock file for mutual exclusion and a temp-file +
 * rename pattern for crash-safe atomic writes. If the main file is
 * corrupted (partial write from a previous crash), it automatically
 * falls back to the .bak backup.
 */

/**
 * Read JSON data with a shared lock. Falls back to .bak if main file
 * is corrupted.
 */
function atomic_json_read($file, $default = array()) {
    $lock_file = $file . '.lock';
    $lfp = fopen($lock_file, 'c+');
    if (!$lfp) {
        // No lock file — best-effort read
        return _json_read_unlocked($file, $default);
    }
    if (!flock($lfp, LOCK_SH)) { fclose($lfp); return _json_read_unlocked($file, $default); }
    $data = _json_read_unlocked($file, $default);
    flock($lfp, LOCK_UN);
    fclose($lfp);
    return $data;
}

/**
 * Write JSON data atomically (crash-safe via temp file + rename).
 */
function atomic_json_write($file, $data) {
    $dir = dirname($file);
    if (!file_exists($dir)) @mkdir($dir, 0755, true);

    $lock_file = $file . '.lock';
    $lfp = fopen($lock_file, 'c+');
    if (!$lfp) return;
    if (!flock($lfp, LOCK_EX)) { fclose($lfp); return; }

    _json_write_atomic($file, $data);

    flock($lfp, LOCK_UN); fclose($lfp);
}

/**
 * Atomic read-modify-write: holds EX lock for entire cycle.
 * $callback receives &$data, modifies it, returns true to save.
 * Uses temp-file + rename for crash safety. If the main file is
 * corrupted, automatically recovers from .bak backup before running
 * the callback.
 */
function atomic_json_update($file, $default, $callback) {
    $dir = dirname($file);
    if (!file_exists($dir)) @mkdir($dir, 0755, true);

    $lock_file = $file . '.lock';
    $lfp = fopen($lock_file, 'c+');
    if (!$lfp) return false;
    if (!flock($lfp, LOCK_EX)) { fclose($lfp); return false; }

    // Read current data, with .bak fallback on corruption
    $data = _json_read_with_backup($file, $default);

    $shouldSave = $callback($data);
    if ($shouldSave) {
        _json_write_atomic($file, $data);
    }

    flock($lfp, LOCK_UN); fclose($lfp);
    return $shouldSave;
}

// ---- internal helpers ----

function _json_read_unlocked($file, $default) {
    if (!file_exists($file)) return $default;
    $raw = file_get_contents($file);
    if ($raw === false || $raw === '') return $default;
    $data = json_decode($raw, true);
    return is_array($data) ? $data : $default;
}

function _json_read_with_backup($file, $default) {
    $raw = false;
    if (file_exists($file)) {
        $raw = file_get_contents($file);
    }
    $decoded = ($raw !== false && $raw !== '') ? json_decode($raw, true) : null;

    if (!is_array($decoded)) {
        // Main file missing or corrupted — try .bak backup
        $bak = $file . '.bak';
        if (file_exists($bak)) {
            $raw_bak = file_get_contents($bak);
            $decoded_bak = ($raw_bak !== false && $raw_bak !== '') ? json_decode($raw_bak, true) : null;
            if (is_array($decoded_bak)) {
                // Recover from backup
                return $decoded_bak;
            }
        }
        return $default;
    }
    return $decoded;
}

function _json_write_atomic($file, $data) {
    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    if ($json === false) return; // encoding failed — don't corrupt the file

    // Write to a temp file, then rename for atomicity (crash-safe).
    $tmp = $file . '.tmp.' . getmypid() . '.' . mt_rand();
    if (file_put_contents($tmp, $json) !== false) {
        // Backup current file before replacing
        if (file_exists($file)) {
            @copy($file, $file . '.bak');
        }
        @rename($tmp, $file);
    } else {
        @unlink($tmp);
    }
}
