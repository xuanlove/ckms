<?php
/**
 * CKMS local GeoIP lookup (MaxMind MMDB format).
 * Supports GeoLite2-Country/City and DB-IP Country/City Lite databases.
 * No external HTTP API is used.
 *
 * Database lookup order in web/data/:
 *   geoip.mmdb, Merged-IP.mmdb, GeoLite2-City.mmdb, GeoLite2-Country.mmdb,
 *   dbip-city-lite.mmdb, dbip-country-lite.mmdb
 */

require_once __DIR__ . '/_lock.php';

if (!class_exists('CkmsGeoIpReader')) {

class CkmsGeoIpReader
{
    private $fp;
    private $size = 0;
    private $nodeCount = 0;
    private $recordSize = 0;
    private $ipVersion = 0;
    private $nodeBytes = 0;
    private $ipv4StartNode = 0;
    private $treeSize = 0;
    private $dataBase = 0;
    private $dataSize = 0;

    public function __construct($path)
    {
        $fp = @fopen($path, 'rb');
        if (!$fp) throw new Exception('cannot open GeoIP database');
        $this->fp = $fp;
        $st = fstat($fp);
        if (!$st || $st['size'] <= 0) { fclose($fp); throw new Exception('empty GeoIP database'); }
        $this->size = $st['size'];
        if (!$this->parseMetadata()) { fclose($fp); throw new Exception('invalid GeoIP database'); }
    }

    public function __destruct()
    {
        if ($this->fp) { fclose($this->fp); $this->fp = null; }
    }

    private function readAt($off, $len)
    {
        if ($len <= 0) return '';
        if ($off < 0 || $off + $len > $this->size) return false;
        if (fseek($this->fp, $off) !== 0) return false;
        $out = '';
        while (strlen($out) < $len) {
            $chunk = fread($this->fp, $len - strlen($out));
            if ($chunk === false || $chunk === '') return false;
            $out .= $chunk;
        }
        return $out;
    }

    private function byteAt($off)
    {
        $b = $this->readAt($off, 1);
        return ($b === false) ? false : ord($b);
    }

    private function readHdr($off)
    {
        $ctrl = $this->byteAt($off);
        if ($ctrl === false) return null;
        $type = ($ctrl >> 5) & 0x7;
        $size = $ctrl & 0x1f;
        $p = $off + 1;

        if ($type === 0) { /* extended type */
            $ext = $this->byteAt($p);
            if ($ext === false) return null;
            $p++;
            $type = $ext + 7;
        } elseif ($type === 1) { /* pointer */
            $ss = ($size >> 3) & 0x3;
            $nbytes = ($ss === 0) ? 1 : (($ss === 1) ? 2 : (($ss === 2) ? 3 : 4));
            $raw = $this->readAt($p, $nbytes);
            if ($raw === false) return null;
            $v = 0;
            for ($i = 0; $i < $nbytes; $i++) $v = ($v << 8) | ord($raw[$i]);
            if ($ss === 0) $ptr = (($ctrl & 0x7) << 8) | $v;
            elseif ($ss === 1) $ptr = ((($ctrl & 0x7) << 16) | $v) + 2048;
            elseif ($ss === 2) $ptr = ((($ctrl & 0x7) << 24) | $v) + 526336;
            else $ptr = $v;
            return array('type' => 1, 'size' => 0, 'payload' => $p + $nbytes, 'ptr' => $ptr);
        }

        if ($size >= 29) {
            if ($size === 29) {
                $raw = $this->readAt($p, 1);
                if ($raw === false) return null;
                $p += 1;
                $size = 29 + ord($raw[0]);
            } elseif ($size === 30) {
                $raw = $this->readAt($p, 2);
                if ($raw === false) return null;
                $p += 2;
                $size = 285 + ((ord($raw[0]) << 8) | ord($raw[1]));
            } else {
                $raw = $this->readAt($p, 3);
                if ($raw === false) return null;
                $p += 3;
                $size = 65821 + ((ord($raw[0]) << 16) | (ord($raw[1]) << 8) | ord($raw[2]));
            }
        }
        return array('type' => $type, 'size' => $size, 'payload' => $p, 'ptr' => null);
    }

    private function resolve($off)
    {
        $cur = $off;
        $hops = 0;
        while (true) {
            $h = $this->readHdr($cur);
            if ($h === null) return null;
            if ($h['ptr'] !== null) {
                if (++$hops > 8) return null;
                if ($h['ptr'] < 0 || $h['ptr'] >= $this->dataSize) return null;
                $cur = $this->dataBase + $h['ptr'];
                continue;
            }
            return array('type' => $h['type'], 'size' => $h['size'], 'data_off' => $h['payload']);
        }
    }

    private function skipValue($off, $depth = 0)
    {
        if ($depth > 32) return false;
        $h = $this->readHdr($off);
        if ($h === null) return false;
        if ($h['ptr'] !== null) return $h['payload'];

        $type = $h['type'];
        $size = $h['size'];
        $p = $h['payload'];

        switch ($type) {
            case 2: /* utf8 string */
            case 4: /* bytes */
            case 5: /* uint16 */
            case 6: /* uint32 */
            case 8: /* int32 */
            case 9: /* uint64 */
            case 10: /* uint128 */
                $p += $size;
                break;
            case 3: /* double */
                $p += 8;
                break;
            case 15: /* float */
                $p += 4;
                break;
            case 14: /* boolean */
                break;
            case 7: /* map */
                for ($i = 0; $i < $size; $i++) {
                    $n = $this->skipValue($p, $depth + 1);
                    if ($n === false) return false;
                    $p = $this->skipValue($n, $depth + 1);
                    if ($p === false) return false;
                }
                break;
            case 11: /* array */
                for ($i = 0; $i < $size; $i++) {
                    $p = $this->skipValue($p, $depth + 1);
                    if ($p === false) return false;
                }
                break;
            default:
                return false;
        }
        if ($p > $this->size) return false;
        return $p;
    }

    private function readString($off)
    {
        $v = $this->resolve($off);
        if ($v === null || $v['type'] !== 2) return null;
        $s = $this->readAt($v['data_off'], $v['size']);
        return ($s === false) ? null : $s;
    }

    private function readUint($off)
    {
        $v = $this->resolve($off);
        if ($v === null) return null;
        if ($v['type'] !== 5 && $v['type'] !== 6 && $v['type'] !== 9 && $v['type'] !== 10) return null;
        if ($v['size'] > 8) return null;
        $raw = $this->readAt($v['data_off'], $v['size']);
        if ($raw === false) return null;
        $val = 0;
        for ($i = 0; $i < $v['size']; $i++) $val = ($val << 8) | ord($raw[$i]);
        return $val;
    }

    private function decodeNode($raw)
    {
        $b = array();
        for ($i = 0; $i < $this->nodeBytes; $i++) $b[$i] = ord($raw[$i]);
        if ($this->recordSize === 24) {
            $left  = ($b[0] << 16) | ($b[1] << 8) | $b[2];
            $right = ($b[3] << 16) | ($b[4] << 8) | $b[5];
        } elseif ($this->recordSize === 28) {
            $left  = (($b[0] << 16) | ($b[1] << 8) | $b[2]) | (($b[3] & 0xF0) << 20);
            $right = (($b[3] & 0x0F) << 24) | ($b[4] << 16) | ($b[5] << 8) | $b[6];
        } else {
            $left  = ($b[0] << 24) | ($b[1] << 16) | ($b[2] << 8) | $b[3];
            $right = ($b[4] << 24) | ($b[5] << 16) | ($b[6] << 8) | $b[7];
        }
        return array($left, $right);
    }

    private function parseMetadata()
    {
        $tailLen = min($this->size, 131072);
        $tailOff = $this->size - $tailLen;
        $tail = $this->readAt($tailOff, $tailLen);
        if ($tail === false) return false;
        $marker = "\xAB\xCD\xEF" . 'MaxMind.com';
        $pos = strrpos($tail, $marker);
        if ($pos === false) return false;

        $metaOff = $tailOff + $pos + strlen($marker);
        $map = $this->resolve($metaOff);
        if ($map === null || $map['type'] !== 7) return false;

        $nodeCount = 0; $recordSize = 0; $ipVersion = 0;
        $p = $map['data_off'];
        for ($i = 0; $i < $map['size']; $i++) {
            $key = $this->readString($p);
            if ($key === null) return false;
            $valOff = $this->skipValue($p);
            if ($valOff === false) return false;
            if ($key === 'node_count') $nodeCount = $this->readUint($valOff);
            elseif ($key === 'record_size') $recordSize = $this->readUint($valOff);
            elseif ($key === 'ip_version') $ipVersion = $this->readUint($valOff);
            $p = $this->skipValue($valOff);
            if ($p === false) return false;
        }

        if ($nodeCount <= 0 || $nodeCount > 0x7fffffff) return false;
        if ($recordSize !== 24 && $recordSize !== 28 && $recordSize !== 32) return false;
        if ($ipVersion !== 4 && $ipVersion !== 6) return false;

        $this->nodeCount = $nodeCount;
        $this->recordSize = $recordSize;
        $this->ipVersion = $ipVersion;
        $this->nodeBytes = (int)($recordSize * 2 / 8);
        $this->treeSize = $nodeCount * $this->nodeBytes;
        if ($this->treeSize + 16 > $this->size) return false;
        $this->dataBase = $this->treeSize + 16;
        $this->dataSize = $this->size - $this->dataBase;

        if ($ipVersion === 4) {
            $this->ipv4StartNode = 0;
        } else {
            $node = 0;
            for ($i = 0; $i < 96; $i++) {
                $raw = $this->readAt($node * $this->nodeBytes, $this->nodeBytes);
                if ($raw === false) return false;
                list($left, $right) = $this->decodeNode($raw);
                if ($left >= $this->nodeCount) return false;
                $node = $left;
            }
            $this->ipv4StartNode = $node;
        }
        return true;
    }

    private function extractNames($off)
    {
        $v = $this->resolve($off);
        if ($v === null || $v['type'] !== 7) return array();
        $names = array();
        $p = $v['data_off'];
        for ($i = 0; $i < $v['size']; $i++) {
            $locale = $this->readString($p);
            if ($locale === null) return $names;
            $valOff = $this->skipValue($p);
            if ($valOff === false) return $names;
            $name = $this->readString($valOff);
            if ($name !== null && $name !== '') $names[$locale] = $name;
            $p = $this->skipValue($valOff);
            if ($p === false) return $names;
        }
        return $names;
    }

    private function pickName($names)
    {
        if (empty($names)) return '';
        if (isset($names['zh-CN']) && $names['zh-CN'] !== '') return $names['zh-CN'];
        if (isset($names['en']) && $names['en'] !== '') return $names['en'];
        foreach ($names as $n) { if ($n !== '') return $n; }
        return '';
    }

    /* Extract iso_code/names from a country object, or names from a city object */
    private function extractPlace($off, &$iso, &$names)
    {
        $v = $this->resolve($off);
        if ($v === null || $v['type'] !== 7) return;
        $p = $v['data_off'];
        for ($i = 0; $i < $v['size']; $i++) {
            $key = $this->readString($p);
            if ($key === null) return;
            $valOff = $this->skipValue($p);
            if ($valOff === false) return;
            if ($key === 'iso_code' && $iso === '') {
                $s = $this->readString($valOff);
                if ($s !== null) $iso = $s;
            } elseif ($key === 'names' && empty($names)) {
                $names = $this->extractNames($valOff);
            }
            $p = $this->skipValue($valOff);
            if ($p === false) return;
        }
    }

    private function extractRecord($off)
    {
        $v = $this->resolve($off);
        if ($v === null || $v['type'] !== 7) return null;

        $iso = ''; $countryNames = array();
        $regIso = ''; $regNames = array();
        $provNames = array(); $cityNames = array();

        $p = $v['data_off'];
        for ($i = 0; $i < $v['size']; $i++) {
            $key = $this->readString($p);
            if ($key === null) break;
            $valOff = $this->skipValue($p);
            if ($valOff === false) break;

            if ($key === 'country') {
                $this->extractPlace($valOff, $iso, $countryNames);
            } elseif ($key === 'registered_country') {
                $this->extractPlace($valOff, $regIso, $regNames);
            } elseif ($key === 'city') {
                $tmp = '';
                $this->extractPlace($valOff, $tmp, $cityNames);
            } elseif ($key === 'subdivisions') {
                $arr = $this->resolve($valOff);
                if ($arr !== null && $arr['type'] === 11 && $arr['size'] > 0) {
                    $tmp = '';
                    $this->extractPlace($arr['data_off'], $tmp, $provNames);
                }
            }
            $p = $this->skipValue($valOff);
            if ($p === false) break;
        }

        if ($iso === '') $iso = $regIso;
        if (empty($countryNames)) $countryNames = $regNames;

        return array(
            'country_code' => $iso,
            'country' => $this->pickName($countryNames),
            'province' => $this->pickName($provNames),
            'city' => $this->pickName($cityNames),
        );
    }

    public function lookup($ip)
    {
        $ipLong = @ip2long($ip);
        if ($ipLong === false) return null;
        $ipLong = $ipLong & 0xFFFFFFFF;
        $node = $this->ipv4StartNode;

        for ($bit = 31; $bit >= 0; $bit--) {
            $raw = $this->readAt($node * $this->nodeBytes, $this->nodeBytes);
            if ($raw === false) return null;
            list($left, $right) = $this->decodeNode($raw);
            $next = (($ipLong >> $bit) & 1) ? $right : $left;

            if ($next < $this->nodeCount) { $node = $next; continue; }
            if ($next === $this->nodeCount) return null;
            if ($next < $this->nodeCount + 16) return null;
            $rel = $next - $this->nodeCount - 16;
            if ($rel < 0 || $rel >= $this->dataSize) return null;
            return $this->extractRecord($this->dataBase + $rel);
        }
        return null;
    }
}

function ckms_geoip_db_path()
{
    static $resolved = false;
    static $found = null;
    if ($resolved) return $found;
    $resolved = true;

    $names = array(
        'geoip.mmdb',
        'Merged-IP.mmdb',
        'GeoLite2-City.mmdb',
        'GeoLite2-Country.mmdb',
        'dbip-city-lite.mmdb',
        'dbip-country-lite.mmdb',
    );
    $candidates = array();

    $env = getenv('CKMS_GEOIP_DB');
    if ($env !== false && $env !== '') $candidates[] = $env;

    $pathFile = __DIR__ . '/../data/geoip_path.txt';
    if (is_file($pathFile)) {
        $line = trim((string)@file_get_contents($pathFile));
        if ($line !== '') $candidates[] = $line;
    }

    /* Search web/data first, then common co-located server install dirs */
    $dirs = array(
        __DIR__ . '/../data',
        dirname(__DIR__),
        dirname(dirname(__DIR__)),
        '/opt/ckmsd',
        'C:\\ckmsd',
    );
    foreach ($dirs as $dir) {
        foreach ($names as $n) $candidates[] = rtrim($dir, "/\\") . DIRECTORY_SEPARATOR . $n;
    }
    foreach ($names as $n) $candidates[] = $n;

    foreach ($candidates as $p) {
        if ($p !== '' && is_file($p) && is_readable($p)) {
            $found = $p;
            return $found;
        }
    }
    return null;
}

function ckms_geoip_cache_file()
{
    return __DIR__ . '/../data/geo_cache.json';
}

function ckms_geoip_cache_sig($dbPath)
{
    $st = @stat($dbPath);
    return $dbPath . '|' . ($st ? (string)$st['mtime'] . '|' . (string)$st['size'] : '');
}

function ckms_geoip_format_result($r)
{
    if (!$r) return null;
    $parts = array();
    foreach (array('country', 'province', 'city') as $k) {
        if (isset($r[$k]) && $r[$k] !== '' && $r[$k] !== '0') {
            if (empty($parts) || $parts[count($parts) - 1] !== $r[$k]) $parts[] = $r[$k];
        }
    }
    if (empty($parts)) return null;
    return array(
        'location' => implode(' ', $parts),
        'country_code' => isset($r['country_code']) ? $r['country_code'] : '',
    );
}

/* Batch lookup with a persistent JSON result cache (web/data/geo_cache.json).
 * Returns map: ip => array('location'=>..., 'country_code'=>...). */
function ckms_geoip_lookup_batch($ips)
{
    $out = array();
    $wanted = array();
    foreach ($ips as $ip) {
        $ip = trim((string)$ip);
        if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) continue;
        $wanted[$ip] = true;
    }
    if (empty($wanted)) return $out;

    $dbPath = ckms_geoip_db_path();
    $cacheFile = ckms_geoip_cache_file();
    $sig = $dbPath ? ckms_geoip_cache_sig($dbPath) : '';
    $entries = array();

    if ($dbPath && is_file($cacheFile)) {
        $raw = @file_get_contents($cacheFile);
        $c = ($raw !== false) ? json_decode($raw, true) : null;
        if (is_array($c) && isset($c['_sig']) && $c['_sig'] === $sig && isset($c['entries']) && is_array($c['entries'])) {
            $entries = $c['entries'];
        }
    }

    $missing = array();
    foreach ($wanted as $ip => $unused) {
        if (isset($entries[$ip]) && is_array($entries[$ip]) && isset($entries[$ip]['l']) && $entries[$ip]['l'] !== '') {
            $out[$ip] = array(
                'location' => $entries[$ip]['l'],
                'country_code' => isset($entries[$ip]['c']) ? $entries[$ip]['c'] : '',
            );
        } else {
            $missing[] = $ip;
        }
    }

    if (!empty($missing) && $dbPath) {
        $reader = null;
        try { $reader = new CkmsGeoIpReader($dbPath); }
        catch (Exception $e) { $reader = null; }
        if ($reader !== null) {
            $now = time();
            $newEntries = array();
            foreach ($missing as $ip) {
                $res = ckms_geoip_format_result($reader->lookup($ip));
                if ($res !== null) {
                    $out[$ip] = $res;
                    $newEntries[$ip] = array('l' => $res['location'], 'c' => $res['country_code'], 't' => $now);
                }
            }
            if (!empty($newEntries)) {
                atomic_json_update($cacheFile, array(), function (&$d) use ($sig, $newEntries) {
                    if (!is_array($d)) $d = array();
                    if (!isset($d['_sig']) || $d['_sig'] !== $sig || !isset($d['entries']) || !is_array($d['entries'])) {
                        $d = array('_sig' => $sig, 'entries' => array());
                    }
                    foreach ($newEntries as $ip => $e) $d['entries'][$ip] = $e;
                    if (count($d['entries']) > 5000) {
                        uasort($d['entries'], function ($a, $b) {
                            $ta = isset($a['t']) ? $a['t'] : 0;
                            $tb = isset($b['t']) ? $b['t'] : 0;
                            return ($ta < $tb) ? -1 : (($ta > $tb) ? 1 : 0);
                        });
                        $d['entries'] = array_slice($d['entries'], count($d['entries']) - 5000, 5000, true);
                    }
                    return true;
                });
            }
        }
    }
    return $out;
}

/* Returns array('country_code'=>..., 'location'=>...) or null */
function ckms_geoip_lookup($ip)
{
    $ip = trim((string)$ip);
    $res = ckms_geoip_lookup_batch(array($ip));
    return isset($res[$ip]) ? $res[$ip] : null;
}

/* Extract IPv4 from a node listen address ("1.2.3.4:1688") */
function ckms_geoip_server_ip($hostname)
{
    if (!is_string($hostname) || $hostname === '') return '';
    if (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3})/', $hostname, $m)
        && filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return $m[1];
    }
    return '';
}

/* Cache node regions in the server records themselves:
 *   geo_ip       = node IP for which geo_location was resolved
 *   geo_location = cached location string
 * When the node IP is unchanged, the cached location is used without any
 * GeoIP lookup; when it changes, the lookup is redone and persisted.
 * $servers is an array of server records (modified in place).
 * If $persistFile is given, changes are merged atomically (keyed by api_key). */
function ckms_geoip_update_servers(&$servers, $persistFile = null)
{
    if (!is_array($servers)) return;
    $need = array();
    $ips = array();

    foreach ($servers as $i => $s) {
        $ip = ckms_geoip_server_ip(isset($s['hostname']) ? $s['hostname'] : '');
        if ($ip === '') {
            $servers[$i]['geo_location'] = '';
            continue;
        }
        $cachedIp = isset($s['geo_ip']) ? (string)$s['geo_ip'] : null;
        $hasLoc = array_key_exists('geo_location', $s);
        $cachedLoc = $hasLoc ? (string)$s['geo_location'] : '';
        /* IP unchanged AND location cached: use cache without any lookup */
        if ($cachedIp === $ip && $hasLoc && $cachedLoc !== '') continue;
        $need[$i] = $ip;
        $ips[$ip] = true;
    }
    if (empty($need)) return;

    $res = ckms_geoip_lookup_batch(array_keys($ips));
    $updates = array();
    foreach ($need as $i => $ip) {
        $loc = isset($res[$ip]) ? $res[$ip]['location'] : '';
        if ($loc !== '') {
            $servers[$i]['geo_ip'] = $ip;
            $servers[$i]['geo_location'] = $loc;
            $key = isset($servers[$i]['api_key']) ? (string)$servers[$i]['api_key'] : '';
            if ($key !== '') $updates[$key] = array('geo_ip' => $ip, 'geo_location' => $loc);
        } else {
            /* No result (private IP / DB unavailable): do not cache as resolved */
            $servers[$i]['geo_location'] = '';
        }
    }

    if ($persistFile !== null && !empty($updates) && file_exists($persistFile)) {
        atomic_json_update($persistFile, array('servers' => array()), function (&$d) use ($updates) {
            if (!isset($d['servers']) || !is_array($d['servers'])) return false;
            $changed = false;
            foreach ($d['servers'] as &$s) {
                if (!isset($s['api_key'])) continue;
                $k = (string)$s['api_key'];
                if (!isset($updates[$k])) continue;
                $u = $updates[$k];
                if (!isset($s['geo_ip']) || $s['geo_ip'] !== $u['geo_ip']
                    || !array_key_exists('geo_location', $s) || $s['geo_location'] !== $u['geo_location']) {
                    $s['geo_ip'] = $u['geo_ip'];
                    $s['geo_location'] = $u['geo_location'];
                    $changed = true;
                }
            }
            unset($s);
            return $changed;
        });
    }
}

} // class_exists guard
