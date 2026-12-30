<?php
/**
 * CKMS Admin Panel
 */
define('DATA_DIR', __DIR__ . '/data');
define('WHITELIST_FILE', DATA_DIR . '/whitelist.txt');
define('BLACKLIST_FILE', DATA_DIR . '/blacklist.txt');
define('APPLY_FILE', DATA_DIR . '/applications.json');
define('ADMIN_FILE', DATA_DIR . '/admin.json');

if (!file_exists(DATA_DIR)) @mkdir(DATA_DIR, 0755, true);

$timezones = array('Asia/Shanghai'=>'中国(UTC+8)','Asia/Tokyo'=>'日本(UTC+9)','Asia/Seoul'=>'韩国(UTC+9)','Asia/Singapore'=>'新加坡(UTC+8)','Asia/Hong_Kong'=>'香港(UTC+8)','Asia/Taipei'=>'台北(UTC+8)','Asia/Bangkok'=>'曼谷(UTC+7)','Asia/Kolkata'=>'印度(UTC+5:30)','Asia/Dubai'=>'迪拜(UTC+4)','Europe/London'=>'伦敦(UTC+0)','Europe/Berlin'=>'柏林(UTC+1)','Europe/Moscow'=>'莫斯科(UTC+3)','America/New_York'=>'纽约(UTC-5)','America/Chicago'=>'芝加哥(UTC-6)','America/Los_Angeles'=>'洛杉矶(UTC-8)','America/Sao_Paulo'=>'圣保罗(UTC-3)','Pacific/Auckland'=>'奥克兰(UTC+12)','UTC'=>'UTC');

require_once __DIR__ . '/api/_lock.php';
function load_text($file) { return file_exists($file) ? file_get_contents($file) : ''; }
function save_text($file, $data) { file_put_contents($file, $data, LOCK_EX); }

session_start();
$admin_cfg = load_json(ADMIN_FILE, array('admin'=>password_hash('admin123',PASSWORD_DEFAULT),'timezone'=>'Asia/Shanghai','show_blocked'=>1,'show_whitelist'=>0,'show_blacklist'=>0,'show_strategy'=>0,'show_hostname'=>0,'max_requests'=>20,'window_minutes'=>1,'log_retention'=>30,'geo_filter_enabled'=>0,'geo_allow_countries'=>'','heartbeat_timeout'=>360));
$tz = isset($admin_cfg['timezone']) ? $admin_cfg['timezone'] : 'Asia/Shanghai';
date_default_timezone_set($tz);
$hb_timeout = isset($admin_cfg['heartbeat_timeout']) ? (int)$admin_cfg['heartbeat_timeout'] : 360;

// Session timeout (30min)
$logged_in = false;
if (isset($_SESSION['admin_logged_in']) && $_SESSION['admin_logged_in']) {
    $inactive = time() - (isset($_SESSION['last_activity']) ? $_SESSION['last_activity'] : 0);
    if ($inactive > CKMS_SESSION_TIMEOUT) { session_destroy(); header('Location: '.strtok($_SERVER['REQUEST_URI'],'?')); exit; }
    $_SESSION['last_activity'] = time();
    $logged_in = true;
}
if (!isset($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));
$csrf = $_SESSION['csrf'];
$method = $_SERVER['REQUEST_METHOD'];
$msg = ''; $error_msg = '';

// Login with rate limiting
if ($method === 'POST' && ($_POST['action']??'') === 'login') {
    $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : 'unknown';
    $fails = load_json(DATA_DIR.'/login_fails.json', array());
    $fc = isset($fails[$ip]) ? $fails[$ip]['count'] : 0;
    $ft = isset($fails[$ip]) ? $fails[$ip]['time'] : 0;
    if ($fc >= 5 && (time() - $ft) < 300) { sleep(2); $error_msg = '登录尝试过多，请5分钟后再试'; }
    elseif (password_verify($_POST['password']??'', $admin_cfg['admin'])) {
        unset($fails[$ip]); save_json(DATA_DIR.'/login_fails.json', $fails);
        session_regenerate_id(true);
        $_SESSION['admin_logged_in'] = true; $_SESSION['admin_user'] = 'admin';
        $_SESSION['last_activity'] = time(); $logged_in = true;
    } else {
        $fails[$ip] = array('count'=>$fc+1, 'time'=>time());
        save_json(DATA_DIR.'/login_fails.json', $fails);
        $error_msg = '密码错误';
    }
}
if (isset($_GET['logout'])) { session_destroy(); header('Location: '.strtok($_SERVER['REQUEST_URI'],'?')); exit; }

// Admin actions
$data = load_json(DATA_DIR.'/servers.json', array('servers'=>array()));
$wl_text = load_text(WHITELIST_FILE);
$bl_text = load_text(BLACKLIST_FILE);
$applications = load_json(APPLY_FILE, array());

if ($logged_in && $method === 'POST' && ($_POST['csrf']??'') === $csrf) {
    switch ($_POST['action']??'') {
        case 'save_config':
            save_text(WHITELIST_FILE, $_POST['whitelist']??'');
            save_text(BLACKLIST_FILE, $_POST['blacklist']??'');
            $admin_cfg['show_blocked'] = isset($_POST['show_blocked'])?1:0;
            $admin_cfg['show_whitelist'] = isset($_POST['show_whitelist'])?1:0;
            $admin_cfg['show_blacklist'] = isset($_POST['show_blacklist'])?1:0;
            $admin_cfg['show_strategy'] = isset($_POST['show_strategy'])?1:0;
            $admin_cfg['show_hostname'] = isset($_POST['show_hostname'])?1:0;
            $admin_cfg['max_requests'] = max(1, intval($_POST['max_requests']??20));
            $admin_cfg['window_minutes'] = max(1, intval($_POST['window_minutes']??1));
            $admin_cfg['log_retention'] = max(0, intval($_POST['log_retention']??30));
            $admin_cfg['geo_filter_enabled'] = isset($_POST['geo_filter_enabled'])?1:0;
            $admin_cfg['geo_allow_countries'] = trim($_POST['geo_allow_countries']??'');
            $admin_cfg['heartbeat_timeout'] = max(60, intval($_POST['heartbeat_timeout']??360));
            $new_tz = $_POST['timezone'] ?? $tz;
            if (isset($timezones[$new_tz])) { $admin_cfg['timezone'] = $new_tz; $tz = $new_tz; date_default_timezone_set($tz); }
            save_json(ADMIN_FILE, $admin_cfg);
            $hb_timeout = $admin_cfg['heartbeat_timeout'];
            $wl_text = load_text(WHITELIST_FILE); $bl_text = load_text(BLACKLIST_FILE);
            $msg = '配置已保存'; break;
        case 'add_server':
            $name = trim($_POST['server_name']??''); if ($name) {
                atomic_json_update(DATA_DIR.'/servers.json', array('servers'=>array()), function(&$d) use ($name) {
                    $d['servers'][] = array('name'=>$name,'api_key'=>bin2hex(random_bytes(16)),'created'=>time(),'last_heartbeat'=>0,'version'=>'','hostname'=>'','blocked_ips'=>array());
                    return true;
                });
                $data = load_json(DATA_DIR.'/servers.json', array('servers'=>array()));
                $msg = '服务器已添加';
            } break;
        case 'delete_server':
            $idx=intval($_POST['idx']??-1);
            atomic_json_update(DATA_DIR.'/servers.json', array('servers'=>array()), function(&$d) use ($idx) {
                if (isset($d['servers'][$idx])) { array_splice($d['servers'], $idx, 1); return true; }
                return false;
            });
            $data = load_json(DATA_DIR.'/servers.json', array('servers'=>array()));
            $msg = '服务器已删除'; break;
        case 'regen_key':
            $idx=intval($_POST['idx']??-1);
            atomic_json_update(DATA_DIR.'/servers.json', array('servers'=>array()), function(&$d) use ($idx) {
                if (isset($d['servers'][$idx])) { $d['servers'][$idx]['api_key'] = bin2hex(random_bytes(16)); return true; }
                return false;
            });
            $data = load_json(DATA_DIR.'/servers.json', array('servers'=>array()));
            $msg = 'API Key 已重置'; break;
        case 'change_password':
            $old=$_POST['old_pw']??'';$new=$_POST['new_pw']??''; if(password_verify($old,$admin_cfg['admin'])){$admin_cfg['admin']=password_hash($new,PASSWORD_DEFAULT);save_json(ADMIN_FILE,$admin_cfg);$msg='密码已修改';}else{$error_msg='旧密码不正确';} break;
        case 'delete_apply':
            $idx=intval($_POST['idx']??-1); $apps=load_json(APPLY_FILE,array()); if(isset($apps[$idx])){array_splice($apps,$idx,1);save_json(APPLY_FILE,$apps);$applications=$apps;$msg='申请已删除';} break;
    }
}

// Server stats
$now = time(); $online_count = 0; $offline_count = 0;
foreach ($data['servers'] as &$srv) {
    $srv['online'] = (isset($srv['last_heartbeat']) && $srv['last_heartbeat'] > 0 && ($now - $srv['last_heartbeat']) <= $hb_timeout);
    if ($srv['online']) $online_count++; else $offline_count++;
}
unset($srv);

/* Resolve server regions server-side via local GeoIP database */
require_once __DIR__ . '/api/_geoip.php';
$srv_geo = array();
$geo_ips = array();
foreach ($data['servers'] as $s) {
    if (!empty($s['hostname']) && preg_match('/^(\d{1,3}(?:\.\d{1,3}){3})/', (string)$s['hostname'], $m)) {
        if (filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) $geo_ips[] = $m[1];
    }
}
if ($geo_ips) $srv_geo = ckms_geoip_lookup_batch($geo_ips);

if (!$logged_in):
?><!DOCTYPE html><html lang="zh"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>CKMS - 登录</title>
<style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:Segoe UI,sans-serif;background:#1a1a2e;display:flex;justify-content:center;align-items:center;min-height:100vh}.login-box{background:#16213e;padding:40px;border-radius:12px;width:360px;box-shadow:0 8px 32px rgba(0,0,0,.4)}.login-box h1{text-align:center;color:#e94560;margin-bottom:24px}.login-box input{width:100%;padding:12px;margin-bottom:12px;border:1px solid #0f3460;background:#1a1a2e;color:#eee;border-radius:6px;font-size:14px}.login-box button{width:100%;padding:12px;background:#e94560;color:#fff;border:none;border-radius:6px;cursor:pointer;font-size:16px}.error{color:#e94560;text-align:center;margin-bottom:12px}</style></head><body>
<div class="login-box"><h1>CKMS Admin</h1><?php if($error_msg):?><div class="error"><?=htmlspecialchars($error_msg)?></div><?php endif;?>
<form method="post"><input type="hidden" name="action" value="login"><input type="password" name="password" placeholder="管理员密码" required autofocus><button type="submit">登录</button></form></div></body></html>
<?php exit; endif; ?>
<!DOCTYPE html><html lang="zh"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>CKMS 远程管理</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Segoe UI,sans-serif;background:#1a1a2e;color:#eee}
.header{background:#16213e;padding:16px 32px;display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #e94560}
.header h1{font-size:20px}.header h1 span{color:#e94560}.header a{color:#e94560;text-decoration:none;margin-left:16px;font-size:14px}
.container{max-width:1400px;margin:0 auto;padding:24px}
.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:16px;margin-bottom:24px}
.stat-card{background:#16213e;padding:20px;border-radius:8px;text-align:center}
.stat-card .num{font-size:36px;font-weight:bold;color:#e94560}.stat-card .lbl{font-size:14px;color:#aaa;margin-top:4px}
.card{background:#16213e;border-radius:8px;padding:24px;margin-bottom:24px}
.card h2{font-size:16px;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid #0f3460}.card h2 span{color:#e94560}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:10px 12px;text-align:left;border-bottom:1px solid #0f3460}th{color:#aaa;font-weight:normal}
.on{color:#4caf50;font-weight:bold}.off{color:#f44336;font-weight:bold}
.btn{padding:6px 14px;border:none;border-radius:4px;cursor:pointer;font-size:12px}.btn-primary{background:#0f3460;color:#fff}.btn-danger{background:#e94560;color:#fff}.btn:hover{opacity:.8}
textarea{width:100%;min-height:150px;background:#1a1a2e;color:#eee;border:1px solid #0f3460;padding:12px;border-radius:4px;font-family:Consolas,monospace;font-size:13px}
input[type=text],input[type=password],input[type=number],select{width:100%;padding:10px;background:#1a1a2e;color:#eee;border:1px solid #0f3460;border-radius:4px;font-size:13px}select option{background:#16213e;color:#eee}
.msg{color:#4caf50;margin-bottom:12px}.err{color:#e94560;margin-bottom:12px}
.api-key{font-family:Consolas,monospace;background:#1a1a2e;padding:2px 6px;border-radius:3px;font-size:11px;word-break:break-all}
.btn-copy{padding:2px 8px;border:none;border-radius:3px;cursor:pointer;font-size:11px;background:#0f3460;color:#fff;margin-left:4px}.btn-copy:hover{opacity:.8}.btn-copy.copied{background:#4caf50}
.inline-form{display:flex;gap:8px;align-items:flex-end;margin-bottom:16px}.inline-form input{flex:1;min-width:150px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:24px}.grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px}
.blk-link{cursor:pointer;color:#e94560;font-weight:bold;text-decoration:underline}.blk-link:hover{color:#ff6b7a}
.modal-overlay{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,.6);z-index:999;justify-content:center;align-items:center}.modal-overlay.show{display:flex}
.modal-box{background:#16213e;border-radius:12px;padding:24px;max-width:500px;width:90%;max-height:80vh;overflow-y:auto;box-shadow:0 8px 32px rgba(0,0,0,.6)}.modal-box h3{color:#e94560;margin-bottom:16px;font-size:16px}.modal-box .close{float:right;cursor:pointer;color:#888;font-size:18px;line-height:1}.modal-box .close:hover{color:#e94560}
.modal-ip{display:block;padding:6px 10px;color:#4caf50;cursor:pointer;border-radius:4px;margin:2px 0;font-family:Consolas,monospace;font-size:12px}.modal-ip:hover{background:#0f3460}.modal-geo{font-size:11px;color:#aaa;margin-left:8px}
.current-time{color:#4caf50;font-weight:bold;font-size:14px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}.grid3{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,1fr)}}
</style>
</head><body>
<div class="header"><h1>CKMS <span>Remote Management</span></h1><div style="font-size:14px;color:#aaa">admin <a href="?logout=1">退出</a></div></div>
<div class="container">
<?php if($msg):?><div class="msg"><?=htmlspecialchars($msg)?></div><?php endif;?>
<?php if($error_msg):?><div class="err"><?=htmlspecialchars($error_msg)?></div><?php endif;?>
<div class="stats" id="statsBar">
<div class="stat-card"><div class="num" id="statTotal"><?=count($data['servers'])?></div><div class="lbl">服务器总数</div></div>
<div class="stat-card"><div class="num" style="color:#4caf50" id="statOnline"><?=$online_count?></div><div class="lbl">在线</div></div>
<div class="stat-card"><div class="num" style="color:#f44336" id="statOffline"><?=$offline_count?></div><div class="lbl">离线</div></div>
<div class="stat-card"><div class="num"><?=$hb_timeout?>s</div><div class="lbl">超时</div></div>
<div class="stat-card"><div class="num current-time" id="liveTime"><?=date('Y-m-d H:i:s')?></div><div class="lbl">当前时间</div></div>
</div>
<div class="card"><h2><span>服务器</span>管理</h2>
<form method="post" class="inline-form"><input type="hidden" name="action" value="add_server"><input type="hidden" name="csrf" value="<?=$csrf?>"><input type="text" name="server_name" placeholder="服务器名称/备注" required><button type="submit" class="btn btn-primary">添加</button></form>
<table><tr><th>#</th><th>名称</th><th style="min-width:200px">API Key</th><th>地址</th><th>地区</th><th>版本</th><th>最后心跳</th><th>状态</th><th>封禁</th><th>操作</th></tr>
<tbody id="srvTbody">
<?php foreach ($data['servers'] as $i => $srv): ?>
<tr data-key="<?=htmlspecialchars($srv['api_key'])?>"><td><?=$i+1?></td><td><?=htmlspecialchars($srv['name'])?></td>
<td class="api-cell"><span class="api-key"><?=htmlspecialchars($srv['api_key'])?></span> <button class="btn-copy" data-key="<?=htmlspecialchars($srv['api_key']??'')?>" onclick="copyKey(this)">复制</button></td>
<td><?=htmlspecialchars($srv['hostname']??'-')?></td><td class="geo-cell"><?php
$__loc = '';
if (!empty($srv['hostname']) && preg_match('/^(\d{1,3}(?:\.\d{1,3}){3})/', (string)$srv['hostname'], $__m) && isset($srv_geo[$__m[1]])) $__loc = $srv_geo[$__m[1]]['location'];
echo htmlspecialchars($__loc !== '' ? $__loc : '-');
?></td>
<td><?=htmlspecialchars($srv['version']??'-')?></td>
<td><?=($srv['last_heartbeat']??0)?date('Y-m-d H:i:s',$srv['last_heartbeat']):'-'?></td>
<td><span class="<?=$srv['online']?'on':'off'?>"><?=$srv['online']?'在线':'离线'?></span></td>
<td><?=count($srv['blocked_ips']??[])>0?'<span class="blk-link" onclick="showBlocked('.$i.')">'.count($srv['blocked_ips']).'</span>':'0'?></td>
<td><form method="post" style="display:inline"><input type="hidden" name="action" value="regen_key"><input type="hidden" name="csrf" value="<?=$csrf?>"><input type="hidden" name="idx" value="<?=$i?>"><button class="btn btn-primary">重置Key</button></form> <form method="post" style="display:inline" onsubmit="return confirm('确认删除?')"><input type="hidden" name="action" value="delete_server"><input type="hidden" name="csrf" value="<?=$csrf?>"><input type="hidden" name="idx" value="<?=$i?>"><button class="btn btn-danger">删除</button></form></td></tr>
<?php endforeach; ?>
</tbody></table></div>
<form method="post"><input type="hidden" name="csrf" value="<?=$csrf?>">
<div class="grid2">
<div class="card"><h2><span>白名单</span>配置</h2><p style="font-size:11px;color:#888;margin-bottom:8px">支持 IP、IP段、子网掩码。白名单IP不受限速和封禁影响。</p><textarea name="whitelist" placeholder="192.168.1.0/24, 内网"><?=htmlspecialchars($wl_text)?></textarea></div>
<div class="card"><h2><span>黑名单</span>配置</h2><p style="font-size:11px;color:#888;margin-bottom:8px">支持 IP、IP段、子网掩码。</p><textarea name="blacklist" placeholder="10.0.0.5, 恶意服务器"><?=htmlspecialchars($bl_text)?></textarea></div>
</div>
<div class="card"><h2><span>系统</span>设置</h2>
<div class="grid3">
<div><label style="font-size:12px;color:#aaa;display:block;margin-bottom:4px">时区</label><select name="timezone"><?php foreach($timezones as $k=>$v):?><option value="<?=$k?>" <?=$k===$tz?'selected':''?>><?=$v?></option><?php endforeach;?></select></div>
<div><label style="font-size:12px;color:#aaa;display:block;margin-bottom:4px">最大请求</label><input type="number" name="max_requests" value="<?=$admin_cfg['max_requests']??20?>" min="1" max="999" style="width:100px"></div>
<div><label style="font-size:12px;color:#aaa;display:block;margin-bottom:4px">分钟</label><input type="number" name="window_minutes" value="<?=$admin_cfg['window_minutes']??1?>" min="1" max="1440" style="width:100px"></div>
</div>
<div style="display:flex;gap:16px;margin-top:8px;flex-wrap:wrap">
<div><label style="font-size:12px;color:#aaa;display:block;margin-bottom:4px">日记保留(天)</label><input type="number" name="log_retention" value="<?=$admin_cfg['log_retention']??30?>" min="0" max="999" style="width:100px"> <span style="font-size:11px;color:#666">0=永久</span></div>
<div><label style="font-size:12px;color:#aaa;display:block;margin-bottom:4px">离线超时(秒)</label><input type="number" name="heartbeat_timeout" value="<?=$admin_cfg['heartbeat_timeout']??360?>" min="60" max="9999" style="width:100px"> <span style="font-size:11px;color:#666"><?=$admin_cfg['heartbeat_timeout']??360?>s</span></div>
</div>
<div style="display:flex;gap:16px;margin-top:8px;flex-wrap:wrap">
<div><label style="font-size:12px;color:#aaa;display:block;margin-bottom:4px">GeoIP过滤</label><label style="cursor:pointer;font-size:13px"><input type="checkbox" name="geo_filter_enabled" value="1" <?=($admin_cfg['geo_filter_enabled']??0)?'checked':''?>> 启用</label></div>
<div><label style="font-size:12px;color:#aaa;display:block;margin-bottom:4px">允许国家代码</label><input type="text" name="geo_allow_countries" value="<?=htmlspecialchars($admin_cfg['geo_allow_countries']??'')?>" placeholder="CN,US,JP" style="width:200px"> <span style="font-size:11px;color:#666">逗号分隔</span></div>
</div>
<div style="margin-top:12px"><label style="font-size:12px;color:#aaa;display:block;margin-bottom:8px;margin-top:4px">状态页可见内容</label>
<label style="font-size:13px;display:block;margin-bottom:4px;cursor:pointer"><input type="checkbox" name="show_blocked" value="1" <?=($admin_cfg['show_blocked']??1)?'checked':''?>> 自动封禁IP</label>
<label style="font-size:13px;display:block;margin-bottom:4px;cursor:pointer"><input type="checkbox" name="show_whitelist" value="1" <?=($admin_cfg['show_whitelist']??0)?'checked':''?>> 白名单</label>
<label style="font-size:13px;display:block;margin-bottom:4px;cursor:pointer"><input type="checkbox" name="show_blacklist" value="1" <?=($admin_cfg['show_blacklist']??0)?'checked':''?>> 黑名单</label>
<label style="font-size:13px;display:block;margin-bottom:4px;cursor:pointer"><input type="checkbox" name="show_strategy" value="1" <?=($admin_cfg['show_strategy']??0)?'checked':''?>> 封禁策略</label>
<label style="font-size:13px;cursor:pointer"><input type="checkbox" name="show_hostname" value="1" <?=($admin_cfg['show_hostname']??0)?'checked':''?>> 服务器地址（用于状态页显示地区）</label>
</div>
<div style="margin-top:8px"><label style="font-size:12px;color:#aaa">当前时间：<span style="color:#4caf50;font-weight:bold" id="sysTime"><?=date('Y-m-d H:i:s')?></span></label></div>
<div style="margin-top:16px"><input type="hidden" name="action" value="save_config"><button type="submit" class="btn btn-primary">保存配置</button></div></div>
</form>
<div class="card"><h2><span>白名单</span>申请 (<?=count($applications)?>)</h2>
<?php if(empty($applications)):?><div style="color:#888;padding:12px;text-align:center">暂无申请</div>
<?php else:?><table><tr><th>时间</th><th>IP/段</th><th>备注</th><th>联系方式</th><th>操作</th></tr>
<?php foreach($applications as $idx=>$app):?>
<tr><td style="font-size:12px;color:#aaa"><?=htmlspecialchars($app['time']??'-')?></td><td><code style="color:#4caf50"><?=htmlspecialchars($app['ip']??'-')?></code></td><td><?=htmlspecialchars($app['remark']??'-')?></td><td><?=htmlspecialchars($app['email']??'-')?></td><td><form method="post" style="display:inline" onsubmit="return confirm('确认删除?')"><input type="hidden" name="action" value="delete_apply"><input type="hidden" name="csrf" value="<?=$csrf?>"><input type="hidden" name="idx" value="<?=$idx?>"><button class="btn btn-danger">删除</button></form></td></tr>
<?php endforeach;?></table><?php endif;?></div>
<div class="card"><h2><span>修改</span>密码</h2>
<form method="post"><input type="hidden" name="csrf" value="<?=$csrf?>"><input type="hidden" name="action" value="change_password">
<div style="display:flex;gap:8px;flex-wrap:wrap"><input type="password" name="old_pw" placeholder="旧密码" style="flex:1;min-width:150px"><input type="password" name="new_pw" placeholder="新密码" style="flex:1;min-width:150px"><button type="submit" class="btn btn-danger">修改密码</button></div></form></div>
</div>
<div class="modal-overlay" id="blkModal" onclick="if(event.target===this)closeModal()"><div class="modal-box"><span class="close" onclick="closeModal()">&times;</span><h3 id="blkTitle">封禁IP列表</h3><div id="blkList"></div></div></div>
<script>
var geoCache={},blockedData={};
function copyKey(btn){var key=btn.getAttribute('data-key')||'';if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(key).then(function(){btn.textContent='已复制';btn.classList.add('copied');setTimeout(function(){btn.textContent='复制';btn.classList.remove('copied')},2000)}).catch(function(){prompt('手动复制:',key)})}else{var ta=document.createElement('textarea');ta.value=key;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.focus();ta.select();try{document.execCommand('copy');btn.textContent='已复制';btn.classList.add('copied')}catch(e){}document.body.removeChild(ta);setTimeout(function(){btn.textContent='复制';btn.classList.remove('copied')},2000)}}
function esc(t){return String(t).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;')}
function fmtTime(d){return d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0')+' '+String(d.getHours()).padStart(2,'0')+':'+String(d.getMinutes()).padStart(2,'0')+':'+String(d.getSeconds()).padStart(2,'0')}
function getAgo(s){if(s<0)return'';if(s<60)return s+'s 前';if(s<3600)return Math.floor(s/60)+'m 前';if(s<86400)return Math.floor(s/3600)+'h 前';return Math.floor(s/86400)+'d 前'}
function fillGeoBatch(root){if(!root)return;var spans=root.querySelectorAll('.geo[data-ip]');var missing={},list=[];spans.forEach(function(sp){var ip=sp.getAttribute('data-ip');if(!ip)return;if(geoCache[ip]){sp.textContent=' - '+geoCache[ip];return}if(!missing[ip]){missing[ip]=true;list.push(ip)}sp.textContent=' - ...'});if(!list.length)return;function apply(){root.querySelectorAll('.geo[data-ip]').forEach(function(sp){var ip=sp.getAttribute('data-ip');if(missing[ip]&&geoCache[ip])sp.textContent=' - '+geoCache[ip]})}for(var i=0;i<list.length;i+=120){(function(chunk){fetch('api/geo.php?ip='+encodeURIComponent(chunk.join(','))).then(function(r){return r.json()}).then(function(g){var res=(g&&g.results)?g.results:{};chunk.forEach(function(ip){geoCache[ip]=(res[ip]&&res[ip].location)?res[ip].location:'未知'});apply()}).catch(function(){chunk.forEach(function(ip){if(!geoCache[ip])geoCache[ip]='未知'});apply()})})(list.slice(i,i+120))}}
function showBlocked(idx){if(typeof blockedData[idx]!=='undefined'){renderBlocked(idx);return}document.getElementById('blkTitle').textContent='封禁IP列表';document.getElementById('blkList').innerHTML='<div style="color:#888;padding:12px">加载中...</div>';document.getElementById('blkModal').classList.add('show');fetch('api/blocked.php?idx='+idx).then(function(r){return r.json()}).then(function(d){blockedData[idx]=d.blocked_ips||[];renderBlocked(idx)}).catch(function(){document.getElementById('blkList').innerHTML='<div style="color:#e94560;padding:12px">加载失败</div>'})}
function renderBlocked(idx){var blk=blockedData[idx]||[];document.getElementById('blkTitle').textContent='封禁IP列表 ('+blk.length+')';var h='';if(!blk.length)h='<div style="color:#888;padding:12px">暂无封禁</div>';else blk.forEach(function(ip){var pure=String(ip).replace(/:.*/,'').split('<')[0].trim();var m=pure.match(/^(\d{1,3}(?:\.\d{1,3}){3})/);var q=m?m[1]:'';var t=q?(geoCache[q]?' - '+esc(geoCache[q]):' - ...'):'';h+='<div class="modal-ip" data-ip="'+esc(ip)+'" onclick="lookupGeo(this)">'+esc(ip)+'<span class="modal-geo geo" data-ip="'+esc(q)+'">'+t+'</span></div>'});document.getElementById('blkList').innerHTML=h;document.getElementById('blkModal').classList.add('show');fillGeoBatch(document.getElementById('blkList'))}
function closeModal(){document.getElementById('blkModal').classList.remove('show')}
function lookupGeo(el,ip){var span=el.querySelector('.modal-geo');if(!span)return;var pure=String(ip||el.getAttribute('data-ip')||el.textContent).replace(/:.*/,'').split('<')[0].trim();if(geoCache[pure]){span.textContent=' - '+geoCache[pure];return}span.textContent=' - 查询中...';fetch('api/geo.php?ip='+encodeURIComponent(pure)).then(function(r){return r.json()}).then(function(g){var t=g.location||'未知';span.textContent=' - '+t;geoCache[pure]=t}).catch(function(){span.textContent=''})}
function refreshStatus(){fetch('api/status.php?light=1').then(function(r){if(!r.ok)throw new Error('HTTP '+r.status);return r.json()}).then(doRender).catch(function(){})}
function doRender(data){
    document.getElementById('statTotal').textContent = data.total || 0;
    document.getElementById('statOnline').textContent = data.online || 0;
    document.getElementById('statOffline').textContent = data.offline || 0;
    var tb = document.getElementById('srvTbody');
    if (!tb) return;
    var servers = data.servers || [];
    if (!servers.length) {
        tb.innerHTML = '<tr><td colspan="10" style="text-align:center;color:#888;padding:24px">暂无服务器</td></tr>';
        return;
    }
    var oldRows = tb.querySelectorAll('tr');
    var rows = '';
    for (var i = 0; i < servers.length; i++) {
        var s = servers[i];
        var apiCell = oldRows[i] ? oldRows[i].querySelector('.api-cell') : null;
        var apiHTML = apiCell ? apiCell.innerHTML : '';
        var blk = (s.blocked_count || 0) > 0 ? '<span class="blk-link" onclick="showBlocked('+i+')">'+s.blocked_count+'</span>' : '0';
        var dot = s.online ? '<span class="on">在线</span>' : '<span class="off">离线</span>';
        var hb = s.last_heartbeat ? s.last_heartbeat+'<br><span style="font-size:11px;color:#888">'+getAgo(s.ago)+'</span>' : '<span style="color:#888">-</span>';
        rows += '<tr><td>'+(i+1)+'</td>'
             + '<td>'+esc(s.name||'Unnamed')+'</td>'
             + '<td class="api-cell">'+apiHTML+'</td>'
             + '<td>'+esc(s.hostname||'-')+'</td>'
             + '<td class="geo-cell">'+esc(s.location||'-')+'</td>'
             + '<td>'+esc(s.version||'-')+'</td>'
             + '<td>'+hb+'</td>'
             + '<td>'+dot+'</td>'
             + '<td>'+blk+'</td>'
             + '<td><form method="post" style="display:inline"><input type="hidden" name="action" value="regen_key"><input type="hidden" name="csrf" value="<?=$csrf?>"><input type="hidden" name="idx" value="'+i+'"><button class="btn btn-primary">重置Key</button></form> <form method="post" style="display:inline" onsubmit="return confirm(\'确认删除?\')"><input type="hidden" name="action" value="delete_server"><input type="hidden" name="csrf" value="<?=$csrf?>"><input type="hidden" name="idx" value="'+i+'"><button class="btn btn-danger">删除</button></form></td>'
             + '</tr>';
    }
    tb.innerHTML = rows;
}
setInterval(refreshStatus,5000);refreshStatus();setInterval(function(){var d=new Date(),s=fmtTime(d);var e=document.getElementById('liveTime');if(e)e.textContent=s;e=document.getElementById('sysTime');if(e)e.textContent=s},200);
</script></body></html>
