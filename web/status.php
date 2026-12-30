<?php date_default_timezone_set('Asia/Shanghai'); ?><!DOCTYPE html>
<html lang="zh"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>CKMS 服务器状态</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Segoe UI,sans-serif;background:#1a1a2e;color:#eee;min-height:100vh}
.header{background:#16213e;padding:16px 32px;text-align:center;border-bottom:2px solid #e94560}.header h1{font-size:20px}.header h1 span{color:#e94560}.header .sub{font-size:12px;color:#888;margin-top:4px}
.container{max-width:1000px;margin:0 auto;padding:24px}
.stats{display:flex;gap:16px;justify-content:center;margin-bottom:24px;flex-wrap:wrap}
.stat-chip{background:#16213e;padding:12px 24px;border-radius:20px;font-size:14px;display:flex;align-items:center;gap:8px}.stat-chip .dot{width:10px;height:10px;border-radius:50%;display:inline-block}.dot.on{background:#4caf50;box-shadow:0 0 8px #4caf50}.dot.off{background:#666}.stat-chip .count{font-weight:bold;font-size:18px}
.card{background:#16213e;border-radius:8px;padding:20px;margin-bottom:16px}.card h2{font-size:14px;color:#aaa;margin-bottom:8px;padding-bottom:4px;border-bottom:1px solid #0f3460}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:12px 16px;text-align:left;border-bottom:1px solid #0f3460}th{color:#888;font-weight:normal;font-size:12px}
.status-dot{width:8px;height:8px;border-radius:50%;flex-shrink:0;display:inline-block}.status-dot.on{background:#4caf50;box-shadow:0 0 6px #4caf50}.status-dot.off{background:#f44336}
.status-text{font-weight:bold}.status-text.on{color:#4caf50}.status-text.off{color:#666}
.hb-time{font-size:12px;color:#aaa}.ago{font-size:11px;color:#888}.geo-cell{font-size:12px;color:#ccc;min-width:80px}
.footer{text-align:center;padding:24px;color:#555;font-size:11px}.empty{text-align:center;padding:48px;color:#666;font-size:14px}
.blk-link{cursor:pointer;color:#e94560;font-weight:bold;text-decoration:underline}.blk-link:hover{color:#ff6b7a}.blk-zero{color:#666}
.modal-overlay{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,.6);z-index:999;justify-content:center;align-items:center}.modal-overlay.show{display:flex}
.modal-box{background:#16213e;border-radius:12px;padding:24px;max-width:500px;width:90%;max-height:80vh;overflow-y:auto;box-shadow:0 8px 32px rgba(0,0,0,.6)}.modal-box h3{color:#e94560;margin-bottom:16px;font-size:16px}.modal-box .close{float:right;cursor:pointer;color:#888;font-size:18px;line-height:1}.modal-box .close:hover{color:#e94560}
.modal-row{display:flex;align-items:center;padding:6px 10px;border-radius:4px;margin:2px 0;font-size:12px}.modal-row:hover{background:#0f3460}.modal-row .ip{color:#4caf50;font-family:Consolas,monospace;cursor:pointer;flex:1}.modal-row .geo{font-size:11px;color:#aaa;margin-left:8px;cursor:pointer}
.lst-pre{background:#0d1a2a;color:#aaa;padding:12px;border-radius:4px;font-family:Consolas,monospace;font-size:11px;white-space:pre-wrap;max-height:200px;overflow-y:auto;min-height:40px;word-break:break-all}
.modal-input{width:100%;padding:10px;margin-bottom:12px;background:#1a1a2e;color:#eee;border:1px solid #0f3460;border-radius:4px;font-size:13px}.modal-input:focus{outline:none;border-color:#e94560}
.modal-btn{width:100%;padding:10px;background:#e94560;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:14px;margin-top:4px}.modal-btn:hover{opacity:.9}
.modal-msg{text-align:center;padding:12px;font-size:13px;margin-top:8px;border-radius:4px}.modal-msg.ok{background:#1a3a1a;color:#4caf50}.modal-msg.err{background:#3a1a1a;color:#e94560}
</style></head><body>
<div class="header"><h1>CKMS <span>Server Status</span></h1><div class="sub">实时刷新 · <span id="clock"></span></div></div>
<div class="container">
<div class="stats"><div class="stat-chip"><span class="count" id="total">0</span> 服务器</div><div class="stat-chip"><span class="dot on"></span> <span class="count" style="color:#4caf50" id="online">0</span> 在线</div><div class="stat-chip"><span class="dot off"></span> <span class="count" style="color:#666" id="offline">0</span> 离线</div></div>
<div class="card"><table><thead><tr><th>名称</th><th>版本</th><th>状态</th><th id="hBlk">封禁</th><th>地区</th><th>最后心跳</th></tr></thead>
<tbody id="serverTbody"><tr><td colspan="6" class="empty">加载中...</td></tr></tbody></table></div>
<div class="card" id="wlCard" style="display:none"><h2>白名单</h2><pre class="lst-pre" id="wlContent"></pre></div>
<div class="card" id="blCard" style="display:none"><h2>黑名单</h2><pre class="lst-pre" id="blContent"></pre></div>
<div class="card" id="stCard" style="display:none"><h2>封禁策略</h2><div id="stContent" style="font-size:13px;color:#aaa;padding:4px 0"></div></div>
</div>
<div class="footer">CKMS Remote Management · <a href="javascript:openApply()" style="color:#e94560;text-decoration:none;cursor:pointer">申请白名单</a></div>
<div class="modal-overlay" id="blkModal"><div class="modal-box"><span class="close" onclick="closeModal()">×</span><h3 id="blkTitle">封禁IP列表</h3><div id="blkList"></div></div></div>
<div class="modal-overlay" id="applyModal"><div class="modal-box"><span class="close" onclick="closeApply()">×</span><h3>申请白名单</h3><div id="applyMsg"></div><input class="modal-input" id="applyIp" placeholder="IP 或 IP段 (如 192.168.1.0/24)"><input class="modal-input" id="applyRemark" placeholder="申请备注 / 原因"><input class="modal-input" id="applyEmail" placeholder="联系方式 (邮箱, 选填)"><button class="modal-btn" onclick="submitApply()">提交申请</button></div></div>
<script>
var geoCache = {};
var blockedData = {};

function fmtTime(d) {
    return d.getFullYear() + "-" + String(d.getMonth()+1).padStart(2,"0") + "-" + String(d.getDate()).padStart(2,"0") + " " +
           String(d.getHours()).padStart(2,"0") + ":" + String(d.getMinutes()).padStart(2,"0") + ":" + String(d.getSeconds()).padStart(2,"0");
}
function getAgo(s) {
    if (s < 0) return "";
    if (s < 60) return s + "s 前";
    if (s < 3600) return Math.floor(s/60) + "m 前";
    if (s < 86400) return Math.floor(s/3600) + "h 前";
    return Math.floor(s/86400) + "d 前";
}
function esc(t) { return String(t).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;"); }

function fillGeoBatch(root) {
    if (!root) return;
    var spans = root.querySelectorAll(".geo[data-ip]");
    var missing = {}, list = [];
    spans.forEach(function(sp) {
        var ip = sp.getAttribute("data-ip");
        if (!ip) return;
        if (geoCache[ip]) { sp.textContent = geoCache[ip]; return; }
        if (!missing[ip]) { missing[ip] = true; list.push(ip); }
        sp.textContent = "...";
    });
    if (!list.length) return;
    function apply() {
        root.querySelectorAll(".geo[data-ip]").forEach(function(sp) {
            var ip = sp.getAttribute("data-ip");
            if (missing[ip] && geoCache[ip]) sp.textContent = geoCache[ip];
        });
    }
    for (var i = 0; i < list.length; i += 120) {
        (function(chunk) {
            fetch("api/geo.php?ip=" + encodeURIComponent(chunk.join(","))).then(function(r){return r.json()}).then(function(g) {
                var res = (g && g.results) ? g.results : {};
                chunk.forEach(function(ip) {
                    geoCache[ip] = (res[ip] && res[ip].location) ? res[ip].location : "未知";
                });
                apply();
            }).catch(function() {
                chunk.forEach(function(ip) { if (!geoCache[ip]) geoCache[ip] = "未知"; });
                apply();
            });
        })(list.slice(i, i + 120));
    }
}

function showBlocked(idx) {
    if (typeof blockedData[idx] !== "undefined") { renderBlocked(idx); return; }
    document.getElementById("blkTitle").textContent = "封禁IP列表";
    document.getElementById("blkList").innerHTML = '<div style="color:#888;padding:12px">加载中...</div>';
    document.getElementById("blkModal").classList.add("show");
    fetch("api/blocked.php?idx=" + idx).then(function(r){ return r.json(); }).then(function(d) {
        blockedData[idx] = d.blocked_ips || [];
        renderBlocked(idx);
    }).catch(function() {
        document.getElementById("blkList").innerHTML = '<div style="color:#e94560;padding:12px">加载失败</div>';
    });
}
function renderBlocked(idx) {
    var blk = blockedData[idx] || [];
    document.getElementById("blkTitle").textContent = "封禁IP列表 (" + blk.length + ")";
    var html = "";
    if (!blk.length) {
        html = '<div style="color:#888;padding:12px">暂无封禁</div>';
    } else {
        blk.forEach(function(ip) {
            var pure = String(ip).replace(/:.*/, "").split("<")[0].trim();
            var m = pure.match(/^(\d{1,3}(?:\.\d{1,3}){3})/);
            var q = m ? m[1] : "";
            var t = q ? (geoCache[q] ? esc(geoCache[q]) : "...") : "-";
            html += '<div class="modal-row">' +
                    '<span class="ip" onclick="lookupGeoIP(this)">' + esc(ip) + '</span>' +
                    '<span class="geo" data-ip="' + esc(q) + '">' + t + '</span></div>';
        });
    }
    document.getElementById("blkList").innerHTML = html;
    document.getElementById("blkModal").classList.add("show");
    fillGeoBatch(document.getElementById("blkList"));
}
function closeModal() { document.getElementById("blkModal").classList.remove("show"); }

function lookupGeoIP(el) {
    var row = el.parentElement;
    var span = row ? row.querySelector(".geo") : null;
    var ip = el.textContent.trim();
    if (!span) return;
    var pure = ip.replace(/:.*/, "");
    if (geoCache[pure]) { span.textContent = geoCache[pure]; return; }
    span.textContent = "查询中...";
    fetch("api/geo.php?ip=" + encodeURIComponent(pure)).then(function(r){return r.json()}).then(function(g) {
        var t = g.location || "未知";
        span.textContent = t; geoCache[pure] = t;
    }).catch(function() { span.textContent = ""; });
}

function fetchStatus() {
    fetch("api/status.php?light=1").then(function(r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
    }).then(renderStatus).catch(function() {
        var cs = document.getElementById("hBlk").style.display === "none" ? 5 : 6;
        document.getElementById("serverTbody").innerHTML = '<tr><td colspan="' + cs + '" class="empty" style="color:#e94560">无法连接</td></tr>';
    });
}

function renderStatus(data) {
    document.getElementById("total").textContent = data.total || 0;
    document.getElementById("online").textContent = data.online || 0;
    document.getElementById("offline").textContent = data.offline || 0;
    document.getElementById("clock").textContent = data.now || "";
    var showBlk = data.show_blocked;
    document.getElementById("hBlk").style.display = showBlk ? "" : "none";
    var tb = document.getElementById("serverTbody");
    var servers = data.servers || [];
    var colSpan = showBlk ? 6 : 5;
    if (!servers.length) {
        tb.innerHTML = '<tr><td colspan="' + colSpan + '" class="empty">暂无服务器</td></tr>';
    } else {
        var rows = "";
        servers.forEach(function(s, i) {
            var dot = s.online ? '<span class="status-dot on"></span>' : '<span class="status-dot off"></span>';
            var st = s.online ? '<span class="status-text on">在线</span>' : '<span class="status-text off">离线</span>';
            var hb = s.last_heartbeat
                ? '<div class="hb-time">' + s.last_heartbeat + '</div><div class="ago">' + getAgo(s.ago) + '</div>'
                : '<span class="hb-time">从未连接</span>';
            rows += '<tr><td><b>' + esc(s.name || "Unnamed") + '</b></td>' +
                    '<td>' + esc(s.version || "-") + '</td>' +
                    '<td>' + dot + "&nbsp;" + st + '</td>';
            if (showBlk) {
                var blk = (s.blocked_count || 0) > 0
                    ? '<span class="blk-link" onclick="showBlocked(' + i + ')">' + s.blocked_count + '</span>'
                    : '<span class="blk-zero">0</span>';
                rows += '<td>' + blk + '</td>';
            }
            rows += '<td class="geo-cell">' + esc(s.location || "-") + '</td>' +
                    '<td>' + hb + '</td></tr>';
        });
        tb.innerHTML = rows;
    }
    document.getElementById("wlCard").style.display = data.show_whitelist ? "block" : "none";
    document.getElementById("blCard").style.display = data.show_blacklist ? "block" : "none";
    document.getElementById("stCard").style.display = data.show_strategy ? "block" : "none";
    if (data.show_whitelist) document.getElementById("wlContent").textContent = data.whitelist || "(空)";
    if (data.show_blacklist) document.getElementById("blContent").textContent = data.blacklist || "(空)";
    if (data.show_strategy) document.getElementById("stContent").innerHTML = "窗口 " + (data.window_minutes||1) + " 分钟内最多 " + (data.max_requests||20) + " 次请求，超限永久封禁";
}

setInterval(fetchStatus, 5000);
fetchStatus();
setInterval(function() { document.getElementById("clock").textContent = fmtTime(new Date()); }, 200);

function openApply() { document.getElementById("applyModal").classList.add("show"); }
function closeApply() { document.getElementById("applyModal").classList.remove("show"); }
function submitApply() {
    var ip = document.getElementById("applyIp").value.trim();
    var remark = document.getElementById("applyRemark").value.trim();
    var email = document.getElementById("applyEmail").value.trim();
    var msg = document.getElementById("applyMsg");
    msg.className = "modal-msg"; msg.textContent = "";
    if (!ip || !remark) { msg.textContent = "IP 和备注不能为空"; msg.className = "modal-msg err"; return; }
    if (email && email.indexOf("@") < 0) { msg.textContent = "邮箱格式不正确"; msg.className = "modal-msg err"; return; }
    fetch("api/apply.php", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: ip, remark: remark, email: email })
    }).then(function(r) { return r.json(); }).then(function(d) {
        if (d.ok) {
            msg.textContent = "申请已提交"; msg.className = "modal-msg ok";
            document.getElementById("applyIp").value = "";
            document.getElementById("applyRemark").value = "";
            document.getElementById("applyEmail").value = "";
        } else {
            msg.textContent = d.error || "提交失败"; msg.className = "modal-msg err";
        }
    }).catch(function() { msg.textContent = "网络错误"; msg.className = "modal-msg err"; });
}
</script></body></html>
