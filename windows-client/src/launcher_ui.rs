//! Built-in desktop launcher/settings HTML UI (`/__client/`), offline error page,
//! and minimal client bridge script injected into proxied DevHub HTML pages.

/// Escapes HTML special characters for safe interpolation.
fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Minimal inline bridge script injected right before `</body>` on proxied DevHub HTML pages.
///
/// Gives desktop users a 1-click floating button (`⚙ 切换服务器`) and `Ctrl+,` / `F9`
/// keyboard shortcut to jump to `/__client/` without modifying the DevHub backend.
pub const CLIENT_BRIDGE_SNIPPET: &str = r#"<script>(function(){
if(window.__DEVHUB_DESKTOP_BRIDGE__)return;
window.__DEVHUB_DESKTOP_BRIDGE__=true;
function openSettings(){window.location.href='/__client/';}
window.addEventListener('keydown',function(e){
  if((e.ctrlKey&&!e.altKey&&!e.metaKey&&e.key===',')||e.key==='F9'){
    e.preventDefault();
    openSettings();
  }
});
function mountBtn(){
  if(document.getElementById('devhub-client-switch-btn'))return;
  var b=document.createElement('button');
  b.id='devhub-client-switch-btn';
  b.type='button';
  b.title='DevHub Windows 桌面客户端设置（快捷键 Ctrl+, 或 F9）';
  b.textContent='⚙ 客户端设置';
  b.style.cssText='position:fixed;right:14px;bottom:14px;z-index:2147483000;padding:7px 12px;border-radius:999px;border:1px solid rgba(99,102,241,0.45);background:rgba(15,23,42,0.88);color:#e2e8f0;font:600 12px/1 "Microsoft YaHei UI","Segoe UI",system-ui,sans-serif;cursor:pointer;box-shadow:0 6px 20px rgba(15,23,42,0.35);backdrop-filter:blur(8px);opacity:0.78;transition:opacity .15s,transform .15s;';
  b.onmouseenter=function(){b.style.opacity='1';b.style.transform='translateY(-1px)';};
  b.onmouseleave=function(){b.style.opacity='0.78';b.style.transform='none';};
  b.onclick=openSettings;
  (document.body||document.documentElement).appendChild(b);
}
if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',mountBtn);}else{mountBtn();}
})();</script>"#;

/// Render the built-in desktop connection & settings page served at `/__client/`.
pub fn render_launcher_html(csrf_token: &str) -> String {
    let token_json = serde_json::to_string(csrf_token).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DevHub Windows 桌面客户端</title>
<style>
:root{{
  --bg:#0b1120;--panel:#111a2e;--panel2:#16223b;--line:#243452;
  --text:#e2e8f0;--muted:#94a3b8;--accent:#6366f1;--accent2:#22d3ee;
  --ok:#10b981;--warn:#f59e0b;--err:#ef4444;
}}
*{{box-sizing:border-box;}}
body{{
  margin:0;min-height:100vh;color:var(--text);
  font:14px/1.55 "Microsoft YaHei UI","Segoe UI",system-ui,-apple-system,sans-serif;
  background:radial-gradient(900px 460px at 10% -10%,rgba(99,102,241,.22),transparent 65%),
             radial-gradient(700px 420px at 95% 0%,rgba(34,211,238,.14),transparent 60%),
             var(--bg);
  display:flex;align-items:center;justify-content:center;padding:24px;
}}
.shell{{
  width:100%;max-width:740px;background:var(--panel);border:1px solid var(--line);
  border-radius:18px;box-shadow:0 24px 60px rgba(0,0,0,.45);overflow:hidden;
}}
.hd{{
  padding:20px 24px;border-bottom:1px solid var(--line);
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
  background:linear-gradient(180deg,rgba(99,102,241,.10),transparent);
}}
.brand{{display:flex;align-items:center;gap:12px;}}
.logo{{
  width:42px;height:42px;border-radius:12px;display:grid;place-items:center;
  background:linear-gradient(135deg,var(--accent),var(--accent2));
  color:#fff;font-weight:800;font-size:17px;letter-spacing:.5px;
}}
.brand h1{{margin:0;font-size:18px;font-weight:700;}}
.brand p{{margin:2px 0 0;color:var(--muted);font-size:12px;}}
.hd-actions{{display:flex;align-items:center;gap:8px;}}
.tabs{{display:flex;border-bottom:1px solid var(--line);background:rgba(15,23,42,.4);padding:0 24px;gap:6px;}}
.tab{{
  border:none;background:none;color:var(--muted);padding:12px 16px;font:600 13px inherit;
  cursor:pointer;border-bottom:2px solid transparent;transition:color .15s,border-color .15s;
}}
.tab.active{{color:#fff;border-bottom-color:var(--accent2);}}
.body{{padding:22px 24px;}}
.panel{{display:none;}}
.panel.active{{display:block;}}
label.field{{display:block;font-weight:600;font-size:13px;margin-bottom:6px;color:#cbd5e1;}}
input[type=text],input[type=number]{{
  width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--line);
  background:#0c1426;color:var(--text);font:14px inherit;outline:none;
}}
input:focus{{border-color:var(--accent);box-shadow:0 0 0 3px rgba(99,102,241,.22);}}
.row{{display:flex;gap:10px;flex-wrap:wrap;align-items:center;}}
.row > .grow{{flex:1 1 240px;}}
.btn{{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;
  padding:9px 16px;border-radius:10px;border:1px solid var(--line);
  background:var(--panel2);color:var(--text);font:600 13px inherit;cursor:pointer;
  transition:filter .15s,transform .1s;text-decoration:none;
}}
.btn:hover{{filter:brightness(1.12);}}
.btn:disabled{{opacity:.55;cursor:not-allowed;}}
.btn-primary{{border-color:transparent;background:linear-gradient(135deg,var(--accent),#4f46e5);color:#fff;}}
.btn-ok{{border-color:transparent;background:linear-gradient(135deg,#059669,var(--ok));color:#fff;}}
.btn-danger{{border-color:rgba(239,68,68,.5);background:rgba(239,68,68,.14);color:#fecaca;}}
.btn-sm{{padding:6px 11px;font-size:12px;}}
.chk{{display:flex;align-items:center;gap:8px;margin-top:12px;font-size:13px;color:#cbd5e1;cursor:pointer;user-select:none;}}
.chk input{{width:16px;height:16px;accent-color:var(--accent);}}
.chips{{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px;}}
.chip{{
  display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;
  background:#0d172c;border:1px solid var(--line);font-size:12px;color:#cbd5e1;
}}
.chip button.pick{{border:none;background:none;color:inherit;font:inherit;cursor:pointer;padding:0;}}
.chip button.del{{border:none;background:none;color:#64748b;font:700 13px/1 inherit;cursor:pointer;padding:0 2px;}}
.chip button.del:hover{{color:#f87171;}}
.card{{
  margin-top:16px;padding:14px 16px;border-radius:12px;border:1px solid var(--line);
  background:rgba(12,20,38,.72);font-size:13px;
}}
.card.ok{{border-color:rgba(16,185,129,.45);background:rgba(16,185,129,.08);}}
.card.warn{{border-color:rgba(245,158,11,.5);background:rgba(245,158,11,.10);}}
.card.err{{border-color:rgba(239,68,68,.5);background:rgba(239,68,68,.10);}}
.fp{{
  margin-top:6px;padding:8px 10px;border-radius:8px;background:#080e1c;
  font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;word-break:break-all;color:#93c5fd;
}}
.meta{{
  padding:14px 24px;border-top:1px solid var(--line);background:rgba(8,14,28,.65);
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
  font-size:12px;color:var(--muted);
}}
.badge{{
  display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:999px;
  font-size:11px;font-weight:700;background:rgba(99,102,241,.18);color:#c7d2fe;
}}
.badge.ok{{background:rgba(16,185,129,.18);color:#6ee7b7;}}
.hint{{font-size:12px;color:var(--muted);margin-top:6px;}}
</style>
</head>
<body>
<div class="shell">
  <div class="hd">
    <div class="brand">
      <div class="logo">DH</div>
      <div>
        <h1>DevHub Windows 桌面客户端</h1>
        <p>纯 Rust 本地安全网关 · TLS 1.2+ 证书指纹固定（TOFU）· 零浏览器告警</p>
      </div>
    </div>
    <div class="hd-actions">
      <span id="modeBadge" class="badge">加载中...</span>
      <a id="enterNowBtn" class="btn btn-ok btn-sm" href="/" style="display:none">进入工作台 →</a>
    </div>
  </div>

  <div class="tabs">
    <button id="tabRemote" class="tab active" type="button" onclick="switchTab('remote')">连接团队服务器（HTTPS）</button>
    <button id="tabLocal" class="tab" type="button" onclick="switchTab('local')">本机单机服务（devhub.exe）</button>
  </div>

  <div class="body">
    <div id="panelRemote" class="panel active">
      <label class="field" for="serverUrl">DevHub 服务器地址</label>
      <div class="row">
        <div class="grow">
          <input id="serverUrl" type="text" placeholder="例如 https://192.168.1.50:8443 或 https://devhub.company.local/devhub" autocomplete="off">
        </div>
        <button id="probeBtn" class="btn" type="button" onclick="probeRemote()">测试连接</button>
        <button id="connectBtn" class="btn btn-primary" type="button" onclick="connectRemote(false)">连接并进入</button>
      </div>
      <div class="hint">无需手动导入自签名证书：客户端会在首次连接时记录服务器 SHA-256 证书指纹，后续严格校验防止中间人劫持。</div>
      <label class="chk">
        <input id="allowSelfSigned" type="checkbox" checked>
        <span>信任内网自签名证书（启用 TOFU SHA-256 指纹固定）</span>
      </label>

      <div id="recentWrap" style="margin-top:14px;display:none">
        <div class="hint" style="margin-bottom:4px">最近连接的服务器：</div>
        <div id="recentChips" class="chips"></div>
      </div>

      <div id="probeResult" style="display:none"></div>
    </div>

    <div id="panelLocal" class="panel">
      <div class="row">
        <div class="grow">
          <label class="field" for="localPath">本机 devhub.exe 路径（留空自动查找同目录）</label>
          <input id="localPath" type="text" placeholder="自动检测同目录下的 devhub.exe">
        </div>
        <div style="width:130px">
          <label class="field" for="localPort">监听端口</label>
          <input id="localPort" type="number" min="1024" max="65535" value="8443">
        </div>
      </div>
      <div class="row" style="margin-top:14px">
        <button id="localStartBtn" class="btn btn-primary" type="button" onclick="startLocal()">启动本机服务并进入</button>
        <button id="localStopBtn" class="btn btn-danger" type="button" onclick="stopLocal()">停止本机服务</button>
      </div>
      <div id="localStatusCard" class="card">正在检测本机服务状态...</div>
    </div>
  </div>

  <div class="meta">
    <div class="row">
      <label id="autostartWrap" class="chk" style="margin:0;display:none">
        <input id="autostartChk" type="checkbox" onchange="toggleAutostart(this.checked)">
        <span>Windows 开机自动启动</span>
      </label>
      <span>工作台快捷键：<b>Ctrl + ,</b> 或 <b>F9</b> 返回设置</span>
    </div>
    <span id="configPathHint"></span>
  </div>
</div>

<script>
const CSRF_TOKEN = {token_json};

async function api(path, body) {{
  const opts = body === undefined
    ? {{ method: 'GET' }}
    : {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json', 'X-DevHub-Client-Token': CSRF_TOKEN }},
        body: JSON.stringify(body)
      }};
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({{ error: '响应格式错误' }}));
  if (!res.ok) throw new Error(data.error || ('请求失败 HTTP ' + res.status));
  return data;
}}

function esc(s) {{
  return String(s || '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

function switchTab(tab) {{
  document.getElementById('tabRemote').classList.toggle('active', tab === 'remote');
  document.getElementById('tabLocal').classList.toggle('active', tab === 'local');
  document.getElementById('panelRemote').classList.toggle('active', tab === 'remote');
  document.getElementById('panelLocal').classList.toggle('active', tab === 'local');
}}

function renderRecent(list) {{
  const wrap = document.getElementById('recentWrap');
  const box = document.getElementById('recentChips');
  if (!list || !list.length) {{ wrap.style.display = 'none'; box.innerHTML = ''; return; }}
  wrap.style.display = 'block';
  box.innerHTML = list.map(u => (
    '<span class="chip">' +
      '<button type="button" class="pick" onclick="pickRecent(' + JSON.stringify(u) + ')">' + esc(u) + '</button>' +
      '<button type="button" class="del" title="移除" onclick="removeRecent(' + JSON.stringify(u) + ')">×</button>' +
    '</span>'
  )).join('');
}}

function pickRecent(url) {{
  document.getElementById('serverUrl').value = url;
  probeRemote();
}}

async function removeRecent(url) {{
  try {{
    await api('/__client/api/recent/remove', {{ url }});
    await refreshStatus();
  }} catch (e) {{
    showProbeCard('err', '移除失败：' + e.message);
  }}
}}

function showProbeCard(kind, html) {{
  const el = document.getElementById('probeResult');
  el.className = 'card ' + kind;
  el.innerHTML = html;
  el.style.display = 'block';
}}

async function probeRemote() {{
  const url = document.getElementById('serverUrl').value.trim();
  const allow_self_signed_tls = document.getElementById('allowSelfSigned').checked;
  if (!url) {{ showProbeCard('warn', '请先输入 DevHub 服务器地址。'); return; }}
  const btn = document.getElementById('probeBtn');
  btn.disabled = true;
  showProbeCard('', '正在探测服务器与 TLS 证书...');
  try {{
    const r = await api('/__client/api/probe', {{ url, allow_self_signed_tls }});
    const fpBlock = r.cert_sha256 ? ('<div class="fp">SHA-256: ' + esc(r.cert_sha256) + '</div>') : '';
    if (r.pin_mismatch) {{
      showProbeCard('err',
        '<b>⚠ 安全警告：服务器 TLS 证书指纹已发生变化！</b><br>' + esc(r.error || '') + fpBlock +
        '<div style="margin-top:10px"><button class="btn btn-danger btn-sm" type="button" onclick="connectRemote(true)">确认证书已合法更换，信任新指纹并连接</button></div>'
      );
    }} else if (r.ok) {{
      const pinText = r.pin_matched === true ? '（已匹配固定证书指纹）' : (r.cert_sha256 ? '（首次连接将自动固定该指纹）' : '');
      showProbeCard('ok',
        '<b>✓ DevHub 服务正常</b> · 延迟 ' + r.latency_ms + ' ms ' + pinText +
        '<div class="hint">规范地址：' + esc(r.normalized_url) + '</div>' + fpBlock
      );
    }} else {{
      showProbeCard('err', '<b>连接探测失败</b><br>' + esc(r.error || '未知错误') + fpBlock);
    }}
  }} catch (e) {{
    showProbeCard('err', '<b>探测失败</b><br>' + esc(e.message));
  }} finally {{
    btn.disabled = false;
  }}
}}

async function connectRemote(trustNewCert) {{
  const url = document.getElementById('serverUrl').value.trim();
  const allow_self_signed_tls = document.getElementById('allowSelfSigned').checked;
  if (!url) {{ showProbeCard('warn', '请输入 DevHub 服务器地址。'); return; }}
  const btn = document.getElementById('connectBtn');
  btn.disabled = true;
  showProbeCard('', '正在验证并保存连接配置...');
  try {{
    const res = await api('/__client/api/connect', {{
      url,
      allow_self_signed_tls,
      trust_new_cert: !!trustNewCert
    }});
    showProbeCard('ok', '<b>连接成功</b>，正在进入 ' + esc(res.active_url) + ' ...');
    window.location.href = '/';
  }} catch (e) {{
    showProbeCard('err', '<b>连接失败</b><br>' + esc(e.message));
  }} finally {{
    btn.disabled = false;
  }}
}}

async function startLocal() {{
  const local_server_path = document.getElementById('localPath').value.trim();
  const local_server_port = Number(document.getElementById('localPort').value) || 8443;
  const card = document.getElementById('localStatusCard');
  const btn = document.getElementById('localStartBtn');
  btn.disabled = true;
  card.className = 'card';
  card.textContent = '正在启动本机 DevHub 服务并等待就绪...';
  try {{
    await api('/__client/api/local/start', {{ local_server_path, local_server_port }});
    card.className = 'card ok';
    card.textContent = '本机服务已就绪，正在进入工作台...';
    window.location.href = '/';
  }} catch (e) {{
    card.className = 'card err';
    card.innerHTML = '<b>启动失败</b><br>' + esc(e.message);
  }} finally {{
    btn.disabled = false;
  }}
}}

async function stopLocal() {{
  const card = document.getElementById('localStatusCard');
  try {{
    await api('/__client/api/local/stop', {{}});
    await refreshStatus();
  }} catch (e) {{
    card.className = 'card err';
    card.textContent = '停止失败：' + e.message;
  }}
}}

async function toggleAutostart(enabled) {{
  try {{
    await api('/__client/api/autostart', {{ enabled: !!enabled }});
  }} catch (e) {{
    alert('设置开机自启失败：' + e.message);
    await refreshStatus();
  }}
}}

async function refreshStatus() {{
  try {{
    const st = await api('/__client/api/status');
    if (st.server_url && !document.getElementById('serverUrl').value) {{
      document.getElementById('serverUrl').value = st.server_url;
    }}
    document.getElementById('allowSelfSigned').checked = !!st.allow_self_signed_tls;
    document.getElementById('localPath').value = st.local_server_path || '';
    document.getElementById('localPort').value = st.local_server_port || 8443;
    renderRecent(st.recent_servers || []);

    const badge = document.getElementById('modeBadge');
    const enterBtn = document.getElementById('enterNowBtn');
    if (st.active_url) {{
      badge.className = 'badge ok';
      badge.textContent = (st.mode === 'local' ? '本机模式 · ' : '远程模式 · ') + st.active_url;
      enterBtn.style.display = 'inline-flex';
    }} else {{
      badge.className = 'badge';
      badge.textContent = '尚未配置服务器';
      enterBtn.style.display = 'none';
    }}

    const ls = st.local_server || {{}};
    const card = document.getElementById('localStatusCard');
    if (ls.running) {{
      card.className = 'card ok';
      card.innerHTML = '<b>✓ 本机 DevHub 运行中</b> · ' + esc(ls.url) + (ls.pid ? '（PID ' + ls.pid + '）' : '') +
        (ls.binary_path ? '<div class="hint">程序路径：' + esc(ls.binary_path) + '</div>' : '');
    }} else if (ls.binary_path) {{
      card.className = 'card';
      card.innerHTML = '已检测到本机服务端程序：<code>' + esc(ls.binary_path) + '</code><div class="hint">点击「启动本机服务并进入」即可自动拉起并连接。</div>';
    }} else {{
      card.className = 'card warn';
      card.innerHTML = '未在同目录检测到 <code>devhub.exe</code>。<div class="hint">如需单机离线运行，请将编译好的 devhub.exe 放在客户端同目录，或在上方手动填写路径。</div>';
    }}

    if (st.is_windows) {{
      document.getElementById('autostartWrap').style.display = 'inline-flex';
      document.getElementById('autostartChk').checked = !!st.launch_at_startup;
    }}
    document.getElementById('configPathHint').textContent = st.config_path ? ('配置：' + st.config_path) : '';
  }} catch (e) {{
    showProbeCard('err', '加载客户端状态失败：' + esc(e.message));
  }}
}}

document.getElementById('serverUrl').addEventListener('keydown', e => {{
  if (e.key === 'Enter') connectRemote(false);
}});
refreshStatus();
</script>
</body>
</html>
"##
    )
}

/// Render a friendly error page when the upstream DevHub server cannot be reached
/// or fails TLS certificate fingerprint verification.
pub fn render_offline_html(server_url: &str, err: &str, cert_mismatch: bool) -> String {
    let title = if cert_mismatch {
        "TLS 证书指纹校验未通过"
    } else {
        "暂时无法连接到 DevHub 服务器"
    };
    let subtitle = if cert_mismatch {
        "服务器的 TLS 证书与此前固定的 SHA-256 指纹不一致。为保护账号与数据安全，客户端已自动拦截本次连接。"
    } else {
        "请确认内网网络畅通、DevHub 服务端正在运行，或切换到其他服务器地址。"
    };
    format!(
        r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} - DevHub 桌面客户端</title>
<style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
background:#0b1120;color:#e2e8f0;font:14px/1.6 "Microsoft YaHei UI","Segoe UI",system-ui,sans-serif;}}
.box{{max-width:560px;width:100%;background:#111a2e;border:1px solid #243452;border-radius:16px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,.45);}}
h1{{margin:0 0 8px;font-size:19px;color:{accent};}}
p{{margin:0 0 12px;color:#cbd5e1;}}
pre{{margin:12px 0 18px;padding:12px;border-radius:10px;background:#080e1c;border:1px solid #1e293b;color:#fca5a5;white-space:pre-wrap;word-break:break-all;font:12px/1.5 ui-monospace,Consolas,monospace;}}
.btns{{display:flex;gap:10px;flex-wrap:wrap;}}
a,button{{padding:9px 16px;border-radius:10px;border:1px solid #334155;background:#1e293b;color:#f8fafc;font:600 13px inherit;cursor:pointer;text-decoration:none;}}
.primary{{border-color:transparent;background:linear-gradient(135deg,#6366f1,#4f46e5);}}
</style>
</head>
<body>
<div class="box">
  <h1>{title}</h1>
  <p>{subtitle}</p>
  <p style="font-size:12px;color:#94a3b8">目标服务器：<code>{server}</code></p>
  <pre>{error}</pre>
  <div class="btns">
    <button type="button" class="primary" onclick="location.reload()">重试连接</button>
    <a href="/__client/">打开服务器与证书设置</a>
  </div>
</div>
</body>
</html>
"##,
        title = html_escape(title),
        subtitle = html_escape(subtitle),
        accent = if cert_mismatch { "#f87171" } else { "#38bdf8" },
        server = html_escape(server_url),
        error = html_escape(err),
    )
}
