#!/usr/bin/env python3
"""
ProxyPilot admin dashboard.

Single-file, Python standard-library only (no pip installs, no frameworks).
Serves a Persian/RTL dark-themed dashboard on Railway's HTTP $PORT while the
official mtproto-proxy binary (supervised by entrypoint.sh) handles the
actual proxy traffic on TCP 443.

Responsibilities of this file:
  - Secure admin login (PBKDF2, HttpOnly/Secure/SameSite cookies, CSRF, rate limiting)
  - Render "Proxy Information" (status, TCP host/port, secret, workers, tag)
  - Render "System Health" diagnostics (internal checks only, clearly labeled)
  - Manage the sponsor TAG (write /data/tag + touch /data/.restart_proxy so
    entrypoint.sh restarts ONLY mtproto-proxy, never this dashboard process)
  - Manage manual TCP host/port override settings (/data/settings.json), used
    when RAILWAY_TCP_PROXY_DOMAIN / RAILWAY_TCP_PROXY_PORT are not available
  - Expose an unauthenticated, secret-free /healthz endpoint for Railway
"""

import os
import re
import sys
import json
import time
import hmac
import base64
import socket
import hashlib
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# --------------------------------------------------------------------------
# Configuration & persistent paths
# --------------------------------------------------------------------------

DATA_DIR = os.environ.get("DATA_DIR", "/data")


def _probe_writable(path):
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, ".writetest")
        with open(probe, "w") as f:
            f.write("ok")
        os.remove(probe)
        return True
    except Exception:
        return False


DATA_WRITABLE = _probe_writable(DATA_DIR)
if not DATA_WRITABLE:
    # No Railway Volume attached (or /data not writable for some other
    # reason). The dashboard must still start; fall back to an ephemeral
    # directory so nothing crashes. Data will not survive a redeploy.
    import tempfile
    DATA_DIR = os.path.join(tempfile.gettempdir(), "proxypilot-data")
    _probe_writable(DATA_DIR)
    print("[dashboard] WARNING: /data is not writable. Falling back to {} "
          "(ephemeral). Attach a Railway Volume at /data for persistence.".format(DATA_DIR), flush=True)

SECRET_FILE = os.path.join(DATA_DIR, "secret")
TAG_FILE = os.path.join(DATA_DIR, "tag")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")
ADMIN_HASH_FILE = os.path.join(DATA_DIR, "admin_password.hash")
RESTART_FLAG = os.path.join(DATA_DIR, ".restart_proxy")
PROXY_STARTED_FILE = os.path.join(DATA_DIR, ".proxy_started_at")
LAST_CONFIG_REFRESH_FILE = os.path.join(DATA_DIR, ".last_config_refresh")
PROXY_MULTI_CONF = os.path.join(DATA_DIR, "proxy-multi.conf")
PROXY_SECRET_FILE = os.path.join(DATA_DIR, "proxy-secret")
TRAFFIC_FILE = os.path.join(DATA_DIR, "traffic.json")

PORT = int(os.environ.get("PORT", "8080"))
WORKERS = os.environ.get("WORKERS", "4")
PROXY_TCP_PORT = 443
DASHBOARD_START_TIME = time.time()

FONT_CSS_URL = "https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css"

SESSION_TTL = 12 * 60 * 60  # 12 hours
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 5 * 60


# --------------------------------------------------------------------------
# Small persistence helpers
# --------------------------------------------------------------------------

def read_text(path):
    try:
        with open(path, "r") as f:
            return f.read().strip()
    except Exception:
        return ""


def write_text_atomic(path, content):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.replace(tmp, path)


def read_json(path, default):
    try:
        with open(path, "r") as f:
            return json.load(f)
    except Exception:
        return default


def write_json_atomic(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


# --------------------------------------------------------------------------
# Admin password bootstrap (PBKDF2-HMAC-SHA256)
# --------------------------------------------------------------------------

def hash_password(password, iterations=310000):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


def verify_password(password, encoded):
    try:
        algo, iterations, salt_b64, hash_b64 = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iterations)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def bootstrap_admin_password():
    env_pw = os.environ.get("ADMIN_PASSWORD")
    if env_pw:
        write_text_atomic(ADMIN_HASH_FILE, hash_password(env_pw))
        print("[dashboard] Using ADMIN_PASSWORD from environment variable.", flush=True)
        return
    if os.path.isfile(ADMIN_HASH_FILE) and read_text(ADMIN_HASH_FILE):
        print("[dashboard] Using admin password persisted in /data.", flush=True)
        return
    generated = secrets.token_urlsafe(12)
    write_text_atomic(ADMIN_HASH_FILE, hash_password(generated))
    print("=" * 60, flush=True)
    print("[dashboard] No ADMIN_PASSWORD set. Generated a random password.", flush=True)
    print("[dashboard] Admin password (shown once): {}".format(generated), flush=True)
    print("[dashboard] Set ADMIN_PASSWORD to control this yourself.", flush=True)
    print("=" * 60, flush=True)


def check_admin_password(password):
    encoded = read_text(ADMIN_HASH_FILE)
    if not encoded:
        return False
    return verify_password(password, encoded)


# --------------------------------------------------------------------------
# Sessions + CSRF + login rate limiting (in-memory, single-process)
# --------------------------------------------------------------------------

_lock = threading.Lock()
SESSIONS = {}          # token -> {"expires": ts, "csrf": token}
LOGIN_ATTEMPTS = {}    # ip -> {"count": n, "locked_until": ts}


def new_session():
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    with _lock:
        SESSIONS[token] = {"expires": time.time() + SESSION_TTL, "csrf": csrf}
    return token, csrf


def get_session(token):
    if not token:
        return None
    with _lock:
        sess = SESSIONS.get(token)
        if not sess:
            return None
        if sess["expires"] < time.time():
            SESSIONS.pop(token, None)
            return None
        return sess


def drop_session(token):
    with _lock:
        SESSIONS.pop(token, None)


def is_locked(ip):
    with _lock:
        rec = LOGIN_ATTEMPTS.get(ip)
        if not rec:
            return False, 0
        if rec.get("locked_until", 0) > time.time():
            return True, int(rec["locked_until"] - time.time())
        return False, 0


def register_failed_login(ip):
    with _lock:
        rec = LOGIN_ATTEMPTS.setdefault(ip, {"count": 0, "locked_until": 0})
        rec["count"] += 1
        if rec["count"] >= MAX_LOGIN_ATTEMPTS:
            rec["locked_until"] = time.time() + LOCKOUT_SECONDS
            rec["count"] = 0


def register_successful_login(ip):
    with _lock:
        LOGIN_ATTEMPTS.pop(ip, None)


# --------------------------------------------------------------------------
# System / proxy inspection (internal checks only, pure /proc parsing)
# --------------------------------------------------------------------------

def proc_is_running(name_substr):
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open("/proc/{}/comm".format(pid)) as f:
                    if name_substr in f.read():
                        return True
            except Exception:
                pass
            try:
                with open("/proc/{}/cmdline".format(pid), "rb") as f:
                    cmd = f.read().replace(b"\x00", b" ").decode(errors="ignore")
                if name_substr in cmd:
                    return True
            except Exception:
                pass
    except Exception:
        pass
    return False


def port_is_listening(port):
    port_hex = format(port, "04X")
    for procfile in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(procfile) as f:
                lines = f.readlines()[1:]
        except Exception:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            local, state = parts[1], parts[3]
            if ":" not in local:
                continue
            hport = local.split(":")[1]
            if hport.upper() == port_hex and state == "0A":
                return True
    return False


def count_established(port):
    port_hex = format(port, "04X")
    total = 0
    for procfile in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(procfile) as f:
                lines = f.readlines()[1:]
        except Exception:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            local, state = parts[1], parts[3]
            if ":" not in local:
                continue
            hport = local.split(":")[1]
            if hport.upper() == port_hex and state == "01":
                total += 1
    return total


def read_meminfo():
    info = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) == 2:
                    key = parts[0].strip()
                    val = parts[1].strip().split()[0]
                    info[key] = int(val)
    except Exception:
        pass
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", total)
    used = max(total - avail, 0)
    percent = (used / total * 100.0) if total else 0.0
    return {
        "total_mb": round(total / 1024, 1),
        "used_mb": round(used / 1024, 1),
        "percent": round(percent, 1),
    }


def read_cpu_snapshot():
    try:
        with open("/proc/stat") as f:
            line = f.readline()
        parts = [int(x) for x in line.split()[1:]]
        idle = parts[3] + parts[4]
        total = sum(parts)
        return idle, total
    except Exception:
        return 0, 0


def read_net_snapshot():
    rx, tx = 0, 0
    try:
        with open("/proc/net/dev") as f:
            lines = f.readlines()[2:]
        for line in lines:
            if ":" not in line:
                continue
            iface, rest = line.split(":", 1)
            iface = iface.strip()
            if iface == "lo":
                continue
            fields = rest.split()
            rx += int(fields[0])
            tx += int(fields[8])
    except Exception:
        pass
    return rx, tx


class TrafficTracker:
    """Background sampler for CPU%, RAM, and network throughput/totals.

    Totals are checkpointed to /data/traffic.json every 30s so they survive
    dashboard restarts (as long as a Railway Volume is attached at /data).
    """

    def __init__(self):
        self.lock = threading.Lock()
        saved = read_json(TRAFFIC_FILE, {})
        self.rx_baseline = saved.get("rx_total", 0)
        self.tx_baseline = saved.get("tx_total", 0)
        self.last_rx_raw, self.last_tx_raw = read_net_snapshot()
        self.rx_total = self.rx_baseline
        self.tx_total = self.tx_baseline
        self.rx_speed = 0.0
        self.tx_speed = 0.0
        self.cpu_percent = 0.0
        self.mem = read_meminfo()
        self._last_cpu_idle, self._last_cpu_total = read_cpu_snapshot()
        self._last_checkpoint = time.time()
        self._stop = False

    def loop(self):
        while not self._stop:
            time.sleep(2)
            rx_raw, tx_raw = read_net_snapshot()
            idle, total = read_cpu_snapshot()
            with self.lock:
                d_rx = max(rx_raw - self.last_rx_raw, 0)
                d_tx = max(tx_raw - self.last_tx_raw, 0)
                self.rx_total += d_rx
                self.tx_total += d_tx
                self.rx_speed = d_rx / 2.0
                self.tx_speed = d_tx / 2.0
                self.last_rx_raw, self.last_tx_raw = rx_raw, tx_raw

                d_idle = idle - self._last_cpu_idle
                d_total = total - self._last_cpu_total
                if d_total > 0:
                    self.cpu_percent = round(max(0.0, 100.0 * (1 - d_idle / d_total)), 1)
                self._last_cpu_idle, self._last_cpu_total = idle, total
                self.mem = read_meminfo()

                if time.time() - self._last_checkpoint > 30:
                    write_json_atomic(TRAFFIC_FILE, {
                        "rx_total": self.rx_total,
                        "tx_total": self.tx_total,
                    })
                    self._last_checkpoint = time.time()

    def snapshot(self):
        with self.lock:
            return {
                "cpu_percent": self.cpu_percent,
                "mem": dict(self.mem),
                "rx_speed": self.rx_speed,
                "tx_speed": self.tx_speed,
                "rx_total": self.rx_total,
                "tx_total": self.tx_total,
            }


TRACKER = TrafficTracker()


def human_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0:
            return "{:.1f} {}".format(n, unit)
        n /= 1024.0
    return "{:.1f} PB".format(n)


def human_speed(n):
    return human_bytes(n) + "/s"


def human_uptime(started_at):
    if not started_at:
        return "---"
    try:
        secs = int(time.time() - float(started_at))
    except Exception:
        return "---"
    if secs < 0:
        return "---"
    d, secs = divmod(secs, 86400)
    h, secs = divmod(secs, 3600)
    m, secs = divmod(secs, 60)
    parts = []
    if d:
        parts.append("{} روز".format(d))
    if h:
        parts.append("{} ساعت".format(h))
    parts.append("{} دقیقه".format(m))
    return " و ".join(parts)


def human_time(ts):
    if not ts:
        return "---"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except Exception:
        return "---"


# --------------------------------------------------------------------------
# Proxy configuration helpers
# --------------------------------------------------------------------------

SECRET_RE = re.compile(r"^[0-9a-fA-F]{32}$")


def get_secret():
    return read_text(SECRET_FILE)


def get_tag():
    return read_text(TAG_FILE)


def mask_value(value, head=4, tail=4):
    if not value:
        return "---"
    if len(value) <= head + tail:
        return "*" * len(value)
    return "{}...{}".format(value[:head], value[-tail:])


def get_manual_settings():
    return read_json(SETTINGS_FILE, {})


def get_tcp_info():
    manual = get_manual_settings()
    env_host = os.environ.get("RAILWAY_TCP_PROXY_DOMAIN", "")
    env_port = os.environ.get("RAILWAY_TCP_PROXY_PORT", "")
    host = (manual.get("tcp_host") or "").strip() or env_host
    port = (manual.get("tcp_port") or "").strip() or env_port
    if manual.get("tcp_host"):
        source = "manual"
    elif env_host:
        source = "railway"
    else:
        source = "none"
    return host, port, source


def build_proxy_link(host, port, secret):
    if not (host and port and secret):
        return ""
    return "tg://proxy?server={}&port={}&secret={}".format(host, port, secret)


# --------------------------------------------------------------------------
# HTML rendering
# --------------------------------------------------------------------------

BASE_CSS = """
:root{
  --bg:#0b0f17; --bg-soft:#111726; --card:#141b2b; --card-border:#232c42;
  --text:#e7ecf7; --text-dim:#93a0bd; --accent:#5b8cff; --accent-2:#7c5cff;
  --good:#28c789; --warn:#f5a524; --bad:#f0506e; --radius:16px;
}
*{box-sizing:border-box;}
html,body{margin:0;padding:0;}
body{
  background:radial-gradient(1200px 800px at 80% -10%, #16213a 0%, var(--bg) 55%) fixed;
  color:var(--text); font-family:"Vazirmatn","Segoe UI",Tahoma,sans-serif;
  direction:rtl; min-height:100vh; line-height:1.7;
}
a{color:inherit;}
.wrap{max-width:1180px; margin:0 auto; padding:20px;}
.topbar{
  display:flex; align-items:center; justify-content:space-between;
  padding:14px 22px; background:rgba(20,27,43,.7); backdrop-filter:blur(10px);
  border:1px solid var(--card-border); border-radius:var(--radius); margin-bottom:22px;
}
.brand{display:flex; align-items:center; gap:10px; font-weight:800; font-size:1.15rem;}
.brand .dot{width:10px;height:10px;border-radius:50%;background:var(--accent);box-shadow:0 0 12px var(--accent);}
.btn{
  display:inline-flex; align-items:center; gap:6px; cursor:pointer; border:none;
  padding:10px 18px; border-radius:10px; font-family:inherit; font-weight:700; font-size:.92rem;
  transition:transform .12s ease, filter .12s ease;
}
.btn:active{transform:scale(.97);}
.btn-primary{background:linear-gradient(135deg,var(--accent),var(--accent-2)); color:#fff;}
.btn-primary:hover{filter:brightness(1.1);}
.btn-ghost{background:transparent; border:1px solid var(--card-border); color:var(--text);}
.btn-ghost:hover{border-color:var(--accent);}
.btn-danger{background:rgba(240,80,110,.15); color:#ffb3c1; border:1px solid rgba(240,80,110,.4);}
.btn-danger:hover{background:rgba(240,80,110,.25);}
.btn-sm{padding:7px 12px; font-size:.82rem; border-radius:8px;}
.grid{display:grid; gap:18px;}
.grid-3{grid-template-columns:repeat(3,1fr);}
.grid-4{grid-template-columns:repeat(4,1fr);}
.grid-2{grid-template-columns:repeat(2,1fr);}
@media(max-width:900px){.grid-3,.grid-4,.grid-2{grid-template-columns:1fr 1fr;}}
@media(max-width:620px){.grid-3,.grid-4,.grid-2{grid-template-columns:1fr;}}
.card{
  background:linear-gradient(180deg, var(--card), rgba(20,27,43,.6));
  border:1px solid var(--card-border); border-radius:var(--radius); padding:20px;
}
.card h2{margin:0 0 14px; font-size:1.05rem; display:flex; align-items:center; gap:8px;}
.card h2 .badge{font-size:.7rem; padding:3px 9px; border-radius:20px; font-weight:700;}
.stat{background:rgba(255,255,255,.02); border:1px solid var(--card-border); border-radius:12px; padding:14px;}
.stat .label{color:var(--text-dim); font-size:.8rem; margin-bottom:6px;}
.stat .value{font-size:1.25rem; font-weight:800;}
.row{display:flex; align-items:center; justify-content:space-between; gap:10px; padding:10px 0; border-bottom:1px dashed var(--card-border);}
.row:last-child{border-bottom:none;}
.row .k{color:var(--text-dim); font-size:.88rem;}
.row .v{font-weight:700; font-family:monospace, monospace; direction:ltr; text-align:left;}
.pill{display:inline-flex; align-items:center; gap:6px; padding:4px 12px; border-radius:20px; font-size:.78rem; font-weight:700;}
.pill-good{background:rgba(40,199,137,.15); color:var(--good);}
.pill-bad{background:rgba(240,80,110,.15); color:var(--bad);}
.pill-warn{background:rgba(245,165,36,.15); color:var(--warn);}
.dot-ind{width:8px;height:8px;border-radius:50%;display:inline-block;}
.dot-good{background:var(--good); box-shadow:0 0 8px var(--good);}
.dot-bad{background:var(--bad); box-shadow:0 0 8px var(--bad);}
.dot-warn{background:var(--warn); box-shadow:0 0 8px var(--warn);}
.linkbox{
  background:#0a0e17; border:1px solid var(--card-border); border-radius:10px; padding:12px 14px;
  font-family:monospace; direction:ltr; text-align:left; word-break:break-all; font-size:.85rem; color:#9fd3ff;
}
.actions{display:flex; flex-wrap:wrap; gap:10px; margin-top:14px;}
.section{margin-bottom:22px;}
label{display:block; font-size:.85rem; color:var(--text-dim); margin-bottom:6px;}
input[type=text],input[type=password]{
  width:100%; background:#0a0e17; border:1px solid var(--card-border); color:var(--text);
  padding:11px 14px; border-radius:10px; font-family:inherit; font-size:.95rem; direction:ltr; text-align:left;
}
input:focus{outline:none; border-color:var(--accent);}
.field{margin-bottom:14px;}
.hint{color:var(--text-dim); font-size:.8rem; margin-top:8px;}
.msg{padding:12px 16px; border-radius:10px; margin-bottom:16px; font-size:.9rem;}
.msg-ok{background:rgba(40,199,137,.12); color:var(--good); border:1px solid rgba(40,199,137,.3);}
.msg-err{background:rgba(240,80,110,.12); color:var(--bad); border:1px solid rgba(240,80,110,.3);}
.toast{
  position:fixed; bottom:24px; left:50%; transform:translateX(-50%);
  background:#141b2b; border:1px solid var(--accent); color:var(--text);
  padding:12px 22px; border-radius:12px; font-size:.9rem; opacity:0; pointer-events:none;
  transition:opacity .25s ease, bottom .25s ease; z-index:999; box-shadow:0 10px 30px rgba(0,0,0,.4);
}
.toast.show{opacity:1; bottom:36px;}
.footer-note{color:var(--text-dim); font-size:.78rem; text-align:center; margin:26px 0 8px;}
.login-wrap{min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px;}
.login-card{width:100%; max-width:380px; background:var(--card); border:1px solid var(--card-border); border-radius:20px; padding:34px;}
.login-card h1{text-align:center; font-size:1.3rem; margin-bottom:6px;}
.login-card p.sub{text-align:center; color:var(--text-dim); font-size:.85rem; margin-bottom:26px;}
.tag-form{display:flex; gap:10px; flex-wrap:wrap;}
.tag-form input{flex:1; min-width:220px;}
.small-muted{color:var(--text-dim); font-size:.78rem;}
"""

COPY_JS = """
function toast(msg){
  var t=document.getElementById('toast');
  t.textContent=msg; t.classList.add('show');
  clearTimeout(window.__toastTimer);
  window.__toastTimer=setTimeout(function(){t.classList.remove('show');},2200);
}
function copyText(text, label){
  if(!text){toast('چیزی برای کپی وجود ندارد');return;}
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(function(){toast((label||'مقدار')+' کپی شد');})
    .catch(function(){fallbackCopy(text,label);});
  } else { fallbackCopy(text,label); }
}
function fallbackCopy(text,label){
  var ta=document.createElement('textarea');
  ta.value=text; ta.style.position='fixed'; ta.style.opacity='0';
  document.body.appendChild(ta); ta.focus(); ta.select();
  try{document.execCommand('copy'); toast((label||'مقدار')+' کپی شد');}catch(e){toast('کپی ناموفق بود');}
  document.body.removeChild(ta);
}
function refreshStats(){
  fetch('/api/state', {credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
    var map={
      'stat-cpu': d.cpu_percent + '%',
      'stat-ram': d.mem_percent + '% (' + d.mem_used_mb + ' MB)',
      'stat-rxspeed': d.rx_speed,
      'stat-txspeed': d.tx_speed,
      'stat-rxtotal': d.rx_total,
      'stat-txtotal': d.tx_total,
      'stat-conns': d.active_connections,
      'stat-uptime': d.proxy_uptime
    };
    for(var id in map){
      var el=document.getElementById(id);
      if(el) el.textContent=map[id];
    }
    var dot=document.getElementById('proxy-dot');
    var pill=document.getElementById('proxy-pill');
    if(dot && pill){
      if(d.proxy_running){
        dot.className='dot-ind dot-good'; pill.className='pill pill-good'; pill.textContent='در حال اجرا';
      } else {
        dot.className='dot-ind dot-bad'; pill.className='pill pill-bad'; pill.textContent='متوقف';
      }
    }
  }).catch(function(){});
}
document.addEventListener('DOMContentLoaded', function(){
  refreshStats();
  setInterval(refreshStats, 5000);
});
"""


def html_page(title, body, extra_head=""):
    return """<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<title>{title}</title>
<link rel="preconnect" href="https://cdn.jsdelivr.net">
<link href="{font}" rel="stylesheet" type="text/css">
<style>{css}</style>
{extra}
</head>
<body>
{body}
<div class="toast" id="toast"></div>
<script>{js}</script>
</body>
</html>""".format(title=title, font=FONT_CSS_URL, css=BASE_CSS, extra=extra_head, body=body, js=COPY_JS)


def render_login(error=None, locked_seconds=0):
    msg = ""
    if locked_seconds > 0:
        msg = '<div class="msg msg-err">به دلیل تلاش‌های ناموفق مکرر، ورود موقتاً قفل شده است. لطفاً {} ثانیه صبر کنید.</div>'.format(locked_seconds)
    elif error:
        msg = '<div class="msg msg-err">{}</div>'.format(error)

    body = """
    <div class="login-wrap">
      <div class="login-card">
        <h1>🛡️ ProxyPilot</h1>
        <p class="sub">ورود به پنل مدیریت پروکسی تلگرام</p>
        {msg}
        <form method="POST" action="/login">
          <div class="field">
            <label>رمز عبور مدیریت</label>
            <input type="password" name="password" autofocus required>
          </div>
          <button class="btn btn-primary" style="width:100%; justify-content:center;" type="submit">ورود</button>
        </form>
        <p class="small-muted" style="margin-top:18px; text-align:center;">
          دسترسی فقط برای مدیر سرویس. رمز عبور در لاگ‌های دیپلوی یا متغیر ADMIN_PASSWORD قابل مشاهده است.
        </p>
      </div>
    </div>
    """.format(msg=msg)
    return html_page("ورود | ProxyPilot", body)


def status_pill(ok, good_text, bad_text, warn=False):
    if warn:
        return '<span class="pill pill-warn"><span class="dot-ind dot-warn"></span>{}</span>'.format(bad_text)
    if ok:
        return '<span class="pill pill-good"><span class="dot-ind dot-good"></span>{}</span>'.format(good_text)
    return '<span class="pill pill-bad"><span class="dot-ind dot-bad"></span>{}</span>'.format(bad_text)


def render_dashboard(csrf, flash=None):
    secret = get_secret()
    tag = get_tag()
    tcp_host, tcp_port, tcp_source = get_tcp_info()
    proxy_running = proc_is_running("mtproto-proxy")
    port_listening = port_is_listening(PROXY_TCP_PORT)
    started_at = read_text(PROXY_STARTED_FILE)
    last_refresh = read_text(LAST_CONFIG_REFRESH_FILE)
    conf_ok = os.path.isfile(PROXY_MULTI_CONF) and os.path.getsize(PROXY_MULTI_CONF) > 0
    proxysecret_ok = os.path.isfile(PROXY_SECRET_FILE) and os.path.getsize(PROXY_SECRET_FILE) > 0
    secret_valid = bool(SECRET_RE.match(secret or ""))
    snap = TRACKER.snapshot()
    active_conns = count_established(PROXY_TCP_PORT)
    proxy_link = build_proxy_link(tcp_host, tcp_port, secret)

    flash_html = ""
    if flash:
        kind, text = flash
        flash_html = '<div class="msg msg-{}">{}</div>'.format("ok" if kind == "ok" else "err", text)

    # ---------------- Proxy information ----------------
    tag_status_html = (
        '<span class="pill pill-good">فعال — {}</span>'.format(mask_value(tag))
        if tag else '<span class="pill pill-warn">غیرفعال</span>'
    )

    proxy_info = """
    <div class="card section">
      <h2>📡 اطلاعات پروکسی</h2>
      <div class="row"><span class="k">وضعیت پروکسی</span><span class="v">
        <span id="proxy-pill">{proxy_pill}</span></span></div>
      <div class="row"><span class="k">فرآیند mtproto-proxy</span><span class="v">{proc_pill}</span></div>
      <div class="row"><span class="k">هاست TCP ریلوی</span><span class="v">{host}</span></div>
      <div class="row"><span class="k">پورت TCP ریلوی</span><span class="v">{port}</span></div>
      <div class="row"><span class="k">سکرت پروکسی</span><span class="v">{secret_disp}</span></div>
      <div class="row"><span class="k">تعداد Worker</span><span class="v">{workers}</span></div>
      <div class="row"><span class="k">وضعیت تگ اسپانسر</span><span class="v">{tag_status}</span></div>

      <div style="margin-top:16px;">
        <label>لینک کامل پروکسی تلگرام</label>
        <div class="linkbox" id="proxy-link-box">{proxy_link_display}</div>
      </div>

      <div class="actions">
        <button class="btn btn-ghost btn-sm" onclick="copyText('{secret_js}','سکرت')">📋 کپی سکرت</button>
        <button class="btn btn-ghost btn-sm" onclick="copyText('{addr_js}','آدرس پروکسی')">📋 کپی آدرس پروکسی</button>
        <button class="btn btn-primary btn-sm" onclick="copyText('{link_js}','لینک پروکسی')">🔗 کپی لینک کامل تلگرام</button>
      </div>
      {tcp_warning}
    </div>
    """.format(
        proxy_pill=status_pill(proxy_running, "در حال اجرا", "متوقف"),
        proc_pill=status_pill(proxy_running, "فعال", "غیرفعال"),
        host=tcp_host or '<span class="pill pill-warn">تنظیم نشده</span>',
        port=tcp_port or '<span class="pill pill-warn">تنظیم نشده</span>',
        secret_disp=(secret if secret else "---"),
        workers=WORKERS,
        tag_status=tag_status_html,
        proxy_link_display=proxy_link if proxy_link else "برای نمایش لینک، هاست/پورت TCP و سکرت باید تنظیم باشند.",
        secret_js=secret or "",
        addr_js=(tcp_host + ":" + tcp_port) if (tcp_host and tcp_port) else "",
        link_js=proxy_link,
        tcp_warning=('' if tcp_host and tcp_port else
                     '<div class="hint">⚠️ میزبان/پورت TCP به‌صورت خودکار شناسایی نشد. آن را در بخش «تنظیمات TCP» پایین صفحه وارد کنید.</div>'),
    )

    # ---------------- System health ----------------
    checks = []

    def check_row(ok_state, label, ok_text, bad_text, warn=False):
        return '<div class="row"><span class="k">{}</span><span class="v">{}</span></div>'.format(
            label, status_pill(ok_state, ok_text, bad_text, warn=warn)
        )

    checks.append(check_row(proxy_running, "MTProxy", "در حال اجرا", "متوقف — پروکسی کار نمی‌کند"))
    checks.append(check_row(True, "داشبورد", "در حال اجرا", "—"))
    checks.append(check_row(port_listening, "شنود پورت 443", "فعال", "غیرفعال — mtproto-proxy پورت را باز نکرده"))
    checks.append(check_row(True, "Worker ها", "{} worker پیکربندی شده".format(WORKERS), "—"))
    checks.append(check_row(bool(started_at), "آخرین راه‌اندازی مجدد", human_time(started_at) if started_at else "نامشخص", "نامشخص", warn=not bool(started_at)))
    checks.append(check_row(conf_ok and proxysecret_ok and secret_valid, "پیکربندی پروکسی", "کامل و معتبر", "ناقص"))
    checks.append(check_row(bool(tcp_host), "هاست TCP ریلوی", "تنظیم شده", "تنظیم نشده", warn=not bool(tcp_host)))
    checks.append(check_row(bool(tcp_port), "پورت TCP ریلوی", "تنظیم شده", "تنظیم نشده", warn=not bool(tcp_port)))
    checks.append(check_row(DATA_WRITABLE, "ذخیره‌سازی /data", "قابل نوشتن (Volume فعال)", "غیرقابل نوشتن — داده‌ها موقتی هستند", warn=not DATA_WRITABLE))

    diagnostics = []
    if not tcp_host:
        diagnostics.append("هاست TCP تنظیم نشده — Railway TCP Proxy را در تنظیمات سرویس فعال کنید یا هاست را دستی وارد نمایید.")
    if not tcp_port:
        diagnostics.append("پورت TCP تنظیم نشده — همراه با هاست، پورت TCP Proxy را نیز وارد کنید.")
    if not secret_valid:
        diagnostics.append("سکرت پروکسی نامعتبر است (باید ۳۲ کاراکتر hex باشد). فایل /data/secret را بررسی کنید یا مقدار SECRET را تنظیم کنید.")
    if not proxy_running:
        diagnostics.append("فرآیند mtproto-proxy متوقف است. لاگ دیپلوی را بررسی کنید؛ entrypoint.sh به‌طور خودکار آن را ری‌استارت می‌کند.")
    if not port_listening:
        diagnostics.append("پورت 443 در حال شنود نیست. این معمولاً یعنی mtproto-proxy یا اجرا نشده یا هنوز بالا نیامده است.")
    if not (conf_ok and proxysecret_ok):
        diagnostics.append("پیکربندی تلگرام (proxy-multi.conf / proxy-secret) دانلود نشده. اتصال شبکه container را در لاگ‌ها بررسی کنید.")

    diag_html = ""
    if diagnostics:
        diag_html = '<div class="section"><h2 style="font-size:.95rem;">🩺 پیام‌های تشخیصی</h2>' + \
            "".join('<div class="msg msg-err">{}</div>'.format(d) for d in diagnostics) + "</div>"
    else:
        diag_html = '<div class="msg msg-ok">همه بررسی‌های داخلی سالم هستند.</div>'

    health = """
    <div class="card section">
      <h2>🩺 سلامت سیستم</h2>
      {rows}
      {diag}
      <p class="hint">
        توجه: این بررسی‌ها فقط وضعیت <b>داخلی کانتینر</b> را نشان می‌دهند (فرآیندها، پورت‌ها، فایل‌های پیکربندی).
        این پنل نمی‌تواند از داخل کانتینر، فیلترینگ اینترنت یا مسدود بودن تلگرام را در سطح جهانی تشخیص دهد.
      </p>
    </div>
    """.format(rows="".join(checks), diag=diag_html)

    # ---------------- Resource usage ----------------
    resources = """
    <div class="card section">
      <h2>📊 منابع سرور</h2>
      <div class="grid grid-4">
        <div class="stat"><div class="label">مصرف CPU</div><div class="value" id="stat-cpu">{cpu}%</div></div>
        <div class="stat"><div class="label">مصرف RAM</div><div class="value" id="stat-ram">{ram}</div></div>
        <div class="stat"><div class="label">سرعت دانلود (لحظه‌ای)</div><div class="value" id="stat-rxspeed">{rxs}</div></div>
        <div class="stat"><div class="label">سرعت آپلود (لحظه‌ای)</div><div class="value" id="stat-txspeed">{txs}</div></div>
        <div class="stat"><div class="label">کل دانلود (RX)</div><div class="value" id="stat-rxtotal">{rxt}</div></div>
        <div class="stat"><div class="label">کل آپلود (TX)</div><div class="value" id="stat-txtotal">{txt}</div></div>
        <div class="stat"><div class="label">اتصالات فعال به پورت 443</div><div class="value" id="stat-conns">{conns}</div></div>
        <div class="stat"><div class="label">مدت زمان اجرای پروکسی</div><div class="value" id="stat-uptime">{uptime}</div></div>
      </div>
      <p class="hint">
        «اتصالات فعال» تعداد سوکت‌های TCP باز روی پورت 443 است و معادل تعداد کاربران یکتای تلگرام نیست.
        به‌دلیل عدم استفاده از دیتابیس، مجموع ترافیک هر ۳۰ ثانیه در volume ذخیره می‌شود؛ در صورت حذف کامل volume، شمارنده از صفر شروع می‌شود.
      </p>
    </div>
    """.format(
        cpu=snap["cpu_percent"],
        ram="{}% ({} MB)".format(snap["mem"].get("percent", 0), snap["mem"].get("used_mb", 0)),
        rxs=human_speed(snap["rx_speed"]),
        txs=human_speed(snap["tx_speed"]),
        rxt=human_bytes(snap["rx_total"]),
        txt=human_bytes(snap["tx_total"]),
        conns=active_conns,
        uptime=human_uptime(started_at),
    )

    # ---------------- Sponsor tag management ----------------
    sponsor = """
    <div class="card section">
      <h2>🏷️ مدیریت تگ اسپانسر (Sponsor TAG)</h2>
      <p class="hint">تگ را از ربات رسمی تلگرام <b>@MTProxybot</b> (دستور /newproxy) دریافت کرده و اینجا وارد کنید. تگ به‌صورت کامل هرگز نمایش داده نمی‌شود و اعمال آن فقط mtproto-proxy را ری‌استارت می‌کند؛ داشبورد آنلاین می‌ماند.</p>
      <p>وضعیت فعلی: {status}</p>
      <form method="POST" action="/api/tag" class="tag-form">
        <input type="hidden" name="csrf" value="{csrf}">
        <input type="text" name="tag" placeholder="مقدار تگ اسپانسر را وارد کنید" autocomplete="off">
        <button class="btn btn-primary" type="submit">ذخیره و اعمال</button>
      </form>
      <form method="POST" action="/api/tag/remove" style="margin-top:10px;">
        <input type="hidden" name="csrf" value="{csrf}">
        <button class="btn btn-danger btn-sm" type="submit" {disabled}>حذف تگ اسپانسر</button>
      </form>
    </div>
    """.format(
        status=tag_status_html,
        csrf=csrf,
        disabled="" if tag else "disabled",
    )

    # ---------------- TCP settings override ----------------
    settings = """
    <div class="card section">
      <h2>⚙️ تنظیمات TCP Proxy</h2>
      <p class="hint">
        در حالت عادی Railway مقادیر <code>RAILWAY_TCP_PROXY_DOMAIN</code> و <code>RAILWAY_TCP_PROXY_PORT</code>
        را خودکار در اختیار سرویس قرار می‌دهد. اگر این مقادیر شناسایی نشدند، آن‌ها را از تب TCP Proxy در
        تنظیمات سرویس Railway کپی کرده و اینجا به‌صورت دستی وارد کنید. مقدار دستی همیشه اولویت دارد.
      </p>
      <form method="POST" action="/api/settings" class="grid grid-2">
        <input type="hidden" name="csrf" value="{csrf}">
        <div class="field">
          <label>هاست TCP (مثال: roundhouse.proxy.rlwy.net)</label>
          <input type="text" name="tcp_host" value="{host_val}" placeholder="روی خودکار یا دستی">
        </div>
        <div class="field">
          <label>پورت TCP (مثال: 11105)</label>
          <input type="text" name="tcp_port" value="{port_val}" placeholder="روی خودکار یا دستی">
        </div>
        <div style="grid-column:1/-1;">
          <button class="btn btn-primary" type="submit">ذخیره تنظیمات</button>
          <span class="small-muted">منبع فعلی: {source}</span>
        </div>
      </form>
    </div>
    """.format(
        csrf=csrf,
        host_val=get_manual_settings().get("tcp_host", ""),
        port_val=get_manual_settings().get("tcp_port", ""),
        source={"manual": "وارد شده دستی", "railway": "تشخیص خودکار Railway", "none": "هیچ‌کدام"}[tcp_source],
    )

    top = """
    <div class="topbar">
      <div class="brand"><span class="dot"></span> ProxyPilot</div>
      <form method="POST" action="/logout"><input type="hidden" name="csrf" value="{csrf}">
        <button class="btn btn-ghost btn-sm" type="submit">خروج</button>
      </form>
    </div>
    """.format(csrf=csrf)

    body = '<div class="wrap">{top}{flash}{info}{health}{res}{sponsor}{settings}<div class="footer-note">ProxyPilot — Telegram MTProto Proxy Manager</div></div>'.format(
        top=top, flash=flash_html, info=proxy_info, health=health, res=resources, sponsor=sponsor, settings=settings
    )
    return html_page("پنل مدیریت | ProxyPilot", body)


# --------------------------------------------------------------------------
# HTTP handler
# --------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "ProxyPilot/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("[dashboard] {} - {}\n".format(self.address_string(), fmt % args))

    def _client_ip(self):
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _is_https(self):
        return (self.headers.get("X-Forwarded-Proto", "").lower() == "https")

    def _cookies(self):
        raw = self.headers.get("Cookie", "")
        out = {}
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def _session(self):
        token = self._cookies().get("session")
        return get_session(token), token

    def _set_session_cookie(self, token):
        secure = "; Secure" if self._is_https() else ""
        cookie = "session={}; Path=/; HttpOnly; SameSite=Lax{}; Max-Age={}".format(token, secure, SESSION_TTL)
        self.send_header("Set-Cookie", cookie)

    def _clear_session_cookie(self):
        self.send_header("Set-Cookie", "session=; Path=/; HttpOnly; Max-Age=0")

    def _send_html(self, html, status=200):
        data = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        return data

    def _send_json(self, obj, status=200):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        return data

    def _redirect(self, location):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _read_form(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="ignore") if length else ""
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def _require_auth(self):
        sess, token = self._session()
        if not sess:
            self._redirect("/login")
            self.end_headers()
            return None
        return sess

    def _check_csrf(self, sess, form):
        token = form.get("csrf", "")
        return hmac.compare_digest(token, sess.get("csrf", ""))

    # --------------- GET ---------------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/healthz":
            body = self._send_json({"status": "ok", "dashboard": "running"})
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/state":
            sess, _ = self._session()
            if not sess:
                body = self._send_json({"error": "unauthorized"}, status=401)
                self.end_headers()
                self.wfile.write(body)
                return
            snap = TRACKER.snapshot()
            started_at = read_text(PROXY_STARTED_FILE)
            state = {
                "proxy_running": proc_is_running("mtproto-proxy"),
                "cpu_percent": snap["cpu_percent"],
                "mem_percent": snap["mem"].get("percent", 0),
                "mem_used_mb": snap["mem"].get("used_mb", 0),
                "rx_speed": human_speed(snap["rx_speed"]),
                "tx_speed": human_speed(snap["tx_speed"]),
                "rx_total": human_bytes(snap["rx_total"]),
                "tx_total": human_bytes(snap["tx_total"]),
                "active_connections": count_established(PROXY_TCP_PORT),
                "proxy_uptime": human_uptime(started_at),
            }
            body = self._send_json(state)
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/login":
            sess, _ = self._session()
            if sess:
                self._redirect("/")
                self.end_headers()
                return
            body = self._send_html(render_login())
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/" or path == "":
            sess = self._require_auth()
            if sess is None:
                return
            body = self._send_html(render_dashboard(sess["csrf"]))
            self.end_headers()
            self.wfile.write(body)
            return

        body = self._send_html("<h1>404</h1>", status=404)
        self.end_headers()
        self.wfile.write(body)

    # --------------- POST ---------------
    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        form = self._read_form()

        if path == "/login":
            ip = self._client_ip()
            locked, remaining = is_locked(ip)
            if locked:
                body = self._send_html(render_login(locked_seconds=remaining), status=429)
                self.end_headers()
                self.wfile.write(body)
                return
            password = form.get("password", "")
            if check_admin_password(password):
                register_successful_login(ip)
                token, _csrf = new_session()
                self.send_response(303)
                self._set_session_cookie(token)
                self.send_header("Location", "/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            register_failed_login(ip)
            body = self._send_html(render_login(error="رمز عبور نادرست است."), status=401)
            self.end_headers()
            self.wfile.write(body)
            return

        # everything below requires an authenticated session + valid CSRF token
        sess, token = self._session()
        if not sess:
            self._redirect("/login")
            self.end_headers()
            return
        if not self._check_csrf(sess, form):
            body = self._send_html(render_dashboard(sess["csrf"], flash=("err", "درخواست نامعتبر (CSRF). صفحه را رفرش کرده و دوباره تلاش کنید.")), status=400)
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/logout":
            drop_session(token)
            self.send_response(303)
            self._clear_session_cookie()
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/api/tag":
            new_tag = form.get("tag", "").strip()
            if not new_tag:
                flash = ("err", "مقدار تگ نمی‌تواند خالی باشد.")
            elif not re.match(r"^[0-9a-fA-F]{6,64}$", new_tag):
                flash = ("err", "فرمت تگ نامعتبر است. تگ باید مقدار hex ارسال‌شده توسط @MTProxybot باشد.")
            else:
                write_text_atomic(TAG_FILE, new_tag.lower())
                write_text_atomic(RESTART_FLAG, "1")
                flash = ("ok", "تگ اسپانسر ذخیره شد. mtproto-proxy در حال ری‌استارت است (داشبورد آنلاین می‌ماند).")
            body = self._send_html(render_dashboard(sess["csrf"], flash=flash))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/tag/remove":
            if os.path.isfile(TAG_FILE):
                os.remove(TAG_FILE)
                write_text_atomic(RESTART_FLAG, "1")
                flash = ("ok", "تگ اسپانسر حذف شد. mtproto-proxy در حال ری‌استارت است.")
            else:
                flash = ("err", "تگ فعالی برای حذف وجود ندارد.")
            body = self._send_html(render_dashboard(sess["csrf"], flash=flash))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/settings":
            tcp_host = form.get("tcp_host", "").strip()
            tcp_port = form.get("tcp_port", "").strip()
            if tcp_port and not tcp_port.isdigit():
                flash = ("err", "پورت باید عددی باشد.")
            else:
                write_json_atomic(SETTINGS_FILE, {"tcp_host": tcp_host, "tcp_port": tcp_port})
                flash = ("ok", "تنظیمات TCP ذخیره شد.")
            body = self._send_html(render_dashboard(sess["csrf"], flash=flash))
            self.end_headers()
            self.wfile.write(body)
            return

        body = self._send_html("<h1>404</h1>", status=404)
        self.end_headers()
        self.wfile.write(body)


def main():
    bootstrap_admin_password()
    t = threading.Thread(target=TRACKER.loop, daemon=True)
    t.start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print("[dashboard] Listening on 0.0.0.0:{}".format(PORT), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
