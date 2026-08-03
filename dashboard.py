#!/usr/bin/env python3
"""
Lightweight admin dashboard for the self-hosted MTProto Proxy.

- Pure Python 3 standard library only (no pip dependencies, no frameworks).
- Listens on Railway's HTTP $PORT (separate from the MTProto TCP 443 port).
- Session-cookie authentication, Persian RTL dark UI, mobile responsive.
- Manages the Telegram sponsor TAG persistently in /data (no database).
- Only ever shows real, measured data (no fake/simulated statistics).
"""
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.parse
from http import cookies

DATA_DIR = os.environ.get("DATA_DIR", "/data")
TAG_FILE = os.path.join(DATA_DIR, "tag")
TRAFFIC_FILE = os.path.join(DATA_DIR, "traffic.json")
PWFILE = os.path.join(DATA_DIR, ".admin_password_hash")
PROXY_START_FILE = os.path.join(DATA_DIR, ".proxy_started_at")
RESTART_FLAG = os.path.join(DATA_DIR, ".restart_proxy")

STATS_PORT = 2398
SESSION_TTL = 12 * 3600
COOKIE_NAME = "mtp_session"
TAG_RE = re.compile(r"^[0-9a-fA-F]{32}$")

os.makedirs(DATA_DIR, exist_ok=True)

# ============================== Auth ==============================

def _hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000).hex()


def _load_or_create_credentials():
    env_pw = os.environ.get("ADMIN_PASSWORD")
    if env_pw:
        salt = secrets.token_bytes(16)
        return salt, _hash_password(env_pw, salt)

    if os.path.exists(PWFILE):
        try:
            with open(PWFILE) as f:
                data = json.load(f)
            return bytes.fromhex(data["salt"]), data["hash"]
        except Exception:
            pass

    generated = secrets.token_urlsafe(12)
    salt = secrets.token_bytes(16)
    h = _hash_password(generated, salt)
    with open(PWFILE, "w") as f:
        json.dump({"salt": salt.hex(), "hash": h}, f)
    os.chmod(PWFILE, 0o600)
    print("=" * 64, flush=True)
    print("[dashboard] No ADMIN_PASSWORD environment variable was set.", flush=True)
    print("[dashboard] Generated a new admin password (shown only once):", flush=True)
    print("[dashboard]   %s" % generated, flush=True)
    print("[dashboard] Set ADMIN_PASSWORD in Railway variables to control it yourself.", flush=True)
    print("=" * 64, flush=True)
    return salt, h


SALT, PW_HASH = _load_or_create_credentials()


def verify_password(password):
    candidate = _hash_password(password, SALT)
    return hmac.compare_digest(candidate, PW_HASH)


SESSIONS = {}
SESSIONS_LOCK = threading.Lock()


def create_session():
    token = secrets.token_hex(32)
    with SESSIONS_LOCK:
        SESSIONS[token] = time.time() + SESSION_TTL
    return token


def validate_session(token):
    if not token:
        return False
    with SESSIONS_LOCK:
        exp = SESSIONS.get(token)
        if not exp:
            return False
        if exp < time.time():
            del SESSIONS[token]
            return False
        return True


def destroy_session(token):
    with SESSIONS_LOCK:
        SESSIONS.pop(token, None)


# ============================== Rate limiting ==============================

FAILS = {}
FAILS_LOCK = threading.Lock()
MAX_FAILS = 5
LOCK_SECONDS = 300


def is_locked(ip):
    with FAILS_LOCK:
        entry = FAILS.get(ip)
        if not entry:
            return False
        _, locked_until = entry
        return bool(locked_until and locked_until > time.time())


def register_fail(ip):
    with FAILS_LOCK:
        count, locked_until = FAILS.get(ip, (0, 0))
        count += 1
        locked_until = time.time() + LOCK_SECONDS if count >= MAX_FAILS else 0
        FAILS[ip] = (count, locked_until)


def register_success(ip):
    with FAILS_LOCK:
        FAILS.pop(ip, None)


# ============================== Real-time stats ==============================

STATS = {
    "proxy_running": False,
    "uptime_seconds": 0,
    "service_uptime_seconds": 0,
    "cpu_percent": 0.0,
    "mem_used": 0,
    "mem_total": 0,
    "mem_percent": 0.0,
    "active_connections": 0,
    "rx_bytes_total": 0,
    "tx_bytes_total": 0,
    "rx_speed": 0.0,
    "tx_speed": 0.0,
}
STATS_LOCK = threading.Lock()
SERVICE_START = time.time()


def read_cpu_times():
    with open("/proc/stat") as f:
        parts = f.readline().split()[1:]
    nums = list(map(int, parts))
    idle = nums[3] + nums[4]
    total = sum(nums)
    return total, idle


def read_mem():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":", 1)
            info[k] = int(v.strip().split()[0]) * 1024
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", total)
    return total - avail, total


def read_net_bytes():
    rx = tx = 0
    with open("/proc/net/dev") as f:
        lines = f.readlines()[2:]
    for line in lines:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        if iface.strip() == "lo":
            continue
        fields = rest.split()
        rx += int(fields[0])
        tx += int(fields[8])
    return rx, tx


def load_traffic_offset():
    if os.path.exists(TRAFFIC_FILE):
        try:
            with open(TRAFFIC_FILE) as f:
                d = json.load(f)
                return d.get("rx_offset", 0), d.get("tx_offset", 0)
        except Exception:
            pass
    return 0, 0


def save_traffic_offset(rx_offset, tx_offset):
    tmp = TRAFFIC_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"rx_offset": rx_offset, "tx_offset": tx_offset}, f)
    os.replace(tmp, TRAFFIC_FILE)


def get_active_connections():
    """Reads real stats from the official mtproto-proxy local stats endpoint."""
    try:
        with socket.create_connection(("127.0.0.1", STATS_PORT), timeout=1) as s:
            s.sendall(b"GET /stats HTTP/1.0\r\n\r\n")
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        text = data.decode(errors="ignore")
        for line in text.splitlines():
            if line.startswith("total_special_connections"):
                return int(line.split("\t")[-1].strip())
    except Exception:
        return None
    return None


def stats_sampler():
    rx_offset, tx_offset = load_traffic_offset()
    prev_total, prev_idle = read_cpu_times()
    prev_rx, prev_tx = read_net_bytes()
    prev_time = time.time()
    last_save = time.time()

    while True:
        time.sleep(2)
        now = time.time()

        total, idle = read_cpu_times()
        dtotal, didle = total - prev_total, idle - prev_idle
        cpu_percent = max(0.0, min(100.0, (1 - didle / dtotal) * 100)) if dtotal > 0 else 0.0
        prev_total, prev_idle = total, idle

        used, total_mem = read_mem()

        rx, tx = read_net_bytes()
        dt = max(now - prev_time, 0.001)
        rx_speed = max(0.0, (rx - prev_rx) / dt)
        tx_speed = max(0.0, (tx - prev_tx) / dt)
        prev_rx, prev_tx, prev_time = rx, tx, now

        active = get_active_connections()
        running = active is not None

        proxy_uptime = 0
        if os.path.exists(PROXY_START_FILE):
            try:
                with open(PROXY_START_FILE) as f:
                    proxy_uptime = max(0, int(now - int(f.read().strip())))
            except Exception:
                proxy_uptime = 0

        with STATS_LOCK:
            STATS.update({
                "proxy_running": running,
                "uptime_seconds": proxy_uptime,
                "service_uptime_seconds": int(now - SERVICE_START),
                "cpu_percent": round(cpu_percent, 1),
                "mem_used": used,
                "mem_total": total_mem,
                "mem_percent": round((used / total_mem * 100) if total_mem else 0, 1),
                "active_connections": active or 0,
                "rx_bytes_total": rx_offset + rx,
                "tx_bytes_total": tx_offset + tx,
                "rx_speed": round(rx_speed, 1),
                "tx_speed": round(tx_speed, 1),
            })

        if now - last_save > 30:
            save_traffic_offset(rx_offset + rx, tx_offset + tx)
            last_save = now


threading.Thread(target=stats_sampler, daemon=True).start()

# ============================== Sponsor TAG management ==============================


def mask_tag(tag):
    if len(tag) <= 8:
        return "*" * len(tag)
    return "%s...%s" % (tag[:4], tag[-4:])


def get_tag_status():
    if os.path.exists(TAG_FILE):
        try:
            with open(TAG_FILE) as f:
                tag = f.read().strip()
        except Exception:
            tag = ""
        if tag:
            return True, mask_tag(tag)
    return False, None


def set_tag(tag):
    tmp = TAG_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write(tag.lower())
    os.chmod(tmp, 0o600)
    os.replace(tmp, TAG_FILE)
    trigger_restart()


def remove_tag():
    if os.path.exists(TAG_FILE):
        os.remove(TAG_FILE)
    trigger_restart()


def trigger_restart():
    with open(RESTART_FLAG, "w") as f:
        f.write(str(time.time()))


# ============================== HTML (static, all data loaded via JS) ==============================

LOGIN_HTML = """<!doctype html>
<html dir="rtl" lang="fa">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ورود | پنل مدیریت پروکسی</title>
<style>
:root{--bg:#0d0f14;--card:#171a22;--border:#262b36;--text:#e8eaf0;--muted:#8b93a7;--accent:#2aabee;--danger:#ef4444}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
background:var(--bg);color:var(--text);font-family:Tahoma,'Segoe UI',sans-serif;padding:16px}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:32px 28px;
width:100%;max-width:360px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
h1{font-size:20px;margin:0 0 6px}
.sub{color:var(--muted);font-size:13px;margin:0 0 24px}
label{display:block;font-size:13px;color:var(--muted);margin-bottom:6px}
input{width:100%;padding:12px 14px;border-radius:10px;border:1px solid var(--border);
background:#0f131a;color:var(--text);font-size:15px;margin-bottom:18px}
input:focus{outline:none;border-color:var(--accent)}
button{width:100%;padding:12px;border:none;border-radius:10px;background:var(--accent);
color:#04202f;font-weight:bold;font-size:15px;cursor:pointer}
button:hover{opacity:.9}
.error{background:rgba(239,68,68,.12);border:1px solid var(--danger);color:#fca5a5;
padding:10px 12px;border-radius:10px;font-size:13px;margin-bottom:16px;display:none}
</style>
</head>
<body>
<form class="card" method="post" action="/login">
  <h1>ورود به پنل مدیریت</h1>
  <p class="sub">پروکسی MTProto تلگرام</p>
  <div id="err" class="error">رمز عبور اشتباه است.</div>
  <div id="lock" class="error">تعداد تلاش‌های ناموفق زیاد است. چند دقیقه دیگر تلاش کنید.</div>
  <label>رمز عبور مدیر</label>
  <input type="password" name="password" autocomplete="current-password" autofocus required>
  <button type="submit">ورود</button>
</form>
<script>
var p = new URLSearchParams(location.search).get('error');
if (p === '1') document.getElementById('err').style.display = 'block';
if (p === 'locked') document.getElementById('lock').style.display = 'block';
</script>
</body>
</html>"""

DASHBOARD_HTML = """<!doctype html>
<html dir="rtl" lang="fa">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>پنل مدیریت پروکسی MTProto</title>
<style>
:root{--bg:#0d0f14;--card:#171a22;--border:#262b36;--text:#e8eaf0;--muted:#8b93a7;
--accent:#2aabee;--good:#22c55e;--bad:#ef4444;--warn:#f59e0b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:Tahoma,'Segoe UI',sans-serif}
header{display:flex;align-items:center;justify-content:space-between;padding:16px 20px;
border-bottom:1px solid var(--border);position:sticky;top:0;background:var(--bg);z-index:5}
header h1{font-size:17px;margin:0}
header a{color:var(--muted);text-decoration:none;font-size:13px;border:1px solid var(--border);
padding:8px 14px;border-radius:8px}
header a:hover{color:var(--text);border-color:var(--accent)}
main{max-width:1000px;margin:0 auto;padding:20px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-bottom:20px}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px}
.card .label{color:var(--muted);font-size:12px;margin-bottom:8px}
.card .value{font-size:22px;font-weight:bold}
.badge{display:inline-flex;align-items:center;gap:6px;font-size:13px}
.dot{width:9px;height:9px;border-radius:50%;background:var(--bad)}
.dot.on{background:var(--good)}
.note{color:var(--muted);font-size:12px;margin-top:6px;line-height:1.7}
.section{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:20px;margin-bottom:20px}
.section h2{font-size:15px;margin:0 0 14px}
.tag-row{display:flex;gap:10px;flex-wrap:wrap}
input[type=text]{flex:1;min-width:220px;padding:12px 14px;border-radius:10px;border:1px solid var(--border);
background:#0f131a;color:var(--text);font-size:14px;font-family:monospace;direction:ltr;text-align:left}
input[type=text]:focus{outline:none;border-color:var(--accent)}
.btn{padding:12px 18px;border-radius:10px;border:none;font-weight:bold;cursor:pointer;font-size:14px}
.btn-primary{background:var(--accent);color:#04202f}
.btn-danger{background:transparent;color:var(--bad);border:1px solid var(--bad)}
.btn:disabled{opacity:.5;cursor:not-allowed}
.status-line{margin-top:14px;font-size:13px;color:var(--muted)}
.toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:var(--card);
border:1px solid var(--border);padding:10px 18px;border-radius:10px;font-size:13px;display:none;z-index:20}
@media (max-width:480px){header h1{font-size:15px}.card .value{font-size:19px}}
</style>
</head>
<body>
<header>
  <h1>پنل مدیریت پروکسی MTProto</h1>
  <a href="/logout">خروج</a>
</header>
<main>
  <div class="section">
    <h2>وضعیت پروکسی</h2>
    <div class="grid">
      <div class="card">
        <div class="label">وضعیت سرویس</div>
        <div class="badge value"><span id="dot" class="dot"></span><span id="status">در حال بررسی...</span></div>
      </div>
      <div class="card">
        <div class="label">مدت زمان فعالیت پروکسی</div>
        <div class="value" id="uptime">--</div>
      </div>
      <div class="card">
        <div class="label">اتصالات فعال</div>
        <div class="value" id="conns">--</div>
        <div class="note">اتصالات فعال نشان‌دهنده تعداد کاربران یکتای تلگرام نیست، بلکه تعداد اتصالات TCP باز به پروکسی است.</div>
      </div>
    </div>
  </div>

  <div class="section">
    <h2>منابع سرور</h2>
    <div class="grid">
      <div class="card">
        <div class="label">مصرف CPU</div>
        <div class="value" id="cpu">--</div>
      </div>
      <div class="card">
        <div class="label">مصرف RAM</div>
        <div class="value" id="ram">--</div>
      </div>
      <div class="card">
        <div class="label">سرعت دانلود (لحظه‌ای)</div>
        <div class="value" id="rxspeed">--</div>
      </div>
      <div class="card">
        <div class="label">سرعت آپلود (لحظه‌ای)</div>
        <div class="value" id="txspeed">--</div>
      </div>
      <div class="card">
        <div class="label">کل دانلود (RX)</div>
        <div class="value" id="rxtotal">--</div>
      </div>
      <div class="card">
        <div class="label">کل آپلود (TX)</div>
        <div class="value" id="txtotal">--</div>
      </div>
      <div class="card">
        <div class="label">کل ترافیک مصرفی</div>
        <div class="value" id="total">--</div>
      </div>
    </div>
    <div class="note">به دلیل عدم استفاده از دیتابیس، شمارنده ترافیک هر ۳۰ ثانیه در volume ذخیره می‌شود؛ در صورت حذف volume یا از دست رفتن کامل ذخیره‌سازی، شمارنده از صفر شروع می‌شود.</div>
  </div>

  <div class="section">
    <h2>مدیریت تگ اسپانسر (Sponsor TAG)</h2>
    <p class="note">تگ را از ربات رسمی تلگرام <b>@MTProxybot</b> دریافت کرده و در اینجا وارد کنید. تگ به صورت کامل هرگز نمایش داده نمی‌شود.</p>
    <div class="tag-row">
      <input type="text" id="tagInput" placeholder="۳۲ کاراکتر HEX، مثال: 3f40462915a3e6026a4d790127b95ded" maxlength="32">
      <button class="btn btn-primary" id="saveTag">ذخیره تگ</button>
      <button class="btn btn-danger" id="removeTag">حذف تگ</button>
    </div>
    <div class="status-line" id="tagStatus">در حال بارگذاری وضعیت تگ...</div>
  </div>
</main>
<div class="toast" id="toast"></div>

<script>
function fmtBytes(n){
  if(!n||n<=0) return '0 B';
  var u=['B','KB','MB','GB','TB'],i=0;
  while(n>=1024&&i<u.length-1){n/=1024;i++;}
  return n.toFixed(1)+' '+u[i];
}
function fmtSpeed(n){ return fmtBytes(n)+'/s'; }
function fmtDuration(s){
  s=Math.floor(s||0);
  var d=Math.floor(s/86400); s%=86400;
  var h=Math.floor(s/3600); s%=3600;
  var m=Math.floor(s/60);
  var parts=[];
  if(d) parts.push(d+'روز');
  if(h) parts.push(h+'ساعت');
  parts.push(m+'دقیقه');
  return parts.join(' ');
}
function toast(msg){
  var t=document.getElementById('toast');
  t.textContent=msg; t.style.display='block';
  setTimeout(function(){t.style.display='none';},2500);
}

function loadStats(){
  fetch('/api/stats').then(function(r){
    if(r.status===401){ location.href='/login'; return null; }
    return r.json();
  }).then(function(d){
    if(!d) return;
    document.getElementById('dot').className='dot'+(d.proxy_running?' on':'');
    document.getElementById('status').textContent=d.proxy_running?'در حال اجرا':'متوقف';
    document.getElementById('uptime').textContent=fmtDuration(d.uptime_seconds);
    document.getElementById('conns').textContent=d.active_connections;
    document.getElementById('cpu').textContent=d.cpu_percent+'%';
    document.getElementById('ram').textContent=d.mem_percent+'% ('+fmtBytes(d.mem_used)+' / '+fmtBytes(d.mem_total)+')';
    document.getElementById('rxspeed').textContent=fmtSpeed(d.rx_speed);
    document.getElementById('txspeed').textContent=fmtSpeed(d.tx_speed);
    document.getElementById('rxtotal').textContent=fmtBytes(d.rx_bytes_total);
    document.getElementById('txtotal').textContent=fmtBytes(d.tx_bytes_total);
    document.getElementById('total').textContent=fmtBytes(d.rx_bytes_total+d.tx_bytes_total);
  }).catch(function(){});
}

function loadConfig(){
  fetch('/api/config').then(function(r){
    if(r.status===401){ location.href='/login'; return null; }
    return r.json();
  }).then(function(d){
    if(!d) return;
    var el=document.getElementById('tagStatus');
    el.textContent = d.tag_configured
      ? ('وضعیت: فعال — تگ ذخیره‌شده: ' + d.tag_masked)
      : 'وضعیت: تگ اسپانسری تنظیم نشده است.';
  }).catch(function(){});
}

document.getElementById('saveTag').addEventListener('click', function(){
  var val=document.getElementById('tagInput').value.trim();
  if(!/^[0-9a-fA-F]{32}$/.test(val)){ toast('فرمت تگ نامعتبر است (باید ۳۲ کاراکتر HEX باشد).'); return; }
  fetch('/api/tag',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({tag:val})})
    .then(function(r){return r.json();})
    .then(function(d){
      if(d.ok){ toast('تگ ذخیره شد و پروکسی در حال اعمال تنظیمات جدید است.'); document.getElementById('tagInput').value=''; loadConfig(); }
      else { toast('خطا در ذخیره تگ.'); }
    }).catch(function(){toast('خطا در ارتباط با سرور.');});
});

document.getElementById('removeTag').addEventListener('click', function(){
  fetch('/api/tag',{method:'DELETE'})
    .then(function(r){return r.json();})
    .then(function(d){ toast('تگ حذف شد.'); loadConfig(); })
    .catch(function(){toast('خطا در ارتباط با سرور.');});
});

loadStats(); loadConfig();
setInterval(loadStats, 3000);
setInterval(loadConfig, 10000);
</script>
</body>
</html>"""


# ============================== HTTP handler ==============================


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "MTProxyDashboard/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("[dashboard] %s - %s\n" % (self.client_address[0], fmt % args))

    def _get_cookie_token(self):
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        if COOKIE_NAME in c:
            return c[COOKIE_NAME].value
        return None

    def _authenticated(self):
        return validate_session(self._get_cookie_token())

    def _send_json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html, status=200):
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location, set_cookie=None, clear_cookie=False):
        self.send_response(303)
        self.send_header("Location", location)
        if set_cookie:
            self.send_header(
                "Set-Cookie",
                "%s=%s; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=%d" % (COOKIE_NAME, set_cookie, SESSION_TTL),
            )
        if clear_cookie:
            self.send_header("Set-Cookie", "%s=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0" % COOKIE_NAME)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path

        if path == "/login":
            return self._send_html(LOGIN_HTML)
        if path == "/":
            if not self._authenticated():
                return self._redirect("/login")
            return self._send_html(DASHBOARD_HTML)
        if path == "/logout":
            destroy_session(self._get_cookie_token())
            return self._redirect("/login", clear_cookie=True)
        if path == "/healthz":
            return self._send_json({"status": "ok"})
        if path == "/api/stats":
            if not self._authenticated():
                return self._send_json({"error": "unauthorized"}, 401)
            with STATS_LOCK:
                data = dict(STATS)
            return self._send_json(data)
        if path == "/api/config":
            if not self._authenticated():
                return self._send_json({"error": "unauthorized"}, 401)
            configured, masked = get_tag_status()
            return self._send_json({
                "tag_configured": configured,
                "tag_masked": masked,
                "workers": os.environ.get("WORKERS", "4"),
            })
        return self._send_html("<h1>404</h1>", 404)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""

        if path == "/login":
            ip = self.client_address[0]
            if is_locked(ip):
                return self._redirect("/login?error=locked")
            fields = urllib.parse.parse_qs(raw.decode(errors="ignore"))
            password = fields.get("password", [""])[0]
            if password and verify_password(password):
                register_success(ip)
                token = create_session()
                return self._redirect("/", set_cookie=token)
            register_fail(ip)
            return self._redirect("/login?error=1")

        if not self._authenticated():
            return self._send_json({"error": "unauthorized"}, 401)

        if path == "/api/tag":
            try:
                payload = json.loads(raw or b"{}")
            except Exception:
                return self._send_json({"error": "invalid_json"}, 400)
            tag = str(payload.get("tag", "")).strip()
            if not TAG_RE.match(tag):
                return self._send_json({"error": "invalid_tag_format"}, 400)
            set_tag(tag)
            configured, masked = get_tag_status()
            return self._send_json({"ok": True, "tag_configured": configured, "tag_masked": masked})

        return self._send_json({"error": "not_found"}, 404)

    def do_DELETE(self):
        path = urllib.parse.urlparse(self.path).path
        if not self._authenticated():
            return self._send_json({"error": "unauthorized"}, 401)
        if path == "/api/tag":
            remove_tag()
            return self._send_json({"ok": True, "tag_configured": False, "tag_masked": None})
        return self._send_json({"error": "not_found"}, 404)


def main():
    port = int(os.environ.get("PORT", "8080"))
    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print("[dashboard] Admin dashboard listening on 0.0.0.0:%d" % port, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
