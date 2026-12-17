#!/usr/bin/env python3
"""
Yue Mods license server + web admin panel.

Stdlib only (http.server + sqlite3): it runs on the phone (Spck / Termux),
on a VPS, or as a WSGI app on Vercel (`app` is exported at the bottom).

  python3 app.py            -> http://127.0.0.1:8099/admin

What it does:
  * the mod calls the license API: activate / heartbeat / deactivate,
  * you manage users from the admin panel: create keys, ban, unban,
    disable, enable, revoke, delete, reset devices, extend expiry,
  * every key can be bound to devices (HWID) and expire,
  * every admin action is written to an audit log.

Config (environment variables, all optional):
  YUE_DB        sqlite file (default: server/data/yue_license.db)
  YUE_PORT      listen port (default 8099)
  YUE_ADMIN_PASSWORD   first-run admin password (default: changeme)
  YUE_SECRET    token signing secret (default: generated once into data/secret.key)
"""
import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE, "data")
DB_PATH = os.environ.get("YUE_DB") or os.path.join(DATA_DIR, "yue_license.db")
SECRET_PATH = os.path.join(DATA_DIR, "secret.key")
TOKEN_TTL = 24 * 3600          # license token lifetime (seconds)
ADMIN_TTL = 12 * 3600          # admin session lifetime
STATUSES = ("active", "disabled", "banned", "revoked")

# --------------------------------------------------------------------------- #
# storage
# --------------------------------------------------------------------------- #
_local = threading.local()


def db():
    """One sqlite connection per thread (http.server is threaded)."""
    c = getattr(_local, "conn", None)
    if c is None:
        d = os.path.dirname(DB_PATH)
        if d:
            os.makedirs(d, exist_ok=True)
        c = sqlite3.connect(DB_PATH, timeout=15)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=15000")
        _local.conn = c
    return c


def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key TEXT UNIQUE NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        note TEXT NOT NULL DEFAULT '',
        owner TEXT NOT NULL DEFAULT '',
        max_devices INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL DEFAULT 0,
        last_seen_at INTEGER NOT NULL DEFAULT 0,
        last_ip TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key_id INTEGER NOT NULL,
        hwid TEXT NOT NULL,
        model TEXT NOT NULL DEFAULT '',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        last_ip TEXT NOT NULL DEFAULT '',
        UNIQUE(key_id, hwid)
    );
    CREATE TABLE IF NOT EXISTS admin_sessions (
        token TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS admin (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        password_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        detail TEXT NOT NULL
    );
    """)
    c.commit()
    if c.execute("SELECT COUNT(*) FROM admin").fetchone()[0] == 0:
        pw = os.environ.get("YUE_ADMIN_PASSWORD", "changeme")
        c.execute("INSERT INTO admin(id, password_hash) VALUES(1, ?)", (hash_password(pw),))
        c.commit()
        log("admin password initialised (change it in the panel)")


def log(msg):
    print("[yue] " + msg, flush=True)


def audit(actor, action, detail):
    c = db()
    c.execute("INSERT INTO audit(at, actor, action, detail) VALUES(?,?,?,?)",
              (int(time.time()), actor, action, detail))
    c.commit()


# --------------------------------------------------------------------------- #
# crypto helpers
# --------------------------------------------------------------------------- #
def secret():
    if os.environ.get("YUE_SECRET"):
        return os.environ["YUE_SECRET"].encode()
    try:
        return open(SECRET_PATH, "rb").read()
    except OSError:
        os.makedirs(DATA_DIR, exist_ok=True)
        s = secrets.token_bytes(32)
        with open(SECRET_PATH, "wb") as f:
            f.write(s)
        return s


def hash_password(pw):
    salt = secrets.token_hex(8)
    h = hashlib.sha256((salt + pw).encode()).hexdigest()
    return salt + ":" + h


def check_password(pw, stored):
    try:
        salt, h = stored.split(":", 1)
    except ValueError:
        return False
    return hmac.compare_digest(h, hashlib.sha256((salt + pw).encode()).hexdigest())


def b64e(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign_token(key_id, hwid, expires):
    payload = "%d:%s:%d" % (key_id, hwid, expires)
    mac = hmac.new(secret(), payload.encode(), hashlib.sha256).hexdigest()
    return b64e(payload.encode()) + "." + mac


def verify_token(token):
    try:
        body, mac = token.split(".", 1)
        payload = b64d(body).decode()
        want = hmac.new(secret(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, want):
            return None
        key_id, hwid, expires = payload.split(":", 2)
        if int(expires) < int(time.time()):
            return None
        return int(key_id), hwid, int(expires)
    except Exception:
        return None


ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I


def new_key():
    raw = "".join(secrets.choice(ALPHABET) for _ in range(16))
    return "YUE-" + "-".join(raw[i:i + 4] for i in range(0, 16, 4))


# --------------------------------------------------------------------------- #
# small in-memory rate limiter
# --------------------------------------------------------------------------- #
_rl_lock = threading.Lock()
_rl = {}


def rate_limited(ip, bucket, limit, window=60):
    now = time.time()
    with _rl_lock:
        k = (ip, bucket)
        count, start = _rl.get(k, (0, now))
        if now - start > window:
            count, start = 0, now
        count += 1
        _rl[k] = (count, start)
        if len(_rl) > 5000:
            for old in [x for x in _rl if now - _rl[x][1] > window]:
                _rl.pop(old, None)
        return count > limit


# --------------------------------------------------------------------------- #
# request/response core (shared by http.server and WSGI)
# --------------------------------------------------------------------------- #
class Response:
    def __init__(self, status=200, body=b"", ctype="text/html; charset=utf-8", headers=None):
        self.status = status
        self.body = body if isinstance(body, bytes) else body.encode()
        self.ctype = ctype
        self.headers = headers or []


def json_response(obj, status=200):
    return Response(status, json.dumps(obj), "application/json")


def redirect(to):
    return Response(303, b"", headers=[("Location", to)])


def parse_cookies(header):
    out = {}
    try:
        c = SimpleCookie(header or "")
        for k, m in c.items():
            out[k] = m.value
    except Exception:
        pass
    return out


def client_ip(headers, fallback):
    fwd = headers.get("x-forwarded-for") or ""
    if fwd:
        return fwd.split(",")[0].strip()
    return fallback


def fmt_time(t):
    if not t:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))


def dt_value(t):
    """Epoch -> value for <input type=datetime-local>."""
    return time.strftime("%Y-%m-%dT%H:%M", time.localtime(t)) if t else ""


def parse_dt(value):
    """<input type=datetime-local> ('2026-12-31T23:59') -> epoch, or None."""
    v = (value or "").strip().replace("T", " ")
    if not v:
        return None
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return int(time.mktime(time.strptime(v, fmt)))
        except ValueError:
            continue
    return None


def status_badge(st):
    return '<span class="badge b-%s">%s</span>' % (html.escape(st), html.escape(st.upper()))


# --------------------------------------------------------------------------- #
# admin authentication
# --------------------------------------------------------------------------- #
def admin_authed(headers):
    tok = parse_cookies(headers.get("cookie")).get("yue_admin")
    if not tok:
        return False
    row = db().execute("SELECT expires_at FROM admin_sessions WHERE token=?", (tok,)).fetchone()
    if not row or row["expires_at"] < time.time():
        return False
    return True


def admin_login(pw):
    row = db().execute("SELECT password_hash FROM admin WHERE id=1").fetchone()
    if not row or not check_password(pw, row["password_hash"]):
        return None
    tok = secrets.token_urlsafe(32)
    now = int(time.time())
    c = db()
    c.execute("INSERT INTO admin_sessions(token, created_at, expires_at) VALUES(?,?,?)",
              (tok, now, now + ADMIN_TTL))
    c.execute("DELETE FROM admin_sessions WHERE expires_at < ?", (now,))
    c.commit()
    return tok


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
CSS = """
:root{--bg:#0b0a10;--panel:#15131d;--panel2:#1b1826;--line:#2c2638;--line2:#4b3a63;
--txt:#f5f3ff;--sub:#9290a5;--accent:#a855f7;--accent2:#7928ca;--ok:#4ade80;--warn:#fbbf24;--bad:#ff6b9d}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(1200px 600px at 20% -10%,#1c1030 0%,var(--bg) 60%);
color:var(--txt);font:14px/1.45 -apple-system,'Segoe UI',Roboto,sans-serif;min-height:100vh}
a{color:var(--accent);text-decoration:none}
.wrap{max-width:1180px;margin:0 auto;padding:22px 16px 60px}
.brand{display:flex;align-items:center;gap:12px;margin:6px 0 18px}
.logo{width:42px;height:42px;border-radius:12px;background:linear-gradient(135deg,var(--accent),var(--accent2));
display:flex;align-items:center;justify-content:center;font-weight:800;font-size:20px;color:#fff}
h1{font-size:20px;margin:0;letter-spacing:.4px}
.sub{color:var(--sub);font-size:12px}
.card{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:16px}
.card h2{margin:0 0 12px;font-size:14px;letter-spacing:.8px;text-transform:uppercase;color:var(--sub)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.stat{background:#0f0e16;border:1px solid var(--line);border-radius:12px;padding:12px}
.stat .n{font-size:22px;font-weight:700}
.stat .l{color:var(--sub);font-size:11px;text-transform:uppercase;letter-spacing:.7px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{color:var(--sub);font-weight:600;text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.6px;padding:8px 8px;border-bottom:1px solid var(--line)}
td{padding:9px 8px;border-bottom:1px solid #211d2c;vertical-align:middle}
tr:hover td{background:#17141f}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:10px;font-weight:700;letter-spacing:.5px}
.b-active{background:#123524;color:var(--ok);border:1px solid #1f5c3d}
.b-disabled{background:#3a2c10;color:var(--warn);border:1px solid #5c461f}
.b-banned{background:#3a1020;color:var(--bad);border:1px solid #5c1f38}
.b-revoked{background:#241f30;color:var(--sub);border:1px solid #3a3150}
input,select{background:#0f0e16;border:1px solid var(--line);color:var(--txt);border-radius:9px;padding:9px 11px;font-size:13px;outline:none}
input:focus,select:focus{border-color:var(--accent)}
button,.btn{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;border:0;border-radius:9px;
padding:9px 13px;font-weight:700;font-size:12px;letter-spacing:.4px;cursor:pointer}
button.ghost{background:#1b1826;border:1px solid var(--line2);color:var(--txt)}
button.bad{background:#3a1020;border:1px solid #5c1f38;color:var(--bad)}
button.warn{background:#3a2c10;border:1px solid #5c461f;color:var(--warn)}
button.ok{background:#123524;border:1px solid #1f5c3d;color:var(--ok)}
button:hover{filter:brightness(1.15)}
form.inline{display:inline}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.muted{color:var(--sub)}
.login{max-width:380px;margin:12vh auto}
.err{color:var(--bad);font-size:12px;margin:8px 0}
.toast{position:fixed;right:16px;bottom:16px;background:#123524;color:var(--ok);border:1px solid #1f5c3d;padding:10px 14px;border-radius:10px;font-size:12px}
.actions{display:flex;gap:5px;flex-wrap:wrap}
.actions button{padding:5px 8px;font-size:10.5px}
.scroll{overflow-x:auto}
"""


def page(title, body):
    return ("<!doctype html><html><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>%s - Yue Mods</title><style>%s</style></head><body><div class='wrap'>%s</div></body></html>"
            % (html.escape(title), CSS, body))


def login_page(error=""):
    body = """
<div class="login">
  <div class="brand"><div class="logo">Y</div><div><h1>YUE MODS</h1><div class="sub">license admin</div></div></div>
  <div class="card">
    <h2>Sign in</h2>
    <form method="post" action="/admin/login">
      <div class="row"><input type="password" name="password" placeholder="Admin password" style="flex:1" autofocus></div>
      %s
      <div class="row" style="margin-top:12px"><button type="submit">SIGN IN</button></div>
    </form>
  </div>
</div>""" % ('<div class="err">%s</div>' % html.escape(error) if error else "")
    return page("Sign in", body)


def dashboard(rows, devices, stats, q, status, msg):
    key_rows = []
    for k in rows:
        devs = devices.get(k["id"], [])
        dev_html = "<br>".join(
            '<span class="mono">%s</span> <span class="muted">%s · %s</span>'
            % (html.escape(d["hwid"][:22]), html.escape(d["model"] or "?"), fmt_time(d["last_seen"]))
            for d in devs) or '<span class="muted">no device yet</span>'
        action = []
        if k["status"] == "active":
            action += [("disable", "DISABLE", "warn"), ("ban", "BAN", "bad")]
        elif k["status"] == "disabled":
            action += [("enable", "ENABLE", "ok"), ("ban", "BAN", "bad")]
        elif k["status"] == "banned":
            action += [("unban", "UNBAN", "ok")]
        elif k["status"] == "revoked":
            action += [("enable", "REACTIVATE", "ok")]
        action_html = "".join(
            '<button name="action" value="%s" class="%s">%s</button>' % (a, cls, label)
            for a, label, cls in action)
        action_html += '<button name="action" value="reset_devices" class="ghost">RESET DEV</button>'
        action_html += ('<button name="action" value="delete" class="bad" '
                        'onclick="return confirm(\'Delete this key permanently?\')">DELETE</button>')
        expiry_editor = (
            '<div class="row" style="margin-top:5px">'
            '<input type="datetime-local" name="expires" value="%s" style="padding:5px 7px;font-size:11px">'
            '<button name="action" value="set_expiry" class="ghost">SET EXPIRY</button>'
            '<button name="action" value="clear_expiry" class="ghost">NEVER</button></div>'
            % dt_value(k["expires_at"]))
        buttons = ('<form method="post" action="/admin/key_action" class="actions">'
                   '<input type="hidden" name="id" value="%d">%s%s</form>'
                   % (k["id"], action_html, expiry_editor))
        exp = "never" if not k["expires_at"] else fmt_time(k["expires_at"])
        slots = "any" if k["max_devices"] == 0 else str(k["max_devices"])
        key_rows.append(
            "<tr><td><div class='mono'>%s</div><div class='muted' style='font-size:11px'>%s</div></td>"
            "<td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td class='muted' style='font-size:11px'>%s</td><td>%s</td></tr>"
            % (html.escape(k["key"]), html.escape(k["note"] or ""), status_badge(k["status"]),
               dev_html, slots, exp, fmt_time(k["last_seen_at"]), html.escape(k["last_ip"] or "-"),
               buttons))
    stats_html = "".join(
        "<div class='stat'><div class='n'>%s</div><div class='l'>%s</div></div>" % (v, html.escape(lbl))
        for lbl, v in stats)
    body = """
<div class="brand"><div class="logo">Y</div><div><h1>YUE MODS</h1><div class="sub">license admin</div></div>
  <div style="flex:1"></div><a class="btn" href="/admin/logout">SIGN OUT</a></div>
%s
<div class="card"><h2>Overview</h2><div class="grid">%s</div></div>
<div class="card"><h2>Create keys</h2>
  <form method="post" action="/admin/create" class="row">
    <input name="count" value="1" size="3" title="how many keys">
    <label class="sub">expires <input type="datetime-local" name="expires" style="padding:6px 8px"></label>
    <input name="max_devices" value="1" size="3" title="max devices (0 = any device)">
    <input name="owner" placeholder="owner / note" style="flex:1;min-width:140px">
    <button type="submit">GENERATE</button>
  </form>
  <div class="sub" style="margin-top:8px">empty expiry = never expires · max devices 0 = works on any device</div>
</div>
<div class="card"><h2>Keys</h2>
  <form method="get" action="/admin" class="row" style="margin-bottom:12px">
    <input name="q" value="%s" placeholder="search key / owner / note / hwid" style="flex:1;min-width:180px">
    <select name="status">%s</select><button class="ghost">FILTER</button>
    <a class="btn" href="/admin/export">EXPORT ACTIVE</a>
  </form>
  <div class="scroll"><table>
    <tr><th>Key</th><th>Status</th><th>Device</th><th>Slots</th><th>Expires</th><th>Last seen</th><th>IP</th><th>Actions</th></tr>
    %s
  </table></div>
</div>""" % (
        '<div class="toast">%s</div>' % html.escape(msg) if msg else "",
        stats_html,
        html.escape(q),
        "".join("<option value='%s'%s>%s</option>" % (s, " selected" if s == status else "", s or "all")
                for s in ("",) + STATUSES),
        "".join(key_rows) or "<tr><td colspan='8' class='muted' style='padding:18px'>No keys yet.</td></tr>",
    )
    return page("Admin", body)


def audit_page(rows):
    trs = "".join("<tr><td class='muted'>%s</td><td>%s</td><td>%s</td></tr>"
                  % (fmt_time(r["at"]), html.escape(r["action"]), html.escape(r["detail"])) for r in rows)
    body = ("<div class='brand'><div class='logo'>Y</div><h1>Audit log</h1><div style='flex:1'></div>"
            "<a class='btn' href='/admin'>&larr; BACK</a></div><div class='card'><table>"
            "<tr><th>Time</th><th>Action</th><th>Detail</th></tr>%s</table></div>" % trs)
    return page("Audit", body)


# --------------------------------------------------------------------------- #
# application logic
# --------------------------------------------------------------------------- #
def get_key_by_str(key):
    return db().execute("SELECT * FROM keys WHERE key=?", (key.strip().upper(),)).fetchone()


def key_effective_status(k):
    if k["status"] != "active":
        return k["status"]
    if k["expires_at"] and k["expires_at"] < time.time():
        return "expired"
    return "active"


def touch_device(key_id, hwid, model, ip):
    now = int(time.time())
    c = db()
    row = c.execute("SELECT id FROM devices WHERE key_id=? AND hwid=?", (key_id, hwid)).fetchone()
    if row:
        c.execute("UPDATE devices SET last_seen=?, last_ip=?, model=? WHERE id=?",
                  (now, ip, model, row["id"]))
    c.execute("UPDATE keys SET last_seen_at=?, last_ip=? WHERE id=?", (now, ip, key_id))
    c.commit()


def activate(key, hwid, model, ip):
    k = get_key_by_str(key)
    if not k:
        return {"ok": False, "status": "invalid", "message": "key not found"}
    st = key_effective_status(k)
    if st != "active":
        return {"ok": False, "status": st, "message": "key is " + st}
    if not hwid:
        return {"ok": False, "status": "invalid", "message": "missing device id"}
    devs = db().execute("SELECT hwid FROM devices WHERE key_id=?", (k["id"],)).fetchall()
    known = any(d["hwid"] == hwid for d in devs)
    if not known and k["max_devices"] > 0 and len(devs) >= k["max_devices"]:
        return {"ok": False, "status": "device_limit",
                "message": "this key is already used on %d device(s)" % len(devs)}
    if not known:
        c = db()
        now = int(time.time())
        c.execute("INSERT INTO devices(key_id, hwid, model, first_seen, last_seen, last_ip) VALUES(?,?,?,?,?,?)",
                  (k["id"], hwid, model, now, now, ip))
        c.commit()
    touch_device(k["id"], hwid, model, ip)
    exp = int(time.time()) + TOKEN_TTL
    return {"ok": True, "status": "active", "token": sign_token(k["id"], hwid, exp),
            "expires": exp, "key_expires": k["expires_at"], "message": "welcome"}


def heartbeat(token, hwid, ip):
    v = verify_token(token)
    if not v:
        return {"ok": False, "status": "expired_token", "message": "token expired, reactivate"}
    key_id, thwid, _ = v
    if hwid and thwid != hwid:
        return {"ok": False, "status": "invalid", "message": "device mismatch"}
    k = db().execute("SELECT * FROM keys WHERE id=?", (key_id,)).fetchone()
    if not k:
        return {"ok": False, "status": "invalid", "message": "key deleted"}
    st = key_effective_status(k)
    if st != "active":
        return {"ok": False, "status": st, "message": "key is " + st}
    touch_device(k["id"], thwid, "", ip)
    exp = int(time.time()) + TOKEN_TTL
    return {"ok": True, "status": "active", "token": sign_token(k["id"], thwid, exp), "expires": exp}


def deactivate(key, hwid):
    k = get_key_by_str(key)
    if not k:
        return {"ok": False, "status": "invalid"}
    c = db()
    c.execute("DELETE FROM devices WHERE key_id=? AND hwid=?", (k["id"], hwid))
    c.commit()
    return {"ok": True, "status": "deactivated"}


# --------------------------------------------------------------------------- #
# routing
# --------------------------------------------------------------------------- #
def route(method, path, query, headers, body, ip):
    # ---------------- license API ----------------
    if path in ("/api/activate", "/api/heartbeat", "/api/deactivate"):
        if method != "POST":
            return json_response({"ok": False, "status": "method"}, 405)
        if rate_limited(ip, "api", 60):
            return json_response({"ok": False, "status": "rate_limited", "message": "slow down"}, 429)
        try:
            data = json.loads(body.decode() or "{}")
        except Exception:
            return json_response({"ok": False, "status": "bad_json"}, 400)
        if path == "/api/activate":
            r = activate(data.get("key", ""), str(data.get("hwid", ""))[:64],
                         str(data.get("model", ""))[:64], ip)
        elif path == "/api/heartbeat":
            r = heartbeat(data.get("token", ""), str(data.get("hwid", ""))[:64], ip)
        else:
            r = deactivate(data.get("key", ""), str(data.get("hwid", ""))[:64])
        return json_response(r)

    if path == "/api/status":
        return json_response({"ok": True, "service": "yue-license", "time": int(time.time())})

    # ---------------- admin ----------------
    if path == "/" or path == "/admin":
        if not admin_authed(headers):
            return Response(200, login_page())
        q = (query.get("q") or [""])[0].strip()
        status = (query.get("status") or [""])[0].strip()
        msg = (query.get("msg") or [""])[0].strip()
        c = db()
        sql = "SELECT * FROM keys"
        args = []
        where = []
        if q:
            where.append("(key LIKE ? OR owner LIKE ? OR note LIKE ? OR id IN (SELECT key_id FROM devices WHERE hwid LIKE ?))")
            like = "%" + q + "%"
            args += [like, like, like, like]
        if status:
            where.append("status=?")
            args.append(status)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT 400"
        keys = c.execute(sql, args).fetchall()
        devs = {}
        for d in c.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall():
            devs.setdefault(d["key_id"], []).append(d)
        total = c.execute("SELECT COUNT(*) FROM keys").fetchone()[0]
        by = {r["status"]: r["n"] for r in c.execute("SELECT status, COUNT(*) n FROM keys GROUP BY status")}
        dev_count = c.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        online = c.execute("SELECT COUNT(*) FROM keys WHERE last_seen_at > ?", (time.time() - 300,)).fetchone()[0]
        stats = [("Keys", total), ("Active", by.get("active", 0)), ("Banned", by.get("banned", 0)),
                 ("Disabled", by.get("disabled", 0)), ("Devices", dev_count), ("Online 5m", online)]
        return Response(200, dashboard(keys, devs, stats, q, status, msg))

    if path == "/admin/login" and method == "POST":
        if rate_limited(ip, "login", 10):
            return Response(429, login_page("too many attempts, wait a minute"))
        form = parse_qs(body.decode(errors="replace"))
        pw = (form.get("password") or [""])[0]
        tok = admin_login(pw)
        if not tok:
            return Response(200, login_page("wrong password"))
        audit("admin", "login", ip)
        return Response(303, b"", headers=[("Location", "/admin"),
                                           ("Set-Cookie", "yue_admin=%s; Path=/; HttpOnly; SameSite=Lax" % tok)])

    if path == "/admin/logout":
        tok = parse_cookies(headers.get("cookie")).get("yue_admin")
        if tok:
            c = db(); c.execute("DELETE FROM admin_sessions WHERE token=?", (tok,)); c.commit()
        return Response(303, b"", headers=[("Location", "/admin"),
                                           ("Set-Cookie", "yue_admin=; Path=/; Max-Age=0")])

    if not admin_authed(headers):
        return redirect("/admin")

    if path == "/admin/create" and method == "POST":
        form = parse_qs(body.decode(errors="replace"))
        try:
            count = max(1, min(100, int((form.get("count") or ["1"])[0])))
            maxd = max(0, min(999, int((form.get("max_devices") or ["1"])[0])))
        except ValueError:
            return redirect("/admin?msg=bad+numbers")
        owner = (form.get("owner") or [""])[0][:80]
        exp = parse_dt((form.get("expires") or [""])[0]) or 0
        c = db()
        now = int(time.time())
        made = []
        for _ in range(count):
            for _try in range(10):
                k = new_key()
                try:
                    c.execute("INSERT INTO keys(key, status, note, owner, max_devices, created_at, expires_at) "
                              "VALUES(?, 'active', '', ?, ?, ?, ?)", (k, owner, maxd, now, exp))
                    made.append(k)
                    break
                except sqlite3.IntegrityError:
                    continue
        c.commit()
        audit("admin", "create", "%d key(s) owner=%s expires=%s max_devices=%d: %s"
              % (len(made), owner, fmt_time(exp) if exp else "never", maxd, ",".join(made)))
        return redirect("/admin?msg=%d+key(s)+created" % len(made))

    if path == "/admin/key_action" and method == "POST":
        form = parse_qs(body.decode(errors="replace"))
        try:
            kid = int((form.get("id") or ["0"])[0])
        except ValueError:
            kid = 0
        action = (form.get("action") or [""])[0]
        c = db()
        k = c.execute("SELECT * FROM keys WHERE id=?", (kid,)).fetchone()
        if not k:
            return redirect("/admin?msg=key+not+found")
        if action in ("ban", "disable", "revoke", "enable", "unban"):
            st = {"ban": "banned", "disable": "disabled", "revoke": "revoked",
                  "enable": "active", "unban": "active"}[action]
            c.execute("UPDATE keys SET status=? WHERE id=?", (st, kid))
            detail = "%s -> %s (%s)" % (k["key"], st, action)
        elif action == "reset_devices":
            c.execute("DELETE FROM devices WHERE key_id=?", (kid,))
            detail = "%s devices reset" % k["key"]
        elif action in ("set_expiry", "clear_expiry"):
            if action == "clear_expiry":
                exp = 0
            else:
                exp = parse_dt((form.get("expires") or [""])[0])
                if not exp:
                    return redirect("/admin?msg=pick+a+date+and+time")
            c.execute("UPDATE keys SET expires_at=? WHERE id=?", (exp, kid))
            detail = "%s expiry -> %s" % (k["key"], fmt_time(exp) if exp else "never")
        elif action == "extend":
            days = 30
            base = max(k["expires_at"], int(time.time()))
            c.execute("UPDATE keys SET expires_at=? WHERE id=?", (base + days * 86400, kid))
            detail = "%s extended %d days" % (k["key"], days)
        elif action == "delete":
            c.execute("DELETE FROM devices WHERE key_id=?", (kid,))
            c.execute("DELETE FROM keys WHERE id=?", (kid,))
            detail = "%s deleted" % k["key"]
        else:
            return redirect("/admin?msg=unknown+action")
        c.commit()
        audit("admin", action, detail)
        return redirect("/admin?msg=%s" % action.replace("_", "+"))

    if path == "/admin/export":
        keys = db().execute("SELECT key FROM keys WHERE status='active' ORDER BY id").fetchall()
        return Response(200, "\n".join(r["key"] for r in keys) + "\n", "text/plain")

    if path == "/admin/audit":
        rows = db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 300").fetchall()
        return Response(200, audit_page(rows))

    return Response(404, page("404", "<div class='card'>not found</div>"))


# --------------------------------------------------------------------------- #
# http.server adapter (phone / VPS)
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = "YueLicense/1.0"

    def _run(self, method):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        headers = {k.lower(): v for k, v in self.headers.items()}
        ip = client_ip(headers, self.client_address[0] if self.client_address else "?")
        try:
            res = route(method, u.path, parse_qs(u.query), headers, body, ip)
        except Exception as e:
            log("error: %r" % (e,))
            res = Response(500, page("Error", "<div class='card err'>server error: %s</div>" % html.escape(str(e))))
        self.send_response(res.status)
        self.send_header("Content-Type", res.ctype)
        self.send_header("Content-Length", str(len(res.body)))
        for k, v in res.headers:
            self.send_header(k, v)
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(res.body)

    def do_GET(self):
        self._run("GET")

    def do_POST(self):
        self._run("POST")

    def log_message(self, fmt, *args):
        pass  # keep the console for real events


def serve():
    init_db()
    port = int(os.environ.get("YUE_PORT", "8099"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    log("Yue license server on http://127.0.0.1:%d/admin  (db: %s)" % (port, DB_PATH))
    srv.serve_forever()


# --------------------------------------------------------------------------- #
# WSGI adapter (Vercel / any WSGI host)
# --------------------------------------------------------------------------- #
def app(environ, start_response):
    init_db()
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "/")
    query = parse_qs(environ.get("QUERY_STRING", ""))
    headers = {}
    for k, v in environ.items():
        if k.startswith("HTTP_"):
            headers[k[5:].lower().replace("_", "-")] = v
    if environ.get("CONTENT_TYPE"):
        headers["content-type"] = environ["CONTENT_TYPE"]
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        length = 0
    body = environ["wsgi.input"].read(length) if length else b""
    ip = client_ip(headers, environ.get("REMOTE_ADDR", "?"))
    try:
        res = route(method, path, query, headers, body, ip)
    except Exception as e:
        log("error: %r" % (e,))
        res = Response(500, page("Error", "<div class='card err'>server error</div>"))
    start_response("%d %s" % (res.status, {200: "OK", 303: "See Other", 400: "Bad Request",
                                           404: "Not Found", 405: "Method Not Allowed",
                                           429: "Too Many Requests", 500: "Internal Server Error"}.get(res.status, "OK")),
                   [("Content-Type", res.ctype), ("Content-Length", str(len(res.body)))] + res.headers)
    return [res.body]


if __name__ == "__main__":
    serve()
