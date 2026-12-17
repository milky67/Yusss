#!/usr/bin/env python3
"""
Yue Mods license server + web admin panel.

Two storage backends behind one small interface:
  * SQLite  (default -- stdlib only, works offline on the phone / Spck)
  * MongoDB (set MONGODB_URI -- e.g. Atlas -- persists when hosted on Vercel)

  python3 app.py                  -> http://127.0.0.1:8099/admin
  MONGODB_URI=mongodb+srv://... python3 app.py

What it does:
  * the mod calls the license API: activate / heartbeat / deactivate,
  * you manage users from the admin panel: create keys, ban, unban,
    disable, enable, revoke, delete, reset devices, set an exact expiry
    date+time,
  * every key can be bound to devices (HWID) or work on any device,
  * every admin action is written to an audit log.

Config (environment variables, all optional):
  MONGODB_URI   use MongoDB instead of SQLite
  MONGODB_DB    mongo database name (default: yue_license)
  YUE_DB        sqlite file (default: data/yue_license.db)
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


def log(msg):
    print("[yue] " + msg, flush=True)


# =========================================================================== #
# storage layer
# =========================================================================== #
class SqliteStore:
    """Default backend: stdlib sqlite3, one connection per thread."""
    name = "sqlite"

    def __init__(self, path):
        self.path = path
        self._local = threading.local()
        self._init()

    def _db(self):
        c = getattr(self._local, "conn", None)
        if c is None:
            d = os.path.dirname(self.path)
            if d:
                os.makedirs(d, exist_ok=True)
            c = sqlite3.connect(self.path, timeout=15)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=15000")
            self._local.conn = c
        return c

    def _init(self):
        c = self._db()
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
            c.execute("INSERT INTO admin(id, password_hash) VALUES(1, ?)",
                      (hash_password(os.environ.get("YUE_ADMIN_PASSWORD", "changeme")),))
            c.commit()
            log("admin password initialised (change it in the panel)")

    # ---- keys ----
    def key_by_str(self, key):
        r = self._db().execute("SELECT * FROM keys WHERE key=?", (key,)).fetchone()
        return dict(r) if r else None

    def key_by_id(self, kid):
        r = self._db().execute("SELECT * FROM keys WHERE id=?", (kid,)).fetchone()
        return dict(r) if r else None

    def keys_list(self, q="", status="", limit=400):
        sql, where, args = "SELECT * FROM keys", [], []
        if q:
            where.append("(key LIKE ? OR owner LIKE ? OR note LIKE ? OR id IN (SELECT key_id FROM devices WHERE hwid LIKE ?))")
            args += ["%" + q + "%"] * 4
        if status:
            where.append("status=?")
            args.append(status)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        return [dict(r) for r in self._db().execute(sql, args).fetchall()]

    def key_insert(self, key, owner, max_devices, created_at, expires_at):
        c = self._db()
        cur = c.execute("INSERT INTO keys(key, status, note, owner, max_devices, created_at, expires_at) "
                        "VALUES(?, 'active', '', ?, ?, ?, ?)",
                        (key, owner, max_devices, created_at, expires_at))
        c.commit()
        return cur.lastrowid

    def key_update(self, kid, fields):
        if not fields:
            return
        sets = ", ".join(k + "=?" for k in fields)
        c = self._db()
        c.execute("UPDATE keys SET " + sets + " WHERE id=?", list(fields.values()) + [kid])
        c.commit()

    def key_delete(self, kid):
        c = self._db()
        c.execute("DELETE FROM devices WHERE key_id=?", (kid,))
        c.execute("DELETE FROM keys WHERE id=?", (kid,))
        c.commit()

    def active_keys(self):
        return [r["key"] for r in self._db().execute(
            "SELECT key FROM keys WHERE status='active' ORDER BY id").fetchall()]

    def stats(self):
        c = self._db()
        total = c.execute("SELECT COUNT(*) FROM keys").fetchone()[0]
        by = {r["status"]: r["n"] for r in c.execute("SELECT status, COUNT(*) n FROM keys GROUP BY status")}
        devices = c.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        online = c.execute("SELECT COUNT(*) FROM keys WHERE last_seen_at > ?", (time.time() - 300,)).fetchone()[0]
        return {"total": total, "by": by, "devices": devices, "online": online}

    # ---- devices ----
    def devices_all(self):
        return [dict(r) for r in self._db().execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()]

    def devices_of(self, kid):
        return [dict(r) for r in self._db().execute("SELECT * FROM devices WHERE key_id=?", (kid,)).fetchall()]

    def device_add(self, kid, hwid, model, now, ip):
        c = self._db()
        c.execute("INSERT INTO devices(key_id, hwid, model, first_seen, last_seen, last_ip) VALUES(?,?,?,?,?,?)",
                  (kid, hwid, model, now, now, ip))
        c.commit()

    def device_touch(self, kid, hwid, model, now, ip):
        c = self._db()
        if model:
            c.execute("UPDATE devices SET last_seen=?, last_ip=?, model=? WHERE key_id=? AND hwid=?",
                      (now, ip, model, kid, hwid))
        else:
            c.execute("UPDATE devices SET last_seen=?, last_ip=? WHERE key_id=? AND hwid=?",
                      (now, ip, kid, hwid))
        c.commit()

    def device_delete(self, kid, hwid):
        c = self._db()
        c.execute("DELETE FROM devices WHERE key_id=? AND hwid=?", (kid, hwid))
        c.commit()

    def devices_clear(self, kid):
        c = self._db()
        c.execute("DELETE FROM devices WHERE key_id=?", (kid,))
        c.commit()

    # ---- admin sessions ----
    def session_get(self, token):
        r = self._db().execute("SELECT * FROM admin_sessions WHERE token=?", (token,)).fetchone()
        return dict(r) if r else None

    def session_add(self, token, now, expires):
        c = self._db()
        c.execute("INSERT INTO admin_sessions(token, created_at, expires_at) VALUES(?,?,?)",
                  (token, now, expires))
        c.commit()

    def session_delete(self, token):
        c = self._db()
        c.execute("DELETE FROM admin_sessions WHERE token=?", (token,))
        c.commit()

    def session_cleanup(self, now):
        c = self._db()
        c.execute("DELETE FROM admin_sessions WHERE expires_at < ?", (now,))
        c.commit()

    # ---- admin password ----
    def admin_password(self):
        r = self._db().execute("SELECT password_hash FROM admin WHERE id=1").fetchone()
        return r["password_hash"] if r else None

    def admin_set_password(self, h):
        c = self._db()
        c.execute("UPDATE admin SET password_hash=? WHERE id=1", (h,))
        c.commit()

    # ---- audit ----
    def audit_add(self, at, actor, action, detail):
        c = self._db()
        c.execute("INSERT INTO audit(at, actor, action, detail) VALUES(?,?,?,?)", (at, actor, action, detail))
        c.commit()

    def audit_list(self, limit=300):
        return [dict(r) for r in self._db().execute(
            "SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]


class MongoStore:
    """MongoDB backend (Atlas): set MONGODB_URI. Used on Vercel, where the
    filesystem is ephemeral -- the database is the only persistent place."""
    name = "mongodb"

    def __init__(self, uri, dbname=None):
        import pymongo
        self.client = pymongo.MongoClient(uri, serverSelectionTimeoutMS=8000)
        self.db = self.client[dbname or os.environ.get("MONGODB_DB") or "yue_license"]
        self.keys = self.db["keys"]
        self.devices = self.db["devices"]
        self.sessions = self.db["admin_sessions"]
        self.meta = self.db["meta"]
        self.audit = self.db["audit"]
        self.devices.create_index([("key_id", 1), ("hwid", 1)], unique=True)
        self.devices.create_index("last_seen")
        self.keys.create_index("key", unique=True)
        self.sessions.create_index("expires_at")
        if not self.meta.find_one({"_id": "admin"}):
            self.meta.insert_one({"_id": "admin",
                                  "password_hash": hash_password(os.environ.get("YUE_ADMIN_PASSWORD", "changeme"))})
            log("admin password initialised (change it in the panel)")

    def _next_id(self):
        d = self.meta.find_one_and_update({"_id": "counter"}, {"$inc": {"seq": 1}},
                                          upsert=True, return_document=True)
        return d["seq"]

    @staticmethod
    def _clean(doc):
        if doc and "_id" in doc and not isinstance(doc["_id"], int):
            doc = dict(doc)
            doc["id"] = doc.pop("_id")
        elif doc and "_id" in doc:
            doc = dict(doc)
            doc["id"] = doc.pop("_id")
        return doc

    # ---- keys ----
    def key_by_str(self, key):
        return self._clean(self.keys.find_one({"key": key}))

    def key_by_id(self, kid):
        return self._clean(self.keys.find_one({"_id": kid}))

    def keys_list(self, q="", status="", limit=400):
        cond = {}
        if status:
            cond["status"] = status
        if q:
            rx = {"$regex": re.escape(q), "$options": "i"}
            key_ids = [d["key_id"] for d in self.devices.find({"hwid": rx}, {"key_id": 1}).limit(500)]
            cond["$or"] = [{"key": rx}, {"owner": rx}, {"note": rx}, {"_id": {"$in": key_ids}}]
        return [self._clean(d) for d in self.keys.find(cond).sort("_id", -1).limit(limit)]

    def key_insert(self, key, owner, max_devices, created_at, expires_at):
        kid = self._next_id()
        self.keys.insert_one({"_id": kid, "key": key, "status": "active", "note": "", "owner": owner,
                              "max_devices": max_devices, "created_at": created_at,
                              "expires_at": expires_at, "last_seen_at": 0, "last_ip": ""})
        return kid

    def key_update(self, kid, fields):
        if fields:
            self.keys.update_one({"_id": kid}, {"$set": fields})

    def key_delete(self, kid):
        self.devices.delete_many({"key_id": kid})
        self.keys.delete_one({"_id": kid})

    def active_keys(self):
        return [d["key"] for d in self.keys.find({"status": "active"}).sort("_id", 1)]

    def stats(self):
        by = {d["_id"]: d["n"] for d in self.keys.aggregate([{"$group": {"_id": "$status", "n": {"$sum": 1}}}])}
        return {"total": self.keys.count_documents({}), "by": by,
                "devices": self.devices.count_documents({}),
                "online": self.keys.count_documents({"last_seen_at": {"$gt": time.time() - 300}})}

    # ---- devices ----
    def devices_all(self):
        return [self._clean(d) for d in self.devices.find().sort("last_seen", -1).limit(2000)]

    def devices_of(self, kid):
        return [self._clean(d) for d in self.devices.find({"key_id": kid})]

    def device_add(self, kid, hwid, model, now, ip):
        self.devices.update_one({"key_id": kid, "hwid": hwid},
                                {"$set": {"model": model, "last_seen": now, "last_ip": ip},
                                 "$setOnInsert": {"first_seen": now}}, upsert=True)

    def device_touch(self, kid, hwid, model, now, ip):
        fields = {"last_seen": now, "last_ip": ip}
        if model:
            fields["model"] = model
        self.devices.update_one({"key_id": kid, "hwid": hwid}, {"$set": fields})

    def device_delete(self, kid, hwid):
        self.devices.delete_one({"key_id": kid, "hwid": hwid})

    def devices_clear(self, kid):
        self.devices.delete_many({"key_id": kid})

    # ---- admin sessions ----
    def session_get(self, token):
        return self._clean(self.sessions.find_one({"_id": token}))

    def session_add(self, token, now, expires):
        self.sessions.insert_one({"_id": token, "created_at": now, "expires_at": expires})

    def session_delete(self, token):
        self.sessions.delete_one({"_id": token})

    def session_cleanup(self, now):
        self.sessions.delete_many({"expires_at": {"$lt": now}})

    # ---- admin password ----
    def admin_password(self):
        d = self.meta.find_one({"_id": "admin"})
        return d["password_hash"] if d else None

    def admin_set_password(self, h):
        self.meta.update_one({"_id": "admin"}, {"$set": {"password_hash": h}})

    # ---- audit ----
    def audit_add(self, at, actor, action, detail):
        self.audit.insert_one({"at": at, "actor": actor, "action": action, "detail": detail})

    def audit_list(self, limit=300):
        return [self._clean(d) for d in self.audit.find().sort("_id", -1).limit(limit)]


_STORE = None
_STORE_LOCK = threading.Lock()


def store():
    global _STORE
    if _STORE is None:
        with _STORE_LOCK:
            if _STORE is None:
                uri = os.environ.get("MONGODB_URI")
                if uri:
                    try:
                        _STORE = MongoStore(uri)
                    except Exception as e:
                        log("MongoDB unavailable (%s) -- falling back to SQLite" % (e,))
                        _STORE = SqliteStore(DB_PATH)
                else:
                    _STORE = SqliteStore(DB_PATH)
                log("storage: %s" % _STORE.name)
    return _STORE


# =========================================================================== #
# crypto helpers
# =========================================================================== #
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
    except (ValueError, AttributeError):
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


# =========================================================================== #
# small in-memory rate limiter
# =========================================================================== #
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


# =========================================================================== #
# request/response core (shared by http.server and WSGI)
# =========================================================================== #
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
    cls = st if st in STATUSES else "revoked"
    return '<span class="badge b-%s">%s</span>' % (html.escape(cls), html.escape(st.upper()))


# =========================================================================== #
# admin authentication
# =========================================================================== #
def admin_authed(headers):
    tok = parse_cookies(headers.get("cookie")).get("yue_admin")
    if not tok:
        return False
    row = store().session_get(tok)
    return bool(row) and row["expires_at"] >= time.time()


def admin_login(pw):
    if not check_password(pw, store().admin_password()):
        return None
    tok = secrets.token_urlsafe(32)
    now = int(time.time())
    store().session_add(tok, now, now + ADMIN_TTL)
    store().session_cleanup(now)
    return tok


# =========================================================================== #
# HTML
# =========================================================================== #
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
  <div style="flex:1"></div><a class="btn" href="/admin/audit">AUDIT</a>
  <a class="btn" href="/admin/logout">SIGN OUT</a></div>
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


# =========================================================================== #
# license logic
# =========================================================================== #
def get_key_by_str(key):
    return store().key_by_str(key.strip().upper())


def key_effective_status(k):
    if k["status"] != "active":
        return k["status"]
    if k["expires_at"] and k["expires_at"] < time.time():
        return "expired"
    return "active"


def activate(key, hwid, model, ip):
    s = store()
    k = get_key_by_str(key)
    if not k:
        return {"ok": False, "status": "invalid", "message": "key not found"}
    st = key_effective_status(k)
    if st != "active":
        return {"ok": False, "status": st, "message": "key is " + st}
    if not hwid:
        return {"ok": False, "status": "invalid", "message": "missing device id"}
    devs = s.devices_of(k["id"])
    known = any(d["hwid"] == hwid for d in devs)
    if not known and k["max_devices"] > 0 and len(devs) >= k["max_devices"]:
        return {"ok": False, "status": "device_limit",
                "message": "this key is already used on %d device(s)" % len(devs)}
    now = int(time.time())
    if not known:
        s.device_add(k["id"], hwid, model, now, ip)
    else:
        s.device_touch(k["id"], hwid, model, now, ip)
    s.key_update(k["id"], {"last_seen_at": now, "last_ip": ip})
    exp = now + TOKEN_TTL
    return {"ok": True, "status": "active", "token": sign_token(k["id"], hwid, exp),
            "expires": exp, "key_expires": k["expires_at"], "message": "welcome"}


def heartbeat(token, hwid, ip):
    v = verify_token(token)
    if not v:
        return {"ok": False, "status": "expired_token", "message": "token expired, reactivate"}
    key_id, thwid, _ = v
    if hwid and thwid != hwid:
        return {"ok": False, "status": "invalid", "message": "device mismatch"}
    s = store()
    k = s.key_by_id(key_id)
    if not k:
        return {"ok": False, "status": "invalid", "message": "key deleted"}
    st = key_effective_status(k)
    if st != "active":
        return {"ok": False, "status": st, "message": "key is " + st}
    now = int(time.time())
    s.device_touch(k["id"], thwid, "", now, ip)
    s.key_update(k["id"], {"last_seen_at": now, "last_ip": ip})
    exp = now + TOKEN_TTL
    return {"ok": True, "status": "active", "token": sign_token(k["id"], thwid, exp), "expires": exp}


def deactivate(key, hwid):
    k = get_key_by_str(key)
    if not k:
        return {"ok": False, "status": "invalid"}
    store().device_delete(k["id"], hwid)
    return {"ok": True, "status": "deactivated"}


# =========================================================================== #
# routing
# =========================================================================== #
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
        s = store()
        keys = s.keys_list(q, status)
        devices = {}
        for d in s.devices_all():
            devices.setdefault(d["key_id"], []).append(d)
        stats = s.stats()
        by = stats["by"]
        stats_rows = [("Keys", stats["total"]), ("Active", by.get("active", 0)),
                      ("Banned", by.get("banned", 0)), ("Disabled", by.get("disabled", 0)),
                      ("Devices", stats["devices"]), ("Online 5m", stats["online"])]
        return Response(200, dashboard(keys, devices, stats_rows, q, status, msg))

    if path == "/admin/login" and method == "POST":
        if rate_limited(ip, "login", 10):
            return Response(429, login_page("too many attempts, wait a minute"))
        form = parse_qs(body.decode(errors="replace"))
        pw = (form.get("password") or [""])[0]
        tok = admin_login(pw)
        if not tok:
            return Response(200, login_page("wrong password"))
        store().audit_add(int(time.time()), "admin", "login", ip)
        return Response(303, b"", headers=[("Location", "/admin"),
                                           ("Set-Cookie", "yue_admin=%s; Path=/; HttpOnly; SameSite=Lax" % tok)])

    if path == "/admin/logout":
        tok = parse_cookies(headers.get("cookie")).get("yue_admin")
        if tok:
            store().session_delete(tok)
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
        s = store()
        now = int(time.time())
        made = []
        for _ in range(count):
            for _try in range(10):
                k = new_key()
                try:
                    s.key_insert(k, owner, maxd, now, exp)
                    made.append(k)
                    break
                except Exception:
                    continue
        s.audit_add(now, "admin", "create", "%d key(s) owner=%s expires=%s max_devices=%d: %s"
                    % (len(made), owner, fmt_time(exp) if exp else "never", maxd, ",".join(made)))
        return redirect("/admin?msg=%d+key(s)+created" % len(made))

    if path == "/admin/key_action" and method == "POST":
        form = parse_qs(body.decode(errors="replace"))
        try:
            kid = int((form.get("id") or ["0"])[0])
        except ValueError:
            kid = 0
        action = (form.get("action") or [""])[0]
        s = store()
        k = s.key_by_id(kid)
        if not k:
            return redirect("/admin?msg=key+not+found")
        if action in ("ban", "disable", "revoke", "enable", "unban"):
            st = {"ban": "banned", "disable": "disabled", "revoke": "revoked",
                  "enable": "active", "unban": "active"}[action]
            s.key_update(kid, {"status": st})
            detail = "%s -> %s (%s)" % (k["key"], st, action)
        elif action == "reset_devices":
            s.devices_clear(kid)
            detail = "%s devices reset" % k["key"]
        elif action in ("set_expiry", "clear_expiry"):
            if action == "clear_expiry":
                exp = 0
            else:
                exp = parse_dt((form.get("expires") or [""])[0])
                if not exp:
                    return redirect("/admin?msg=pick+a+date+and+time")
            s.key_update(kid, {"expires_at": exp})
            detail = "%s expiry -> %s" % (k["key"], fmt_time(exp) if exp else "never")
        elif action == "extend":
            base = max(k["expires_at"], int(time.time()))
            s.key_update(kid, {"expires_at": base + 30 * 86400})
            detail = "%s extended 30 days" % k["key"]
        elif action == "delete":
            s.key_delete(kid)
            detail = "%s deleted" % k["key"]
        else:
            return redirect("/admin?msg=unknown+action")
        s.audit_add(int(time.time()), "admin", action, detail)
        return redirect("/admin?msg=%s" % action.replace("_", "+"))

    if path == "/admin/export":
        return Response(200, "\n".join(store().active_keys()) + "\n", "text/plain")

    if path == "/admin/audit":
        return Response(200, audit_page(store().audit_list(300)))

    return Response(404, page("404", "<div class='card'>not found</div>"))


# =========================================================================== #
# http.server adapter (phone / VPS)
# =========================================================================== #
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


def load_env():
    """Load ./.env for a local `python3 app.py` run (never overrides real env
    vars, and never runs for the WSGI import on Vercel)."""
    try:
        with open(os.path.join(BASE, ".env"), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip().strip('"').strip("'")
                if k and k not in os.environ:
                    os.environ[k] = v
    except OSError:
        pass


def serve():
    load_env()
    store()
    port = int(os.environ.get("YUE_PORT", "8099"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    log("Yue license server on http://127.0.0.1:%d/admin" % port)
    srv.serve_forever()


# =========================================================================== #
# WSGI adapter (Vercel / any WSGI host)
# =========================================================================== #
def app(environ, start_response):
    store()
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
