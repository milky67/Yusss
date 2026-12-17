#!/usr/bin/env python3
"""Exercise the license lifecycle in-process (no server needed).

    python3 test_api.py

Uses a throwaway database, so it never touches data/yue_license.db.
"""
import io
import json
import os
import sqlite3
import tempfile

os.environ["YUE_DB"] = os.path.join(tempfile.mkdtemp(prefix="yue-license-test-"), "test.db")
os.environ["YUE_ADMIN_PASSWORD"] = "testpass"
# SQLite by default; set MONGODB_TEST_URI to run the same checks against MongoDB.
os.environ.pop("MONGODB_URI", None)
MONGO = os.environ.get("MONGODB_TEST_URI")
if MONGO:
    os.environ["MONGODB_URI"] = MONGO
    os.environ["MONGODB_DB"] = "yue_license_test"
import app  # noqa: E402

FAILS = 0


def check(name, ok):
    global FAILS
    print(("[PASS] " if ok else "[FAIL] ") + name)
    if not ok:
        FAILS += 1


def call(method, path, body=b"", headers=None):
    env = {
        "REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body),
        "REMOTE_ADDR": "127.0.0.1",
    }
    for k, v in (headers or {}).items():
        env["HTTP_" + k.upper().replace("-", "_")] = v
    out = {}

    def start(status, hdrs):
        out["status"] = int(status.split()[0])
        out["headers"] = dict(hdrs)

    payload = b"".join(app.app(env, start))
    return out, payload


def post(path, data, headers=None):
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    return call("POST", path, json.dumps(data).encode(), h)


def form(path, data, cookie=None):
    body = "&".join("%s=%s" % (k, v) for k, v in data.items()).encode()
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    if cookie:
        h["Cookie"] = cookie
    return call("POST", path, body, h)


app.store()

# admin login
st, _ = form("/admin/login", {"password": "wrong"})
check("wrong password rejected", st["status"] == 200)
st, _ = form("/admin/login", {"password": "testpass"})
check("admin login", st["status"] == 303 and "yue_admin" in st["headers"].get("Set-Cookie", ""))
cookie = st["headers"]["Set-Cookie"].split(";")[0]

# create a key
form("/admin/create", {"count": "1", "expires": "", "max_devices": "1", "owner": "tester"}, cookie)
if MONGO:
    import pymongo
    _c = pymongo.MongoClient(MONGO)["yue_license_test"]
    _k = _c["keys"].find_one()
    key, kid = _k["key"], _k["_id"]
else:
    conn = sqlite3.connect(os.environ["YUE_DB"])
    key = conn.execute("SELECT key FROM keys").fetchone()[0]
    kid = conn.execute("SELECT id FROM keys").fetchone()[0]
check("key created", key.startswith("YUE-"))

# activate + device limit
st, body = post("/api/activate", {"key": key, "hwid": "phone-A", "model": "Pixel"})
r = json.loads(body)
check("activate device A", r["ok"] and r["status"] == "active" and r.get("token"))
token = r["token"]
r = json.loads(post("/api/activate", {"key": key, "hwid": "phone-B"})[1])
check("second device blocked", not r["ok"] and r["status"] == "device_limit")
r = json.loads(post("/api/heartbeat", {"token": token, "hwid": "phone-A"})[1])
check("heartbeat active", r["ok"] and r["status"] == "active")

# ban takes effect on heartbeat and activation
form("/admin/key_action", {"id": str(kid), "action": "ban"}, cookie)
r = json.loads(post("/api/heartbeat", {"token": token, "hwid": "phone-A"})[1])
check("heartbeat after ban", not r["ok"] and r["status"] == "banned")
r = json.loads(post("/api/activate", {"key": key, "hwid": "phone-A"})[1])
check("activate after ban", not r["ok"] and r["status"] == "banned")

# disable / enable / reset / delete
form("/admin/key_action", {"id": str(kid), "action": "disable"}, cookie)
r = json.loads(post("/api/activate", {"key": key, "hwid": "phone-A"})[1])
check("activate after disable", r["status"] == "disabled")
form("/admin/key_action", {"id": str(kid), "action": "enable"}, cookie)
form("/admin/key_action", {"id": str(kid), "action": "reset_devices"}, cookie)
r = json.loads(post("/api/activate", {"key": key, "hwid": "phone-B"})[1])
check("activate on new device after reset", r["ok"])
# exact expiry date+time, then clear it
form("/admin/key_action", {"id": str(kid), "action": "set_expiry", "expires": "2020-01-01T00:00"}, cookie)
r = json.loads(post("/api/activate", {"key": key, "hwid": "phone-B"})[1])
check("activate after expiry in the past", r["status"] == "expired")
form("/admin/key_action", {"id": str(kid), "action": "clear_expiry"}, cookie)
r = json.loads(post("/api/activate", {"key": key, "hwid": "phone-B"})[1])
check("activate after clearing expiry", r["ok"])

# unlimited-device key (max_devices 0 = any device)
form("/admin/create", {"count": "1", "expires": "", "max_devices": "0", "owner": "multi"}, cookie)
if MONGO:
    key2 = pymongo.MongoClient(MONGO)["yue_license_test"]["keys"].find_one({"owner": "multi"})["key"]
else:
    key2 = conn.execute("SELECT key FROM keys WHERE owner='multi'").fetchone()[0]
ok = all(json.loads(post("/api/activate", {"key": key2, "hwid": "dev-%d" % i})[1])["ok"] for i in range(4))
check("unlimited-device key activates 4 devices", ok)

form("/admin/key_action", {"id": str(kid), "action": "delete"}, cookie)
r = json.loads(post("/api/activate", {"key": key, "hwid": "phone-B"})[1])
check("activate after delete", r["status"] == "invalid")

if MONGO:
    pymongo.MongoClient(MONGO).drop_database("yue_license_test")
print("\nAPI TEST %s (%d failures) [%s]" % ("PASSED" if not FAILS else "FAILED", FAILS,
      "mongodb" if MONGO else "sqlite"))
raise SystemExit(1 if FAILS else 0)
