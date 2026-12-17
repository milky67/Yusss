# Yue Mods license server

Online key system for the mod: you create keys, and you can **ban, disable,
revoke, reset devices, set an exact expiry date/time or delete** them at any
time from a web admin panel. Python + standard library, with two storage
backends: **SQLite** (offline, phone/Spck) or **MongoDB Atlas** (persistent on
Vercel).

```
PDZ/YueMods/web/
  app.py            server + admin panel + license API (single file)
  test_api.py       14-check license lifecycle test (SQLite and MongoDB)
  requirements.txt  pymongo + dnspython (only for MongoDB)
  api/index.py      Vercel entry point
  vercel.json       Vercel routing
  .env              your local secrets (gitignored)
  data/             SQLite db + secret created at first run
```

## Run it

```bash
cd YueMods/web
python3 app.py
```

Open **http://127.0.0.1:8099/admin** (on the phone: http://localhost:8099/admin).

`.env` is read automatically on `python3 app.py` (never overrides real env
vars): it already holds your MongoDB URI, so the panel uses Atlas. Remove the
`MONGODB_URI` line to use SQLite instead.

- Password: `YUE_ADMIN_PASSWORD` in `.env` (default `changeme`).
- Port: `YUE_PORT=8099`.
- SQLite file: `YUE_DB=./data/yue_license.db`.
- MongoDB database: `MONGODB_DB=yue_license`.

## Admin panel

- **Create keys** - count, exact **expiry date + time** (`datetime-local`,
  empty = never expires), **max devices** (`0` = works on any device),
  owner/note.
- **Per key** - DISABLE / ENABLE, BAN / UNBAN, RESET DEV (unbind phones),
  **SET EXPIRY** / NEVER, EXTEND, DELETE, filtering and EXPORT ACTIVE keys.
- **Audit log** - every admin action is stored.

Status meanings: `active` (works), `disabled` (temporarily off), `banned`
(blocked), `revoked` (dead until reactivated), `expired` (from `expires_at`).

## License API (what the mod calls)

`POST /api/activate` - bind a device and get a 24 h token:
```json
{"key":"YUE-XXXX-XXXX-XXXX-XXXX","hwid":"device-fingerprint","model":"Pixel 7"}
-> {"ok":true,"status":"active","token":"...","expires":1797...,"key_expires":0,"message":"welcome"}
-> {"ok":false,"status":"banned|disabled|revoked|expired|invalid|device_limit","message":"..."}
```

`POST /api/heartbeat` - re-check a token (bans take effect here):
```json
{"token":"...","hwid":"device-fingerprint"}
-> {"ok":true,"status":"active","token":"...","expires":...}
-> {"ok":false,"status":"banned","message":"key is banned"}
```

`POST /api/deactivate` - unbind this device: `{"key":"...","hwid":"..."}`.

`GET /api/status` - health check.

The token is `base64url("keyId:hwid:expiry").hmac_sha256(secret)`. The mod can
verify it offline with the same secret (embedded), and the short lifetime means
a ban takes effect within 24 h at the latest - or immediately on heartbeat.

## Test

```bash
python3 test_api.py                       # SQLite backend
MONGODB_TEST_URI='mongodb+srv://...' python3 test_api.py   # MongoDB backend
```

Both were run here: 14/14 PASS on SQLite and on the Atlas cluster (the test
database is dropped afterwards).

## Deploying to Vercel

`vercel.json` + `api/index.py` are ready; deploy with this folder as the
project root:

```bash
cd YueMods/web
vercel
```

Vercel environment variables (Project -> Settings -> Environment Variables):

| name | value |
|---|---|
| `MONGODB_URI` | your Atlas connection string |
| `MONGODB_DB` | `yue_license` (optional) |
| `YUE_ADMIN_PASSWORD` | your admin password |
| `YUE_SECRET` | a long random string (tokens must survive instances) |

In Atlas: create the database user and allow network access (`0.0.0.0/0`,
since Vercel's IPs are dynamic). The filesystem on Vercel is ephemeral, which
is exactly why MongoDB is the storage there.

## Security notes

- Serve over **HTTPS** in production.
- **Rotate the Atlas password** - it was shared in chat once (Database
  Access -> Edit user).
- Change the default admin password and keep `YUE_SECRET` backed up (losing
  it invalidates every issued token).
- Rate limits are built in (60 API requests/min, 10 logins/min per IP).
- The HWID is a device fingerprint sent by the mod, not a hardware
  attestation; ban/disable still works because the server is authoritative on
  every heartbeat.
