# Yue Mods license server

Online key system for the mod: you create keys, and you can **ban, disable,
revoke, reset devices, set an exact expiry date/time or delete** them at any
time from a web admin panel. Python + SQLite, standard library only - it runs
in Spck/Termux on the phone, on a VPS, or as a WSGI app on Vercel.

```
PDZ/YueMods/web/
  app.py          the whole server + admin panel (single file)
  test_api.py     end-to-end license lifecycle test
  api/index.py    Vercel entry point
  vercel.json     Vercel routing
  data/           created at first run: yue_license.db + secret.key
```

## Run it

```bash
cd YueMods/web
python3 app.py
```

Open **http://127.0.0.1:8099/admin** (on the phone: http://localhost:8099/admin).

- First-run password: `changeme` - set your own before the first run:
  `YUE_ADMIN_PASSWORD=my-secret python3 app.py`
- Port: `YUE_PORT=8099` (default).
- Database: `YUE_DB=/path/to/yue_license.db` (default `web/data/yue_license.db`).

## Admin panel

- **Create keys** - count, exact **expiry date + time** (`datetime-local`,
  empty = never expires), **max devices** (`0` = works on any device),
  owner/note.
- **Per key** - DISABLE / ENABLE, BAN / UNBAN, RESET DEV (unbind phones),
  **SET EXPIRY** (exact date/time) / NEVER, DELETE, plus filtering by
  key/owner/HWID/status and EXPORT ACTIVE keys.
- **Audit log** - every admin action is stored in the `audit` table.

Status meanings: `active` (works), `disabled` (temporarily off, can re-enable),
`banned` (blocked, can unban), `revoked` (dead until reactivated), `expired`
(derived from `expires_at`).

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
python3 test_api.py   # 14 checks, never touches the real database
```

## Deploying to Vercel

`vercel.json` + `api/index.py` are ready - deploy with the `web/` folder as
the project root:

```bash
cd YueMods/web
vercel
```

Set **`YUE_ADMIN_PASSWORD`** and **`YUE_SECRET`** in the project's
environment variables.

**Important:** Vercel's filesystem is read-only except `/tmp`, so a SQLite
file does NOT persist between invocations. For production on Vercel use a
hosted SQLite (Turso) or Postgres, or run it on a VPS. Local/Spck testing is
unaffected.

## Security notes

- Serve it over **HTTPS** in production (the key travels in the request).
- Change the default admin password and keep `data/secret.key` backed up
  (losing it invalidates every issued token).
- Rate limits are built in (60 API requests/min, 10 logins/min per IP).
- The HWID is a device fingerprint sent by the mod - it is not a hardware
  attestation; a determined user can spoof it. Ban/disable still works
  because the server is the authority on every heartbeat.
