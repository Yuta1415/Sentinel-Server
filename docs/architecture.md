# Architecture

One Python process on one port serves both the API and the web interface. Everything runs on your Windows PC.

```
Browser ──HTTP (same origin)──> Uvicorn + FastAPI (backend/app)
                                  ├─ /api/...   JSON API (auth, scans, devices, events)
                                  └─ /...       built React app (frontend/dist)
                                        │
                     ScanManager ──> background thread ──> Nmap (subprocess, fixed arguments)
                                        │                         │ XML on stdout
                                        │                   parser (defusedxml)
                                        ▼
                                 SQLite (data/sentinel.db, WAL, foreign keys on)
```

## Components

| Folder | Responsibility |
|---|---|
| `backend/app/config.py` | Reads `.env` and environment variables; refuses unsafe settings at startup. |
| `backend/app/factory.py` | Builds the FastAPI app: security middleware, error handlers, routes, frontend. |
| `backend/app/api/` | HTTP routes and request/response schemas. Validates every input. |
| `backend/app/scanner/` | Subnet validation and adapter detection, Nmap profiles, runner, XML parser, mock scanner. |
| `backend/app/services/` | Scan manager (one scan at a time, cooldown), scan recorder, device status, auth, retention. |
| `backend/app/database/` | SQLite engine (PRAGMAs, transactions) and the table models. |
| `backend/migrations/` | Alembic migrations; the only way the schema is created or changed. |
| `frontend/` | React + TypeScript + Tailwind, data fetching with TanStack Query. Built to static files. |
| `scripts/` | `start.ps1` / `stop.ps1` / `status.ps1`, environment check, user creation, maintenance. |

## Process lifecycle

`scripts\start.ps1` checks the environment, runs migrations and starts `python -m app` (Uvicorn, no reload) in
a hidden console window. The venv's `python.exe` is a small launcher that starts the real Python as a child; that
child owns the listening socket. `start.ps1` records both processes (PID, creation time, executable, command
line, parent) in `.run\sentinel.json`. `stop.ps1` verifies all of these before sending Ctrl+C (graceful
shutdown) and only force-stops the same verified process if it does not exit within 20 seconds.

On graceful shutdown the app kills a running Nmap process, marks that scan as interrupted and closes the
database. At the next start, scans left "running" by a crash are marked failed.

## Scan flow

1. **Choose a network.** `GET /api/networks` lists candidate networks from this PC's connected adapters
   (PowerShell `Get-NetIPAddress` / `Get-NetAdapter`). VPN, virtual, loopback and disconnected adapters are not
   offered. Wider networks are narrowed to the /24 around the PC's address.
2. **Start.** `POST /api/scans` with `{network, profile}` (CSRF token required). The scan manager, under a lock:
   refuses if a scan is running (409) or the cooldown is active (429), re-validates the network (private IPv4,
   at most /24, inside a connected adapter's network), inserts a `scans` row with status `running`, and starts a
   background thread. The request returns 202 at once.
3. **Run.** The thread starts Nmap with an argument list built only from server constants:
   `nmap <profile args> -oX - <network>` (quick: `-sn -n -T4`, standard: `-sn -T3`). No shell, a timeout,
   output read from stdout. In demo mode a mock scanner returns fixed synthetic devices instead.
4. **Parse.** Nmap's XML is parsed with defusedxml; only hosts that are up are kept. MAC addresses are
   normalized; hostnames and vendors are cleaned and length-limited (untrusted input).
5. **Record.** In one write transaction (`BEGIN IMMEDIATE`) the recorder stores an observation per host,
   creates or updates devices by MAC, creates events, and marks the scan `done`. Any error rolls everything back
   and the scan is marked `failed` with a safe message.
6. **Show.** The web interface polls `GET /api/scans` every 2 seconds while a scan runs, then refreshes devices
   and events.

Identity, statuses and events in detail: [devices-and-scans.md](devices-and-scans.md).

**Family accounts** (`api/users.py`): admins manage users; `deps.admin_user` / `deps.csrf_admin` guard every
non-auth router. Migration 0004 adds `users.is_admin` (existing users become admins).

**This PC** (`GET /api/system/resources`): `services/server_metrics.py` reads processor, memory, drives and network
adapters with psutil on each request (the page polls every 3 seconds while open). Network rates are the
difference to the previous read; CPU readings less than a second apart reuse the last value. Nothing is stored.

**Optional sites visited** (`ADGUARD_URL`): `GET /api/dns-insights` reads AdGuard Home's query log over its
API, groups lookups by client IP and site name, and matches client IPs to devices by their latest observed IP.
Nothing is written to the database. Details: [sites-visited.md](sites-visited.md).

**Optional port discovery** (`ENABLE_PORT_DISCOVERY=true`): `POST /api/devices/{id}/port-scans` checks, under
the same lock and cooldown, that the device has a MAC, is authorized, and that its latest IP is on a connected
network; inserts a `port_scans` row and starts a thread. The thread runs host discovery on that one IP and
compares the MAC; only on a match it runs the fixed TCP connect scan of the top 100 ports and stores the open
ones in `open_ports`. Details: [security.md](security.md#optional-port-discovery).

## Database

SQLite file `data/sentinel.db` (demo mode: `data/sentinel-demo.db`), WAL journal, foreign keys enforced,
5-second busy timeout. Schema changes only through Alembic migrations.

| Table | Contents |
|---|---|
| `devices` | One row per MAC address: label, type, known flag, port discovery permission and its time, first/last seen. |
| `scans` | Subnet, profile, status (queued/running/done/failed), start/end time, safe error text. |
| `observations` | What one scan saw for one host: IP, MAC, hostname, vendor. Linked to a device when a MAC was seen. |
| `events` | new_device, ip_changed, hostname_changed, device_returned; acknowledged flag. Unique per device, scan and type. |
| `port_scans` | Optional port discovery runs: device, scanned IP, status, start/end time, safe error text. |
| `open_ports` | Open TCP ports per port scan, with Nmap's port-table service name. |
| `services` | Home services: name, device (NULL = this PC), check type (http, https, tcp), port, path, last check result. |
| `users` | Username and Argon2 password hash. |
| `sessions` | HMAC of the session token, user, expiry, revocation time. |

Deleting a scan deletes its observations and events (cascade). Deleting a device keeps its observations
(device link set to NULL). Old observations and port scans can be purged after 90 days with `scripts\purge_observations.py`.

## Web interface

Built with `npm run build` into `frontend/dist`, served by FastAPI after all API routes; unknown `/api/...`
paths return JSON 404, never the page. Pages use hash routes (`#/devices/3`), so the server only serves
`index.html`. The API is same-origin; there is no CORS. In development, `npm run dev` serves the UI on
`127.0.0.1:5173` and forwards `/api` to the backend on `127.0.0.1:8000`.
