# Home Network Sentinel

A self-hosted, on-demand dashboard for discovering and tracking devices on **your own** home network. It runs on a Windows 11 PC and you open it in a browser.

> **Start when needed. Scan when requested. Save results. Stop when finished.**

There is no background service and no cloud. The app only scans private IPv4 networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) no larger than /24. Only scan networks you own or have explicit permission to scan.

## Status

Steps 1-6 done: environment checker, discovery engine, database, FastAPI backend with login, web UI, new device review, demo mode and data retention.

## Requirements

- Windows 11, PowerShell
- Python 3.12 (the official python.org build, not MSYS2)
- Nmap with Npcap (the Nmap installer from https://nmap.org/download includes Npcap)
- Node.js LTS and npm

## Setup (PowerShell, from the repository root)

```powershell
py -3.12 --version
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
python scripts\check_env.py
alembic upgrade head          # creates or updates data\sentinel.db
```

If activation is blocked by execution policy, run this once for your user:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

`check_env.py` is read-only. It reports `[PASS]`, `[WARN]` and `[FAIL]` and never installs anything. Run it in an Administrator terminal to see what Nmap can do with full privileges. ARP discovery and MAC addresses usually need administrator rights.

## First run

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"   # paste the output as SESSION_SECRET in .env
alembic upgrade head
python scripts\create_user.py                                   # there is no sign-up page
cd frontend; npm ci; npm run build; cd ..                       # builds frontend\dist, served by the backend
cd backend
python -m app                                                   # http://127.0.0.1:8000, Ctrl+C to stop
```

The app refuses to start with a missing or weak `SESSION_SECRET`, or a non-local `HOST` without `ALLOW_LAN_ACCESS=true`.
For development with auto-reload, from the repository root:
`uvicorn app.main:app --app-dir backend --no-proxy-headers --reload`

Frontend development with hot reload: keep the backend running on port 8000, then in a second terminal
`cd frontend; npm run dev` and open http://127.0.0.1:5173 (it forwards `/api` to the backend).
Rebuild with `npm run build` when done; the backend serves `frontend\dist` on http://127.0.0.1:8000.

## Demo mode (no real scanning)

Set `SENTINEL_MOCK=1` in `.env` to try the app without Nmap. Scans then return the same synthetic
devices every time, every page shows a **DEMO DATA** banner, and everything is stored in a separate
`data\sentinel-demo.db`, so demo results never mix with your real history. The demo database needs its
own user: `python scripts\create_user.py --demo`. Set `SENTINEL_MOCK=0` to go back to real scans.

## Maintenance

```powershell
python scripts\purge_observations.py          # delete observations older than 90 days (asks first)
python scripts\purge_observations.py --demo   # same for the demo database
```

Only per-scan observations are deleted. Devices, labels, device types, "known" flags, events and the scan
list are kept. Nothing runs automatically.

## Tests

```powershell
python -m pytest backend\tests
python -m ruff check backend scripts
cd frontend; npm run build; npm audit; cd ..
```

## Layout

```
backend/app/api/        HTTP routes
backend/app/scanner/    Nmap runner and XML parsing
backend/app/database/   engine and tables
backend/app/services/   scan recording and device status
backend/migrations/     Alembic database migrations
backend/tests/fixtures/ synthetic Nmap XML only, never real scans
frontend/               React + Vite UI
scripts/                environment check, start/stop
docs/                   documentation
```

How devices, statuses and events work: [docs/devices-and-scans.md](docs/devices-and-scans.md)
