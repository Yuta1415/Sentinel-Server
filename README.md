# Home Network Sentinel

A self-hosted, on-demand dashboard for discovering and tracking devices on **your own** home network. It runs on a Windows 11 PC and you open it in a browser.

> **Start when needed. Scan when requested. Save results. Stop when finished.**

There is no background service and no cloud. The app only scans private IPv4 networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) no larger than /24. Only scan networks you own or have explicit permission to scan.

## Status

Steps 1-4 done: environment checker, discovery engine, database, and the FastAPI backend with login. The web UI is not built yet.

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
cd backend
python -m app                                                   # http://127.0.0.1:8000, Ctrl+C to stop
```

The app refuses to start with a missing or weak `SESSION_SECRET`, or a non-local `HOST` without `ALLOW_LAN_ACCESS=true`.
For development with auto-reload, from the repository root:
`uvicorn app.main:app --app-dir backend --no-proxy-headers --reload`

## Tests

```powershell
python -m pytest backend\tests
python -m ruff check backend scripts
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
