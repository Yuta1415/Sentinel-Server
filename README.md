# Home Network Sentinel

A self-hosted, on-demand dashboard for discovering and tracking devices on **your own** home network. It runs
on your Windows 11 PC and you open it in a browser.

> **Start when needed. Scan when requested. Save results. Stop when finished.**

There is no background service and no cloud. The app runs only while you have started it, scans only when you
press **Scan Network**, and stops when you stop it or the PC sleeps or shuts down.

> **Authorization notice.** Only scan networks you own or have explicit permission to scan. Scanning other
> people's networks can be illegal. The app only accepts private IPv4 networks (10.0.0.0/8, 172.16.0.0/12,
> 192.168.0.0/16) no larger than /24, and only networks this PC is connected to. Network scans are host
> discovery only. Optional port discovery (off by default) checks open ports only on single devices you have
> explicitly authorized. There is no exploitation, vulnerability scanning, brute force, flooding or traffic
> interception.

## Features

- **Network discovery** with Nmap (quick or standard profile, fixed arguments; never user-supplied ones).
- **Device inventory** keyed by MAC address; IP addresses are kept as observations, not identities.
- **Honest statuses**: Seen now, Seen recently, Not seen for a while. A device that was not found is never
  called offline.
- **Change events**: new device, IP changed, hostname changed, device returned. One alert per new MAC, not per
  scan.
- **New device review**: mark a device as known or leave it unrecognized. Unrecognized never means malicious.
- **Private (randomized) MAC awareness**, explained in the UI.
- **Labels, device types and "known" flags** for your devices.
- **Scan history**, with errors for failed scans.
- **Demo mode** (`SENTINEL_MOCK=1`): synthetic devices in a separate database, no Nmap.
- **Data retention**: a manual script deletes observations and port scan results older than 90 days.
- **Home services**: list your own services (media server, file share, printer, router page) by device and
  check on demand whether they answer. Suggestions come from port discovery results.
- **This PC**: live processor, memory, drive and network adapter readings of the Windows host, and how long
  the PC and Sentinel have been running. Read only while the page is open; nothing is stored.
- **Family**: admins add family members, reset forgotten passwords and disable accounts. Members see
  only their own home page; network monitoring stays admin-only.
- **Settings**: change your password, see whether Nmap, Npcap and Administrator rights are in place (the usual
  reason for missing MAC addresses), and when the last backup was made. Backups: `python scripts\backup_db.py`.
- **Optional sites visited** (`ADGUARD_URL`): which site names each device looked up most, read from the
  query log of your own AdGuard Home DNS server. Names only; nothing is stored. See
  [docs/sites-visited.md](docs/sites-visited.md).
- **Optional port discovery** (`ENABLE_PORT_DISCOVERY=true`): open TCP ports (Nmap's top 100) of one device
  at a time, only after you confirm you own it, and only after its MAC address is confirmed at its current IP.
- **Security**: Argon2 passwords, server-side sessions in HttpOnly cookies, CSRF protection, strict security
  headers, local-only by default. See [docs/security.md](docs/security.md).

## Screenshots

_Screenshots will be added here (dashboard, devices, device details, events, scan history)._

## Requirements

- Windows 11 with PowerShell
- Python 3.12 (the official python.org build)
- Nmap with Npcap (https://nmap.org/download)
- Node.js LTS and npm (only to build the web interface)

## Installation

Step-by-step, beginner-friendly instructions: **[docs/setup.md](docs/setup.md)**. In short:

```powershell
cd "C:\path\to\Sentinel Server"
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
python scripts\check_env.py
Copy-Item .env.example .env          # then set SESSION_SECRET (see docs\setup.md)
alembic upgrade head
python scripts\create_user.py        # there is no sign-up page
cd frontend; npm ci; npm run build; cd ..
```

## Quick start

```powershell
.\scripts\start.ps1      # start in the background, prints the dashboard URL
.\scripts\status.ps1     # running or stopped, PID, address, port, LAN access
.\scripts\stop.ps1       # stop the app (only its own process)
```

Then open **http://127.0.0.1:8000** and log in. For real scans with MAC addresses, run `start.ps1` from an
**Administrator** PowerShell (and `stop.ps1` from one too).

`start.ps1` checks the environment, applies database migrations and starts the server without auto-reload.
`stop.ps1` stops only the process that `start.ps1` started, after verifying it, and never other Python
processes or other programs on the same port.

Phones and laptops on your home Wi-Fi can use it over HTTPS (off by default); see "Phone access at home" in
[docs/setup.md](docs/setup.md). Never expose the app to the internet or forward a router port to it.

## Limitations

- **The app is unavailable while the PC is asleep, shut down, or the server is stopped.** The scripts never
  change Windows sleep settings.
- **Sleeping devices may not respond.** Phones and laptops in power-saving mode often ignore discovery.
- **Wi-Fi isolation can hide devices.** Guest networks and "AP/client isolation" stop devices from seeing each
  other.
- **Randomized MAC addresses affect identification.** A phone may show up as a new device after it changes its
  private MAC.
- **IP addresses change.** They are recorded per scan, never used as a device's identity.
- **Missing devices are not necessarily offline.** A device that was not found may be asleep, isolated or
  ignoring discovery.
- **No traffic visibility.** The app sees which devices answer discovery, not what they send or receive.
- **MAC addresses need administrator rights.** Without them Nmap usually finds hosts but no MACs, so those
  hosts stay unidentified.
- One scan at a time, with a cooldown between scans.

## Development

```powershell
python -m pytest backend\tests
python -m ruff check backend scripts
cd frontend; npm run build; npm audit; cd ..
```

Backend with auto-reload: `uvicorn app.main:app --app-dir backend --no-proxy-headers --reload`.
Frontend with hot reload (backend on port 8000): `cd frontend; npm run dev`, then http://127.0.0.1:5173.
GitHub Actions runs tests, Ruff, pip-audit, npm audit and the frontend build on every push; Dependabot proposes
dependency updates weekly. No real network scans run in CI.

## Documentation

- [docs/setup.md](docs/setup.md): installation, first run, demo mode, phone access at home, troubleshooting
- [docs/architecture.md](docs/architecture.md): components, scan flow, database
- [docs/security.md](docs/security.md): authentication, scanning boundaries, process execution, data protection
- [docs/devices-and-scans.md](docs/devices-and-scans.md): device identity, statuses, events, retention

## Layout

```
backend/app/api/        HTTP routes
backend/app/scanner/    Nmap runner, XML parsing, mock scanner
backend/app/database/   engine and tables
backend/app/services/   scans, recording, statuses, auth, retention
backend/migrations/     Alembic database migrations
backend/tests/          tests (synthetic data only, never real scans)
frontend/               React + Vite + Tailwind web interface
scripts/                start/stop/status, environment check, users, maintenance
docs/                   documentation
```
