# Setup

Beginner-friendly installation of Home Network Sentinel on Windows 11. Every command is for **PowerShell**.
Paths with spaces (like `Sentinel Server`) are fine; keep the quotes shown.

## 1. Install the tools

1. **Python 3.12** from https://www.python.org/downloads/ (Windows installer, 64-bit). In the installer, tick
   "Add python.exe to PATH". Check: `py -3.12 --version`.
2. **Nmap** from https://nmap.org/download (the Windows installer). Keep the option to install **Npcap**; Nmap
   needs it on Windows.
3. **Node.js LTS** from https://nodejs.org (only needed to build the web interface). Check: `node --version`.
4. **Git** if you clone the repository (https://git-scm.com).

## 2. Get the code and create the virtual environment

```powershell
cd "C:\Users\<you>\Downloads"
git clone https://github.com/<owner>/Sentinel-Server.git "Sentinel Server"
cd "Sentinel Server"
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
```

If `Activate.ps1` is blocked, allow local scripts for your user once:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

When the venv is active, the prompt starts with `(.venv)`. Open a new PowerShell later? Run
`.\.venv\Scripts\Activate.ps1` again (the start/stop scripts do not need it).

## 3. Check the environment

```powershell
python scripts\check_env.py
```

It is read-only and prints `[PASS]`, `[WARN]` and `[FAIL]` for Python, Nmap, Npcap, Node and your network
adapters. Fix every `[FAIL]` before continuing. Run it in an **Administrator** PowerShell to see what Nmap can do
with full rights.

## 4. Configure

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
notepad .env
```

In Notepad, paste the printed value after `SESSION_SECRET=` and press **Ctrl+S** before closing. Never share
this value or commit `.env` (it is in `.gitignore`). The other settings:

| Setting | Default | Meaning |
|---|---|---|
| `HOST` | `127.0.0.1` | Address the server listens on. `127.0.0.1` = this PC only (recommended). |
| `PORT` | `8000` | Port of the dashboard. |
| `ALLOW_LAN_ACCESS` | `false` | Must be `true` to listen on a LAN address (see Phone access below). |
| `HTTPS` | `false` | `true` = encrypted connections with the certificate from `make_certificate.ps1`. Required for LAN access. |
| `SCAN_COOLDOWN_SECONDS` | `60` | Minimum time between two scans. |
| `SCAN_TIMEOUT_SECONDS` | `300` | A scan running longer than this is stopped. |
| `ENABLE_API_DOCS` | `false` | Development only: interactive API docs at `/docs`. |
| `SENTINEL_MOCK` | `0` | `1` = demo mode with synthetic devices (see below). |
| `ADGUARD_URL`, `ADGUARD_USERNAME`, `ADGUARD_PASSWORD` | empty | Optional Sites visited page from your AdGuard Home ([sites-visited.md](sites-visited.md)). |
| `ENABLE_PORT_DISCOVERY` | `false` | `true` = optional port discovery of devices you authorize (see below). |

The app refuses to start with a missing or weak secret, `HOST=0.0.0.0`, a LAN address without
`ALLOW_LAN_ACCESS=true`, LAN access without `HTTPS=true`, or `HTTPS=true` without a usable certificate.

## 5. Database, user and web interface

```powershell
alembic upgrade head                  # creates data\sentinel.db
python scripts\create_user.py         # choose a username and a password of 8+ characters
cd frontend; npm ci; npm run build; cd ..
```

There is no sign-up page. `create_user.py` creates an **admin** (full rights). Family members are added later
by an admin on the **Family** page. While typing the password nothing is shown; that is normal. Answer one
prompt at a time.

## 6. Start, use, stop

```powershell
.\scripts\start.ps1
```

Open the printed URL (normally **http://127.0.0.1:8000**) and log in. On the dashboard, choose your network,
press **Scan Network**, confirm, and wait for the status to change from running to done.

```powershell
.\scripts\status.ps1      # is it running? which address and port?
.\scripts\stop.ps1        # stop it
```

**Administrator rights.** Nmap reads MAC addresses (needed to identify devices) only with administrator rights.
For real scans, open PowerShell with right-click > **Run as administrator**, then run `start.ps1` there. Use an
Administrator PowerShell for `stop.ps1` too: Windows hides an elevated process's details from normal
PowerShell, and `stop.ps1` refuses to stop a process it cannot verify.

**On demand.** The app is not a Windows service. It runs from `start.ps1` until `stop.ps1`, a restart or a
shutdown. The dashboard cannot start a stopped server; run `start.ps1` first. While the PC sleeps the dashboard
is unavailable; the scripts never change sleep settings.

## Demo mode

To try the app without scanning, add `SENTINEL_MOCK=1` to `.env` and create a user for the demo database:

```powershell
python scripts\create_user.py --demo
.\scripts\stop.ps1; .\scripts\start.ps1
```

Every page shows **DEMO DATA**. Demo results are stored in `data\sentinel-demo.db` and never mix with your real
history. Set `SENTINEL_MOCK=0` and restart to go back.

## Port discovery (optional, off by default)

Shows which of Nmap's 100 most common TCP ports are open on **one device you own**. To use it:

1. Set `ENABLE_PORT_DISCOVERY=true` in `.env` and restart (`stop.ps1`, then `start.ps1` from an
   **Administrator** PowerShell; the MAC check below needs it).
2. Open a device's page. Under **Port discovery**, tick "I own this device or have its owner's permission" and
   press **Allow port discovery**. You can revoke it at any time.
3. Press **Scan open ports**. The app first confirms that the device's MAC address is still at its last known
   IP address. If it cannot confirm it, or the address now belongs to another device, nothing is scanned.

It never probes services, checks for vulnerabilities or tries logins. Some cheap smart-home devices react badly
to port scans, and some routers log them as attacks; only scan devices you know. Results are deleted by
`purge_observations.py` after 90 days.

## Phone access at home (optional, off by default)

The default is this PC only (`http://127.0.0.1:8000`). To let the family use Sentinel from phones and laptops
on the **same home Wi-Fi**, Sentinel needs this PC's LAN address and HTTPS, so passwords and files are
encrypted on the Wi-Fi. LAN access without HTTPS is refused.

1. **Find this PC's LAN address:** `Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias "Wi-Fi"` (or
   `"Ethernet"`). Example: `192.168.100.25`.
2. **Make the HTTPS certificate** (built-in Windows tools, no install):
   ```powershell
   .\scripts\make_certificate.ps1 -IpAddress 192.168.100.25
   ```
   It saves `data\tls\cert.pem` and `data\tls\key.pem` and prints the certificate's SHA-256 fingerprint.
   Never share `key.pem`.
3. **Change `.env`** and restart:
   ```
   HOST=192.168.100.25
   ALLOW_LAN_ACCESS=true
   HTTPS=true
   ```
   `.\scripts\stop.ps1; .\scripts\start.ps1`. The app now listens on that address only, so on this PC use
   `https://192.168.100.25:8000` too. `ENABLE_API_DOCS` must be `false` with LAN access.
4. **Make sure Windows treats your home network as Private** (never do this on public Wi-Fi):
   ```powershell
   Get-NetConnectionProfile
   Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private   # Administrator PowerShell
   ```
5. **Allow the port in Windows Firewall yourself** (Administrator PowerShell). The rule applies only to the
   **Private** profile and only to devices on the **local subnet**:
   ```powershell
   New-NetFirewallRule -DisplayName "Home Network Sentinel (LAN)" -Direction Inbound -Action Allow `
       -Protocol TCP -LocalPort 8000 -Profile Private -RemoteAddress LocalSubnet
   ```
   Check it: `Get-NetFirewallRule -DisplayName "Home Network Sentinel (LAN)" | Get-NetFirewallAddressFilter`.
   Remove it when you no longer need it:
   `Remove-NetFirewallRule -DisplayName "Home Network Sentinel (LAN)"`.
   If Windows shows an "Allow access" pop-up for Python when Sentinel starts, choose **Private networks** only.
   The app never changes firewall settings itself.
6. **On each phone**, connect to the same Wi-Fi (not a guest network) and open `https://192.168.100.25:8000`
   (with **https**). The first time, the browser warns that the connection is not private, because the
   certificate was made by your PC and not by a public authority. That is expected for this certificate only:
   - Android (Chrome): **Advanced**, then **Proceed to 192.168.100.25 (unsafe)**.
   - iPhone (Safari): **Show Details**, then **visit this website**, then **Visit Website**.
   - To be sure it is your PC, compare the fingerprint in the browser's certificate details with the one
     `make_certificate.ps1` printed. If you ever see this warning for a different fingerprint, do not continue.
7. Add the page to the home screen (browser menu, **Add to Home screen**) so it opens like an app.

Notes:
- **When this PC's address changes** (routers sometimes hand out a new one), Sentinel will not start. Set the
  new `HOST` in `.env`, run `make_certificate.ps1` again for it, restart, and accept the warning once more on
  each phone. A fixed address for the PC avoids this (a "DHCP reservation" in the router, if you ever want it).
- The PC must be on and awake, with Sentinel started, for the family to use it.
- **Never** set up port forwarding on your router for this app, and never expose it to the internet.
- Guest networks and "AP/client isolation" block access from phones; that is expected.
- To go back to this PC only: `HOST=127.0.0.1`, `ALLOW_LAN_ACCESS=false` (HTTPS may stay on), restart, and
  remove the firewall rule.

## Maintenance

```powershell
python scripts\purge_observations.py      # delete observations and port scans older than 90 days (asks first)
```

Devices, labels and events are kept. Logs are in `logs\` (`server.log` for the server, `sentinel.log` for app
events); both rotate automatically.

### Backup and restore

```powershell
python scripts\backup_db.py           # make a backup in data\backups\ (safe while Sentinel runs)
python scripts\backup_db.py --list    # list backups
```

Make one before updating Sentinel. To restore:

```powershell
.\scripts\stop.ps1
python scripts\backup_db.py --restore data\backups\sentinel-20261211-153000.db
.\scripts\start.ps1
```

The restore checks that the file is a healthy Sentinel database, asks you to type `yes`, and first saves the
current database as one more backup, so a restore can be undone. Backups contain your device list and login
hashes: keep them on this PC or another drive you control.

### Change your password

**Settings** page, "Change password". Any other browser that was signed in is signed out. Settings also shows
whether Nmap, Npcap and Administrator rights are in place, which options are on, and when the last backup was made.

### Family accounts

**Family** page (admins only):

- **Add a person**: username and a starting password (8+ characters). Leave "Admin" off for children and
  guests. They can change their password in Settings.
- **Reset password**: for someone who forgot theirs. They are signed out on every device.
- **Disable / Enable**: a disabled account is signed out at once and cannot sign in. Nothing is deleted.
- **Make admin / Remove admin**: takes effect on their next click, without signing in again.

Family members see only their own home page and Settings. Network scans, devices, services, sites visited,
This PC and the Family page are admin-only; the server refuses them for members, not just the menu. You cannot
disable, demote or reset your own account on this page, so there is always one working admin.

## Troubleshooting

| Problem | What to do |
|---|---|
| `start.ps1`: port already in use | Another program uses the port; the script shows its PID and never stops it. Close it, or set another `PORT`. |
| `start.ps1`: configuration error | Read the message; usually `SESSION_SECRET` (step 4). |
| `start.ps1`: web interface not built | `cd frontend; npm ci; npm run build; cd ..` |
| `stop.ps1`: cannot be confirmed as this app | The server was probably started as Administrator; run `stop.ps1` as Administrator. Otherwise follow the printed steps. |
| Scans find hosts but no MAC addresses | Start the app from an Administrator PowerShell. |
| `No module named ...` | The venv is not active: `.\.venv\Scripts\Activate.ps1`. |
| The server stopped unexpectedly | See `logs\server.log`. |
