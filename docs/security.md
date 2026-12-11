# Security

Home Network Sentinel is a personal tool for your own network, running on your own PC. This page explains what
protects it and where its limits are.

## Authorization to scan

Only scan networks you own or have explicit permission to scan. The app helps enforce this but cannot know who
owns a network; the responsibility is yours.

## Scanning boundaries

- **Private IPv4 only**: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16. Public, loopback, link-local and IPv6
  addresses are refused. Validation uses Python's `ipaddress` module, on the server.
- **At most /24** (256 addresses). Broader networks are refused.
- **Only networks this PC is connected to**: the requested network must lie inside a connected, non-virtual
  adapter's network.
- **Network scans are host discovery only** (`nmap -sn`). No service or OS detection, scripts, exploitation,
  brute force, flooding or traffic interception.
- **Fixed Nmap arguments.** The browser sends only a network and the profile name `quick` or `standard`. Nmap
  arguments come from server constants; user input never reaches the command line as options.
- **One scan at a time** and a **server-side cooldown** (default 60 s), measured from the database so a restart
  does not reset it.
- **Timeout**: a scan running longer than `SCAN_TIMEOUT_SECONDS` (default 300 s, maximum 600) is killed.

## Optional port discovery

Off unless `ENABLE_PORT_DISCOVERY=true`; while off, its API routes answer 404 and the UI hides it.

- **Per-device permission.** A device must be authorized on its page with an explicit "I own this device or have
  its owner's permission" confirmation (CSRF-protected). The time is recorded; permission can be revoked. It
  cannot be set through the normal device edit. Devices without a MAC address cannot be authorized.
- **The browser sends only a device id.** The IP is the device's latest observed address; ports and options are
  server constants: `nmap -sT -n -Pn --top-ports 100 -T3 --max-retries 1 --host-timeout 120s -oX - <ip>`.
  No `-sV`, `-O`, `-A`, `-sU` or `--script`.
- **Right target only.** IP addresses change, so before any port is touched the app runs host discovery on that
  single address and compares the reported MAC with the authorized device's MAC. No MAC (for example without
  Administrator rights) or a different MAC means the scan fails with "Nothing was scanned".
- The address must be private and on a network this PC is connected to.
- Same limits as network scans: one Nmap run at a time (network or port scan), a shared cooldown, the timeout,
  and the process is killed on shutdown.
- Results (open port numbers and Nmap's port-table name) are stored as untrusted text, shown as plain text, and
  deleted by the 90-day purge. They never raise alerts.

## Home services checks

- Run only when the user opens the Services page or presses Check now (CSRF-protected), never in the background.
- One check per service: a TCP connect, or one HTTP(S) GET of the configured path where only the status line is
  read. No redirects followed, no credentials or cookies sent, no crawling. HTTPS certificates are not verified
  (home devices use self-signed ones); nothing secret is sent.
- Targets: 127.0.0.1 for "This PC", otherwise the device's latest IP, which must be private and on a network
  this PC is connected to. Anything else is reported as "Not checked" without a connection.
- One check run at a time, 5 second timeout each, at most 8 in parallel. Demo mode opens no connection.
- The path is validated (starts with `/`, printable ASCII, no `//`), the port is 1 to 65535.

## Sites visited (AdGuard Home query log)

- Off unless `ADGUARD_URL` is set (or demo mode); while off, the route answers 404 and the menu hides it.
- Read-only: one `GET /control/querylog?limit=5000` per page load, 10 s timeout, no redirects followed,
  answer capped at 30 MB. `ADGUARD_URL` must be a private or loopback IPv4 address without path or credentials.
- The AdGuard Home password lives only in `.env`; it is excluded from the settings' printed form, never logged
  and never sent to the browser. Errors shown are fixed messages.
- Nothing is stored in Sentinel. The log is untrusted: entries are type-checked, names must be valid DNS
  names, and everything is shown as plain text.
- No traffic capture or interception: devices that do not use AdGuard Home for DNS simply do not appear.

## Password change, system status, backups

- Changing the password needs the current password and a CSRF token, shares the login rate limit (5 tries a
  minute), and signs out every other session of that user.
- `GET /api/system` is read-only and starts no process: it checks file locations, the Administrator flag, and
  counts from the database.
- Backups (`data\backups\`) hold the same data as the database, including password hashes; they are ignored by
  git. A restore refuses while the PID file shows Sentinel running, verifies the file (`integrity_check` and the
  expected tables), asks for confirmation, and saves the current database first.

## This PC readings

- `GET /api/system/resources` requires login and only reads: psutil counters, the CPU name from the registry,
  hostname and OS version. It starts no process and accepts no input.
- Nothing is written to the database or logs. Adapter and CPU names are shown as plain text.

## Family accounts and roles

- Two roles: admin and family member (`users.is_admin`). Users from `scripts/create_user.py` and every user
  that existed before migration 0004 are admins.
- Every network, device, service, sites-visited, system and account endpoint requires an admin
  (`deps.admin_user` / `deps.csrf_admin`, HTTP 403 otherwise). Members can only use `/api/auth/*`.
  The role is read from the database on every request, so a change applies at once.
- Account changes (`/api/users`) need an admin plus the CSRF token. An admin cannot disable, demote or reset
  their own account there, so the last admin cannot lock themselves out.
- Disabling an account or resetting its password revokes all of that user's sessions. Accounts are disabled,
  never deleted. Password hashes are never returned by the API.

## Process execution

- Nmap is started with `subprocess` and an **argument list**, never `shell=True`.
- Nmap is only taken from its standard install folder (Program Files), not from PATH.
- stdin is closed, output is read with a timeout, and the process is killed on timeout or shutdown.
- PowerShell (to list adapters) is called by full path with a fixed command.
- Automated tests replace every subprocess call; tests and CI never run a real scan.
- `scripts\stop.ps1` stops only the process `start.ps1` started, after matching its PID, creation time,
  executable, command line and parent. It never stops other Python processes or programs on the same port. If
  it cannot verify the process, it stops nothing and explains how to check manually.

## Authentication

- No sign-up page. Users are created on the PC with `scripts\create_user.py`.
- Passwords: at least 8 characters (longer is stronger), hashed with **Argon2** (argon2-cffi). Unknown usernames take the same time
  as wrong passwords.
- Login attempts are rate-limited per client address (5 per minute).
- Sessions are **server-managed**: a random 256-bit token in an **HttpOnly, SameSite=Lax** cookie (Secure when
  served over HTTPS). Only an HMAC of the token is stored, so a copy of the database does not contain usable
  sessions. Sessions expire after 8 hours and are revoked on logout.
- **CSRF**: every state-changing request needs the `X-CSRF-Token` header, derived from the session. The browser
  keeps it in memory only, never in localStorage or sessionStorage.
- Requests with a foreign `Origin` or `Sec-Fetch-Site: cross-site` are refused, and only the app's own host
  names are accepted (protects against DNS rebinding).

## Network exposure

- Default bind address **127.0.0.1**: only this PC can reach the app.
- `HOST=0.0.0.0` is refused. A LAN address requires `ALLOW_LAN_ACCESS=true` and must be private.
- The app never changes Windows Firewall or router settings. LAN access needs a firewall rule you create
  yourself, limited to the Private profile and the local subnet ([setup.md](setup.md#phone-access-at-home-optional-off-by-default)).
- LAN access requires `HTTPS=true`: logins, cookies and files are encrypted on the Wi-Fi. The session cookie
  gets the `Secure` flag over HTTPS.
- The certificate is self-signed, made on this PC by `scripts/make_certificate.ps1` with built-in Windows
  tools (RSA 2048, SHA-256, 2 years, only this PC's private LAN address, 127.0.0.1 and localhost). It is only
  briefly in the user's certificate store and is never installed as trusted. The key stays in `data/tls`
  (git-ignored). Phones show a one-time warning; users can compare the printed SHA-256 fingerprint.
- `start.ps1` and `status.ps1` check the server's health against that certificate; they never turn
  certificate checking off.
- **Never expose the app to the internet** and never forward a router port to it.
- No CORS: the API is same-origin only.

## Web security

- Strict Content-Security-Policy (`default-src 'self'`, no inline scripts, `frame-ancestors 'none'`),
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, cross-origin
  isolation headers. API responses are `Cache-Control: no-store`.
- Hostnames, vendors and labels are **untrusted**: cleaned and length-limited when parsed, and rendered as plain
  text by React. The app never uses `dangerouslySetInnerHTML`.
- Errors return short safe messages; stack traces are logged, never sent to the browser. Validation errors do
  not echo the submitted values.
- `/docs` (interactive API docs) is off by default and cannot be enabled together with LAN access.

## Data protection

- Everything stays on this PC: `data\` (SQLite), `logs\`, `.env`. All are in `.gitignore`; never commit them or
  real scan results.
- Logs never contain passwords, cookies or tokens.
- Demo mode uses a separate database, so synthetic data never mixes with real history.
- Observations older than 90 days can be deleted with `scripts\purge_observations.py`; device labels and events
  are kept.
- `SESSION_SECRET` must be long and random; the app refuses weak or placeholder values. Changing it logs
  everyone out.

## Dependencies

Versions are pinned (`backend\requirements.txt`, `frontend\package-lock.json`). GitHub Actions runs `pip-audit`
and `npm audit` on every push, and Dependabot proposes updates weekly.

## Reporting a problem

This is a personal project. If you find a security issue, contact the repository owner privately rather than
opening a public issue.
