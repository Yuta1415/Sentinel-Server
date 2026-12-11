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
- **Host discovery only** (`nmap -sn`). No port scanning, service or OS detection, scripts, exploitation, brute
  force, flooding or traffic interception.
- **Fixed Nmap arguments.** The browser sends only a network and the profile name `quick` or `standard`. Nmap
  arguments come from server constants; user input never reaches the command line as options.
- **One scan at a time** and a **server-side cooldown** (default 60 s), measured from the database so a restart
  does not reset it.
- **Timeout**: a scan running longer than `SCAN_TIMEOUT_SECONDS` (default 300 s, maximum 600) is killed.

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
- Passwords: at least 12 characters, hashed with **Argon2** (argon2-cffi). Unknown usernames take the same time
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
  yourself, limited to the Private profile and the local subnet ([setup.md](setup.md#lan-access-optional-off-by-default)).
- **Never expose the app to the internet** and never forward a router port to it. It has no HTTPS in v1; on a
  LAN the login travels unencrypted, so use LAN access only on a home network you trust.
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
