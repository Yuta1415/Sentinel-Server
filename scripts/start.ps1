# Start Home Network Sentinel in the background (on demand; not a Windows service).
#
#   .\scripts\start.ps1
#
# Checks the environment, applies database migrations, starts the server without --reload, records its
# process details in .run\sentinel.json, and waits until the server answers. Stop it with stop.ps1.
# Windows sleep settings are never changed: while the PC sleeps, the dashboard is unavailable.

. "$PSScriptRoot\common.ps1"

Write-Host "Home Network Sentinel - start"
Write-Info "Repository: $RepoRoot"

# 1. Virtual environment
if (-not (Test-Path -LiteralPath $VenvPython)) {
    Write-Fail "Virtual environment not found: $VenvPython"
    Write-Host "Create it (see docs\setup.md):  py -3.12 -m venv .venv ; .\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt"
    exit 1
}
Write-Ok "Virtual environment found"

# 2. Already running?
$state = Read-PidFile
if ($state -eq "invalid") {
    Write-Fail "$PidFile exists but cannot be read. Run .\scripts\status.ps1, or delete that file if the app is not running."
    exit 1
}
if ($state) {
    $serverState = Get-OwnershipState $state.server
    if ($serverState -eq "ours") {
        Write-Ok "Already running (PID $($state.server.pid)): $(if ($state.url) { $state.url } else { "http://$($state.host):$($state.port)" })"
        exit 0
    }
    if ($serverState -eq "unverified") {
        Write-Fail "A process with the recorded PID $($state.server.pid) exists, but it cannot be confirmed as this app."
        Write-InvestigateHelp $state.server.pid $state.port
        exit 1
    }
    Write-Info "Removing stale PID file from an earlier run"
    Remove-PidFile
}

# 3. Packages and settings (.env is read by the app's own loader; the secret is never printed)
$output = & $VenvPython $Helper check
if ($LASTEXITCODE -ne 0) {
    Write-Fail ($output -join " ")
    exit 1
}
$settings = $output | ConvertFrom-Json
Write-Ok "Python packages and settings OK (secret not shown)"
if (-not $settings.frontend_built) {
    Write-Fail "The web interface is not built. Run:  cd frontend; npm ci; npm run build; cd .."
    exit 1
}
Write-Ok "Web interface built"
if ($settings.mock_mode) { Write-Warn "SENTINEL_MOCK=1: demo mode with synthetic data, no real scans" }
if ($settings.enable_port_discovery) { Write-Info "Port discovery is enabled (only for devices you authorize)" }

# 4. Port must be free. Whatever uses it is never stopped by this script.
$listeners = @(Get-PortListeners $settings.port)
if ($listeners.Count -gt 0) {
    Write-Fail "Port $($settings.port) is already in use. This script does not stop other programs."
    foreach ($l in $listeners) {
        $cmd = if ($l.CommandLine) { $l.CommandLine } else { "(details hidden; try an Administrator PowerShell)" }
        Write-Host "  PID $($l.Pid) $($l.Name): $cmd"
    }
    Write-Host "Close that program, or choose another PORT in .env."
    exit 1
}
Write-Ok "Port $($settings.port) is free"

# 5. Database migrations (demo mode migrates its own separate database when the server starts)
if (-not $settings.mock_mode) {
    Push-Location -LiteralPath $RepoRoot
    # Alembic writes its normal progress lines to stderr, which Windows PowerShell 5.1 shows in red as if they
    # were errors. Capture everything and show it only when the migration really fails.
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $migrationOutput = & $VenvPython -m alembic upgrade head 2>&1 | ForEach-Object { "$_" }
        $migrated = ($LASTEXITCODE -eq 0)
    } finally {
        $ErrorActionPreference = $previousPreference
        Pop-Location
    }
    if (-not $migrated) {
        $migrationOutput | ForEach-Object { Write-Host "       $_" }
        Write-Fail "Database migration failed (see the messages above)."
        exit 1
    }
    $applied = @($migrationOutput | Where-Object { $_ -match "Running upgrade" })
    foreach ($line in $applied) { Write-Info ($line -replace ".*Running upgrade ", "Database upgrade ") }
    Write-Ok "Database is up to date"
}

if (Test-IsAdministrator) {
    Write-Info "Running as Administrator: Nmap can read MAC addresses"
} else {
    Write-Warn "Not running as Administrator: scans usually find hosts but no MAC addresses (see docs\setup.md)"
}

# 6. Start the server in a hidden console window. It keeps running after this PowerShell closes.
$backendDir = Join-Path $RepoRoot "backend"
$launcher = Start-Process -FilePath $VenvPython -ArgumentList "-m", "app" -WorkingDirectory $backendDir `
    -WindowStyle Hidden -PassThru
$launcherRecord = Get-ProcessRecord $launcher.Id
New-Item -ItemType Directory -Force -Path $RunDir | Out-Null

function Save-PidFile($serverRecord) {
    [ordered]@{
        app              = $AppName
        repo             = $RepoRoot
        host             = $settings.host
        port             = $settings.port
        allow_lan_access = $settings.allow_lan_access
        url              = $settings.url
        mock_mode        = $settings.mock_mode
        started_at       = (Get-Date).ToUniversalTime().ToString("o")
        launcher         = $launcherRecord
        server           = $serverRecord
    } | ConvertTo-Json | Set-Content -LiteralPath $PidFile -Encoding UTF8
}
# Recorded at once, so stop.ps1 can find the process even if this script is interrupted below.
Save-PidFile $launcherRecord

# 7. Wait until the server listens. The venv's python.exe starts the real Python as a child process;
#    the process that owns the listening socket is the server.
$serverRecord = $null
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $deadline) {
    if ($launcher.HasExited) { break }
    $ours = @($launcher.Id) + @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($launcher.Id)" |
        Select-Object -ExpandProperty ProcessId)
    $owner = Get-NetTCPConnection -LocalPort $settings.port -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $ours -contains $_.OwningProcess } | Select-Object -First 1
    if ($owner) { $serverRecord = Get-ProcessRecord $owner.OwningProcess; break }
    Start-Sleep -Milliseconds 500
}

if (-not $serverRecord) {
    Write-Fail "The server did not start. Last lines of logs\server.log:"
    if (Test-Path -LiteralPath $ServerLog) { Get-Content -LiteralPath $ServerLog -Tail 15 | ForEach-Object { "  $_" } }
    if (-not $launcher.HasExited -and (Get-OwnershipState $launcherRecord) -eq "ours") {
        Stop-Process -Id $launcher.Id -Force   # only the process this script just started
    }
    Remove-PidFile
    exit 1
}
Save-PidFile $serverRecord

# 8. Health check
$url = $settings.url
$healthOutput = & $VenvPython $Helper health $url
if ($LASTEXITCODE -ne 0) {
    $healthOutput | ForEach-Object { Write-Host "       $_" }
    Write-Fail "The server is running (PID $($serverRecord.pid)) but did not answer $url/api/health."
    Write-Host "Check logs\server.log, then stop it with .\scripts\stop.ps1"
    exit 1
}

Write-Ok "Started (PID $($serverRecord.pid))"
Write-Host ""
if ($settings.allow_lan_access) {
    Write-Host "Dashboard (other devices on your network): $url" -ForegroundColor Cyan
    Write-Host "LAN access is enabled. It also needs a Windows Firewall rule you create yourself (docs\setup.md)."
    Write-Host "Phones show a certificate warning the first time; see docs\setup.md, Phone access."
} else {
    Write-Host "Dashboard: $url" -ForegroundColor Cyan
}
Write-Host "Status: .\scripts\status.ps1    Stop: .\scripts\stop.ps1"
Write-Host "The dashboard is unavailable while this PC sleeps or is shut down, or after stop.ps1."
