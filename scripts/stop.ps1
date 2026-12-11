# Stop Home Network Sentinel: only the process that start.ps1 started, nothing else.
#
#   .\scripts\stop.ps1
#
# 1. Reads .run\sentinel.json and confirms the process is still the one start.ps1 recorded
#    (PID + creation time + executable + command line + parent PID).
# 2. Asks it to shut down gracefully (Ctrl+C, like pressing it in a terminal): a running scan is
#    stopped and marked as interrupted, the database is closed cleanly.
# 3. Only if it does not exit within 20 seconds: force-stops that same verified process.
# Never stops other Python processes or other programs that use the same port.

. "$PSScriptRoot\common.ps1"

$state = Read-PidFile
if (-not $state) {
    Write-Info "Not running (no PID file). Nothing was stopped."
    exit 0
}
if ($state -eq "invalid") {
    Write-Fail "$PidFile cannot be read, so the app's process cannot be identified."
    Write-Host "Nothing was stopped. Check with .\scripts\status.ps1 and Task Manager, then delete that file."
    exit 1
}

$serverState = Get-OwnershipState $state.server
$launcherState = Get-OwnershipState $state.launcher

if ($serverState -eq "unverified" -or $launcherState -eq "unverified") {
    $pidToCheck = if ($serverState -eq "unverified") { $state.server.pid } else { $state.launcher.pid }
    Write-Fail "Process $pidToCheck cannot be confirmed as this app."
    Write-InvestigateHelp $pidToCheck $state.port
    exit 1
}

if ($serverState -eq "gone" -and $launcherState -eq "gone") {
    Write-Info "The app was not running anymore. Removing the stale PID file."
    Remove-PidFile
    exit 0
}

# Graceful shutdown: Ctrl+C to the server's own (hidden) console.
$target = if ($serverState -eq "ours") { $state.server } else { $state.launcher }
Write-Info "Stopping Home Network Sentinel (PID $($target.pid)), waiting up to 20 seconds..."
if (Test-Path -LiteralPath $VenvPython) {
    $output = & $VenvPython $Helper interrupt $target.pid
    if ($LASTEXITCODE -ne 0) { Write-Warn "Graceful stop not possible: $($output -join ' ')" }
}

foreach ($record in @($state.server, $state.launcher)) {
    if ($record) { Wait-Process -Id $record.pid -Timeout 20 -ErrorAction SilentlyContinue }
}

# Force-stop only what is still running AND still verified as ours.
foreach ($record in @($state.server, $state.launcher)) {
    switch (Get-OwnershipState $record) {
        "ours" {
            Write-Warn "PID $($record.pid) did not exit in time; force-stopping that process only."
            Stop-Process -Id $record.pid -Force
            Wait-Process -Id $record.pid -Timeout 5 -ErrorAction SilentlyContinue
        }
        "unverified" {
            Write-Fail "PID $($record.pid) is still running but can no longer be confirmed as this app."
            Write-InvestigateHelp $record.pid $state.port
            exit 1
        }
    }
}

if ((Get-OwnershipState $state.server) -eq "gone" -and (Get-OwnershipState $state.launcher) -eq "gone") {
    Remove-PidFile
    Write-Ok "Stopped. The dashboard is now unavailable."
    exit 0
}
Write-Fail "The app could not be stopped. See Task Manager, PID $($state.server.pid)."
exit 1
