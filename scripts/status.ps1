# Show whether Home Network Sentinel is running. Changes nothing, never shows secrets.
#
#   .\scripts\status.ps1

. "$PSScriptRoot\common.ps1"

function Show-Settings($bindHost, $port, $lan, $mock) {
    Write-Host ("  Bind address : {0}" -f $bindHost)
    Write-Host ("  Port         : {0}" -f $port)
    Write-Host ("  Local URL    : http://{0}:{1}" -f $bindHost, $port)
    Write-Host ("  LAN access   : {0}" -f $(if ($lan) { "enabled (reachable from your network)" } else { "disabled (this PC only)" }))
    if ($mock) { Write-Host "  Mode         : DEMO (SENTINEL_MOCK=1, synthetic data)" }
}

$state = Read-PidFile
if ($state -eq "invalid") {
    Write-Host "Status: UNKNOWN ($PidFile cannot be read)"
    exit 1
}

if ($state) {
    $serverState = Get-OwnershipState $state.server
    if ($serverState -eq "ours") {
        $url = "http://$($state.host):$($state.port)"
        try {
            $health = Invoke-RestMethod -Uri "$url/api/health" -TimeoutSec 5 -UseBasicParsing
            $answering = ($health.status -eq "ok")
        } catch {
            $answering = $false
        }
        Write-Host "Status: RUNNING" -ForegroundColor Green
        Write-Host ("  PID          : {0} (started {1})" -f $state.server.pid, ([datetime]$state.started_at).ToLocalTime())
        Show-Settings $state.host $state.port $state.allow_lan_access $state.mock_mode
        Write-Host ("  Answering    : {0}" -f $(if ($answering) { "yes" } else { "no (see logs\server.log)" }))
        exit 0
    }
    if ($serverState -eq "unverified") {
        Write-Host "Status: UNKNOWN" -ForegroundColor Yellow
        Write-Host "  PID $($state.server.pid) exists but cannot be confirmed as this app (try an Administrator PowerShell)."
        exit 1
    }
    Write-Host "Status: STOPPED (a stale PID file is left; stop.ps1 or start.ps1 will remove it)"
} else {
    Write-Host "Status: STOPPED"
}

# Not running: show what start.ps1 would use.
if (Test-Path -LiteralPath $VenvPython) {
    $output = & $VenvPython $Helper check
    if ($LASTEXITCODE -eq 0) {
        $settings = $output | ConvertFrom-Json
        Write-Host "Configured (used by the next start):"
        Show-Settings $settings.host $settings.port $settings.allow_lan_access $settings.mock_mode
        $others = @(Get-PortListeners $settings.port)
        foreach ($l in $others) {
            Write-Host ("  Note: port {0} is used by another program, PID {1} {2}" -f $settings.port, $l.Pid, $l.Name) -ForegroundColor Yellow
        }
    } else {
        Write-Host "  Settings problem: $($output -join ' ')"
    }
}
exit 0
