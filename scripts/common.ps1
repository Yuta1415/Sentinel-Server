# Shared helpers for start.ps1, stop.ps1 and status.ps1. Loaded with:  . "$PSScriptRoot\common.ps1"
#
# How the app's own process is recognized:
#   start.ps1 records, for every process it starts, the PID plus the process creation time, executable
#   path, full command line and parent PID (in .run\sentinel.json). A process only counts as "ours" when
#   ALL of these still match. Windows reuses PIDs, but a reused PID never has the same creation time,
#   so an unrelated process can never be mistaken for the app.

$RepoRoot   = Split-Path -Parent $PSScriptRoot          # works with spaces in the path
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$Helper     = Join-Path $PSScriptRoot "sentinel_helper.py"
$RunDir     = Join-Path $RepoRoot ".run"
$PidFile    = Join-Path $RunDir "sentinel.json"
$ServerLog  = Join-Path $RepoRoot "logs\server.log"
$AppName    = "home-network-sentinel"

function Write-Ok($text)   { Write-Host "[OK]   $text" -ForegroundColor Green }
function Write-Info($text) { Write-Host "[INFO] $text" }
function Write-Warn($text) { Write-Host "[WARN] $text" -ForegroundColor Yellow }
function Write-Fail($text) { Write-Host "[FAIL] $text" -ForegroundColor Red }

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Snapshot of a process, in the same form that is stored in the PID file.
function Get-ProcessRecord([int]$ProcessId) {
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue
    if (-not $p) { return $null }
    return [ordered]@{
        pid     = [int]$p.ProcessId
        parent  = [int]$p.ParentProcessId
        created = $p.CreationDate.ToUniversalTime().ToString("o")
        exe     = $p.ExecutablePath
        cmd     = $p.CommandLine
    }
}

# Compares a stored record with the live process that has that PID.
#   "ours"       - same process that start.ps1 started
#   "gone"       - that process no longer exists (the PID is free, or now used by a different process)
#   "unverified" - a process with that PID and creation time exists, but its details cannot be read
#                  (usually: it runs as Administrator and this PowerShell does not) or do not match
function Get-OwnershipState($Record) {
    if (-not $Record) { return "gone" }
    $live = Get-ProcessRecord $Record.pid
    if (-not $live) { return "gone" }
    if ($live.created -ne $Record.created) { return "gone" }    # PID reused by another process
    if (-not $live.cmd -or -not $live.exe) { return "unverified" }
    if ($live.cmd -ne $Record.cmd -or $live.exe -ne $Record.exe -or $live.parent -ne $Record.parent) {
        return "unverified"
    }
    return "ours"
}

function Read-PidFile {
    if (-not (Test-Path -LiteralPath $PidFile)) { return $null }
    try {
        $data = Get-Content -LiteralPath $PidFile -Raw | ConvertFrom-Json
    } catch {
        return "invalid"
    }
    if ($data.app -ne $AppName -or -not $data.server) { return "invalid" }
    return $data
}

function Remove-PidFile {
    if (Test-Path -LiteralPath $PidFile) { Remove-Item -LiteralPath $PidFile -Force }
}

# Processes listening on a TCP port (any address), with whatever can be read about them.
function Get-PortListeners([int]$Port) {
    $owners = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty OwningProcess -Unique
    foreach ($owner in $owners) {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$owner" -ErrorAction SilentlyContinue
        [pscustomobject]@{ Pid = [int]$owner; Name = $p.Name; CommandLine = $p.CommandLine }
    }
}

# How to look into a process by hand when ownership cannot be confirmed.
function Write-InvestigateHelp([int]$ProcessId, [int]$Port) {
    Write-Host ""
    Write-Host "Nothing was stopped. To investigate manually:"
    Write-Host "  Get-CimInstance Win32_Process -Filter `"ProcessId=$ProcessId`" | Format-List ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate"
    if ($Port) { Write-Host "  Get-NetTCPConnection -LocalPort $Port -State Listen | Format-Table LocalAddress,LocalPort,OwningProcess" }
    Write-Host "If the server was started from an Administrator PowerShell, run this script from an"
    Write-Host "Administrator PowerShell too (otherwise Windows hides the process details)."
    Write-Host "If you are sure it is this app, stop it in Task Manager (Details tab, that PID) and then"
    Write-Host "delete $PidFile"
}
