<#
.SYNOPSIS
    Controls and inspects the WindowsSystemMonitorEngine service and its read-only IPC snapshot.
.EXAMPLE
    .\scripts\service_control.ps1 -Action status
    .\scripts\service_control.ps1 -Action snapshot
    .\scripts\service_control.ps1 -Action restart
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("status", "start", "stop", "restart", "snapshot")]
    [string]$Action,
    [string]$ServiceName = "WindowsSystemMonitorEngine",
    [string]$PipeName = "\\.\pipe\WindowsSystemMonitor_Status"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Invoke-NativeChecked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList,
        [Parameter(Mandatory = $true)][string]$Description
    )
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $global:LASTEXITCODE = 0
        $output = & $FilePath @ArgumentList 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($exitCode -ne 0) {
        $detail = ($output | Out-String).Trim()
        throw "[$Description] failed (exit=$exitCode): $detail"
    }
    return $output
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"

switch ($Action) {
    "status" {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $svc) {
            Write-Host "[status] Service '$ServiceName' is NOT installed."
            exit 3
        }
        $svc | Format-Table Name, DisplayName, Status, StartType -AutoSize
        Invoke-NativeChecked -FilePath "sc.exe" -ArgumentList @("qc", $ServiceName) -Description "sc_qc"
    }
    "start" {
        Start-Service -Name $ServiceName
        (Get-Service -Name $ServiceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
        Write-Host "[start] Service '$ServiceName' is RUNNING."
    }
    "stop" {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Stop-Service -Name $ServiceName
        (Get-Service -Name $ServiceName).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
        $sw.Stop()
        Write-Host "[stop] Service '$ServiceName' STOPPED in $([math]::Round($sw.Elapsed.TotalMilliseconds, 1)) ms."
    }
    "restart" {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Restart-Service -Name $ServiceName
        (Get-Service -Name $ServiceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
        $sw.Stop()
        Write-Host "[restart] Service '$ServiceName' RESTARTED in $([math]::Round($sw.Elapsed.TotalMilliseconds, 1)) ms."
    }
    "snapshot" {
        $SnapScript = @"
import json, sys
sys.path.insert(0, sys.argv[1])
from engine.ipc_server import read_ipc_snapshot
snap = read_ipc_snapshot(sys.argv[2], timeout_ms=2500)
print(json.dumps(snap, indent=2, ensure_ascii=False))
"@
        $out = Invoke-NativeChecked -FilePath $VenvPython -ArgumentList @(
            "-c", $SnapScript, $RepoRoot, $PipeName
        ) -Description "read_ipc_snapshot"
        $out | ForEach-Object { Write-Host $_ }
    }
}
