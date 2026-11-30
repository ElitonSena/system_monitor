<#
.SYNOPSIS
    Stops and removes the WindowsSystemMonitorEngine service while preserving data by default.
.DESCRIPTION
    - Stops the service gracefully (waiting up to 20s for SQLite WAL flush and ETW teardown).
    - Removes the service registration from SCM.
    - Preserves C:\ProgramData\WindowsSystemMonitor unless -PurgeData is explicitly specified.
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "WindowsSystemMonitorEngine",
    [string]$ProgramDataDir = "C:\ProgramData\WindowsSystemMonitor",
    [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    throw "This script must be executed in an elevated Administrator PowerShell."
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $svc) {
    Write-Host "[uninstall] Service '$ServiceName' is not installed."
} else {
    if ($svc.Status -ne "Stopped") {
        Write-Host "[uninstall] Stopping service '$ServiceName'..."
        Stop-Service -Name $ServiceName -Force
        $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
    }
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe delete failed with exit code $LASTEXITCODE"
    }
    Write-Host "[uninstall] Removed service '$ServiceName' from SCM."
}

if ($PurgeData) {
    if (Test-Path $ProgramDataDir) {
        Remove-Item -Path $ProgramDataDir -Recurse -Force
        Write-Host "[uninstall] Purged '$ProgramDataDir'."
    }
} else {
    Write-Host "[uninstall] Data directory '$ProgramDataDir' preserved (pass -PurgeData to delete)."
}
