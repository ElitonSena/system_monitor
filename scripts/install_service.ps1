<#
.SYNOPSIS
    Installs and configures WindowsSystemMonitorEngine as a Windows Service (LocalSystem).
.DESCRIPTION
    - Provisions C:\ProgramData\WindowsSystemMonitor (config, data, logs) with explicit NTFS ACLs
      (directory traversal + read-only on files for Authenticated Users, zero write).
    - Resolves the real base CPython executable (bypassing uv's trampoline launcher to avoid SCM Error 1063).
    - Registers/updates the service exclusively via Win32 SCM APIs (CreateService / ChangeServiceConfig /
      ChangeServiceConfig2 / ChangeServiceConfig2W with 64-bit-safe handles), eliminating sc.exe quoting issues.
    - Configures LocalSystem, Automatic start (DelayedAutoStart=0), failure recovery (5s/10s/30s + failureflag=1),
      SERVICE_CONFIG_PRESHUTDOWN_INFO = 15000 ms, and WSM_HOME=C:\ProgramData\WindowsSystemMonitor.
    - Requires an elevated Administrator PowerShell.
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "WindowsSystemMonitorEngine",
    [string]$DisplayName = "Windows System Monitor Engine",
    [string]$ProgramDataDir = "C:\ProgramData\WindowsSystemMonitor",
    [int]$PreshutdownTimeoutMs = 15000,
    [switch]$StartAfterInstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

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

if (-not (Test-IsAdmin)) {
    throw "This script must be executed in an elevated Administrator PowerShell."
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$ServiceHostPy = Join-Path $RepoRoot "engine\service_host.py"

if (-not (Test-Path $VenvPython)) {
    throw "Isolated .venv not found at '$VenvPython'."
}
if (-not (Test-Path $ServiceHostPy)) {
    throw "Service host script not found at '$ServiceHostPy'."
}

# Resolve real base CPython executable (direct PID for SCM StartServiceCtrlDispatcher, no uv trampoline)
$BasePython = (Invoke-NativeChecked -FilePath $VenvPython -ArgumentList @(
    "-c", "import os, sys; print(os.path.join(sys.base_prefix, 'python.exe'))"
) -Description "resolve_base_python" | Out-String).Trim()
if (-not (Test-Path $BasePython)) {
    throw "Base CPython interpreter not found at '$BasePython'."
}

Write-Host "[install] RepoRoot   : $RepoRoot"
Write-Host "[install] BasePython : $BasePython"
Write-Host "[install] ProgramData: $ProgramDataDir"

# 1. Provision ProgramData directories and default settings.json (without overwriting existing config)
$ConfigDir = Join-Path $ProgramDataDir "config"
$DataDir   = Join-Path $ProgramDataDir "data"
$LogsDir   = Join-Path $ProgramDataDir "logs"
foreach ($dir in @($ProgramDataDir, $ConfigDir, $DataDir, $LogsDir)) {
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}

$TargetSettings = Join-Path $ConfigDir "settings.json"
$SourceSettings = Join-Path $RepoRoot "config\settings.json"
if (-not (Test-Path $TargetSettings) -and (Test-Path $SourceSettings)) {
    Copy-Item -Path $SourceSettings -Destination $TargetSettings -Force
    Write-Host "[install] Copied default settings.json to $TargetSettings"
}

# 2. Apply explicit least-privilege NTFS ACLs using well-known SIDs (locale-independent)
#    *S-1-5-18 = LocalSystem, *S-1-5-32-544 = Builtin Administrators, *S-1-5-11 = Authenticated Users
#    M2: On data/ and logs/, grant Authenticated Users directory traverse+list ((CI)RX) and
#        file-only Read ((OI)(IO)R) -- zero write and zero execute on files.
Invoke-NativeChecked -FilePath "icacls.exe" -ArgumentList @(
    $ProgramDataDir, "/inheritance:r", "/grant:r",
    "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-11:(OI)(CI)RX"
) -Description "icacls_root" | Out-Null

Invoke-NativeChecked -FilePath "icacls.exe" -ArgumentList @(
    $ConfigDir, "/inheritance:r", "/grant:r",
    "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-11:(OI)(CI)RX"
) -Description "icacls_config" | Out-Null

foreach ($roDir in @($DataDir, $LogsDir)) {
    Invoke-NativeChecked -FilePath "icacls.exe" -ArgumentList @(
        $roDir, "/inheritance:r", "/grant:r",
        "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-11:(CI)RX"
    ) -Description "icacls_dir_traverse_$roDir" | Out-Null
    Invoke-NativeChecked -FilePath "icacls.exe" -ArgumentList @(
        $roDir, "/grant", "*S-1-5-11:(OI)(IO)R"
    ) -Description "icacls_file_read_$roDir" | Out-Null
}
Write-Host "[install] Explicit NTFS ACLs applied on $ProgramDataDir"

# 3. Stop existing service if currently running before updating SCM configuration
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne "Stopped") {
    Stop-Service -Name $ServiceName -Force
    $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
}

# 4. Register/update service via Win32 SCM APIs (C1 64-bit safe + C2 no sc.exe quoting fragility)
$RegScript = @"
import json, sys
sys.path.insert(0, sys.argv[1])
from engine.service_host import register_service_in_scm
res = register_service_in_scm(
    service_name=sys.argv[2],
    display_name=sys.argv[3],
    base_python=sys.argv[4],
    service_host_py=sys.argv[5],
    preshutdown_timeout_ms=int(sys.argv[6]),
)
print(json.dumps(res, ensure_ascii=False))
"@
$regOut = (Invoke-NativeChecked -FilePath $VenvPython -ArgumentList @(
    "-c", $RegScript,
    $RepoRoot, $ServiceName, $DisplayName, $BasePython, $ServiceHostPy, "$PreshutdownTimeoutMs"
) -Description "register_service_win32_scm" | Out-String).Trim()
Write-Host "[install] SCM registration result: $regOut"

# 5. Configure service-scoped Environment (WSM_HOME) in SCM registry key
$SvcRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
Set-ItemProperty -Path $SvcRegPath -Name "Environment" -Type MultiString -Value @("WSM_HOME=$ProgramDataDir")

if ($StartAfterInstall) {
    Start-Service -Name $ServiceName
    (Get-Service -Name $ServiceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
    Write-Host "[install] Service '$ServiceName' is RUNNING."
} else {
    Write-Host "[install] Service '$ServiceName' installed (not started; pass -StartAfterInstall or use service_control.ps1)."
}
