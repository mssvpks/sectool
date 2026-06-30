#Requires -RunAsAdministrator
<#
.SYNOPSIS
    SecTool Endpoint Agent — Windows installer.
    Installs the agent as a Windows Service using NSSM (Non-Sucking Service Manager).

.PARAMETER Api
    SecTool backend URL. Default: http://localhost:8000

.PARAMETER Token
    Agent enrollment token (required). Generate in SecTool → Administration → Enrollment Keys.

.PARAMETER Interval
    Check-in interval in seconds. Default: 30

.PARAMETER InstallDir
    Installation directory. Default: C:\Program Files\SecTool\Agent

.PARAMETER NssmPath
    Path to nssm.exe. Downloads automatically if not provided and curl is available.

.EXAMPLE
    .\install-windows.ps1 -Api http://sectool:8000 -Token agt_abc123
#>
param(
    [string]$Api       = "http://localhost:8000",
    [string]$Token     = "",
    [int]   $Interval  = 30,
    [string]$InstallDir = "C:\Program Files\SecTool\Agent",
    [string]$NssmPath  = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not $Token) {
    Write-Error "ERROR: -Token is required. Generate one in SecTool → Administration → Enrollment Keys."
    exit 1
}

$ServiceName = "SecToolAgent"
Write-Host "=== SecTool Agent Installer (Windows) ===" -ForegroundColor Cyan
Write-Host "  Install dir : $InstallDir"
Write-Host "  API         : $Api"
Write-Host "  Interval    : ${Interval}s"
Write-Host ""

# ── Locate Python ──────────────────────────────────────────────────────────────
$PythonExe = (Get-Command python -ErrorAction SilentlyContinue)?.Source
if (-not $PythonExe) {
    Write-Error "Python 3.10+ not found on PATH. Install from https://python.org/downloads"
}
$PyVersion = & $PythonExe --version
Write-Host "[1/5] Found $PyVersion at $PythonExe"

# ── Create install directory ───────────────────────────────────────────────────
Write-Host "[2/5] Installing agent to $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Copy-Item "$ScriptDir\..\simulator.py"     "$InstallDir\simulator.py"    -Force
Copy-Item "$ScriptDir\..\requirements.txt" "$InstallDir\requirements.txt" -Force

# ── Create virtualenv ──────────────────────────────────────────────────────────
Write-Host "[3/5] Creating Python virtualenv"
$VenvDir = "$InstallDir\venv"
& $PythonExe -m venv $VenvDir
& "$VenvDir\Scripts\pip.exe" install --quiet --upgrade pip
& "$VenvDir\Scripts\pip.exe" install --quiet -r "$InstallDir\requirements.txt"

# Write config file so the service picks up credentials
@"
SECTOOL_API=$Api
SECTOOL_TOKEN=$Token
SECTOOL_INTERVAL=$Interval
"@ | Set-Content "$InstallDir\agent.env" -Encoding UTF8

# ── Locate or download NSSM ────────────────────────────────────────────────────
Write-Host "[4/5] Setting up Windows Service via NSSM"
if (-not $NssmPath) {
    $NssmPath = "$InstallDir\nssm.exe"
    if (-not (Test-Path $NssmPath)) {
        Write-Host "     Downloading NSSM..."
        $NssmUrl = "https://nssm.cc/release/nssm-2.24.zip"
        $ZipPath = "$env:TEMP\nssm.zip"
        Invoke-WebRequest -Uri $NssmUrl -OutFile $ZipPath -UseBasicParsing
        Expand-Archive -Path $ZipPath -DestinationPath "$env:TEMP\nssm" -Force
        $NssmBin = Get-ChildItem "$env:TEMP\nssm" -Recurse -Filter "nssm.exe" |
                   Where-Object { $_.Directory.Name -match "win64|x64" } |
                   Select-Object -First 1
        Copy-Item $NssmBin.FullName $NssmPath
        Remove-Item $ZipPath -Force
    }
}

# ── Register service ───────────────────────────────────────────────────────────
$PythonVenv = "$VenvDir\Scripts\python.exe"
$AgentScript = "$InstallDir\simulator.py"

# Remove existing service if present
$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc) {
    Write-Host "     Removing existing $ServiceName service..."
    & $NssmPath stop  $ServiceName confirm 2>$null
    & $NssmPath remove $ServiceName confirm
}

& $NssmPath install $ServiceName $PythonVenv
& $NssmPath set     $ServiceName AppParameters "$AgentScript --api `"$Api`" --token `"$Token`" --interval $Interval"
& $NssmPath set     $ServiceName AppDirectory  $InstallDir
& $NssmPath set     $ServiceName DisplayName   "SecTool Endpoint Agent"
& $NssmPath set     $ServiceName Description   "Collects system telemetry and EDR data for SecTool"
& $NssmPath set     $ServiceName Start         SERVICE_AUTO_START
& $NssmPath set     $ServiceName ObjectName    LocalSystem
& $NssmPath set     $ServiceName AppStdout     "$InstallDir\logs\agent.log"
& $NssmPath set     $ServiceName AppStderr     "$InstallDir\logs\agent-error.log"
& $NssmPath set     $ServiceName AppRotateFiles 1
& $NssmPath set     $ServiceName AppRotateBytes 5242880

New-Item -ItemType Directory -Force -Path "$InstallDir\logs" | Out-Null

# ── Start service ──────────────────────────────────────────────────────────────
Write-Host "[5/5] Starting service"
& $NssmPath start $ServiceName

Write-Host ""
Write-Host "=== Done ===" -ForegroundColor Green
Write-Host "  Status : Get-Service $ServiceName"
Write-Host "  Logs   : $InstallDir\logs\agent.log"
Write-Host "  Stop   : Stop-Service $ServiceName"
Write-Host "  Remove : & '$NssmPath' remove $ServiceName confirm"
