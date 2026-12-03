param(
    [string]$InstallRoot = "$env:LOCALAPPDATA\RedTeamAIToolkit",
    [string]$EngagementRoot = "$env:USERPROFILE\Documents\RedTeamEngagements",
    [switch]$Launch
)

$ErrorActionPreference = "Stop"
$BundleRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$WheelRoot = Join-Path $BundleRoot "wheels"
$LauncherPath = Join-Path $InstallRoot "launch-console.ps1"
$VenvPath = Join-Path $InstallRoot ".venv"
$PythonPath = Join-Path $VenvPath "Scripts\python.exe"
$EngagementPath = Join-Path $EngagementRoot "demo"

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3.11 or newer is required on the target machine. This USB bundle installs the toolkit offline, but it does not include Python."
}

New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null
New-Item -ItemType Directory -Force -Path $EngagementRoot | Out-Null

python -m venv $VenvPath
& $PythonPath -m pip install --no-index --find-links $WheelRoot redteam-ai-toolkit

if (-not (Test-Path (Join-Path $EngagementPath "engagement.json"))) {
    & $PythonPath -m redteam_ai_toolkit.cli init-engagement $EngagementPath --name "Demo Lab" --operator $env:USERNAME
}

@"
param(
    [string]`$EngagementPath = "$EngagementPath",
    [string]`$HostAddress = "127.0.0.1",
    [int]`$Port = 8765
)

`$ErrorActionPreference = "Stop"
& "$PythonPath" -m redteam_ai_toolkit.cli serve-ui `$EngagementPath --host `$HostAddress --port `$Port
"@ | Set-Content -LiteralPath $LauncherPath -Encoding UTF8

Write-Host "Installed from USB/offline bundle to $InstallRoot"
Write-Host "Engagement workspace: $EngagementPath"
Write-Host "Launch with: powershell -ExecutionPolicy Bypass -File `"$LauncherPath`""

if ($Launch) {
    & powershell -ExecutionPolicy Bypass -File $LauncherPath
}
