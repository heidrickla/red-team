param(
    [string]$EngagementPath = "$env:USERPROFILE\Documents\RedTeamEngagements\demo",
    [string]$HostAddress = "127.0.0.1",
    [int]$Port = 8765
)

$ErrorActionPreference = "Stop"
$InstallRoot = "$env:LOCALAPPDATA\RedTeamAIToolkit"
$PythonPath = Join-Path $InstallRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonPath)) {
    throw "Toolkit is not installed at $InstallRoot. Run install-from-usb.ps1 first."
}

& $PythonPath -m redteam_ai_toolkit.cli serve-ui $EngagementPath --host $HostAddress --port $Port
