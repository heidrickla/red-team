param(
    [string]$InstallRoot = "$env:LOCALAPPDATA\RedTeamAIToolkit",
    [switch]$RemoveEngagements,
    [string]$EngagementRoot = "$env:USERPROFILE\Documents\RedTeamEngagements"
)

$ErrorActionPreference = "Stop"

if (Test-Path $InstallRoot) {
    Remove-Item -LiteralPath $InstallRoot -Recurse -Force
    Write-Host "Removed $InstallRoot"
}

if ($RemoveEngagements -and (Test-Path $EngagementRoot)) {
    Remove-Item -LiteralPath $EngagementRoot -Recurse -Force
    Write-Host "Removed $EngagementRoot"
}
