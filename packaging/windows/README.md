# Red Team AI Toolkit Windows Installer

This bundle installs the toolkit into a per-user virtual environment and creates a launch script for the local web console.

## Requirements

- Windows PowerShell
- Python 3.11 or newer available as `python`

## Install

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Optional custom install path:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -InstallRoot "$env:USERPROFILE\Tools\RedTeamAIToolkit"
```

## Launch

```powershell
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\RedTeamAIToolkit\launch-console.ps1"
```

Then open the `Open:` URL the console prints, `http://127.0.0.1:8765/?token=<token>`. The token is new at each launch; the page keeps it in a session cookie.

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

Add `-RemoveEngagements` only if you also want to remove engagement workspaces.
