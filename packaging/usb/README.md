# Red Team AI Toolkit USB Installer

This bundle is intended for copying to a USB drive or an offline lab share. It installs the toolkit from the included wheel without reaching out to PyPI for the toolkit package.

## Requirements

- Windows PowerShell
- Python 3.11 or newer already installed on the target machine

This bundle does not include Python itself.

## Install from USB/offline media

```powershell
powershell -ExecutionPolicy Bypass -File .\install-from-usb.ps1
```

## Launch after install

```powershell
powershell -ExecutionPolicy Bypass -File .\launch-console.ps1
```

Then open the `Open:` URL the console prints, `http://127.0.0.1:8765/?token=<token>`. The token is new at each launch; the page keeps it in a session cookie.

## Notes

- Engagement workspaces default to `%USERPROFILE%\Documents\RedTeamEngagements`.
- The installer creates a per-user virtual environment under `%LOCALAPPDATA%\RedTeamAIToolkit`.
- Copy the entire extracted USB bundle, including the `wheels` folder.
