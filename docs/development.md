# Development

How to build, test and change the Red Team AI Toolkit. Issues and pull requests are welcome; every change needs the checks below to pass.

## Layout

| Path | Holds |
| --- | --- |
| `src/redteam_ai_toolkit/` | the Python package: CLI, scope, managed runs, executors, adapters, sweeps, the console server |
| `src/redteam_ai_toolkit/static/dist/` | the built console, committed so the package needs no Node at install |
| `ui/` | the console's sources (React, Vite, Tailwind CSS); `ui/README.md` covers the build and the vendored components |
| `packaging/node/` | the execution-node provisioner, its tool pin files and the node manifest, shipped in the wheel as `redteam_ai_toolkit/node/` |
| `packaging/windows/`, `packaging/usb/` | the Windows and USB installer bundles |
| `contrib/` | an example sweep definition and the systemd units that run a sweep monthly |
| `scripts/` | release build and verification, and `verify_console.py` for checking the running console |
| `tests/` | the Python tests, with tool output fixtures under `tests/adapters/fixtures/` |

## Set up

Python 3.11 or newer runs the package; CI uses Python 3.12 and Node 22.

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]" "ruff==0.15.21" "pytest==9.2.0"
cd ui && npm ci
```

## Checks

These are the CI jobs' steps (`.github/workflows/ci.yml`); `gates.toml` lists the same checks for local use.

```bash
python -m ruff check src tests scripts
PYTHONPATH=src python -m pytest -q -p no:cacheprovider
PYTHONPATH=src python ui/scripts/catalog_fixtures.py --check
cd ui && npm run lint && npm run test && npm run build && git diff --exit-code -- ../src/redteam_ai_toolkit/static/dist
python scripts/build_release.py && python scripts/verify_release.py
```

- The built console is committed. After any change under `ui/`, run `npm run build` and commit `src/redteam_ai_toolkit/static/dist/`; `tests/test_static_ui.py` fails when `build-info.json` does not match the `ui/` sources.
- `ui/scripts/catalog_fixtures.py` regenerates the console's catalog fixtures from the adapter catalog; run it without `--check` after changing a tool's fields.
- `ui/src/airgap-theme` is a vendored copy of the airgap-theme package; the `theme-sync` gate checks it byte for byte against that package's release.
- Some executor tests start real processes. On a desktop session with a user systemd, unset `XDG_RUNTIME_DIR` so the executor uses a process group, as on a CI runner.

## Test data

Tests and fixtures use documentation values only: addresses from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849, names under `example.com`, `example` or `.test`, invented people, and the example access keys from the AWS documentation where a parser needs a key-shaped value. Never commit output from a real engagement.

## Checking the console

`scripts/verify_console.py build|serve|teardown <dir>` makes a throwaway engagement that scans only ports the script opened on `127.0.0.1`, serves the console on it, and removes exactly what it started. Use it to check a console change in a browser and to retake the screenshots in `docs/screenshots/` (1440 by 900, dark theme).

## Commits

Commit messages follow Conventional Commits (`type(scope): description`, for example `fix(sweep): skip an excluded address`). Keep files LF-terminated.
