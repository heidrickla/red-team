"""Writes the UI's catalog fixtures from the real adapter catalog, or checks they are current.

Run from the repository root with the package importable:
    PYTHONPATH=src .venv/Scripts/python.exe ui/scripts/catalog_fixtures.py [--check]

It rewrites `tools`, `task_groups` and `working_target` in ui/src/api/fixtures/engagement.json (the rest
of that capture is kept) and all of ui/src/fields/fixtures/catalog-fields.json. Readiness is computed as
if no tool binary were installed and the console host were named redteam-console, so the fixtures do
not depend on the machine that writes them. --check exits 1 when either file differs.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from redteam_ai_toolkit import adapters, executors
from redteam_ai_toolkit.tools import ToolRegistry

UI = Path(__file__).resolve().parents[1]
ENGAGEMENT = UI / "src" / "api" / "fixtures" / "engagement.json"
CATALOG = UI / "src" / "fields" / "fixtures" / "catalog-fields.json"
CONSOLE_HOSTNAME = "redteam-console"


def _tools() -> list[dict[str, Any]]:
    # The writing machine's PATH must not leak into the fixtures: every binary counts as missing.
    executors.LocalExecutor.find = lambda self, binary: ""  # type: ignore[method-assign]
    tools = []
    for definition in ToolRegistry().list():
        entry = definition.to_json([])
        group = adapters.group(definition.name)
        entry["group"], entry["group_label"] = group["id"], group["label"]
        for host in entry["runtime"]["hosts"]:
            host["hostname"] = CONSOLE_HOSTNAME if host["kind"] == "console" else ""
        tools.append(entry)
    return tools


def _engagement(tools: list[dict[str, Any]]) -> dict[str, Any]:
    captured = json.loads(ENGAGEMENT.read_text(encoding="utf-8"))
    groups = [{"id": key, "label": label, "tools": [tool["name"] for tool in tools if tool["group"] == key]}
              for key, label in adapters.GROUPS]
    payload: dict[str, Any] = {}
    for key, value in captured.items():
        if key in {"task_groups", "working_target"}:
            continue
        if key == "tools":
            payload.update(tools=tools, task_groups=groups,
                           working_target=captured.get("working_target", captured["workflow"].get("current_target", "")))
        else:
            payload[key] = value
    return payload


def _catalog(tools: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "source": "ui/scripts/catalog_fixtures.py: tools[].runtime.fields of the adapter catalog",
        "tools": [{"name": tool["name"], "actions": tool["runtime"]["actions"], "fields": tool["runtime"]["fields"]}
                  for tool in tools],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 when a fixture is out of date")
    args = parser.parse_args()
    tools = _tools()
    stale = []
    for path, content in ((ENGAGEMENT, _engagement(tools)), (CATALOG, _catalog(tools))):
        text = json.dumps(content, indent=2, ensure_ascii=False) + "\n"
        if path.read_text(encoding="utf-8") != text:
            stale.append(path.name)
            if not args.check:
                path.write_text(text, encoding="utf-8", newline="\n")
    if stale:
        print(f"{'Out of date' if args.check else 'Rewrote'}: {', '.join(stale)}")
    return 1 if args.check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
