"""Read bounded local audit reports for the estate sweep."""

from __future__ import annotations

import argparse
import json
import re
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

TOOLS = {"osquery", "ubuntu-security", "lynis", "conftest"}
MAX_REPORT_BYTES = 4 * 1024 * 1024
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")


def _json(path: Path) -> Any:
    with path.open("rb") as stream:
        content = stream.read(MAX_REPORT_BYTES + 1)
    if len(content) > MAX_REPORT_BYTES:
        raise ValueError("report exceeds the size limit")
    return json.loads(content)


def _number(value: Any) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("invalid report count")
    return value


def _text(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("invalid finding text")
    return " ".join(value.split())[:250]


def _osquery(report: Any) -> tuple[str, list[str]]:
    if not isinstance(report, list) or not report:
        raise ValueError("empty or invalid inventory")
    for package in report:
        _text(package["name"])
        _text(package["version"])
    return f"Recorded {len(report)} installed package versions.", []


def _ubuntu(report: Any) -> tuple[str, list[str]]:
    summary = report["summary"]
    installed = _number(summary["num_installed_packages"])
    reboot_required = summary["reboot_required"]
    if not installed or (type(reboot_required) is not bool and reboot_required not in ("yes", "no")):
        raise ValueError("invalid Ubuntu security summary")
    updates = _number(summary["num_standard_security_updates"])
    findings = [f"{updates} standard security updates pending."] if updates else []
    if reboot_required is True or reboot_required == "yes":
        findings.append("A reboot is required to finish applying updates.")
    return f"Checked {installed} packages using local Ubuntu package metadata.", findings


def _lynis(report: Any) -> tuple[str, list[str]]:
    if not isinstance(report, str) or not re.search(r"^lynis_version=.+$", report, re.MULTILINE):
        raise ValueError("invalid Lynis report")
    count = re.search(r"^lynis_tests_done=([1-9][0-9]*)$", report, re.MULTILINE)
    if count is None:
        raise ValueError("no completed Lynis tests")
    findings = []
    for line in report.splitlines():
        field, _, value = line.partition("=")
        if field in {"warning[]", "suggestion[]"}:
            control, _, message = value.partition("|")
            if not IDENTIFIER.fullmatch(control):
                raise ValueError("invalid Lynis control identifier")
            # Fields after the message hold links and environment-specific data.
            findings.append(f"{control}: {_text(message.partition('|')[0])}")
    return f"Lynis completed {count[1]} local hardening checks.", sorted(set(findings))


def _conftest(report: Any) -> tuple[str, list[str]]:
    if not isinstance(report, list) or not report:
        raise ValueError("empty or invalid policy report")
    passed = skipped = 0
    findings = []
    for result in report:
        passed += _number(result.get("successes", 0))
        skipped += len(result.get("exceptions", []))
        for key in ("failures", "warnings"):
            findings.extend(_text(item["msg"]) for item in result.get(key, []))
    if not passed and not findings:
        raise ValueError("no policy checks evaluated")
    return f"{passed} policy checks passed, {skipped} exceptions.", sorted(set(findings))


PARSERS = {"osquery": _osquery, "ubuntu-security": _ubuntu, "lynis": _lynis, "conftest": _conftest}


def load_checks(manifest: Path, now: datetime) -> list[dict[str, Any]]:
    """Read expected reports once. Missing, stale and invalid evidence is visible."""
    try:
        checks = tomllib.loads(manifest.read_text(encoding="utf-8"))["check"]
        if not isinstance(checks, list) or not checks:
            raise ValueError("empty check manifest")
    except (OSError, TypeError, ValueError, KeyError):
        return [{"asset": "Estate", "tool": "manifest", "status": "unavailable",
                 "detail": "Check manifest is missing or invalid.", "findings": []}]

    directory = manifest.parent.resolve()
    rows = []
    for check in checks:
        try:
            asset, tool, name = check["asset"], check["tool"], check["report"]
            age = _number(check.get("max_age_hours", 168))
            if not (IDENTIFIER.fullmatch(asset) and tool in TOOLS and IDENTIFIER.fullmatch(name) and 0 < age <= 744):
                raise ValueError("invalid check manifest entry")
        except (KeyError, TypeError, ValueError):
            rows.append({"asset": "Estate", "tool": "manifest", "status": "invalid",
                         "detail": "Check manifest entry is invalid.", "findings": []})
            continue

        row: dict[str, Any] = {"asset": asset, "tool": tool, "status": "unavailable",
                               "detail": "Report was not collected.", "findings": []}
        rows.append(row)
        try:
            report = directory / name
            if report.is_symlink():
                raise ValueError("report is a symlink")
            if not report.is_file():
                continue
            envelope = _json(report)
            if envelope.get("status") == "unavailable":
                continue
            captured = datetime.fromisoformat(envelope["captured_at"])
            if captured.tzinfo is None or captured > now:
                raise ValueError("invalid capture time")
            if now - captured > timedelta(hours=age):
                row.update(status="stale", detail="Report is older than its configured limit.")
                continue
            detail, findings = PARSERS[tool](envelope["data"])
            row.update(status="findings" if findings else "reviewed", detail=detail, findings=findings)
        except OSError:
            continue
        except (AttributeError, KeyError, TypeError, ValueError):
            row.update(status="invalid", detail="Report could not be verified.")
    return rows


def report_lines(rows: list[dict[str, Any]]) -> list[str]:
    def escape(text: str) -> str:
        return re.sub(r"([\\`*_<>\[\]])", r"\\\1", text)

    lines = ["## Host and configuration checks", ""]
    for row in rows:
        lines.append(f"- {row['asset']} / {row['tool']} ({row['status']}). {escape(row['detail'])}")
        lines.extend(f"  - {escape(finding)}" for finding in row["findings"])
    return [*lines, ""]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    print("\n".join(report_lines(load_checks(args.manifest, datetime.now(timezone.utc)))))


if __name__ == "__main__":
    main()
