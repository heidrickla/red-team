"""OWASP ZAP: the passive baseline scan in a container, and import of its saved JSON report."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from redteam_ai_toolkit.adapters.base import (Adapter, Field, FieldKind, PublishContext, Task, counted, import_adapter,
                                              outcome, severity_level)
from redteam_ai_toolkit.executors import Output, ProcessSpec
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="owasp-zap",
        category=ToolCategory.WEB,
        risk=ToolRisk.NOISY,
        summary="Runs ZAP's passive baseline scan, a short spider and passive rules, against one in-scope HTTP origin in the pinned container.",
        command_templates=["zap-baseline.py -t <url> -J <output.json>"],
        prerequisites=["In-scope origin", "Container runtime with the pinned ZAP image on the node"],
        evidence_outputs=["Alerts by risk and plugin", "JSON report", "HTML report"],
        safety_notes=["Passive baseline only: a short spider and passive rules; no active scan, no AJAX spider."],
        actions=("run", "import"),
    ),
)
# Pinned in packaging/node/tools/owasp-zap.toml; the node must already hold this exact image.
IMAGE = "ghcr.io/zaproxy/zaproxy:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"
# zap-baseline.py writes -J/-r under /zap/wrk, so the run directory is mounted there; the image runs as uid 1000.
CONTAINER_DIR = "/zap/wrk"
CONTAINER_USER = "1000"
MAX_MINUTES = 10
# -T bounds ZAP startup plus the passive-scan wait; the step timeout adds the spider minutes and a report margin.
WAIT_MINUTES = 4
STARTUP_SECONDS = 360
RISKS = {"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}
MAX_ALERTS = 200


def _processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    minutes = job["options"]["minutes"]
    args = ("zap-baseline.py", "-t", job["options"]["origin"], "-J", "zap.json", "-r", "zap.html",
            "-m", str(minutes), "-T", str(WAIT_MINUTES), "-I", "-s")
    outputs = (Output("zap.json"), Output("zap.html", required=False))
    return (ProcessSpec(args, image=IMAGE, outputs=outputs, timeout=minutes * 60 + STARTUP_SECONDS,
                        ok_exit_codes=frozenset({0, 2}), container_dir=CONTAINER_DIR, container_user=CONTAINER_USER),)


def summarize(path: Path) -> dict[str, Any]:
    """Alerts grouped by risk and plugin id from a ZAP JSON report; instances are counted, not copied."""
    report = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("site"), list):
        raise ValueError("Not a ZAP JSON report: no site list.")
    alerts: list[dict[str, Any]] = []
    for site in report["site"]:
        for alert in site.get("alerts", []) if isinstance(site, dict) else []:
            risk = RISKS.get(str(alert.get("riskcode")), "Unknown")
            alerts.append({"site": site.get("@name", ""), "plugin_id": str(alert.get("pluginid", "")),
                           "name": str(alert.get("name") or alert.get("alert", "")), "risk": risk,
                           "confidence": str(alert.get("confidence", "")),
                           "instances": int(alert.get("count") or len(alert.get("instances", [])))})
    order = list(RISKS.values())[::-1]
    alerts.sort(key=lambda item: (order.index(item["risk"]) if item["risk"] in order else len(order), item["plugin_id"]))
    by_risk = Counter(item["risk"] for item in alerts)
    return {"zap_version": str(report.get("@version", "")), "alert_count": len(alerts),
            "by_risk": {risk: by_risk[risk] for risk in [*order, "Unknown"] if by_risk[risk]},
            "alerts": alerts[:MAX_ALERTS], "alerts_truncated": max(0, len(alerts) - MAX_ALERTS)}


def _rating(baseline: dict[str, Any], place: str) -> dict[str, str]:
    by_risk = baseline["by_risk"]
    level = severity_level(by_risk)
    if not by_risk:
        return outcome("green", f"ZAP raised no alert {place}.")
    if level == "green":
        return outcome("green", f"{counted(baseline['alert_count'], 'informational alert')} {place}.")
    # by_risk runs from High down to Informational, then Unknown.
    worst = next(risk for risk in by_risk if risk != "Informational")
    return outcome(level, f"{counted(baseline['alert_count'], 'ZAP alert')} {place}, the highest {worst.lower()}.")


def _parse(context: PublishContext) -> dict[str, Any]:
    origin, baseline = context.options["origin"], summarize(context.run_dir / "zap.json")
    return {"origin": origin, "baseline": baseline, "outcome": _rating(baseline, f"on {origin}")}


def import_zap_json(engagement: Any, path: Path) -> dict[str, Any]:
    return summarize(path)


ADAPTERS = (
    Adapter("owasp-zap", "run",
            fields=(Field("origin", FieldKind.ORIGIN, "Target origin"),
                    Field("minutes", FieldKind.INT, "Spider minutes", required=False, default="2",
                          minimum=1, maximum=MAX_MINUTES)),
            network=True, processes=_processes, images=(IMAGE,), parse=_parse, followups=False),
    import_adapter("owasp-zap", lambda context, path: import_zap_json(context.engagement, path), ".json",
                   rate=lambda context, path, summary: _rating(summary, "in the import"),
                   task=Task("import", "Review a scanner export", "Analyze an existing local output file; does not launch a scanner.")),
)
