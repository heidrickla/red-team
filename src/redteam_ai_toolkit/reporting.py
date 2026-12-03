from __future__ import annotations

from typing import Any

from redteam_ai_toolkit.models import Engagement, Finding, Severity


def draft_finding(
    engagement: Engagement,
    title: str,
    severity: Severity,
    evidence_ids: list[str],
) -> Finding:
    evidence_titles = [
        evidence.title for evidence in engagement.evidence if evidence.id in set(evidence_ids)
    ]
    evidence_summary = ", ".join(evidence_titles) if evidence_titles else "provided evidence"

    return Finding(
        id=engagement.next_finding_id(),
        title=title,
        severity=severity,
        summary=f"During authorized testing, the operator observed {evidence_summary}.",
        impact="Impact requires analyst validation based on affected asset criticality and exploitability.",
        remediation="Validate the condition, remove unnecessary exposure, harden configuration, and retest.",
        evidence_ids=evidence_ids,
    )


LEVELS = ("ok", "attention", "serious", "info", "unavailable")
COLOURS = {"ok": "green", "attention": "amber", "serious": "red", "info": "grey", "unavailable": "amber"}
# An adapter's outcome names its colour (adapters.base.OUTCOME_LEVELS); grey means it could not be rated.
OUTCOME_LEVELS = {"green": "ok", "amber": "attention", "red": "serious", "grey": "info"}
# Run states that mean the run ended without a usable result.
COULD_NOT_RUN = ("failed", "cancelled", "interrupted")
_SERIOUS = {"high", "critical"}
_ATTENTION = {"low", "medium", "moderate", "unknown"}


def group_for(tool: str) -> str:
    """The label of the task group a tool is listed under (adapters.GROUPS), or "Other" outside the catalog."""
    from redteam_ai_toolkit import adapters  # adapters.native imports the report generator, which imports this

    try:
        return adapters.group(tool)["label"]
    except ValueError:
        return "Other"


def published(run: dict[str, Any]) -> bool:
    """A run whose output was published as evidence; only these are tasks run."""
    return run.get("status") == "completed" and bool(run.get("evidence_id"))


def _count(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, (list, tuple)):
        return len(value)
    return None


def _severity_level(counts: Any) -> str | None:
    """serious, attention or ok from a {severity: count} mapping; None when it is not one."""
    if not isinstance(counts, dict):
        return None
    present = {str(key).casefold() for key, value in counts.items() if (_count(value) or 0) > 0}
    if present & _SERIOUS:
        return "serious"
    return "attention" if present & _ATTENTION else "ok"


def level_for(run: dict[str, Any]) -> str:
    """ok, attention, serious, info or unavailable for one stored run.

    Reads the adapter's result["outcome"] ({level: green|amber|red|grey, headline}) when present;
    runs stored without one fall back to counts in the result. A run that did not complete, or
    whose result has nothing recognisable, is unavailable: unknown is never ok.
    """
    if run.get("status") != "completed":
        return "unavailable"
    result = run.get("result")
    if not isinstance(result, dict):
        return "unavailable"
    outcome = result.get("outcome")
    if outcome is not None:
        level = outcome.get("level") if isinstance(outcome, dict) else outcome
        level = OUTCOME_LEVELS.get(level, level) if isinstance(level, str) else ""
        return level if level in LEVELS else "unavailable"
    levels: list[str] = []
    ports = _count(result.get("open_ports"))
    if ports is not None:
        levels.append("attention" if ports else "ok")
    for counts in (result.get("by_severity"), (result.get("summary") or {}).get("by_severity") if isinstance(result.get("summary"), dict) else None):
        found = _severity_level(counts)
        if found:
            levels.append(found)
    matches = _count(result.get("matches"))
    if matches == 0 and not levels:
        levels.append("ok")
    by_risk = _severity_level({key: value for key, value in (result.get("by_risk") or {}).items() if str(key).casefold() != "informational"}) if isinstance(result.get("by_risk"), dict) else None
    if by_risk:
        levels.append(by_risk)
    elif _count(result.get("alert_count")) == 0:
        levels.append("ok")
    summary = result.get("summary")
    if isinstance(summary, dict):
        for key in ("vulnerabilities", "misconfigurations"):
            found = _severity_level(summary.get(key))
            if found:
                levels.append(found)
        if (_count(summary.get("secrets")) or 0) > 0:
            levels.append("serious")
    for row in result.get("evidence") or []:
        if isinstance(row, dict) and str(row.get("severity", "")).casefold() in _SERIOUS:
            levels.append("serious")
    if not levels:
        return "unavailable"
    return "serious" if "serious" in levels else "attention" if "attention" in levels else "ok"


def headline_for(run: dict[str, Any], level: str) -> str:
    """One line for a run: the outcome's headline, the failure reason, or the counts found."""
    if run.get("status") in COULD_NOT_RUN:
        return str(run.get("error") or run["status"])
    result = run.get("result") if isinstance(run.get("result"), dict) else {}
    outcome = result.get("outcome")
    if isinstance(outcome, dict) and outcome.get("headline"):
        return str(outcome["headline"])
    if run.get("status") != "completed":
        return str(run.get("status", ""))
    if level == "unavailable":
        return "Result not rated."
    parts: list[str] = []
    ports = _count(result.get("open_ports"))
    if ports is not None:
        parts.append(f"{ports} open ports")
    for label, counts in (("matches", result.get("by_severity")), ("alerts", result.get("by_risk"))):
        if isinstance(counts, dict) and counts:
            parts.append(f"{label}: " + ", ".join(f"{key} {value}" for key, value in counts.items()))
    summary = result.get("summary")
    if isinstance(summary, dict):
        for key in ("vulnerabilities", "misconfigurations", "by_severity"):
            counts = summary.get(key)
            if isinstance(counts, dict) and counts:
                parts.append(f"{key.replace('_', ' ')}: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
        if (_count(summary.get("secrets")) or 0) > 0:
            parts.append(f"{summary['secrets']} secrets")
    return "; ".join(parts) or {"ok": "Nothing found.", "info": "Informational."}.get(level, "")
