from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from redteam_ai_toolkit.adapters.base import counted
from redteam_ai_toolkit.attack import AttackRegistry, coverage_by_tactic, tactic_id, tactic_label
from redteam_ai_toolkit.cis import CisRegistry, coverage as cis_coverage
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.owasp import OwaspRegistry, coverage as owasp_coverage
from redteam_ai_toolkit.reporting import COLOURS, COULD_NOT_RUN, group_for, headline_for, level_for, published


_CREDENTIAL_HEADER = re.compile(
    r"(?i)^(?P<indent>[ \t]*)(?:[<>][ \t]+)?"
    r"(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-csrf-token|x-xsrf-token)[ \t]*:"
)


def _redact_report_headers(lines: list[str]) -> Iterator[str]:
    """Mask text HTTP header values and their indented continuation lines."""
    header_indent = None
    for line in lines:
        header = _CREDENTIAL_HEADER.match(line)
        if header:
            header_indent = len(header["indent"])
            yield f"{header[0]} [redacted]"
        elif header_indent is not None and line.strip() and len(line) - len(line.lstrip(" \t")) > header_indent:
            continue
        else:
            header_indent = None
            yield line


def dashboard_coverage(engagement: Engagement) -> dict[str, Any]:
    """Serialize framework coverage for the read-only web dashboard.

    Reuses the same coverage helpers as the Markdown report so the dashboard
    numbers and labels always match the generated report (single source of
    truth). Returns plain JSON: resolved technique/category/control labels the
    front-end cannot derive from the bare framework IDs stored on findings,
    plus covered/total denominators. Total by registry-universe size.
    """

    attack_registry = AttackRegistry()
    owasp_registry = OwaspRegistry()
    cis_registry = CisRegistry()

    tactic_map = coverage_by_tactic(engagement, attack_registry)
    attack_tactics: list[dict[str, Any]] = []
    covered_technique_ids: set[str] = set()
    for tactic in sorted(tactic_map, key=lambda item: tactic_id(item)):
        techniques = tactic_map[tactic]
        attack_tactics.append(
            {
                "id": tactic_id(tactic),
                "name": tactic_label(tactic),
                "techniques": [{"id": item.id, "name": item.name} for item in techniques],
            }
        )
        covered_technique_ids.update(item.id for item in techniques)

    owasp_categories = owasp_coverage(engagement, owasp_registry)
    cis_controls = cis_coverage(engagement, cis_registry)

    return {
        "attack": {
            "tactics": attack_tactics,
            "covered": len(covered_technique_ids),
            "total": len(attack_registry.list()),
        },
        "owasp": {
            "categories": [{"id": item.id, "name": item.name} for item in owasp_categories],
            "covered": len(owasp_categories),
            "total": len(owasp_registry.list()),
        },
        "cis": {
            "controls": [{"id": item.id, "name": item.name} for item in cis_controls],
            "covered": len(cis_controls),
            "total": len(cis_registry.list()),
        },
    }


def _cell(value: object) -> str:
    return str(value).replace("|", "/").replace("\r", " ").replace("\n", " ").strip()


def _color(level: str) -> str:
    """The color word the report prints; the outcome data keeps its "grey" value."""
    return {"grey": "gray"}.get(COLOURS[level], COLOURS[level])


def _order(labels: list[str], label: str) -> int:
    return labels.index(label) if label in labels else len(labels)


def _task_sections(engagement: Engagement, runs: list[dict[str, Any]] | None) -> dict[str, list[str]]:
    """The report sections built from tool runs: what leads, the task lists, and what closes the report."""
    from redteam_ai_toolkit import adapters

    audit = engagement.audit_log
    end = ["", "## Limitations", ""]
    end.extend([
        "- A colour is a reading of the tool's output, not a confirmed vulnerability; each needs analyst validation.",
        "- A green result covers only the target, ports and options that run used; it does not clear the host.",
        "- Tasks not chosen were not assessed, so their absence from the results says nothing about them.",
    ])
    if runs is None:
        end.append("- Tool run records were not supplied, so this report lists no task results.")
    end.extend(["", "## Audit Record", "", f"{len(audit)} audit events recorded for this engagement" + (" (last 50 listed)." if len(audit) > 50 else ".")])
    end.extend(
        f"- {event.get('timestamp', '')} {event.get('actor', '')} {event.get('action', '')}"
        + "".join(f" {key}={value}" for key, value in (event.get("details") or {}).items() if key in {"tool", "tool_action", "status", "host", "job_id"})
        for event in audit[-50:]
    )
    if runs is None:
        return {"attention": [], "tasks": [], "end": end}

    ordered = sorted(runs, key=lambda item: (item.get("created_at", ""), item.get("id", "")))
    # Only published runs are tasks run; prepared, queued, running and discarded runs are not in the report.
    rated = [(run, level_for(run)) for run in ordered if published(run)]
    failed = [run for run in ordered if run.get("status") in COULD_NOT_RUN]
    labels = [label for _, label in adapters.GROUPS]
    lead: list[str] = ["## Results Needing Attention", ""]
    flagged = [(run, level) for level, label in (("serious", "red"), ("attention", "amber")) for run, lvl in rated if lvl == level]
    for run, level in flagged:
        lead.append(f"- {_color(level)} {run['tool']} {run['action']} on {run.get('host') or 'console'}: {_cell(headline_for(run, level))}")
    if not flagged:
        lead.append("- No red or amber results.")
    open_findings = engagement.findings
    lead.append(f"- Findings: {len(open_findings)} (see Findings)" if open_findings else "- Findings: none recorded.")
    lead.append("")

    tasks: list[str] = ["", "## Tasks Run", "", "| Group | Task | Host | State | Color | Headline |", "|---|---|---|---|---|---|"]
    for run, level in sorted(rated, key=lambda pair: (_order(labels, group_for(pair[0]["tool"])), pair[0]["tool"])):
        tasks.append(
            f"| {group_for(run['tool'])} | {run['tool']} {run['action']} | {_cell(run.get('host') or 'console')} | {run.get('status', '')} "
            f"| {_color(level)} ({level}) | {_cell(headline_for(run, level))} |"
        )
    if not rated:
        tasks.append("| none | | | | | |")
    tasks.extend(["", "## Tasks That Could Not Run", ""])
    for run in failed:
        tasks.append(f"- {group_for(run['tool'])}: {run['tool']} {run['action']} on {run.get('host') or 'console'} ({run['status']}): {_cell(run.get('error') or 'no reason recorded')}")
    if not failed:
        tasks.append("- Every task that was started finished.")
    chosen = {run["tool"] for run, _ in rated} | {run["tool"] for run in failed}
    unchosen: dict[str, list[str]] = {}
    for tool in adapters.catalog():
        if tool.name not in chosen:
            unchosen.setdefault(group_for(tool.name), []).append(tool.name)
    tasks.extend(["", "## Tasks Not Run", "", "Catalog tools the operator did not choose; a task not chosen is not a fault.", ""])
    for group in [*labels, "Other"]:
        if group in unchosen:
            tasks.append(f"- {group}: {', '.join(unchosen[group])}")
    if not unchosen:
        tasks.append("- Every catalog tool was run.")
    return {"attention": lead, "tasks": tasks, "end": end}


def generate_markdown_report(engagement: Engagement, runs: list[dict[str, Any]] | None = None) -> str:
    """Markdown report. `runs` are the stored tool runs (LiveTools.list); None omits the task sections."""
    tasks = _task_sections(engagement, runs)
    lines: list[str] = [
        f"# {engagement.name} Security Report",
        "",
        f"Operator: {engagement.operator}",
        f"Environment: {engagement.rules_of_engagement.environment_profile.value}",
        "",
        "## Executive Summary",
        "",
        (
            f"The engagement currently tracks {counted(len(engagement.attack_surface.assets), 'asset')}, "
            f"{counted(len(engagement.attack_surface.discovery_notes), 'discovery note')}, "
            f"{counted(len(engagement.findings), 'finding')}, and {counted(len(engagement.evidence), 'evidence record')}."
        ),
        "",
    ]
    lines.extend(tasks["attention"])
    findings_at = len(lines)
    lines.extend(["## Attack Surface", ""])
    for asset in engagement.attack_surface.assets:
        lines.append(f"- {asset.id} {asset.name} ({asset.asset_type.value}) {asset.address}".strip())
        for service in asset.services:
            port = f":{service.port}" if service.port else ""
            lines.append(f"  - service: {service.protocol}{port} {service.name} {service.product}".strip())
        for endpoint in asset.endpoints:
            lines.append(f"  - endpoint: {endpoint.method} {endpoint.path}")
    lines.extend(["", "## Discoveries", ""])
    for note in engagement.attack_surface.discovery_notes:
        lines.append(f"- {note.id} {note.title} ({note.confidence.value}): {note.detail}")
    workflow = engagement.guided_workflow
    selected = set(workflow.report_evidence_ids)
    if selected:
        lines.extend(["", "## Selected Evidence", "", "Operator-selected observations; inclusion does not confirm a vulnerability.", ""])
        for evidence in engagement.evidence:
            if evidence.id not in selected:
                continue
            lines.extend([f"### {evidence.id} {evidence.title}", "", f"Source: {evidence.source}", ""])
            target = workflow.evidence_targets.get(evidence.id)
            if target:
                lines.extend([f"Target: {target}", ""])
            excerpt = evidence.content.splitlines()
            evidence_lines = _redact_report_headers(excerpt) if workflow.redact_report_headers else excerpt
            lines.extend("> " + line for line in evidence_lines)
            lines.append("")
    registry = AttackRegistry()
    owasp_registry = OwaspRegistry()
    cis_registry = CisRegistry()
    findings: list[str] = ["## Findings", ""]
    findings.extend([])
    for finding in engagement.findings:
        findings.extend(
            [
                f"### {finding.id} {finding.title}",
                "",
                f"- Severity: {finding.severity.value}",
                f"- Status: {finding.status.value if hasattr(finding.status, 'value') else finding.status}",
                f"- Summary: {finding.summary}",
                f"- Impact: {finding.impact}",
                f"- Remediation: {finding.remediation}",
                f"- Evidence: {', '.join(finding.evidence_ids) or 'None linked'}",
            ]
        )
        if finding.attack_technique_ids:
            labels = [
                registry.get(technique_id).label()
                if registry.contains(technique_id)
                else technique_id
                for technique_id in finding.attack_technique_ids
            ]
            findings.append(f"- ATT&CK: {'; '.join(labels)}")
        if finding.owasp_category_ids:
            owasp_labels = [
                owasp_registry.get(category_id).label()
                if owasp_registry.contains(category_id)
                else category_id
                for category_id in finding.owasp_category_ids
            ]
            findings.append(f"- OWASP: {'; '.join(owasp_labels)}")
        if finding.cis_control_ids:
            cis_labels = [
                cis_registry.get(control_id).label()
                if cis_registry.contains(control_id)
                else control_id
                for control_id in finding.cis_control_ids
            ]
            findings.append(f"- CIS: {'; '.join(cis_labels)}")
        findings.append("")
    lines[findings_at:findings_at] = [*findings, *tasks["tasks"]]
    lines.append("")
    coverage = coverage_by_tactic(engagement, registry)
    lines.extend(["## ATT&CK Coverage", ""])
    if coverage:
        for tactic in sorted(coverage, key=lambda item: tactic_id(item)):
            techniques = ", ".join(
                f"{technique.id} {technique.name}" for technique in coverage[tactic]
            )
            lines.append(f"- {tactic_id(tactic)} {tactic_label(tactic)}: {techniques}")
    else:
        lines.append("- No findings have confirmed ATT&CK technique mappings yet.")
    owasp_categories = owasp_coverage(engagement, owasp_registry)
    lines.extend(["", "## OWASP Top 10 Coverage", ""])
    if owasp_categories:
        for category in owasp_categories:
            lines.append(f"- {category.id} {category.name}")
    else:
        lines.append("- No findings have confirmed OWASP Top 10 mappings yet.")
    cis_controls = cis_coverage(engagement, cis_registry)
    lines.extend(["", "## CIS Controls Coverage", ""])
    if cis_controls:
        for control in cis_controls:
            lines.append(f"- {control.id} {control.name}")
    else:
        lines.append("- No findings have confirmed CIS Control mappings yet.")
    lines.extend(["", "## Hardening Themes", ""])
    for profile_question in [
        "Remove unnecessary exposed services.",
        "Enforce server-side authorization on every object and tenant boundary.",
        "Prefer managed cryptography and documented key lifecycle.",
        "Capture telemetry for simulated impact actions and validate alerting.",
    ]:
        lines.append(f"- {profile_question}")
    lines.extend(tasks["end"])
    return "\n".join(lines).rstrip() + "\n"
