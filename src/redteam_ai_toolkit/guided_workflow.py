"""Evidence-backed coaching checkpoints, independent of model-generated text."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from redteam_ai_toolkit.models import Engagement


PHASES = ("scope", "tools", "evidence", "findings", "report")
LABELS = ("Scope", "Tools", "Evidence", "Findings", "Report")
TABS = ("tab-targets", "tab-tools", "tab-evidence", "tab-findings", "tab-reports")


@dataclass
class GuidedWorkflowState:
    objective: str = ""
    checkpoints: dict[str, str] = field(default_factory=dict)
    focus_phase: str = ""
    report_markdown: str = ""
    conversation: list[dict[str, str]] = field(default_factory=list)
    selected_target: str = ""
    report_evidence_ids: list[str] = field(default_factory=list)
    evidence_targets: dict[str, str] = field(default_factory=dict)
    redact_report_headers: bool = True

    def to_json(self) -> dict:
        return asdict(self)


def workflow_from_json(raw: dict | None) -> GuidedWorkflowState:
    raw = raw or {}
    return GuidedWorkflowState(
        objective=str(raw.get("objective", ""))[:2000],
        checkpoints={str(k): str(v) for k, v in raw.get("checkpoints", {}).items()},
        focus_phase=raw.get("focus_phase", "") if raw.get("focus_phase", "") in PHASES else "",
        report_markdown=str(raw.get("report_markdown", "")),
        conversation=[{"role": item["role"], "content": str(item.get("content", ""))[:1500]}
                      for item in raw.get("conversation", [])[-12:]
                      if isinstance(item, dict) and item.get("role") in {"user", "assistant"}],
        selected_target=str(raw.get("selected_target", "")),
        report_evidence_ids=list(dict.fromkeys(str(item) for item in raw.get("report_evidence_ids", []))),
        evidence_targets={str(k): str(v) for k, v in raw.get("evidence_targets", {}).items()},
        redact_report_headers=raw.get("redact_report_headers") is not False,
    )


def target_is_authorized(engagement: Engagement, value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
        if address.is_multicast or address.is_unspecified or "%" in value:
            return False
    except ValueError:
        return False
    def matches(entry):
        try:
            return address in ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False
    return (any(matches(item) for item in engagement.rules_of_engagement.allowed_assets)
            and not any(matches(item) for item in engagement.agent_controls.blocklist))


def target_choices(engagement: Engagement) -> list[str]:
    # Never enumerate a CIDR or infer that every inventory address is authorized.
    candidates = [*engagement.rules_of_engagement.allowed_assets,
                  *(asset.address for asset in engagement.attack_surface.assets),
                  engagement.guided_workflow.selected_target]
    return sorted({str(ipaddress.ip_address(value)) for value in candidates if target_is_authorized(engagement, value)})


def current_target(engagement: Engagement) -> str:
    selected = engagement.guided_workflow.selected_target
    if selected and target_is_authorized(engagement, selected):
        return str(ipaddress.ip_address(selected))
    # If a previously selected target was removed, require another explicit choice.
    choices = target_choices(engagement)
    return choices[0] if not selected and len(choices) == 1 else ""


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def workflow_signatures(engagement: Engagement) -> dict[str, str]:
    state = engagement.guided_workflow
    scope = _digest([state.objective, engagement.rules_of_engagement.to_json(),
                     engagement.agent_controls.allowlist, engagement.agent_controls.blocklist])
    evidence = _digest([scope, [item.to_json() for item in engagement.evidence],
                        [item.to_json() for item in engagement.evidence_artifacts], state.evidence_targets])
    findings = _digest([evidence, [item.to_json() for item in engagement.findings]])
    report = _digest([findings, engagement.name, engagement.operator,
                      engagement.attack_surface.to_json(), engagement.lab_safety.to_json(),
                      state.report_evidence_ids, state.redact_report_headers])
    return {"scope": scope, "evidence": evidence, "findings": findings, "report": report}


def workflow_snapshot(engagement: Engagement, runs: list[dict] | None = None) -> dict:
    state = engagement.guided_workflow
    signatures = workflow_signatures(engagement)
    checks = state.checkpoints
    evidence_ids = {item.id for item in engagement.evidence}
    unlinked = [item.id for item in engagement.findings
                if not item.evidence_ids or not set(item.evidence_ids) <= evidence_ids]
    # Reports and mapping suggestions alone are not discovery/validation results.
    collected = any(not {"report-builder", "mitre-attack"}.intersection(item.tags)
                    for item in engagement.evidence)
    conditions = [
        bool(state.objective.strip() and engagement.rules_of_engagement.allowed_assets and checks.get("scope") == signatures["scope"]),
        collected,
        bool(collected and checks.get("evidence") == signatures["evidence"]),
        bool(not unlinked and checks.get("findings") == signatures["findings"]),
        checks.get("generated_report") == signatures["report"] and checks.get("report") == signatures["report"],
    ]
    first_pending = next((index for index, done in enumerate(conditions) if not done), len(PHASES))
    index = first_pending
    if state.focus_phase in PHASES and PHASES.index(state.focus_phase) < index:
        index = PHASES.index(state.focus_phase)
    complete = index == len(PHASES)
    phase = "complete" if complete else PHASES[index]
    actions = []
    if not complete:
        actions.append({"label": f"Open {LABELS[index].lower()}", "tab": TABS[index]})
    if phase == "scope":
        if not state.objective:
            question = "What do you want to learn or validate? Tell me your objective, or use /objective followed by your goal."
        elif not engagement.rules_of_engagement.allowed_assets:
            question = "Which authorized IP addresses are in scope? Add them in Scope & targets or use /target <IP>. I will not infer permission from an address mentioned in conversation."
        else:
            targets = ", ".join(engagement.rules_of_engagement.allowed_assets[:4])
            question = f"Review the rules of engagement for {targets}. Confirm that the written scope and restrictions are correct before we choose a tool."
            actions.append({"label": "Confirm scope", "command": "/confirm-scope"})
    elif phase == "tools":
        active = next((run for run in runs or [] if run.get("status") in {"running", "paused", "approved", "pending"}), None)
        if active:
            question = f"{active['tool']} is {active['status']}. Review its inputs and status in Toolbelt. Approval remains a separate action; I will guide you to evidence when results are saved."
        else:
            question = "Choose a bounded discovery tool in Toolbelt, prepare its inputs, and review them before approving. You can also import or record existing results in Evidence. Which approach fits your objective?"
            actions.append({"label": "Use existing evidence", "tab": "tab-evidence"})
    elif phase == "evidence":
        question = f"You have {len(engagement.evidence)} saved evidence records. Review what they actually show, distinguish observations from assumptions, then confirm your review."
        actions.append({"label": "Evidence reviewed", "command": "/review-evidence"})
    elif phase == "findings":
        if unlinked:
            question = f"Findings {', '.join(unlinked[:4])} need valid evidence links. Link supporting evidence before confirming this review."
        elif engagement.findings:
            question = f"Review {len(engagement.findings)} findings: supporting evidence, impact, remediation, and validation status. A drafted finding is not automatically a confirmed vulnerability."
            actions.append({"label": "Findings reviewed", "command": "/review-findings"})
        else:
            question = "Do the reviewed results support a finding? Draft an evidence-linked finding, or explicitly record that there are no findings to report from this review."
            actions.append({"label": "No findings to report", "command": "/no-findings"})
    elif phase == "report":
        if checks.get("generated_report") != signatures["report"]:
            question = "Generate a fresh report from the reviewed evidence and findings. Then check its scope, limitations, and remediation notes before marking the review complete."
            actions.append({"label": "Generate report", "command": "/generate-report", "tab": "tab-reports"})
        else:
            question = "The current report has been generated. Read it in Reports, check its limitations, and confirm the report review. Completion does not mean the target is vulnerability-free."
            actions.append({"label": "Report reviewed", "command": "/review-report"})
    else:
        question = "The current review cycle is complete. Export the report, or go back to revisit a phase. New scope, evidence, or finding changes reopen the affected reviews. This is not a guarantee of security."
        actions.append({"label": "Open report", "tab": "tab-reports"})
    paused = engagement.agent_controls.frozen or engagement.agent_controls.stopped
    if paused:
        question = ("This engagement is stopped; guidance cannot advance."
                    if engagement.agent_controls.stopped else "Guidance is paused. Resume the engagement before continuing.")
        actions = [action for action in actions if "command" not in action]
    primary = next((action for action in actions if "command" in action), actions[0] if actions else None)
    if phase == "scope" and not state.objective:
        primary = {"label": "Set objective", "editor": "scope"}
    elif phase == "scope" and not engagement.rules_of_engagement.allowed_assets:
        primary = {"label": "Add authorized target", "editor": "scope"}
    elif phase == "tools" and not paused and not current_target(engagement):
        question = "Which in-scope IP should we work on? Select a Working target above or enter one from the authorized range. Local-file and import tasks can still be selected in Toolbelt."
        primary = {"label": "Choose working target", "editor": "context"}
    missing = (["Objective"] if not state.objective else []) + (["Authorized target"] if not engagement.rules_of_engagement.allowed_assets else [])
    return {
        "phase": phase, "phase_number": min(index + 1, 5), "label": "Review complete" if complete else LABELS[index],
        "objective": state.objective, "question": question, "actions": actions, "paused": paused,
        "primary_action": primary, "missing": missing,
        "current_target": current_target(engagement), "target_choices": target_choices(engagement),
        "target_ambiguous": not current_target(engagement) and bool(engagement.rules_of_engagement.allowed_assets),
        "tool_boundaries": {
            "tcp-connect": "Bounded TCP connect checks; open ports do not identify installed software.",
            "http-inspect": "HEAD response metadata only; no traffic capture, crawling, or redirect following.",
            "tls-inspect": "TLS handshake, certificate, and negotiated parameters; cannot decrypt application traffic.",
            "file-hash": "Hash a selected existing local file; does not upload or download it.",
            "other_tools": "Only integrations labeled run or import are operational; references and plans do not execute.",
        },
        "can_go_back": index > 0 and not paused, "complete": complete,
        "stages": [{"id": name, "label": LABELS[i], "status": "current" if i == index else "done" if i < first_pending else "upcoming"}
                   for i, name in enumerate(PHASES)],
    }


def apply_workflow_command(engagement: Engagement, command: str) -> None:
    """Record explicit human review only. Never approve, run tools, or modify scope."""
    state = engagement.guided_workflow
    snapshot = workflow_snapshot(engagement)
    if snapshot["paused"]:
        if command == "/workflow":
            return
        raise PermissionError(snapshot["question"])
    signatures = workflow_signatures(engagement)
    if command.startswith("/objective "):
        objective = command.removeprefix("/objective ").strip()
        if not objective or len(objective) > 2000:
            raise ValueError("Provide an objective of 1–2000 characters.")
        state.objective = objective
        state.focus_phase = ""
        return
    if command in {"/workflow", "/next"}:
        state.focus_phase = ""
        return
    if command == "/back":
        index = len(PHASES) if snapshot["complete"] else PHASES.index(snapshot["phase"])
        state.focus_phase = PHASES[max(0, index - 1)]
        return
    confirmations = {"/confirm-scope": "scope", "/review-evidence": "evidence", "/review-findings": "findings", "/no-findings": "findings", "/review-report": "report"}
    phase = confirmations.get(command)
    available = {action.get("command") for action in snapshot["actions"]}
    if not phase or command not in available:
        raise ValueError("Complete the current phase's prerequisites before confirming that review. " + snapshot["question"])
    state.checkpoints[phase] = signatures[phase]
    state.focus_phase = ""


def remember_conversation(engagement: Engagement, user: str, assistant: str) -> None:
    state = engagement.guided_workflow
    state.conversation = (state.conversation + [{"role": "user", "content": user[:1500]},
                                               {"role": "assistant", "content": assistant[:1500]}])[-12:]
