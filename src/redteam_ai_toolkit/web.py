from __future__ import annotations

import argparse
import json
import re
import secrets
import socket
import time
from dataclasses import asdict, dataclass, replace
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse, parse_qs

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.adapters.imports import IMPORT_KINDS
from redteam_ai_toolkit.admin import AdminAuthority, assert_admin
from redteam_ai_toolkit.ai import (
    AiProviderType,
    OllamaInstance,
    check_ollama_health,
    discover_ollama_models,
    next_ollama_id,
    validate_ollama_url,
)
from redteam_ai_toolkit.artifacts import EvidenceArtifact, next_artifact_id, sha256_file
from redteam_ai_toolkit.approval_workflow import ApprovalWorkflow
from redteam_ai_toolkit.attack_paths import AttackPathPlanner
from redteam_ai_toolkit.audit import AuditEvent, utc_now
from redteam_ai_toolkit.assistant import ScopeAwareAssistant
from redteam_ai_toolkit.chat_fields import extract_chat_fields
from redteam_ai_toolkit.workflow_actions import (
    SCOPE_COMMANDS,
    AuditRow,
    mutate_authorization,
    run_controls_command,
    run_scope_command,
    save_workflow_card,
    scope_entry,
    set_admin_authority,
    set_autonomy_mode,
    set_environment_profile,
    set_operating_mode,
)
from redteam_ai_toolkit.crypto import CryptoRegistry, CryptoReviewPlanner
from redteam_ai_toolkit import executors
from redteam_ai_toolkit.execution_nodes import (
    HEALTH_HISTORY,
    ExecutionNode,
    NodeHealthChecker,
    NodeStatus,
    RunnerType,
    next_node_id,
    pin_host_key,
)
from redteam_ai_toolkit.exploration import ExploratoryPlanner
from redteam_ai_toolkit.inventory import DiscoveryConfidence, DiscoveryNote, Endpoint, Persona, Service
from redteam_ai_toolkit.knowledge_graph import KnowledgeGraphBuilder
from redteam_ai_toolkit.lab_safety import LabSafetyPlan
from redteam_ai_toolkit.identity_diff import compare as compare_exchanges
from redteam_ai_toolkit import case_judge, cases, mcp_server, retest
from redteam_ai_toolkit.autonomy import reset_budget
from redteam_ai_toolkit.llm_pool import controller_for, workspace_reviewer
from redteam_ai_toolkit.autonomy import status as autonomy_status
from redteam_ai_toolkit.intercept import InterceptRule, JudgeConfig, check_rules, evaluate
from redteam_ai_toolkit.notifications import NotificationChannel, dispatch, finding_event, notify_finding
from redteam_ai_toolkit.oast import OastStore
from redteam_ai_toolkit.oversight import oversight_snapshot
from redteam_ai_toolkit.repeater import RepeaterRequest
from redteam_ai_toolkit.repeater import send as repeater_send
from redteam_ai_toolkit.traffic import TrafficStore
from redteam_ai_toolkit.models import AutonomyMode, Engagement, EnvironmentProfile, OperatingMode
from redteam_ai_toolkit.models import Evidence, FindingStatus, Severity
from redteam_ai_toolkit.profiling import LabTargetProfiler
from redteam_ai_toolkit.report_generator import dashboard_coverage, generate_markdown_report
from redteam_ai_toolkit.reporting import draft_finding
from redteam_ai_toolkit.runbooks import RunbookRegistry
from redteam_ai_toolkit.scenarios import ScenarioRegistry, seed_scenario
from redteam_ai_toolkit.scope import TargetKind
from redteam_ai_toolkit.storage import engagement_transaction, load_engagement, save_engagement, locked_workspace
from redteam_ai_toolkit.live_tools import ACTIVE, LiveTools, ToolInterrupted, import_outcome
from redteam_ai_toolkit.guided_workflow import (
    apply_workflow_command,
    current_target,
    remember_conversation,
    workflow_signatures,
    workflow_snapshot,
)
from redteam_ai_toolkit.test_cases import TestCaseGenerator, TestCaseStatus
from redteam_ai_toolkit.tools import ToolPlanner, ToolRegistry


@dataclass(frozen=True)
class ChatResponse:
    mode: str
    summary: str
    next_steps: list[str]
    warnings: list[str]
    candidate_commands: list[str]
    workflow: dict[str, Any] | None = None
    field_drafts: dict[str, Any] | None = None

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


_GUIDE_ALIASES = {
    "next": "/next", "continue": "/next", "what next": "/next", "what's next": "/next",
    "what should i do next": "/next", "next phase": "/next", "back": "/back", "previous phase": "/back",
    "guide me": "/workflow", "walk me through": "/workflow", "where are we": "/workflow",
    "hello": "/workflow", "hi": "/workflow", "start": "/workflow",
    "ok": "/next", "okay": "/next", "yes": "/next", "done": "/next", "proceed": "/next",
    "ok, proceed": "/next", "okay, proceed": "/next", "go ahead": "/next", "sure": "/next", "approved": "/next",
    "scope confirmed": "/confirm-scope", "i reviewed the evidence": "/review-evidence",
    "i reviewed the findings": "/review-findings", "no findings to report": "/no-findings",
    "i reviewed the report": "/review-report",
}
_GUIDE_COMMANDS = {"/workflow", "/next", "/back", "/confirm-scope", "/review-evidence", "/review-findings", "/no-findings", "/review-report"}
# Free-form execution paths retired in 0.7.0; execution happens only through managed runs.
RETIRED_CHAT_ANSWER = ("was retired in 0.7.0: prepare a managed run with /prepare-tool <tool> {\"field\": \"value\"}, "
                       "review it, then /approve <run-id> or /start-tool <run-id>.")
RETIRED_CHAT_COMMANDS = dict.fromkeys(("/plan-exec", "/run-command", "/request-approval", "/request-approval-import",
                                       "/execute-approved", "/execute-approved-import"), RETIRED_CHAT_ANSWER)
# A node registered without a pinned host key and key file could never run anything.
RETIRED_CHAT_COMMANDS["/add-kali"] = ("was retired in 0.7.0: add the node with its host key and key file on the Nodes "
                                      "page or with the CLI add-node, then /check-node <node-id>.")


def handle_chat_message(workspace: Path, message: str) -> ChatResponse:
    cleaned = message.strip()
    command = _GUIDE_ALIASES.get(cleaned.lower().rstrip("?! ."), cleaned)
    if command in _GUIDE_COMMANDS or command.startswith("/objective "):
        response = _handle_guided_command(workspace, command)
    else:
        response = _handle_chat_message(workspace, cleaned)
    engagement = load_engagement(workspace)
    drafts = None
    if (response.mode in {"recommendation", "workflow"} and command not in _GUIDE_COMMANDS and
            not (engagement.agent_controls.frozen or engagement.agent_controls.stopped)):
        drafts = extract_chat_fields(cleaned)
        if command.startswith("/objective "):
            drafts = extract_chat_fields("Objective: " + command.removeprefix("/objective "))
    return replace(response, workflow=workflow_snapshot(engagement, LiveTools(workspace).list()), field_drafts=drafts)


class WorkflowPaused(PermissionError):
    """A workflow command while the engagement is frozen or stopped; the message is the workflow's question."""


@locked_workspace
def run_workflow_command(workspace: Path, command: str, *, chat: bool = False) -> dict[str, Any]:
    """Apply one checkpoint command (the chat's /next, /confirm-scope ... or /objective <text>); returns the snapshot."""
    if command not in _GUIDE_COMMANDS and not command.startswith("/objective "):
        raise ValueError(f"Unknown workflow command; use one of {', '.join(sorted(_GUIDE_COMMANDS))} or /objective <text>.")
    engagement = load_engagement(workspace)
    if engagement.agent_controls.frozen or engagement.agent_controls.stopped:
        raise WorkflowPaused(workflow_snapshot(engagement)["question"])
    if command.startswith("/confirm-") or command in {"/review-evidence", "/review-findings", "/no-findings", "/review-report"}:
        assert_admin(engagement.admin_authority, engagement.operator, "workflow review confirmation")
    before = engagement.guided_workflow.to_json()
    apply_workflow_command(engagement, command)
    snapshot = workflow_snapshot(engagement, LiveTools(workspace).list())
    if engagement.guided_workflow.to_json() != before:
        if chat:
            remember_conversation(engagement, command, f"{snapshot['label']}: {snapshot['question']}")
        engagement.audit_log.append(AuditEvent.create("chat-workflow" if chat else "workflow-command", engagement.operator,
                                                      command=command, phase=snapshot["phase"]).to_json())
        save_engagement(workspace, engagement)
    return snapshot


def workflow_command(workspace: Path, command: str) -> dict[str, Any]:
    """POST /api/workflow-command: a checkpoint or a typed scope command; a refused scope entry answers ok: false."""
    if command.partition(" ")[0] in SCOPE_COMMANDS:
        result = run_scope_command(workspace, command)
        if not result["ok"]:
            return result
        engagement = load_engagement(workspace)
        snapshot = workflow_snapshot(engagement, LiveTools(workspace).list())
    else:
        snapshot = run_workflow_command(workspace, command)
        engagement = load_engagement(workspace)
        result = {"ok": True, "message": f"{snapshot['label']}: {snapshot['question']}"}
    return {**result, "workflow": snapshot, "engagement": engagement.to_json()}


def _handle_guided_command(workspace: Path, command: str) -> ChatResponse:
    try:
        snapshot = run_workflow_command(workspace, command, chat=True)
    except WorkflowPaused as exc:
        return ChatResponse("workflow-paused", str(exc), [], [], [])
    except ValueError as exc:
        return ChatResponse("workflow", str(exc), [], [], [])
    return ChatResponse("workflow", f"{snapshot['label']}: {snapshot['question']}", [], [], [])


@locked_workspace
def _prepare_guided_conversation(workspace: Path, message: str) -> Engagement:
    engagement = load_engagement(workspace)
    if engagement.agent_controls.frozen or engagement.agent_controls.stopped:
        return engagement
    mapped = extract_chat_fields(message)
    explicit_goal = next((item["value"] for item in mapped["updates"] if item["field"] == "scope.objective"), "")
    # A bare target, server URL, or evidence draft is not an engagement objective.
    objective = explicit_goal or (message[:2000] if not mapped["updates"] and not mapped["notices"] else "")
    if objective and not engagement.guided_workflow.objective and not message.endswith("?") and not message.startswith("/"):
        engagement.guided_workflow.objective = objective
        engagement.audit_log.append(AuditEvent.create("chat-workflow-objective", engagement.operator, objective=objective).to_json())
        save_engagement(workspace, engagement)
    return engagement


@locked_workspace
def _remember_guided_conversation(workspace: Path, message: str, summary: str) -> None:
    # Re-read after inference, which must not hold a lock that would delay Freeze/Stop.
    engagement = load_engagement(workspace)
    if engagement.agent_controls.frozen or engagement.agent_controls.stopped:
        return
    remember_conversation(engagement, message, summary)
    engagement.audit_log.append(AuditEvent.create("chat-recommend-next-steps", engagement.operator, operator_goal=message).to_json())
    save_engagement(workspace, engagement)


@locked_workspace
def _generate_guided_report(workspace: Path) -> ChatResponse:
    engagement = load_engagement(workspace)
    if engagement.agent_controls.frozen or engagement.agent_controls.stopped:
        return ChatResponse("workflow-paused", workflow_snapshot(engagement)["question"], [], [], [])
    report = generate_markdown_report(engagement, LiveTools(workspace).list(limit=None))
    engagement.guided_workflow.report_markdown = report
    engagement.guided_workflow.checkpoints["generated_report"] = workflow_signatures(engagement)["report"]
    engagement.audit_log.append(AuditEvent.create("chat-generate-report", engagement.operator, report_length=len(report)).to_json())
    save_engagement(workspace, engagement)
    return ChatResponse("report", "Generated Markdown report preview.", report.splitlines(), [], [])


def _paused_chat(engagement: Engagement) -> ChatResponse | None:
    """The chat's answer while the engagement is stopped or frozen; None while it may act."""
    if engagement.agent_controls.stopped:
        return ChatResponse(
            mode="stopped",
            summary="Agent actions are stopped for this engagement.",
            next_steps=["Create or load another engagement to continue active workflows."],
            warnings=["Stop is terminal for this engagement's action workflow."],
            candidate_commands=[],
        )

    if engagement.agent_controls.frozen:
        return ChatResponse(
            mode="frozen",
            summary="Agent actions are frozen.",
            next_steps=["Use /resume or the Resume button to continue."],
            warnings=["No planning, steering, profiling, or test generation will run while frozen."],
            candidate_commands=[],
        )
    return None


@locked_workspace
def _record_chat_command(workspace: Path, cleaned: str) -> ChatResponse | None:
    """The chat commands that only record into the engagement: load, gate, change and save in one transaction."""
    engagement = load_engagement(workspace)
    paused = _paused_chat(engagement)
    if paused is not None:
        return paused

    if cleaned.startswith("/add-ollama "):
        parts = cleaned.split(maxsplit=3)
        if len(parts) < 3:
            return ChatResponse(
                "ai-settings",
                "Use /add-ollama <url> <model> [name].",
                [],
                [],
                [],
            )
        _, base_url, model, *rest = parts
        name = rest[0] if rest else f"Ollama {base_url}"
        instance = OllamaInstance(
            id=next_ollama_id(engagement.ai_settings),
            name=name,
            base_url=validate_ollama_url(base_url),
            default_model=model,
            enabled=True,
        )
        engagement.ai_settings.ollama_instances.append(instance)
        if not engagement.ai_settings.default_ollama_instance_id:
            engagement.ai_settings.default_ollama_instance_id = instance.id
            engagement.ai_settings.provider_type = AiProviderType.OLLAMA
        engagement.audit_log.append(
            AuditEvent.create(
                "chat-add-ollama",
                engagement.operator,
                ollama_id=instance.id,
                base_url=instance.base_url,
                model=instance.default_model,
            ).to_json()
        )
        save_engagement(workspace, engagement)
        return ChatResponse(
            mode="ai-settings",
            summary=f"Registered Ollama instance {instance.id}: {instance.name}.",
            next_steps=[f"Provider: {engagement.ai_settings.provider_type.value}", f"Model: {instance.default_model}"],
            warnings=[],
            candidate_commands=[],
        )

    if cleaned.startswith("/use-ollama "):
        ollama_id = cleaned.removeprefix("/use-ollama ").strip()
        instance = next(item for item in engagement.ai_settings.ollama_instances if item.id == ollama_id)
        engagement.ai_settings.default_ollama_instance_id = instance.id
        engagement.ai_settings.provider_type = AiProviderType.OLLAMA
        engagement.audit_log.append(
            AuditEvent.create(
                "chat-use-ollama",
                engagement.operator,
                ollama_id=instance.id,
            ).to_json()
        )
        save_engagement(workspace, engagement)
        return ChatResponse(
            mode="ai-settings",
            summary=f"Using Ollama instance {instance.id} with model {instance.default_model}.",
            next_steps=["Future assistant recommendations will use this provider when reachable."],
            warnings=[],
            candidate_commands=[],
        )

    if cleaned.startswith("/add-evidence "):
        parts = [part.strip() for part in cleaned.removeprefix("/add-evidence ").split("|")]
        if len(parts) < 3:
            return ChatResponse("evidence", "Use /add-evidence <title> | <source> | <content> [| tag,tag].", [], [], [])
        tags = [item.strip() for item in parts[3].split(",") if item.strip()] if len(parts) > 3 else []
        evidence = Evidence(
            id=engagement.next_evidence_id(),
            title=parts[0],
            source=parts[1],
            content=parts[2],
            created_at=AuditEvent.create("timestamp", engagement.operator).timestamp,
            tags=tags,
        )
        engagement.evidence.append(evidence)
        engagement.audit_log.append(AuditEvent.create("chat-add-evidence", engagement.operator, evidence_id=evidence.id).to_json())
        save_engagement(workspace, engagement)
        return ChatResponse("evidence", f"Added evidence {evidence.id}: {evidence.title}.", [evidence.content[:500]], [], [])

    if cleaned.startswith("/add-artifact "):
        parts = [part.strip() for part in cleaned.removeprefix("/add-artifact ").split("|")]
        if len(parts) < 3:
            return ChatResponse("artifact", "Use /add-artifact <title> | <type> | <path> [| source] [| notes].", [], [], [])
        artifact_path = Path(parts[2])
        artifact = EvidenceArtifact(
            id=next_artifact_id(len(engagement.evidence_artifacts)),
            title=parts[0],
            artifact_type=parts[1],
            path=str(artifact_path),
            sha256=sha256_file(artifact_path) if artifact_path.exists() and artifact_path.is_file() else "",
            source=parts[3] if len(parts) > 3 and parts[3] else "manual",
            notes=parts[4] if len(parts) > 4 else "",
        )
        engagement.evidence_artifacts.append(artifact)
        engagement.audit_log.append(AuditEvent.create("chat-add-artifact", engagement.operator, artifact_id=artifact.id, path=artifact.path).to_json())
        save_engagement(workspace, engagement)
        warnings = [] if artifact.sha256 else ["Path was recorded but no SHA-256 was calculated because the file was not found."]
        return ChatResponse("artifact", f"Added artifact {artifact.id}: {artifact.title}.", [f"SHA256: {artifact.sha256 or 'not calculated'}"], warnings, [])

    if cleaned.startswith("/draft-finding "):
        parts = [part.strip() for part in cleaned.removeprefix("/draft-finding ").split("|")]
        if len(parts) < 3:
            return ChatResponse("finding", "Use /draft-finding <title> | <severity> | <evidence-id,evidence-id>.", [], [], [])
        finding = draft_finding(
            engagement,
            title=parts[0],
            severity=Severity(parts[1]),
            evidence_ids=[item.strip() for item in parts[2].split(",") if item.strip()],
        )
        engagement.findings.append(finding)
        notify_finding(engagement, finding)
        engagement.audit_log.append(AuditEvent.create("chat-draft-finding", engagement.operator, finding_id=finding.id).to_json())
        save_engagement(workspace, engagement)
        return ChatResponse("finding", f"Drafted finding {finding.id}: {finding.title}.", [finding.summary, finding.remediation], [], [])

    if cleaned.startswith("/set-finding "):
        parts = [part.strip() for part in cleaned.removeprefix("/set-finding ").split("|")]
        if len(parts) < 2:
            return ChatResponse("finding", "Use /set-finding <finding-id> | <status> [| retest notes].", [], [], [])
        finding = next(item for item in engagement.findings if item.id == parts[0])
        finding.status = FindingStatus(parts[1])
        notify_finding(engagement, finding, "finding_status_changed")
        if len(parts) > 2:
            finding.retest_notes = parts[2]
        engagement.audit_log.append(AuditEvent.create("chat-set-finding-status", engagement.operator, finding_id=finding.id, status=finding.status.value).to_json())
        save_engagement(workspace, engagement)
        return ChatResponse("finding", f"Updated finding {finding.id} to {finding.status.value}.", [finding.title], [], [])

    if cleaned.startswith("/add-service "):
        parts = [part.strip() for part in cleaned.removeprefix("/add-service ").split("|")]
        if len(parts) < 4:
            return ChatResponse("inventory", "Use /add-service <asset-id> | <name> | <protocol> | <port> [| product] [| notes].", [], [], [])
        asset = engagement.attack_surface.find_asset(parts[0])
        asset.services.append(Service(name=parts[1], protocol=parts[2], port=int(parts[3]) if parts[3] else None, product=parts[4] if len(parts) > 4 else "", notes=parts[5] if len(parts) > 5 else ""))
        engagement.audit_log.append(AuditEvent.create("chat-add-service", engagement.operator, asset_id=asset.id, service=parts[1]).to_json())
        save_engagement(workspace, engagement)
        return ChatResponse("inventory", f"Added service to {asset.id}: {parts[1]}.", [], [], [])

    if cleaned.startswith("/add-endpoint "):
        parts = [part.strip() for part in cleaned.removeprefix("/add-endpoint ").split("|")]
        if len(parts) < 3:
            return ChatResponse("inventory", "Use /add-endpoint <asset-id> | <method> | <path> [| public true/false] [| role hint] [| notes].", [], [], [])
        asset = engagement.attack_surface.find_asset(parts[0])
        public = len(parts) > 3 and parts[3].casefold() in {"true", "yes", "public", "1"}
        asset.endpoints.append(Endpoint(path=parts[2], method=parts[1].upper(), auth_required=not public, role_hint=parts[4] if len(parts) > 4 else "", notes=parts[5] if len(parts) > 5 else ""))
        engagement.audit_log.append(AuditEvent.create("chat-add-endpoint", engagement.operator, asset_id=asset.id, path=parts[2]).to_json())
        save_engagement(workspace, engagement)
        return ChatResponse("inventory", f"Added endpoint to {asset.id}: {parts[1].upper()} {parts[2]}.", [], [], [])

    if cleaned.startswith("/add-persona "):
        parts = [part.strip() for part in cleaned.removeprefix("/add-persona ").split("|")]
        if len(parts) < 2:
            return ChatResponse("inventory", "Use /add-persona <name> | <role> [| notes].", [], [], [])
        engagement.attack_surface.personas.append(Persona(name=parts[0], role=parts[1], notes=parts[2] if len(parts) > 2 else ""))
        engagement.audit_log.append(AuditEvent.create("chat-add-persona", engagement.operator, name=parts[0], role=parts[1]).to_json())
        save_engagement(workspace, engagement)
        return ChatResponse("inventory", f"Added persona {parts[0]} ({parts[1]}).", [], [], [])

    if cleaned.startswith("/add-discovery "):
        parts = [part.strip() for part in cleaned.removeprefix("/add-discovery ").split("|")]
        if len(parts) < 2:
            return ChatResponse("inventory", "Use /add-discovery <title> | <detail> [| confidence] [| tag,tag].", [], [], [])
        confidence = DiscoveryConfidence(parts[2]) if len(parts) > 2 and parts[2] else DiscoveryConfidence.MEDIUM
        tags = [item.strip() for item in parts[3].split(",") if item.strip()] if len(parts) > 3 else []
        note = DiscoveryNote(id=engagement.attack_surface.next_discovery_id(), title=parts[0], detail=parts[1], source="ui", confidence=confidence, tags=tags)
        engagement.attack_surface.discovery_notes.append(note)
        engagement.audit_log.append(AuditEvent.create("chat-add-discovery", engagement.operator, discovery_id=note.id).to_json())
        save_engagement(workspace, engagement)
        return ChatResponse("inventory", f"Added discovery {note.id}: {note.title}.", [note.detail], [], [])

    if cleaned.startswith("/add-observation "):
        parts = [part.strip() for part in cleaned.removeprefix("/add-observation ").split("|")]
        if len(parts) < 2:
            return ChatResponse("exploration", "Use /add-observation <thread-id> | <observation>.", [], [], [])
        thread = next(item for item in engagement.exploration_threads if item.id == parts[0])
        ExploratoryPlanner().add_observation(thread, parts[1])
        engagement.audit_log.append(AuditEvent.create("chat-add-exploration-observation", engagement.operator, exploration_id=thread.id).to_json())
        save_engagement(workspace, engagement)
        return ChatResponse("exploration", f"Updated exploration {thread.id}.", thread.next_questions + thread.suggested_actions, [], [])

    if cleaned.startswith("/set-lab-safety "):
        parts = [part.strip() for part in cleaned.removeprefix("/set-lab-safety ").split("|")]
        engagement.lab_safety = LabSafetyPlan(
            snapshot_required=not (len(parts) > 0 and parts[0].casefold() in {"false", "no", "0"}),
            snapshot_reference=parts[1] if len(parts) > 1 else "",
            rollback_owner=parts[2] if len(parts) > 2 else "",
            approved_test_path=parts[3] if len(parts) > 3 and parts[3] else "/tmp/redteam-ai-simulations",
            canary_prefix=parts[4] if len(parts) > 4 and parts[4] else "redteam-ai-canary",
            cleanup_required=not (len(parts) > 5 and parts[5].casefold() in {"false", "no", "0"}),
            notes=parts[6] if len(parts) > 6 else "",
        )
        engagement.audit_log.append(AuditEvent.create("chat-set-lab-safety", engagement.operator).to_json())
        save_engagement(workspace, engagement)
        return ChatResponse("lab-safety", "Updated lab safety metadata.", [f"Snapshot: {engagement.lab_safety.snapshot_reference or 'not recorded'}", f"Rollback owner: {engagement.lab_safety.rollback_owner or 'not recorded'}"], [], [])

    if cleaned.startswith("/explore "):
        objective = cleaned.removeprefix("/explore ").strip()
        if not objective:
            return ChatResponse(
                "exploration",
                "Use /explore <objective>, for example: /explore Find authorization bugs in project sharing.",
                [],
                [],
                [],
            )
        thread = ExploratoryPlanner().start(engagement, objective)
        engagement.exploration_threads.append(thread)
        engagement.audit_log.append(
            AuditEvent.create(
                "chat-start-exploration",
                engagement.operator,
                exploration_id=thread.id,
                objective=objective,
            ).to_json()
        )
        save_engagement(workspace, engagement)
        return ChatResponse(
            mode="exploration",
            summary=f"Started {thread.id}: {thread.hypothesis}",
            next_steps=thread.suggested_actions + thread.next_questions,
            warnings=[],
            candidate_commands=[],
        )

    if cleaned == "/graph":
        graph = KnowledgeGraphBuilder().build(engagement)
        engagement.audit_log.append(
            AuditEvent.create(
                "chat-build-knowledge-graph",
                engagement.operator,
                node_count=len(graph.nodes),
                edge_count=len(graph.edges),
            ).to_json()
        )
        save_engagement(workspace, engagement)
        return ChatResponse(
            mode="knowledge-graph",
            summary=(
                "Built the current lab knowledge graph: "
                f"{graph.asset_count} assets, {graph.service_count} services, "
                f"{graph.discovery_count} discoveries, {len(graph.edges)} relationships."
            ),
            next_steps=graph.priority_questions[:8] + graph.unknowns[:8],
            warnings=[],
            candidate_commands=[],
        )

    if cleaned.startswith("/attack-path"):
        objective = cleaned.removeprefix("/attack-path").strip()
        paths = AttackPathPlanner().plan(engagement, objective=objective)
        engagement.audit_log.append(
            AuditEvent.create(
                "chat-plan-attack-paths",
                engagement.operator,
                objective=objective,
                path_count=len(paths),
            ).to_json()
        )
        save_engagement(workspace, engagement)
        return ChatResponse(
            mode="attack-paths",
            summary=f"Planned {len(paths)} lab-safe attack-path hypotheses from the knowledge graph.",
            next_steps=[
                f"{path.id}: {path.title} ({path.status.value}) — "
                + " | ".join(step.validation_action for step in path.steps[:2])
                for path in paths[:8]
            ],
            warnings=[
                "These are validation hypotheses only. Admin approval is still required before tool execution.",
                "Planner stop conditions block credential theft, persistence, evasion, and destructive changes.",
            ],
            candidate_commands=[],
        )

    if cleaned.startswith("/generate-tests"):
        objective = cleaned.removeprefix("/generate-tests").strip()
        save_board = "--save-board" in objective
        objective = objective.replace("--save-board", "").strip()
        tests = TestCaseGenerator().generate(engagement, objective=objective)
        if save_board:
            engagement.test_cases = tests
        engagement.audit_log.append(
            AuditEvent.create(
                "chat-generate-tests",
                engagement.operator,
                objective=objective,
                generated_count=len(tests),
                saved_to_board=save_board,
            ).to_json()
        )
        save_engagement(workspace, engagement)
        return ChatResponse(
            mode="test-generation",
            summary=f"Generated {len(tests)} exploratory test ideas from the current inventory and discoveries.",
            next_steps=[
                f"{test.id}: {test.title} — {test.objective}"
                for test in tests[:8]
            ],
            warnings=[],
            candidate_commands=[],
        )

    if cleaned.startswith("/set-test "):
        parts = cleaned.split(maxsplit=2)
        if len(parts) < 3:
            return ChatResponse("test-board", "Use /set-test <test-id> <status>.", [], [], [])
        _, test_id, status = parts
        test = next(item for item in engagement.test_cases if item.id == test_id)
        test.status = TestCaseStatus(status)
        engagement.audit_log.append(
            AuditEvent.create(
                "chat-set-test-status",
                engagement.operator,
                test_id=test_id,
                status=status,
            ).to_json()
        )
        save_engagement(workspace, engagement)
        return ChatResponse(
            mode="test-board",
            summary=f"Updated {test_id} to {status}.",
            next_steps=[f"{test.id}: {test.title}"],
            warnings=[],
            candidate_commands=[],
        )

    if cleaned.startswith("/profile-target "):
        ip_address = cleaned.removeprefix("/profile-target ").strip()
        profile = LabTargetProfiler().profile(engagement, ip_address)
        engagement.audit_log.append(
            AuditEvent.create(
                "chat-profile-target",
                engagement.operator,
                ip_address=profile.ip_address,
            ).to_json()
        )
        save_engagement(workspace, engagement)
        return ChatResponse(
            mode="target-profile",
            summary=f"Created safe lab target profile for {profile.ip_address}.",
            next_steps=profile.discovery_steps + profile.safe_validation_steps + profile.impact_simulations,
            warnings=profile.warnings,
            candidate_commands=[],
        )

    if cleaned.startswith("/crypto-review"):
        objective = cleaned.removeprefix("/crypto-review").strip()
        plan = CryptoReviewPlanner().plan(engagement, objective=objective)
        engagement.audit_log.append(
            AuditEvent.create(
                "chat-crypto-review",
                engagement.operator,
                objective=plan.objective,
                check_count=len(plan.checks),
            ).to_json()
        )
        save_engagement(workspace, engagement)
        return ChatResponse(
            mode="crypto-review",
            summary=f"Generated crypto review plan: {plan.objective}",
            next_steps=plan.learned_context
            + plan.next_steps
            + [f"{check.name}: {check.summary}" for check in plan.checks],
            warnings=[],
            candidate_commands=[],
        )

    if cleaned.startswith("/seed-example "):
        scenario_name = cleaned.removeprefix("/seed-example ").strip()
        scenario = ScenarioRegistry().get(scenario_name)
        seeded = seed_scenario(engagement, scenario)
        engagement.audit_log.append(
            AuditEvent.create(
                "chat-seed-example",
                engagement.operator,
                scenario_name=scenario.name,
                asset_ids=seeded["asset_ids"],
                discovery_ids=seeded["discovery_ids"],
            ).to_json()
        )
        save_engagement(workspace, engagement)
        return ChatResponse(
            mode="seed-example",
            summary=f"Seeded example scenario '{scenario.name}' into the lab engagement.",
            next_steps=scenario.suggested_objectives + scenario.analyst_prompts,
            warnings=[],
            candidate_commands=[],
        )

    return None


def _handle_chat_message(workspace: Path, message: str) -> ChatResponse:
    engagement = load_engagement(workspace)
    cleaned = message.strip()
    if not cleaned:
        return ChatResponse("empty", "Tell me what you want to validate, review, or plan.", [], [], [])

    if cleaned == "/freeze":
        return set_freeze_state(workspace, frozen=True)

    if cleaned == "/resume":
        return resume_from_freeze(workspace)

    if cleaned == "/stop":
        return stop_engagement_actions(workspace)

    if cleaned.startswith("/tool-status "):
        job = LiveTools(workspace).get(cleaned.removeprefix("/tool-status ").strip())
        return ChatResponse("tool-status", f"{job['tool']}: {job['status']}",
                            [json.dumps(job['result'], ensure_ascii=False)], [job['error']] if job['error'] else [], [])

    if cleaned.split(maxsplit=1)[0] in RETIRED_CHAT_COMMANDS:
        name = cleaned.split(maxsplit=1)[0]
        return ChatResponse("retired", f"{name} {RETIRED_CHAT_COMMANDS[name]}", [], [], [])

    paused = _paused_chat(engagement)
    if paused is not None:
        return paused

    if cleaned.startswith("/prepare-tool "):
        tool, _, raw = cleaned.removeprefix("/prepare-tool ").partition(" ")
        options = json.loads(raw or "{}")
        action = options.pop("action", "run")
        job = LiveTools(workspace).prepare(tool, action, **options)
        return ChatResponse("tool-prepared", f"Prepared {tool} ({action}); review before starting.",
                            [json.dumps(job['options']), f"/start-tool {job['id']}"], [], [])

    if cleaned.startswith("/start-tool "):
        job = LiveTools(workspace).start(cleaned.removeprefix("/start-tool ").strip())
        return ChatResponse("tool-started", f"Started {job['tool']}; results will appear in Tool runs.",
                            [f"/tool-status {job['id']}"], [], [])

    if cleaned.startswith("/review "):
        command = cleaned.removeprefix("/review ").strip()
        recommendation = ScopeAwareAssistant().review_candidate_command(
            command, load_engagement(workspace).rules_of_engagement.operating_mode)
        _audit(workspace, "chat-review-command", command=command)
        return ChatResponse(
            mode="command-review",
            summary=recommendation.summary,
            next_steps=recommendation.next_steps,
            warnings=recommendation.blocked_considerations,
            candidate_commands=[command],
        )

    if cleaned == "/steer":
        return ChatResponse(
            mode="steering-help",
            summary="Steering commands update the engagement and are audited.",
            next_steps=[
                "/mode <manual|suggest|plan|supervised|autonomous>",
                "/env <lab|internal|external|production>",
                "/allow <tool, action, or category>",
                "/block <tool, action, or category>",
                "/target <ip-address>",
                "/add-ollama <url> <model> <name>",
                "/use-ollama <ollama-id>",
            ],
            warnings=[],
            candidate_commands=[],
        )

    if cleaned.startswith("/mode "):
        # Autonomy is authorization: admin, Freeze/Stop, the workspace lock and the audit row.
        mode = set_autonomy_mode(workspace, AutonomyMode(cleaned.removeprefix("/mode ").strip()),
                                 audit_action="chat-set-autonomy-mode")
        return ChatResponse(
            mode="steering",
            summary=f"Autonomy mode set to {mode.value}.",
            next_steps=["The new mode is saved with this engagement and visible in the controls panel."],
            warnings=[],
            candidate_commands=[],
        )

    if cleaned.startswith("/env "):
        # The environment profile is rules of engagement: admin, Freeze/Stop, the workspace lock and the audit row.
        profile = set_environment_profile(workspace, EnvironmentProfile(cleaned.removeprefix("/env ").strip()),
                                          audit_action="chat-set-environment-profile")
        return ChatResponse(
            mode="steering",
            summary=f"Environment profile set to {profile.value}.",
            next_steps=["Planner and assistant language will use this environment profile."],
            warnings=[],
            candidate_commands=[],
        )

    for prefix, list_name, effect in (("/allow ", "allowlist", "future tool plans and steering decisions"),
                                      ("/block ", "blocklist", "future tool plans and assistant recommendations")):
        if cleaned.startswith(prefix):
            # One checked operation for the agent lists: admin, Freeze/Stop and the audit row.
            result = run_controls_command(workspace, list_name, cleaned.removeprefix(prefix), add=True)
            return ChatResponse(mode="steering", summary=result["message"],
                                next_steps=[f"{list_name.capitalize()} changes affect {effect}."],
                                warnings=[], candidate_commands=[])

    if cleaned.startswith("/target "):
        # The typed scope command checks the admin, Freeze/Stop and the blocklist, and writes the audit row.
        entry = cleaned.removeprefix("/target ").strip()
        result = run_scope_command(workspace, f"/add-target {entry}")
        if not result["ok"]:
            return ChatResponse(mode="scope-refused", summary=result["message"], next_steps=[],
                                warnings=[result["message"]], candidate_commands=[])
        target = scope_entry(entry)
        steps = (LabTargetProfiler().profile(load_engagement(workspace), target.value).discovery_steps
                 if target.kind is TargetKind.IP else [])
        return ChatResponse(mode="steering", summary=result["message"], next_steps=steps, warnings=[], candidate_commands=[])

    if cleaned.startswith("/check-node "):
        checked = check_node(workspace, cleaned.removeprefix("/check-node ").strip(), audit_action="chat-check-node")
        node, result = checked["node"], checked["result"]
        return ChatResponse(
            mode="node-health",
            summary=f"Checked {node['name']}: {node['status']}.",
            next_steps=[
                f"Identity: {result['identity'] or 'unknown'}",
                f"Hostname: {result['hostname'] or 'unknown'}",
                f"Working directory OK: {result['working_directory_ok']}",
                "Available tools: "
                + (", ".join(f"{tool} ({version})" for tool, version in result["available_tools"].items()) or "none"),
                "Missing tools: " + (", ".join(result["missing_tools"]) or "none"),
            ],
            warnings=result["warnings"],
            candidate_commands=[],
        )

    if cleaned.startswith("/approve "):
        # A prepared managed run is what awaits approval; approving it is the admin start.
        job = ApprovalWorkflow(workspace).approve(cleaned.removeprefix("/approve "))
        if job["status"] == "approved":
            return ChatResponse("tool-queued", f"Approved {job['tool']} ({job['action']}); it is queued and starts when the running tool finishes.",
                                [f"/tool-status {job['id']}"], [], [])
        return ChatResponse("tool-started", f"Approved and started {job['tool']} ({job['action']}); results will appear in Tool runs.",
                            [f"/tool-status {job['id']}"], [], [])

    if cleaned.startswith("/deny "):
        job = ApprovalWorkflow(workspace).deny(cleaned.removeprefix("/deny "))
        return ChatResponse("approval", f"Denied {job['tool']} ({job['action']}); run {job['id']} is {job['status']}.",
                            [], [], [])

    if cleaned.startswith("/import-file "):
        parts = [part.strip() for part in cleaned.removeprefix("/import-file ").split("|")]
        if len(parts) < 2:
            return ChatResponse("import", "Use /import-file <kind> | <path> [| asset-id].", [], [], [])
        kind = parts[0]
        if kind not in IMPORT_KINDS:
            return ChatResponse("import", f"Unknown import kind: {kind}.", sorted(IMPORT_KINDS), [], [])
        try:
            job = LiveTools(workspace).import_file(IMPORT_KINDS[kind], parts[1], asset_id=parts[2] if len(parts) > 2 else "")
        except (ValueError, PermissionError, OSError) as exc:
            return ChatResponse("import", f"Import of {kind} refused: {exc}", [], [str(exc)], [])
        outcome = import_outcome(job)
        lines = [f"{key}: {value}" for key, value in outcome.items() if key != "error"]
        if job["status"] != "completed":
            return ChatResponse("import", f"Import run {job['id']} {job['status']}.", lines, [job["error"]], [])
        return ChatResponse("import", f"Imported {kind} artifact as run {job['id']}.", lines, [], [])

    if cleaned.startswith("/check-ollama "):
        ollama_id = cleaned.removeprefix("/check-ollama ").strip()
        instance = next(item for item in engagement.ai_settings.ollama_instances if item.id == ollama_id)
        result = check_ollama_health(instance)
        _audit(workspace, "chat-check-ollama", ollama_id=ollama_id, ok=result.get("ok"))
        warnings = [] if result.get("ok") else [str(result.get("error", "Ollama health check failed."))]
        models = [str(item.get("name", "")) for item in result.get("models", [])] if isinstance(result.get("models"), list) else []
        return ChatResponse("ai-settings", f"Ollama {ollama_id} health: {'ok' if result.get('ok') else 'failed'}.", models[:8], warnings, [])

    if cleaned.startswith("/generate-report"):
        return _generate_guided_report(workspace)

    if cleaned == "/lab-safety":
        safety = engagement.lab_safety
        return ChatResponse(
            mode="lab-safety",
            summary="Current lab safety and rollback metadata.",
            next_steps=[
                f"Snapshot required: {safety.snapshot_required}",
                f"Snapshot reference: {safety.snapshot_reference or 'not recorded'}",
                f"Rollback owner: {safety.rollback_owner or 'not recorded'}",
                f"Approved test path: {safety.approved_test_path}",
                f"Canary prefix: {safety.canary_prefix}",
                f"Cleanup required: {safety.cleanup_required}",
            ],
            warnings=[],
            candidate_commands=[],
        )

    if cleaned.startswith("/plan "):
        parts = cleaned.split(maxsplit=2)
        if len(parts) < 3:
            return ChatResponse(
                "tool-plan",
                "Use /plan <tool> <objective>, for example: /plan nmap Enumerate exposed services.",
                [],
                [],
                [],
            )
        _, tool_name, objective = parts
        plan = ToolPlanner().plan(engagement, tool_name, objective)
        _audit(workspace, "chat-plan-tool", tool_name=tool_name, objective=objective)
        return ChatResponse(
            mode="tool-plan",
            summary=f"Planned safe use of {plan.tool.name}: {plan.tool.summary}",
            next_steps=plan.suggested_steps,
            warnings=plan.warnings,
            candidate_commands=plan.candidate_commands,
        )

    recorded = _record_chat_command(workspace, cleaned)
    if recorded is not None:
        return recorded

    engagement = _prepare_guided_conversation(workspace, cleaned)
    snapshot = workflow_snapshot(engagement, LiveTools(workspace).list())
    if snapshot["paused"]:
        return ChatResponse("workflow-paused", snapshot["question"], [], [], [])
    snapshot["form_draft_candidates"] = extract_chat_fields(cleaned)
    try:
        recommendation = ScopeAwareAssistant().recommend_next_steps(engagement, cleaned, workflow_context=snapshot)
    except (ValueError, OSError, RuntimeError) as exc:
        return ChatResponse("workflow", "The AI provider is unavailable; recorded-state guidance is still available. " + snapshot["question"], [], [str(exc)], [])
    _remember_guided_conversation(workspace, cleaned, recommendation.summary)
    return ChatResponse(
        mode="recommendation",
        summary=recommendation.summary,
        next_steps=recommendation.next_steps,
        warnings=recommendation.blocked_considerations,
        candidate_commands=[],
    )


@locked_workspace
def _audit(workspace: Path, action: str, **details: Any) -> None:
    engagement = load_engagement(workspace)
    engagement.audit_log.append(AuditEvent.create(action, engagement.operator, **details).to_json())
    save_engagement(workspace, engagement)


@locked_workspace
def set_freeze_state(workspace: Path, frozen: bool) -> ChatResponse:
    engagement = load_engagement(workspace)
    if engagement.admin_authority.require_admin_for_freeze_resume_stop:
        assert_admin(engagement.admin_authority, engagement.operator, "freeze/resume")
    if engagement.agent_controls.stopped:
        return ChatResponse(
            mode="stopped",
            summary="Agent actions are already stopped.",
            next_steps=[],
            warnings=["A stopped engagement cannot be resumed by freeze controls."],
            candidate_commands=[],
        )
    engagement.agent_controls.frozen = frozen
    engagement.audit_log.append(
        AuditEvent.create(
            "freeze-agent" if frozen else "resume-agent",
            engagement.operator,
        ).to_json()
    )
    save_engagement(workspace, engagement)
    return ChatResponse(
        mode="frozen" if frozen else "resumed",
        summary="Agent actions are frozen." if frozen else "Agent actions resumed.",
        next_steps=["Use Resume when ready to continue."] if frozen else ["You can continue steering or planning."],
        warnings=[],
        candidate_commands=[],
    )


def resume_from_freeze(workspace: Path) -> ChatResponse:
    return set_freeze_state(workspace, frozen=False)


@locked_workspace
def stop_engagement_actions(workspace: Path) -> ChatResponse:
    engagement = load_engagement(workspace)
    if engagement.admin_authority.require_admin_for_freeze_resume_stop:
        assert_admin(engagement.admin_authority, engagement.operator, "stop")
    engagement.agent_controls.stopped = True
    engagement.agent_controls.frozen = False
    engagement.audit_log.append(
        AuditEvent.create("stop-agent", engagement.operator).to_json()
    )
    save_engagement(workspace, engagement)
    LiveTools(workspace).cancel_queue("Engagement stopped before start.")
    return ChatResponse(
        mode="stopped",
        summary="Agent actions stopped for this engagement.",
        next_steps=["No further action-oriented chat commands will run in this engagement."],
        warnings=["Stop is terminal for this engagement's action workflow."],
        candidate_commands=[],
    )


def update_agent_controls(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    # Every field here widens or narrows what agents may do; Freeze, Resume and Stop keep their own routes.
    def apply(engagement: Engagement) -> tuple[dict[str, Any], AuditRow]:
        controls = engagement.agent_controls
        previous = controls.autonomy_mode
        controls.autonomy_mode = AutonomyMode(str(payload.get("autonomy_mode", controls.autonomy_mode.value)))
        if controls.autonomy_mode is AutonomyMode.AUTONOMOUS and previous is not controls.autonomy_mode:
            reset_budget(workspace)
        controls.require_approval_for_commands = bool(
            payload.get("require_approval_for_commands", controls.require_approval_for_commands)
        )
        controls.allow_tool_execution = bool(payload.get("allow_tool_execution", controls.allow_tool_execution))
        controls.allow_network_actions = bool(payload.get("allow_network_actions", controls.allow_network_actions))
        controls.max_actions_per_run = max(1, min(25, int(payload.get("max_actions_per_run", controls.max_actions_per_run))))
        controls.allowlist = _parse_list(payload.get("allowlist", controls.allowlist))
        controls.blocklist = _parse_list(payload.get("blocklist", controls.blocklist))
        controls.notes = str(payload.get("notes", controls.notes)).strip()
        return engagement.to_json(), ("update-agent-controls", {
            "autonomy_mode": controls.autonomy_mode.value, "allow_tool_execution": controls.allow_tool_execution,
            "allow_network_actions": controls.allow_network_actions, "allowlist": controls.allowlist,
            "blocklist": controls.blocklist,
        })

    return mutate_authorization(workspace, "agent control changes", apply)


def update_admin_authority(workspace: Path, payload: dict[str, Any], actor: str | None = None) -> dict[str, Any]:
    """Apply an admin authority change made by `actor` (default: the engagement operator).

    The actor is the server's session identity; a `current_actor` in the payload is ignored.
    """
    def authority(engagement: Engagement) -> AdminAuthority:
        current = engagement.admin_authority
        return AdminAuthority(
            admin_name=str(payload.get("admin_name", current.admin_name)).strip() or engagement.operator,
            require_admin_for_approvals=bool(payload.get("require_admin_for_approvals",
                                                         current.require_admin_for_approvals)),
            require_admin_for_freeze_resume_stop=bool(payload.get("require_admin_for_freeze_resume_stop",
                                                                  current.require_admin_for_freeze_resume_stop)),
            require_admin_for_execution=bool(payload.get("require_admin_for_execution",
                                                         current.require_admin_for_execution)),
            notes=str(payload.get("notes", current.notes)).strip(),
        )

    engagement = set_admin_authority(workspace, authority, actor=(actor or "").strip() or None,
                                     audit_action="update-admin-authority")
    return engagement.to_json()


@locked_workspace
def update_ai_settings(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    engagement = load_engagement(workspace)
    provider_type = AiProviderType(str(payload.get("provider_type", engagement.ai_settings.provider_type.value)))
    engagement.ai_settings.provider_type = provider_type
    default_id = str(payload.get("default_ollama_instance_id", engagement.ai_settings.default_ollama_instance_id))
    if default_id:
        next(item for item in engagement.ai_settings.ollama_instances if item.id == default_id)
    engagement.ai_settings.default_ollama_instance_id = default_id
    engagement.audit_log.append(
        AuditEvent.create(
            "update-ai-settings",
            engagement.operator,
            provider_type=provider_type.value,
            default_ollama_instance_id=default_id,
        ).to_json()
    )
    save_engagement(workspace, engagement)
    return engagement.to_json()


def _parse_list(value: Any) -> list[str]:
    raw_items = value.splitlines() if isinstance(value, str) else value
    result: list[str] = []
    for item in raw_items:
        normalized = str(item).strip()
        if normalized and normalized not in result:
            result.append(normalized)
    return result


def update_operating_mode(workspace: Path, payload: dict[str, Any], actor: str | None = None) -> dict[str, Any]:
    # Admin only, like the environment profile: the mode decides which guardrails the engagement enforces.
    set_operating_mode(workspace, OperatingMode(str(payload.get("operating_mode", "blue"))), actor=actor)
    return load_engagement(workspace).to_json()


def update_environment_profile(workspace: Path, payload: dict[str, Any], actor: str | None = None) -> dict[str, Any]:
    # Rules of engagement: admin, Freeze/Stop, the workspace lock and the audit row, as `actor` (default: the operator).
    set_environment_profile(workspace, EnvironmentProfile(str(payload.get("environment_profile", "lab"))), actor=actor,
                            audit_action="update-environment-profile")
    return load_engagement(workspace).to_json()


@locked_workspace
def update_log_server(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    engagement = load_engagement(workspace)
    log_server = engagement.log_server
    url = str(payload.get("url", log_server.url)).strip()
    if url:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("Log server URL must be an http or https URL.")
    raw_event_types = payload.get("event_types", log_server.event_types)
    if isinstance(raw_event_types, str):
        event_types = [item.strip() for item in raw_event_types.split(",") if item.strip()]
    else:
        event_types = [str(item).strip() for item in raw_event_types if str(item).strip()]
    log_server.enabled = bool(payload.get("enabled", log_server.enabled))
    log_server.url = url
    log_server.api_key_reference = str(
        payload.get("api_key_reference", log_server.api_key_reference)
    ).strip()
    log_server.verify_tls = bool(payload.get("verify_tls", log_server.verify_tls))
    log_server.event_types = event_types or ["audit", "finding", "evidence"]
    engagement.audit_log.append(
        AuditEvent.create(
            "update-log-server",
            engagement.operator,
            enabled=log_server.enabled,
            url=log_server.url,
            verify_tls=log_server.verify_tls,
            event_types=log_server.event_types,
        ).to_json()
    )
    save_engagement(workspace, engagement)
    return engagement.to_json()


TRAFFIC_LIST_LIMIT = 50


def traffic_list(workspace: Path, query: dict[str, list[str]]) -> dict[str, Any]:
    """GET /api/traffic: recorded exchanges without bodies, newest first, filtered by host, URL and body text."""
    def one(name: str) -> str:
        return query.get(name, [""])[0]

    try:
        limit = int(one("limit") or TRAFFIC_LIST_LIMIT)
    except ValueError as exc:
        raise ValueError("limit must be a number.") from exc
    with TrafficStore(workspace) as store:
        rows = store.search(host=one("host"), contains=one("contains"), body_contains=one("body"),
                            limit=min(limit, TRAFFIC_LIST_LIMIT))
        total = store.count()
    for row in rows:
        for key in ("request_head", "request_body", "response_head", "response_body"):
            row.pop(key, None)
    return {"exchanges": rows, "total": total}


def traffic_exchange(workspace: Path, exchange_id: str) -> dict[str, Any] | None:
    with TrafficStore(workspace) as store:
        return store.get(exchange_id)


def _split_headers(raw: Any) -> list[tuple[str, str]]:
    if isinstance(raw, str):
        raw = [line for line in raw.splitlines() if line.strip()]
    headers: list[tuple[str, str]] = []
    for item in raw or []:
        name, sep, value = str(item).partition(":")
        if not sep or not name.strip():
            raise ValueError(f"Header '{item}' must be in 'Name: value' form.")
        headers.append((name.strip(), value.strip()))
    return headers


def repeater_send_request(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /api/repeater-send: one hand-built request, started by the admin, scope-checked, recorded."""
    engagement = load_engagement(workspace)
    _actions_gate(engagement)
    assert_admin(engagement.admin_authority, engagement.operator, "repeater send")
    request = RepeaterRequest(
        method=str(payload.get("method", "GET")).upper(), url=str(payload.get("url", "")).strip(),
        headers=_split_headers(payload.get("headers")), body=str(payload.get("body", "")),
        timeout=min(float(payload.get("timeout", 30)), 120.0), insecure=bool(payload.get("insecure", False)),
    )
    result = repeater_send(workspace, engagement, request)
    with engagement_transaction(workspace) as live:
        live.audit_log.append(AuditEvent.create(
            "repeater-send", live.operator, url=request.url, method=request.method,
            status=result["status"], exchange_id=result["exchange_id"]).to_json())
    return result


def identity_diff(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /api/diff-identity: classify two recorded exchanges for BOLA/IDOR. Read-only."""
    with TrafficStore(workspace) as store:
        baseline = store.get(str(payload.get("baseline", "")))
        comparison = store.get(str(payload.get("comparison", "")))
    if baseline is None or comparison is None:
        raise ValueError("Both exchange ids must exist in the traffic store.")
    return compare_exchanges(baseline, comparison).to_json()


def oast_mint_token(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    label = str(payload.get("label", "")).strip()
    if not label:
        raise ValueError("A label is required.")
    store = OastStore(workspace)
    try:
        return store.mint(label, ttl_minutes=int(payload.get("ttl_minutes", 60)))
    finally:
        store.close()


def oast_poll_token(workspace: Path, query: dict[str, list[str]]) -> dict[str, Any]:
    token = query.get("token", [""])[0]
    if not token:
        raise ValueError("A token is required.")
    store = OastStore(workspace)
    try:
        return store.poll(token, after_id=int(query.get("after", ["0"])[0] or 0),
                          limit=int(query.get("limit", ["50"])[0] or 50))
    finally:
        store.close()


@locked_workspace
def update_notification_channels(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /api/notification-channel: action save (add or replace by name), remove, or test."""
    engagement = load_engagement(workspace)
    action = str(payload.get("action", "save"))
    if action == "test":
        event = finding_event(engagement.name, {
            "id": "TEST-0001", "title": "Test notification", "severity": str(payload.get("severity", "High")),
            "status": "Drafted", "summary": "A synthetic event to verify channel delivery."})
        return {"results": dispatch(engagement.notification_channels, event), "engagement": engagement.to_json()}
    if action == "remove":
        name = str(payload.get("name", ""))
        remaining = [item for item in engagement.notification_channels if item.name != name]
        if len(remaining) == len(engagement.notification_channels):
            raise ValueError(f"No channel named {name}.")
        engagement.notification_channels = remaining
        engagement.audit_log.append(AuditEvent.create("notify-remove-channel", engagement.operator, name=name).to_json())
    elif action == "save":
        channel = NotificationChannel.from_json(dict(payload.get("channel") or {}))
        if not channel.name.strip() or channel.kind not in {"webhook", "email"}:
            raise ValueError("A channel needs a name and a kind of webhook or email.")
        if channel.kind == "webhook":
            parsed = urlparse(channel.url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError("The webhook URL must be an http or https URL.")
        engagement.notification_channels = [item for item in engagement.notification_channels
                                            if item.name != channel.name] + [channel]
        engagement.audit_log.append(AuditEvent.create(
            "notify-save-channel", engagement.operator, name=channel.name, kind=channel.kind).to_json())
    else:
        raise ValueError("action must be save, remove or test.")
    save_engagement(workspace, engagement)
    return {"engagement": engagement.to_json()}


@locked_workspace
def update_intercept_rules(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /api/intercept-rule: action save (add or replace by name), remove, judge or test."""
    engagement = load_engagement(workspace)
    action = str(payload.get("action", "save"))
    if action == "test":
        decision = evaluate(
            engagement.intercept_rules, str(payload.get("tool", "")), str(payload.get("run_action", "run")),
            dict(payload.get("options") or {}), [str(payload.get("argv", "")).split()] if payload.get("argv") else [])
        return {"decision": decision.to_json(), "engagement": engagement.to_json()}
    # Rules and the judge are a security control: changing them is an admin act, testing one is not.
    assert_admin(engagement.admin_authority, engagement.operator, "intercept rule change")
    if action == "remove":
        name = str(payload.get("name", ""))
        remaining = [item for item in engagement.intercept_rules if item.name != name]
        if len(remaining) == len(engagement.intercept_rules):
            raise ValueError(f"No rule named {name}.")
        engagement.intercept_rules = remaining
        engagement.audit_log.append(AuditEvent.create("intercept-remove-rule", engagement.operator, name=name).to_json())
    elif action == "save":
        rule = InterceptRule.from_json(dict(payload.get("rule") or {}))
        rules = [item for item in engagement.intercept_rules if item.name != rule.name] + [rule]
        check_rules(rules)
        engagement.intercept_rules = rules
        engagement.audit_log.append(AuditEvent.create(
            "intercept-save-rule", engagement.operator, name=rule.name, rule_action=rule.action).to_json())
    elif action == "judge":
        config = JudgeConfig.from_json(dict(payload.get("judge") or {}))
        config.validate()
        engagement.intercept_judge = config
        engagement.audit_log.append(AuditEvent.create(
            "intercept-set-judge", engagement.operator, enabled=config.enabled, fail_action=config.fail_action).to_json())
    else:
        raise ValueError("action must be save, remove, judge or test.")
    save_engagement(workspace, engagement)
    return {"engagement": engagement.to_json()}


def finding_candidates(workspace: Path, query: dict[str, list[str]]) -> dict[str, Any]:
    """GET /api/finding-candidates?id=: findings that might report the same defect. A hint, never a merge."""
    finding_id = query.get("id", [""])[0]
    if not finding_id:
        raise ValueError("A finding id is required.")
    return cases.candidates(load_engagement(workspace), finding_id)


def finding_case_control(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /api/finding-case: action merge, unmerge or report. Admin acts; none edits a member finding."""
    action = str(payload.get("action", ""))
    if action == "review":
        # Read-only: the verdicts are proposals. Applying one is a merge, which the admin submits below.
        engagement = load_engagement(workspace)
        assert_admin(engagement.admin_authority, engagement.operator, "finding case review")
        verdicts = case_judge.review(engagement, str(payload.get("finding_id", "")), workspace_reviewer(workspace))
        return {"verdicts": [item.to_json() for item in verdicts]}
    with engagement_transaction(workspace) as engagement:
        assert_admin(engagement.admin_authority, engagement.operator, "finding case changes")
        if action == "merge":
            cases.merge(engagement, [str(item) for item in payload.get("finding_ids", [])], str(payload.get("title", "")),
                        str(payload.get("reason", "")), actor=engagement.operator, at=utc_now())
        elif action == "unmerge":
            cases.unmerge(engagement, str(payload.get("case_id", "")), str(payload.get("finding_id", "")),
                          str(payload.get("reason", "")), actor=engagement.operator)
        elif action == "report":
            cases.update_report(
                engagement, str(payload.get("case_id", "")), report=str(payload.get("report", "")),
                severity=str(payload.get("severity", "")), severity_reason=str(payload.get("severity_reason", "")),
                expected_version=int(payload.get("version", 0)), actor=engagement.operator)
        else:
            raise ValueError("action must be merge, unmerge, report or review.")
        result = engagement.to_json()
    return {"engagement": result, "defects": cases.distinct_defects(engagement)}


def finding_retest_control(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /api/finding-retest: action run, record or proof. Admin acts. A replay goes through the Repeater gates."""
    engagement = load_engagement(workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "finding retests")
    action = str(payload.get("action", ""))
    finding_id = str(payload.get("finding_id", ""))
    if action == "run":
        record = retest.run(workspace, finding_id, notes=str(payload.get("notes", "")))
    elif action == "record":
        record = retest.record_manual(workspace, finding_id, str(payload.get("verdict", "")), str(payload.get("summary", "")),
                                      str(payload.get("evidence", "")), notes=str(payload.get("notes", "")))
    elif action == "proof":
        with engagement_transaction(workspace) as live:
            retest.set_proof(live, finding_id, poc_exchange_id=payload.get("poc_exchange_id"),
                             control_exchange_id=payload.get("control_exchange_id"), poc_marker=payload.get("poc_marker"))
        return {"engagement": load_engagement(workspace).to_json()}
    else:
        raise ValueError("action must be run, record or proof.")
    return {"retest": record.to_json(), "engagement": load_engagement(workspace).to_json()}


def mcp_control(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /api/mcp: action enable, disable, sources, create-token or revoke-token. Admin acts; reads use GET /api/mcp."""
    engagement = load_engagement(workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "MCP access changes")
    action = str(payload.get("action", ""))
    extra: dict[str, Any] = {}
    if action in {"enable", "disable"}:
        mcp_server.set_enabled(workspace, action == "enable")
    elif action == "sources":
        mcp_server.set_sources(workspace, [str(item) for item in payload.get("sources", [])])
    elif action == "create-token":
        days = payload.get("days", 30)
        plaintext, token = mcp_server.create_token(
            workspace, str(payload.get("name", "")), str(payload.get("scope", "read")), int(days) if days else None)
        extra = {"token": plaintext, "token_id": token.id}
    elif action == "revoke-token":
        mcp_server.revoke_token(workspace, str(payload.get("id", "")))
    else:
        raise ValueError("action must be enable, disable, sources, create-token or revoke-token.")
    with engagement_transaction(workspace) as live:
        live.audit_log.append(AuditEvent.create("mcp-" + action, live.operator).to_json())
    return {"mcp": mcp_server.load_config(workspace).public(), **extra}


def autonomy_control(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /api/autonomy: action arm (refill the budget) or tick (one pass). Both are admin acts."""
    action = str(payload.get("action", "tick"))
    controller = controller_for(workspace, plan=bool(payload.get("plan", False)))
    if action == "arm":
        return {"status": controller.arm()}
    if action == "tick":
        return {"result": controller.tick().to_json(), "status": autonomy_status(workspace)}
    raise ValueError("action must be arm or tick.")


EVENT_LIMIT = 200
STOP_WAIT_SECONDS = 5.0
NODE_FIELDS = {"name", "address", "username", "port", "identity_file", "known_hosts_file", "host_key",
               "working_directory", "data_root", "os_label", "notes"}
# Changing any of these means the node must pass its health check again before it runs anything.
NODE_CONNECTION = ("address", "port", "username", "identity_file", "known_hosts_file", "working_directory", "data_root")


def events_after(workspace: Path, after: int | None) -> dict[str, Any]:
    """Audit events with seq > after (1-based), oldest first, at most EVENT_LIMIT; with no cursor the newest EVENT_LIMIT."""
    log = load_engagement(workspace).audit_log
    if after is None:
        after = max(0, len(log) - EVENT_LIMIT)
    if after < 0:
        raise ValueError("after must be a non-negative event number.")
    chunk = log[after:after + EVENT_LIMIT]
    return {"events": [{"seq": after + offset + 1, **event} for offset, event in enumerate(chunk)],
            "next": min(after, len(log)) + len(chunk), "total": len(log)}


def _actions_gate(engagement: Engagement) -> None:
    """The chat path's gate for action commands: nothing acts while the engagement is stopped or frozen."""
    if engagement.agent_controls.stopped:
        raise PermissionError("Agent actions are stopped for this engagement.")
    if engagement.agent_controls.frozen:
        raise PermissionError("Agent actions are frozen. Resume to continue.")


def _assert_node_admin(engagement: Engagement, operation: str) -> None:
    if engagement.admin_authority.require_admin_for_execution:
        assert_admin(engagement.admin_authority, engagement.operator, operation)


def decide_approval(workspace: Path, run_id: str, decision: str) -> dict[str, Any]:
    """Approve (start or queue) or deny a prepared run, as the chat's /approve and /deny do."""
    if decision not in {"approve", "deny"}:
        raise ValueError("decision must be approve or deny.")
    _actions_gate(load_engagement(workspace))
    workflow = ApprovalWorkflow(workspace)
    return workflow.approve(run_id) if decision == "approve" else workflow.deny(run_id)


def _node_value(payload: dict[str, Any], key: str, current: Any) -> Any:
    value = payload.get(key)
    return current if value is None or value == "" else value


@locked_workspace
def save_node(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Add an SSH execution node, or edit one when `id` is given; a changed connection needs a new health check."""
    engagement = load_engagement(workspace)
    _actions_gate(engagement)
    _assert_node_admin(engagement, "execution node changes")
    unknown = set(payload) - NODE_FIELDS - {"id"}
    if unknown:
        raise ValueError(f"Unknown node fields: {', '.join(sorted(unknown))}.")
    node_id = str(payload.get("id") or "").strip()
    if node_id:
        node = next((item for item in engagement.execution_nodes if item.id == node_id), None)
        if node is None:
            raise ValueError(f"No execution node {node_id}.")
    else:
        node = ExecutionNode(id=next_node_id(engagement), name="", runner_type=RunnerType.SSH, os_label="Ubuntu 24.04")
    before = {key: getattr(node, key) for key in NODE_CONNECTION}
    name = str(_node_value(payload, "name", node.name)).strip()
    if not name or len(name) > 120:
        raise ValueError("The node needs a name of at most 120 characters.")
    username = str(_node_value(payload, "username", node.username)).strip()
    if not executors.USER_RE.fullmatch(username):
        raise ValueError("The node user must be a POSIX account name.")
    port = int(_node_value(payload, "port", node.port))
    if not 1 <= port <= 65535:
        raise ValueError("The node SSH port must be between 1 and 65535.")
    identity = Path(executors.config_path(str(_node_value(payload, "identity_file", node.identity_file)),
                                          "The node SSH key file")).expanduser().resolve()
    if not identity.is_file():
        raise ValueError(f"The SSH key file {identity} does not exist on the console host.")
    root = executors.node_root(str(_node_value(payload, "working_directory", node.working_directory)))
    data_root = executors.node_root(str(_node_value(payload, "data_root", node.data_root if node_id else f"{root}/data")))
    address = executors.ip_literal(str(_node_value(payload, "address", node.address)))
    host_key, known_hosts = str(payload.get("host_key") or "").strip(), str(payload.get("known_hosts_file") or "").strip()
    if host_key and known_hosts:
        raise ValueError("Give the node's host key or a known_hosts file, not both.")
    if not (host_key or known_hosts) and (not node_id or (address, port) != (node.address, node.port)):
        raise ValueError("Give the node's host key (or a known_hosts file) for its address and port.")
    if known_hosts:
        known_hosts_path = Path(executors.config_path(known_hosts, "The known_hosts file")).expanduser().resolve()
        if not known_hosts_path.is_file():
            raise ValueError(f"The known_hosts file {known_hosts_path} does not exist on the console host.")
        node.known_hosts_file = str(known_hosts_path)
    node.name, node.username, node.port, node.address = name, username, port, address
    node.identity_file, node.working_directory, node.data_root = str(identity), root, data_root
    node.os_label = str(_node_value(payload, "os_label", node.os_label)).strip()[:80]
    node.notes = str(payload.get("notes", node.notes)).strip()[:2000]
    if host_key:
        pin_host_key(workspace, node, host_key)
    if {key: getattr(node, key) for key in NODE_CONNECTION} != before or host_key:
        node.status = NodeStatus.PLANNED
        node.available_tools, node.missing_tools, node.binaries, node.images, node.run_user = {}, [], {}, [], ""
    if not node_id:
        engagement.execution_nodes.append(node)
    engagement.audit_log.append(AuditEvent.create(
        "edit-node" if node_id else "add-node", engagement.operator, node_id=node.id, name=node.name,
        address=node.address, port=node.port,
    ).to_json())
    save_engagement(workspace, engagement)
    return node.to_json()


def check_node(workspace: Path, node_id: str, *, audit_action: str = "check-node") -> dict[str, Any]:
    """Run a node's health check without holding the workspace lock, then record it on the node as it is now."""
    engagement = load_engagement(workspace)
    _actions_gate(engagement)
    _assert_node_admin(engagement, "execution node checks")
    node = next((item for item in engagement.execution_nodes if item.id == node_id), None)
    if node is None:
        raise ValueError(f"No execution node {node_id}.")
    result = NodeHealthChecker().check(node)
    return {"node": record_node_check(workspace, node, result, audit_action), "result": result.to_json()}


@locked_workspace
def record_node_check(workspace: Path, node: ExecutionNode, result: Any, audit_action: str) -> dict[str, Any]:
    """Record a health check made without the lock on the node as it is now; a node changed meanwhile is refused."""
    engagement = load_engagement(workspace)
    current = next((item for item in engagement.execution_nodes if item.id == node.id), None)
    if current is None or any(getattr(current, key) != getattr(node, key) for key in NODE_CONNECTION):
        raise ValueError(f"Node {node.id} changed during its health check; check it again.")
    for key in ("status", "available_tools", "missing_tools", "last_health_check", "binaries", "images",
                "run_user", "allowed_tools"):
        setattr(current, key, getattr(node, key))
    current.health_history = [*current.health_history, node.health_history[-1]][-HEALTH_HISTORY:]
    engagement.audit_log.append(AuditEvent.create(
        audit_action, engagement.operator, node_id=current.id, ok=result.ok,
        available_tools=sorted(result.available_tools), missing_tools=result.missing_tools,
    ).to_json())
    save_engagement(workspace, engagement)
    return current.to_json()


def _run_ids(payload: dict[str, Any]) -> list[str]:
    raw = payload.get("ids", payload.get("id"))
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list) and raw and all(isinstance(item, str) for item in raw):
        return raw
    raise ValueError("Give a run ID as id, or a list of run IDs as ids.")


def stop_run(workspace: Path, run_id: str) -> dict[str, Any]:
    """Stop one queued, running or paused run; waits briefly so the reply shows it cancelled."""
    runtime = LiveTools(workspace)
    job = runtime.stop(run_id, pending=False)
    deadline = time.monotonic() + STOP_WAIT_SECONDS
    while job["status"] in ACTIVE and time.monotonic() < deadline:
        time.sleep(0.05)
        job = runtime.get(run_id)
    return job


def engagement_payload(workspace: Path) -> dict[str, Any]:
    """The aggregate GET /api/engagement response; module-level so it is testable without a server."""
    engagement = load_engagement(workspace)
    tool_runs = LiveTools(workspace).list()
    tools = [tool.to_json(engagement.execution_nodes) for tool in ToolRegistry().list()]
    for tool in tools:
        tool["group"], tool["group_label"] = tool["runtime"]["group"], tool["runtime"]["group_label"]
    return {
        "engagement": engagement.to_json(),
        "tools": tools,
        "task_groups": [{"id": key, "label": label, "tools": [tool["name"] for tool in tools if tool["group"] == key]}
                        for key, label in adapters.GROUPS],
        "working_target": current_target(engagement),
        "runbooks": [runbook.to_json() for runbook in RunbookRegistry().list()],
        "scenarios": [scenario.to_json() for scenario in ScenarioRegistry().list()],
        "crypto_checks": [check.to_json() for check in CryptoRegistry().list()],
        "knowledge_graph": KnowledgeGraphBuilder().build(engagement).to_json(),
        "attack_paths": [path.to_json() for path in AttackPathPlanner().plan(engagement)],
        "coverage": dashboard_coverage(engagement),
        "tool_runs": tool_runs,
        "workflow": workflow_snapshot(engagement, tool_runs),
        "report_preview": (engagement.guided_workflow.report_markdown
                           if engagement.guided_workflow.checkpoints.get("generated_report") == workflow_signatures(engagement)["report"] else ""),
    }


TOKEN_HEADER = "X-RedTeam-Token"
# The built UI (ui/ builds it); only index.html and the files directly under assets/ are ever served.
STATIC_DIST = Path(__file__).resolve().parent / "static" / "dist"
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
ASSET_TYPES = {
    ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml",
    ".png": "image/png", ".webp": "image/webp", ".ico": "image/x-icon", ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
}
ASSET_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}")
# Run files are evidence, downloaded as sent: typed by suffix, never decoded or sniffed.
RUN_FILE_TYPES = {
    ".zip": "application/zip", ".json": "application/json", ".txt": "text/plain", ".xml": "application/xml",
    ".html": "text/html",
}
_WILDCARD_HOSTS = {"", "0.0.0.0", "::"}


def allowed_host_names(host: str) -> set[str]:
    """Names a browser may put in the Host header for a console bound to `host`."""
    names = {"127.0.0.1", "localhost", "::1"}
    if host.lower() not in _WILDCARD_HOSTS:
        names.add(host.lower())
        return names
    hostname = socket.gethostname()
    names.update({hostname.lower(), socket.getfqdn().lower()})
    try:
        names.update(str(info[4][0]).lower() for info in socket.getaddrinfo(hostname, None))
    except OSError:
        pass
    return names


def _split_host_header(value: str) -> tuple[str | None, int | None]:
    try:
        parsed = urlparse(f"//{value}")
        return (parsed.hostname, parsed.port)
    except ValueError:
        return (None, None)


def create_server(workspace: Path, host: str, port: int, static_dir: Path | None = None) -> ThreadingHTTPServer:
    """The console server. Every request but the launch URL needs the per-launch token in `server.session_token`."""
    dist = Path(static_dir if static_dir is not None else STATIC_DIST).resolve()
    LiveTools(workspace).recover_interrupted()
    token = secrets.token_urlsafe(32)
    allowed_hosts = allowed_host_names(host)
    bound = {"port": 0}

    class RedTeamUiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _cookie_name(self) -> str:
            return f"redteam_session_{bound['port']}"

        def _host_ok(self) -> bool:
            name, request_port = _split_host_header(self.headers.get("Host", ""))
            return name is not None and name.lower() in allowed_hosts and request_port == bound["port"]

        def _has_token(self, supplied: str | None = None) -> bool:
            if supplied is None:
                supplied = self.headers.get(TOKEN_HEADER, "")
            if not supplied:
                try:
                    morsel = SimpleCookie(self.headers.get("Cookie", "")).get(self._cookie_name())
                except CookieError:
                    morsel = None
                supplied = morsel.value if morsel is not None else ""
            return secrets.compare_digest(supplied.encode("utf-8"), token.encode("utf-8"))

        def _refuse(self, status: HTTPStatus, message: str) -> None:
            self._send_json({"error": message}, status=status)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/mcp":
                self._serve_mcp()
                return
            if not self._host_ok():
                self._refuse(HTTPStatus.BAD_REQUEST, "Host not accepted.")
                return
            if parsed.path == "/":
                offered = parse_qs(parsed.query).get("token", [""])[0]
                if offered and self._has_token(offered):
                    self.send_response(HTTPStatus.SEE_OTHER)
                    self.send_header("location", "/")
                    self.send_header("set-cookie", f"{self._cookie_name()}={token}; HttpOnly; SameSite=Strict; Path=/")
                    self.send_header("content-length", "0")
                    self.end_headers()
                    return
                if not self._has_token():
                    self._refuse(HTTPStatus.UNAUTHORIZED, "Open the console URL printed at launch.")
                    return
                self._send_index()
                return
            if not self._has_token():
                self._refuse(HTTPStatus.UNAUTHORIZED, "Session token required.")
                return
            if parsed.path.startswith("/assets/"):
                self._send_asset(parsed.path.removeprefix("/assets/"))
                return
            if not parsed.path.startswith("/api/") and "." not in parsed.path.rsplit("/", 1)[-1]:
                # A screen path (/scope, /runs/RUN-0001) is the page too, so deep links and reloads work.
                self._send_index()
                return
            if parsed.path == "/api/oversight":
                try:
                    self._send_json(oversight_snapshot(workspace))
                except (OSError, ValueError, TypeError, KeyError):
                    self._refuse(HTTPStatus.SERVICE_UNAVAILABLE, "Recorded status is unavailable.")
                return
            if parsed.path == "/api/engagement":
                self._send_json(engagement_payload(workspace))
                return
            if parsed.path == "/api/tool-runs":
                self._send_json({"runs": LiveTools(workspace).list()})
                return
            if parsed.path == "/api/autonomy":
                self._send_json({"status": autonomy_status(workspace)})
                return
            if parsed.path == "/api/finding-candidates":
                try:
                    self._send_json(finding_candidates(workspace, parse_qs(parsed.query)))
                except ValueError as exc:
                    self._refuse(HTTPStatus.BAD_REQUEST, str(exc))
                return
            if parsed.path == "/api/mcp":
                self._send_json({"mcp": mcp_server.load_config(workspace).public(),
                                 "audit": mcp_server.audit_tail(workspace, 25)})
                return
            if parsed.path == "/api/events":
                raw = parse_qs(parsed.query).get("after", [""])[0]
                try:
                    self._send_json(events_after(workspace, int(raw) if raw else None))
                except ValueError as exc:
                    self._refuse(HTTPStatus.BAD_REQUEST, str(exc) if "after" in str(exc) else "after must be a number.")
                return
            if parsed.path in {"/api/traffic", "/api/traffic-exchange", "/api/oast-poll"}:
                query = parse_qs(parsed.query)
                try:
                    if parsed.path == "/api/traffic":
                        self._send_json(traffic_list(workspace, query))
                    elif parsed.path == "/api/oast-poll":
                        self._send_json(oast_poll_token(workspace, query))
                    else:
                        exchange = traffic_exchange(workspace, query.get("id", [""])[0])
                        if exchange is None:
                            self.send_error(HTTPStatus.NOT_FOUND)
                            return
                        self._send_json(exchange)
                except (ValueError, OSError) as exc:
                    self._refuse(HTTPStatus.BAD_REQUEST, str(exc))
                return
            if parsed.path == "/api/tool-file":
                query = parse_qs(parsed.query)
                try:
                    runtime = LiveTools(workspace)
                    job = runtime.get(query.get("run", [""])[0])
                    name = query.get("file", ["result.json"])[0]
                    # Only a published run's files: result.json is in `files` once the run completes, not before.
                    if job["status"] != "completed" or name not in job.get("files", []):
                        raise ValueError("Unknown result file.")
                    raw = (runtime._path(job["id"]).parent / name).read_bytes()
                except (ValueError, OSError):
                    self.send_error(HTTPStatus.NOT_FOUND)
                    return
                filename = re.sub(r"[^A-Za-z0-9._-]", "_", PurePosixPath(name).name)
                self._send_file(raw, RUN_FILE_TYPES.get(PurePosixPath(name).suffix.lower(), "application/octet-stream"),
                                "no-store", {"content-disposition": f'attachment; filename="{filename}"'})
                return
            self.send_error(HTTPStatus.NOT_FOUND)

        def _serve_mcp(self) -> None:
            """/mcp has its own bearer tokens. The console's session token never opens it, and these never open the console."""
            if not self._host_ok():
                self._refuse(HTTPStatus.BAD_REQUEST, "Host not accepted.")
                return
            length = int(self.headers.get("content-length", "0") or 0)
            body = self.rfile.read(length) if 0 <= length <= mcp_server.MAX_BODY else b""
            reply = mcp_server.handle(
                workspace, method=self.command, body=body, remote=self.client_address[0],
                headers={name.lower(): value for name, value in self.headers.items()})
            raw = json.dumps(reply.body).encode("utf-8") if reply.body is not None else b""
            self.send_response(reply.status)
            self.send_header("cache-control", "no-store")
            for name, value in reply.headers.items():
                self.send_header(name, value)
            if raw:
                self.send_header("content-type", "application/json; charset=utf-8")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/mcp":
                self._serve_mcp()
                return
            if not self._host_ok():
                self._refuse(HTTPStatus.BAD_REQUEST, "Host not accepted.")
                return
            if not self._has_token():
                self._refuse(HTTPStatus.UNAUTHORIZED, "Session token required.")
                return
            try:
                # Browser requests must originate from this console, not a third-party page.
                if self.headers.get("Origin") and urlparse(self.headers["Origin"]).netloc != self.headers.get("Host"):
                    raise PermissionError("Cross-origin mutations are not accepted.")
                length = int(self.headers.get("content-length", "0"))
                if not 0 <= length <= 65536:
                    raise ValueError("Request body exceeds 64 KiB.")
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                if not isinstance(payload, dict):
                    raise ValueError("Expected a JSON object.")
                if parsed.path == "/api/ollama-models":
                    self._send_json(discover_ollama_models(str(payload.get("base_url", ""))))
                    return
                if parsed.path == "/api/tool-prepare":
                    options = payload.get("options", {})
                    if not isinstance(options, dict):
                        raise ValueError("options must be an object of field values.")
                    job = LiveTools(workspace).prepare(str(payload.get("tool", "")), str(payload.get("action", "run")),
                                                       str(payload.get("node_id") or ""), **options)
                    self._send_json({"job": job})
                    return
                if parsed.path == "/api/tool-start":
                    self._send_json({"job": LiveTools(workspace).start(str(payload.get("id", "")))})
                    return
                if parsed.path == "/api/tool-approve":
                    self._send_json({"jobs": LiveTools(workspace).approve(_run_ids(payload))})
                    return
                if parsed.path == "/api/tool-stop":
                    self._send_json({"job": stop_run(workspace, str(payload.get("id", "")))})
                    return
                if parsed.path == "/api/tool-discard":
                    self._send_json({"job": LiveTools(workspace).discard(str(payload.get("id", "")))})
                    return
                if parsed.path == "/api/workflow-command":
                    self._send_json(workflow_command(workspace, str(payload.get("command", "")).strip()))
                    return
                if parsed.path == "/api/approval-decision":
                    job = decide_approval(workspace, str(payload.get("id", "")), str(payload.get("decision", "")))
                    self._send_json({"job": job})
                    return
                if parsed.path == "/api/nodes":
                    self._send_json({"node": save_node(workspace, payload)})
                    return
                if parsed.path == "/api/node-check":
                    self._send_json(check_node(workspace, str(payload.get("id", ""))))
                    return
                if parsed.path == "/api/chat":
                    response = handle_chat_message(workspace, str(payload.get("message", "")))
                    engagement = load_engagement(workspace)
                    self._send_json({"response": response.to_json(), "engagement": engagement.to_json()})
                    return
                if parsed.path == "/api/workflow-save":
                    result = save_workflow_card(workspace, payload)
                    self._send_json({**result, **engagement_payload(workspace)})
                    return
                if parsed.path == "/api/agent-controls":
                    self._send_json({"engagement": update_agent_controls(workspace, payload)})
                    return
                if parsed.path == "/api/admin-authority":
                    self._send_json({"engagement": update_admin_authority(workspace, payload, load_engagement(workspace).operator)})
                    return
                if parsed.path == "/api/ai-settings":
                    self._send_json({"engagement": update_ai_settings(workspace, payload)})
                    return
                if parsed.path == "/api/freeze":
                    response = set_freeze_state(workspace, frozen=True)
                    engagement = load_engagement(workspace)
                    self._send_json({"response": response.to_json(), "engagement": engagement.to_json()})
                    return
                if parsed.path == "/api/resume":
                    response = resume_from_freeze(workspace)
                    engagement = load_engagement(workspace)
                    self._send_json({"response": response.to_json(), "engagement": engagement.to_json()})
                    return
                if parsed.path == "/api/stop":
                    response = stop_engagement_actions(workspace)
                    engagement = load_engagement(workspace)
                    self._send_json({"response": response.to_json(), "engagement": engagement.to_json()})
                    return
                if parsed.path == "/api/environment-profile":
                    self._send_json({"engagement": update_environment_profile(workspace, payload,
                                                                              load_engagement(workspace).operator)})
                    return
                if parsed.path == "/api/operating-mode":
                    self._send_json({"engagement": update_operating_mode(workspace, payload,
                                                                         load_engagement(workspace).operator)})
                    return
                if parsed.path == "/api/repeater-send":
                    self._send_json(repeater_send_request(workspace, payload))
                    return
                if parsed.path == "/api/diff-identity":
                    self._send_json(identity_diff(workspace, payload))
                    return
                if parsed.path == "/api/oast-mint":
                    self._send_json(oast_mint_token(workspace, payload))
                    return
                if parsed.path == "/api/notification-channel":
                    self._send_json(update_notification_channels(workspace, payload))
                    return
                if parsed.path == "/api/autonomy":
                    self._send_json(autonomy_control(workspace, payload))
                    return
                if parsed.path == "/api/mcp":
                    self._send_json(mcp_control(workspace, payload))
                    return
                if parsed.path == "/api/finding-retest":
                    self._send_json(finding_retest_control(workspace, payload))
                    return
                if parsed.path == "/api/finding-case":
                    self._send_json(finding_case_control(workspace, payload))
                    return
                if parsed.path == "/api/intercept-rule":
                    self._send_json(update_intercept_rules(workspace, payload))
                    return
                if parsed.path == "/api/log-server":
                    self._send_json({"engagement": update_log_server(workspace, payload)})
                    return
            except (ValueError, KeyError, PermissionError, OSError, TypeError, ToolInterrupted) as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                return
            self.send_error(HTTPStatus.NOT_FOUND)

        def _send_json(self, payload: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("content-type", "application/json; charset=utf-8")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_index(self) -> None:
            path = dist / "index.html"
            if not path.is_file():
                self._refuse(HTTPStatus.SERVICE_UNAVAILABLE, "The console UI is not built; run npm run build in ui/.")
                return
            self._send_file(path.read_bytes(), "text/html; charset=utf-8", "no-store",
                            {"content-security-policy": CONTENT_SECURITY_POLICY, "referrer-policy": "no-referrer"})

        def _send_asset(self, name: str) -> None:
            # One plain file name directly under assets/: no separators, encodings, dot files or other folders.
            content_type = ASSET_TYPES.get(Path(name).suffix.lower()) if ASSET_NAME_RE.fullmatch(name) else None
            folder = dist / "assets"
            path = (folder / name).resolve() if content_type else None
            if path is None or path.parent != folder.resolve() or not path.is_file():
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            self._send_file(path.read_bytes(), content_type, "private, max-age=31536000, immutable", {})

        def _send_file(self, raw: bytes, content_type: str, cache: str, extra: dict[str, str]) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("content-type", content_type)
            self.send_header("content-length", str(len(raw)))
            self.send_header("cache-control", cache)
            self.send_header("x-content-type-options", "nosniff")
            for name, value in extra.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer((host, port), RedTeamUiHandler)
    bound["port"] = server.server_port
    server.session_token = token  # type: ignore[attr-defined]
    return server


def run_server(workspace: Path, host: str, port: int) -> None:
    server = create_server(workspace, host, port)
    bound = server.server_port
    shown = "127.0.0.1" if host.lower() in _WILDCARD_HOSTS else host
    if ":" in shown:
        shown = f"[{shown}]"
    print(f"Red Team AI Toolkit UI listening on {host}:{bound}")
    if host.lower() not in {"127.0.0.1", "localhost", "::1"}:
        print("Bound beyond loopback: every request needs this launch's session token.")
    print(f"Open: http://{shown}:{bound}/?token={server.session_token}")  # type: ignore[attr-defined]
    print("Press Ctrl+C to stop.")
    server.serve_forever()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="redteam-ai-ui")
    parser.add_argument("workspace", type=Path)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    run_server(args.workspace, args.host, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
