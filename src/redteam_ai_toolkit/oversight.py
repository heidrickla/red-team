"""A read-only projection of recorded engagement, approval, and run status."""
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.storage import load_engagement

AUDIT_LIMIT = 200
AUDIT_ACTIONS = {
    "chat-workflow-objective",
    "chat-plan-attack-paths", "chat-plan-tool", "chat-crypto-review", "chat-review-command",
    "autonomy-approved", "autonomy-denied", "autonomy-refused",
    "tool-prepared", "tool-approved", "tool-discarded", "tool-started", "tool-completed",
    "tool-failed", "tool-stop-requested", "tool-cancelled", "tool-interrupted",
}
REVIEW_CHECKPOINTS = {"/confirm-scope", "/review-evidence", "/review-findings", "/no-findings", "/review-report"}
RUN_STATES = {"pending", "approved", "running", "paused", "completed", "failed", "cancelled", "interrupted", "discarded"}
OUTCOMES = {"green", "amber", "red", "grey"}


def _audit_reference(event: object, seq: int) -> dict[str, Any] | None:
    if not isinstance(event, dict):
        return None
    action = event.get("action")
    details = event.get("details")
    details = details if isinstance(details, dict) else {}
    projected: dict[str, str] = {}
    if not isinstance(action, str):
        return None
    if action in {"workflow-command", "chat-workflow"}:
        command = details.get("command")
        if isinstance(command, str) and command.startswith("/objective "):
            action = "chat-workflow-objective"
        elif isinstance(command, str) and command in REVIEW_CHECKPOINTS:
            projected["command"] = command
        else:
            return None
    elif action == "workflow-card-save" and details.get("kind") == "scope":
        projected["kind"] = "scope"
    elif action not in AUDIT_ACTIONS:
        return None
    timestamp = event.get("timestamp")
    try:
        stamp = datetime.fromisoformat(timestamp) if isinstance(timestamp, str) else None
        timestamp = stamp.astimezone(UTC).isoformat() if stamp is not None and stamp.tzinfo is not None else ""
    except ValueError:
        timestamp = ""
    return {"seq": seq, "action": action, "timestamp": timestamp, "details": projected}


def _run_status(run: dict[str, Any]) -> dict[str, str | None]:
    status = run.get("status")
    result = run.get("result")
    outcome = result.get("outcome") if isinstance(result, dict) else None
    level = outcome.get("level") if isinstance(outcome, dict) else None
    return {
        "status": status if isinstance(status, str) and status in RUN_STATES else "unknown",
        "outcome": level if isinstance(level, str) and level in OUTCOMES else None,
    }


def oversight_snapshot(workspace: Path) -> dict[str, Any]:
    engagement = load_engagement(workspace)
    log = engagement.audit_log
    recent = []
    for index in range(len(log) - 1, -1, -1):
        reference = _audit_reference(log[index], index + 1)
        if reference is not None:
            recent.append(reference)
            if len(recent) == AUDIT_LIMIT:
                break
    return {
        "objective_recorded": bool(engagement.guided_workflow.objective.strip()),
        "approvals": [approval.status.value for approval in engagement.approval_requests],
        "runs": [_run_status(run) for run in LiveTools(workspace).list()],
        "audit_log": list(reversed(recent)),
    }
