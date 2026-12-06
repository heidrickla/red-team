"""The autonomous mode: budgeted unattended operation inside the engagement's authorization.

In ``AUTONOMOUS`` mode a controller works the queue of prepared tool runs without an operator at the
keyboard. It decides each run with the intercept rules and the optional judge
(:mod:`redteam_ai_toolkit.intercept`), approves the ones they allow through the same
:meth:`LiveTools.approve` an operator uses, holds the rest for a person, and stops the ones a rule
denies. It adds no authority of its own:

* Every run it prepares or approves passes ``LiveTools._validate``, which re-checks scope, the
  allowlist and blocklist, the execution and network switches, the stop flag and the deny rules at
  prepare, at approval, when the queue starts the run, and at each checkpoint. An allow here never
  widens scope.
* A budget of ``max_actions_per_run`` approvals bounds one arming. It is spent before the approval, so
  a crash cannot overspend it, and it is refilled only by an admin act (switching into the mode, or
  ``arm``). When it is spent the controller holds everything else.
* Freeze, Resume and Stop apply as they do to any run: a stopped engagement ends the loop, a frozen
  one pauses it.
* With ``require_approval_for_commands`` on (the default) only an explicit allow, from a rule or the
  judge, approves a run; with it off a run no rule or judge speaks to is approved too. An ask or a
  deny always holds or stops the run.

The controller never edits scope, controls or rules, and it has no way to enable a switch. The
planner that proposes new runs is an input (:class:`Proposal`); with none, the controller works only
the runs an operator or the chat already prepared.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from redteam_ai_toolkit.admin import assert_admin
from redteam_ai_toolkit.audit import AuditEvent
from redteam_ai_toolkit.intercept import Decision, Reviewer, decide
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import AutonomyMode
from redteam_ai_toolkit.storage import atomic_json, engagement_transaction, load_engagement, workspace_lock

MAX_TICKS = 200


@dataclass
class Proposal:
    """A run a planner wants prepared: the same inputs ``LiveTools.prepare`` takes."""

    tool: str
    action: str = "run"
    node_id: str = ""
    options: dict[str, Any] = field(default_factory=dict)


Planner = Callable[[Any, list[dict[str, Any]]], list[Proposal]]
"""``planner(engagement, recent_runs) -> proposals``. Called once per tick, only while budget remains."""


@dataclass
class TickResult:
    state: str  # idle, working, budget, stopped, frozen
    approved: list[str] = field(default_factory=list)
    held: list[dict[str, str]] = field(default_factory=list)
    denied: list[dict[str, str]] = field(default_factory=list)
    refused: list[dict[str, str]] = field(default_factory=list)
    used: int = 0
    budget: int = 0

    def to_json(self) -> dict[str, Any]:
        return {
            "state": self.state, "approved": self.approved, "held": self.held, "denied": self.denied,
            "refused": self.refused, "used": self.used, "budget": self.budget,
        }


def _state_path(workspace: Path) -> Path:
    return Path(workspace) / "autonomy" / "state.json"


def _read_state(workspace: Path) -> dict[str, Any]:
    path = _state_path(workspace)
    if not path.is_file():
        return {"used": 0, "judged": {}}
    import json

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        # An unreadable budget file counts as spent: fail closed rather than refill by corruption.
        return {"used": 10**6, "judged": {}}
    return {"used": int(data.get("used", 0)), "judged": dict(data.get("judged", {}))}


def _write_state(workspace: Path, state: dict[str, Any]) -> None:
    path = _state_path(workspace)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(path, state)


def reset_budget(workspace: Path) -> None:
    """Refill the budget. Called when an admin switches into the mode or arms it again."""
    with workspace_lock(workspace):
        _write_state(workspace, {"used": 0, "judged": {}})


def status(workspace: Path) -> dict[str, Any]:
    engagement = load_engagement(workspace)
    controls = engagement.agent_controls
    state = _read_state(workspace)
    pending = [job for job in LiveTools(workspace).list(limit=None) if job["status"] == "pending"]
    return {
        "mode": controls.autonomy_mode.value,
        "active": controls.autonomy_mode is AutonomyMode.AUTONOMOUS and not controls.stopped and not controls.frozen,
        "stopped": controls.stopped, "frozen": controls.frozen,
        "budget": controls.max_actions_per_run, "used": min(state["used"], controls.max_actions_per_run),
        "pending": len(pending), "require_approval_for_commands": controls.require_approval_for_commands,
        "judge_enabled": engagement.intercept_judge.enabled,
    }


class AutonomousController:
    def __init__(self, workspace: Path, *, reviewer: Reviewer | None = None, planner: Planner | None = None) -> None:
        self.workspace = Path(workspace)
        self.runs = LiveTools(self.workspace)
        self.reviewer = reviewer
        self.planner = planner

    def arm(self) -> dict[str, Any]:
        """Refill the budget. An admin act, and only meaningful in autonomous mode."""
        engagement = load_engagement(self.workspace)
        assert_admin(engagement.admin_authority, engagement.operator, "autonomy arming")
        if engagement.agent_controls.autonomy_mode is not AutonomyMode.AUTONOMOUS:
            raise PermissionError("Switch the engagement to autonomous mode first.")
        reset_budget(self.workspace)
        self._audit("autonomy-armed", budget=engagement.agent_controls.max_actions_per_run)
        return status(self.workspace)

    def tick(self) -> TickResult:
        """One pass: prepare proposals, then decide every pending run once. Safe to call repeatedly."""
        engagement = load_engagement(self.workspace)
        controls = engagement.agent_controls
        result = TickResult("idle", budget=controls.max_actions_per_run)
        if controls.autonomy_mode is not AutonomyMode.AUTONOMOUS:
            raise PermissionError("The engagement is not in autonomous mode.")
        assert_admin(engagement.admin_authority, engagement.operator, "autonomous operation")
        if controls.stopped:
            result.state = "stopped"
            return result
        if controls.frozen:
            result.state = "frozen"
            return result
        state = _read_state(self.workspace)
        result.used = state["used"]

        self._propose(engagement, result, state)
        pending = sorted((job for job in self.runs.list(limit=None) if job["status"] == "pending"),
                         key=lambda job: job["created_at"])
        for job in pending:
            decision = self._decide(engagement, job, state)
            if decision.action == "deny":
                self._deny(job, decision, result)
            elif self._permits(decision, controls):
                if result.used >= controls.max_actions_per_run:
                    result.state = "budget"
                    result.held.append({"id": job["id"], "reason": "The action budget is spent."})
                    continue
                self._approve(job, decision, result, state)
            else:
                result.held.append({"id": job["id"], "reason": decision.message or "Awaiting an operator."})
        _write_state(self.workspace, state)
        if result.state == "idle" and (result.approved or result.denied):
            result.state = "working"
        if result.used >= controls.max_actions_per_run:
            result.state = "budget"
        return result

    def run(self, *, max_ticks: int = 20, interval: float = 2.0,
            sleep: Callable[[float], None] = time.sleep) -> list[TickResult]:
        """Tick until nothing changes, the budget is spent, the engagement stops or freezes, or max_ticks."""
        results: list[TickResult] = []
        for _ in range(max(1, min(max_ticks, MAX_TICKS))):
            result = self.tick()
            results.append(result)
            if result.state in {"stopped", "frozen", "budget"}:
                break
            if not (result.approved or result.denied or result.refused) and not self._busy():
                break
            sleep(interval)
        return results

    # -- internals ----------------------------------------------------------------------------

    def _busy(self) -> bool:
        return any(job["status"] in {"approved", "running", "paused"} for job in self.runs.list(limit=None))

    def _propose(self, engagement, result: TickResult, state: dict[str, Any]) -> None:
        if self.planner is None:
            return
        controls = engagement.agent_controls
        room = controls.max_actions_per_run - state["used"]
        if room <= 0:
            return
        recent = self.runs.list(limit=20)
        # A planner may suggest more than the budget can approve; prepare no more than that.
        for proposal in list(self.planner(engagement, recent))[:room]:
            try:
                self.runs.prepare(proposal.tool, proposal.action, proposal.node_id, **proposal.options)
            except Exception as exc:  # a proposal the gates refuse is reported, never retried blindly
                result.refused.append({"tool": proposal.tool, "reason": str(exc)})
                self._audit("autonomy-refused", tool=proposal.tool, reason=str(exc)[:200])

    def _decide(self, engagement, job: dict[str, Any], state: dict[str, Any]) -> Decision:
        cached = state["judged"].get(job["id"])
        reviewer = self.reviewer
        if cached is not None:
            # A judge verdict is kept so a held run is not re-sent to the model every tick.
            reviewer = None
        decision = decide(
            engagement.intercept_rules, engagement.intercept_judge, reviewer, job["tool"], job["action"],
            job["options"], job.get("argv", []), job.get("targets", []))
        if cached is not None and decision.action == "none":
            return Decision(cached["action"], "judge", "", cached.get("message", ""))
        if decision.source in {"judge", "judge-failed"}:
            state["judged"][job["id"]] = {"action": decision.action, "message": decision.message[:300]}
        return decision

    @staticmethod
    def _permits(decision: Decision, controls) -> bool:
        if decision.action == "allow":
            return True
        return decision.action == "none" and not controls.require_approval_for_commands

    def _approve(self, job: dict[str, Any], decision: Decision, result: TickResult, state: dict[str, Any]) -> None:
        # Spend first so a crash between here and the approval cannot overspend; give it back on failure.
        state["used"] += 1
        result.used = state["used"]
        _write_state(self.workspace, state)
        try:
            self.runs.approve([job["id"]])
        except Exception as exc:
            state["used"] -= 1
            result.used = state["used"]
            _write_state(self.workspace, state)
            result.refused.append({"id": job["id"], "reason": str(exc)})
            self._audit("autonomy-refused", job_id=job["id"], tool=job["tool"], reason=str(exc)[:200])
            return
        result.approved.append(job["id"])
        self._audit("autonomy-approved", job_id=job["id"], tool=job["tool"], source=decision.source,
                    rule=decision.rule, reason=decision.message[:300], used=state["used"])

    def _deny(self, job: dict[str, Any], decision: Decision, result: TickResult) -> None:
        try:
            self.runs.stop(job["id"])
        except Exception as exc:
            result.refused.append({"id": job["id"], "reason": str(exc)})
            return
        result.denied.append({"id": job["id"], "reason": decision.message})
        self._audit("autonomy-denied", job_id=job["id"], tool=job["tool"], rule=decision.rule,
                    reason=decision.message[:300])

    def _audit(self, action: str, **detail: Any) -> None:
        with engagement_transaction(self.workspace) as engagement:
            engagement.audit_log.append(AuditEvent.create(
                action, engagement.operator, autonomous=True, **detail).to_json())
