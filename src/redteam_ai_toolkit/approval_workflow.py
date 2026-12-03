"""Approval in 0.7.0: a prepared managed run is what awaits approval, and approving it is the admin start.

Node-command approval records from earlier versions stay readable for audit; nothing executes from them.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from redteam_ai_toolkit.adapters.base import RUN_ID_RE
from redteam_ai_toolkit.approvals import ApprovalRequest
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.storage import load_engagement

SUPERSEDED = ("Node-command approvals were superseded in 0.7.0 and never execute; "
              "prepare a managed run, then approve or start it.")


class ApprovalWorkflow:
    def __init__(self, workspace: Path) -> None:
        self.runs = LiveTools(workspace)

    def pending(self) -> list[dict[str, Any]]:
        """Prepared managed runs awaiting the admin start, oldest first."""
        return sorted((job for job in self.runs.list(limit=None) if job["status"] == "pending"),
                      key=lambda job: job["created_at"])

    def legacy(self) -> list[ApprovalRequest]:
        return list(load_engagement(self.runs.workspace).approval_requests)

    def approve(self, run_id: str, *, background: bool = True) -> dict[str, Any]:
        """In the background an approval queues behind a running run; in the foreground it starts now or is refused."""
        if background:
            return self.runs.approve([self._run_id(run_id)])[0]
        return self.runs.start(self._run_id(run_id), background=False)

    def deny(self, run_id: str) -> dict[str, Any]:
        run_id = self._run_id(run_id)
        if self.runs.get(run_id)["status"] != "pending":
            raise ValueError("Only a pending managed run can be denied; stop a running one instead.")
        return self.runs.stop(run_id)

    def _run_id(self, value: str) -> str:
        value = value.strip()
        if RUN_ID_RE.fullmatch(value):
            return value
        if any(item.id == value for item in self.legacy()):
            raise ValueError(f"{value} is a node-command approval. {SUPERSEDED}")
        raise ValueError("Give the ID of a prepared managed run.")
