"""Node-command approval records from before 0.7.0, kept readable for audit.

Nothing executes from them: in 0.7.0 a prepared managed run is what awaits approval.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any

from redteam_ai_toolkit.audit import utc_now


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    EXECUTED = "executed"
    SUPERSEDED = "superseded in 0.7.0"


# A record still waiting to be approved or executed can never run now; it reads as superseded.
OPEN_STATUSES = (ApprovalStatus.PENDING, ApprovalStatus.APPROVED)


@dataclass
class ApprovalRequest:
    id: str
    node_id: str
    command: str
    requested_by: str
    policy_decision: str
    risk_summary: str
    output_intent: str = "text-only"
    output_path: str = ""
    target_asset_id: str = ""
    status: ApprovalStatus = ApprovalStatus.PENDING
    requested_at: str = ""
    decided_at: str = ""
    decided_by: str = ""
    notes: str = ""
    execution_run_id: str = ""
    superseded_from: str = ""

    def __post_init__(self) -> None:
        if not self.requested_at:
            self.requested_at = utc_now()
        if self.status in OPEN_STATUSES:
            self.superseded_from, self.status = self.status.value, ApprovalStatus.SUPERSEDED

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


def approval_from_json(raw: dict[str, Any]) -> ApprovalRequest:
    return ApprovalRequest(
        id=raw["id"],
        node_id=raw["node_id"],
        command=raw["command"],
        requested_by=raw["requested_by"],
        policy_decision=raw.get("policy_decision", "caution"),
        risk_summary=raw.get("risk_summary", ""),
        output_intent=raw.get("output_intent", "text-only"),
        output_path=raw.get("output_path", ""),
        target_asset_id=raw.get("target_asset_id", ""),
        status=ApprovalStatus(raw.get("status", ApprovalStatus.PENDING.value)),
        requested_at=raw.get("requested_at", ""),
        decided_at=raw.get("decided_at", ""),
        decided_by=raw.get("decided_by", ""),
        notes=raw.get("notes", ""),
        execution_run_id=raw.get("execution_run_id", ""),
        superseded_from=raw.get("superseded_from", ""),
    )
