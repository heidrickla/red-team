from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class LabSafetyPlan:
    snapshot_required: bool = True
    snapshot_reference: str = ""
    rollback_owner: str = ""
    approved_test_path: str = "/tmp/redteam-ai-simulations"
    canary_prefix: str = "redteam-ai-canary"
    cleanup_required: bool = True
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def lab_safety_from_json(raw: dict[str, Any] | None) -> LabSafetyPlan:
    raw = raw or {}
    return LabSafetyPlan(
        snapshot_required=bool(raw.get("snapshot_required", True)),
        snapshot_reference=raw.get("snapshot_reference", ""),
        rollback_owner=raw.get("rollback_owner", ""),
        approved_test_path=raw.get("approved_test_path", "/tmp/redteam-ai-simulations"),
        canary_prefix=raw.get("canary_prefix", "redteam-ai-canary"),
        cleanup_required=bool(raw.get("cleanup_required", True)),
        notes=raw.get("notes", ""),
    )
