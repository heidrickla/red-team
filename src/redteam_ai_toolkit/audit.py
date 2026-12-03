from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class AuditEvent:
    action: str
    actor: str
    timestamp: str
    details: dict[str, Any]

    @classmethod
    def create(cls, action: str, actor: str, **details: Any) -> "AuditEvent":
        return cls(action=action, actor=actor, timestamp=utc_now(), details=details)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)
