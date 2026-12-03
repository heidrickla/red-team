from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class AdminAuthority:
    admin_name: str = ""
    require_admin_for_approvals: bool = True
    require_admin_for_freeze_resume_stop: bool = True
    require_admin_for_execution: bool = True
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    def is_admin(self, actor: str) -> bool:
        return bool(actor) and actor == self.admin_name


def admin_authority_from_json(raw: dict[str, Any] | None, default_admin: str) -> AdminAuthority:
    raw = raw or {}
    return AdminAuthority(
        admin_name=raw.get("admin_name") or default_admin,
        require_admin_for_approvals=bool(raw.get("require_admin_for_approvals", True)),
        require_admin_for_freeze_resume_stop=bool(
            raw.get("require_admin_for_freeze_resume_stop", True)
        ),
        require_admin_for_execution=bool(raw.get("require_admin_for_execution", True)),
        notes=raw.get("notes", ""),
    )


def assert_admin(authority: AdminAuthority, actor: str, operation: str) -> None:
    if not authority.is_admin(actor):
        raise PermissionError(
            f"Admin authority required for {operation}. Current actor '{actor}' is not '{authority.admin_name}'."
        )
