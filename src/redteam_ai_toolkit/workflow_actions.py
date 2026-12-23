"""Explicit human saves for the guided console; no execution or inferred approval."""
from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any, Callable, TypeVar
from urllib.parse import urlsplit

from redteam_ai_toolkit import scope
from redteam_ai_toolkit.autonomy import reset_budget
from redteam_ai_toolkit.admin import AdminAuthority, assert_admin
from redteam_ai_toolkit.ai import OllamaInstance, next_ollama_id, validate_ollama_url
from redteam_ai_toolkit.audit import AuditEvent
from redteam_ai_toolkit.guided_workflow import current_target, target_is_authorized
from redteam_ai_toolkit.inventory import Asset, AssetType
from redteam_ai_toolkit.notifications import notify_finding
from redteam_ai_toolkit.models import AutonomyMode, Engagement, EnvironmentProfile, Evidence, OperatingMode, Severity
from redteam_ai_toolkit.policy_packs import PolicyPack, PolicyPackApplication, apply_policy_pack
from redteam_ai_toolkit.reporting import draft_finding
from redteam_ai_toolkit.scope import Target, TargetKind
from redteam_ai_toolkit.storage import load_engagement, locked_workspace, save_engagement

T = TypeVar("T")
# An authorization change's audit row: its action and details, or None when the change found nothing to do.
AuditRow = tuple[str, dict[str, Any]] | None

SCOPE_COMMANDS = ("/add-target", "/remove-target", "/allow", "/remove-allow", "/block", "/remove-block")
_PREFIXES = {kind.value for kind in scope.PREFIXED}


class ScopeRefused(ValueError):
    """A scope entry the console will not take; answered as {ok: false, message}, not as a request error."""


def scope_entry(text: str) -> Target:
    """One typed scope entry, validated by scope.py's own parsers; a hostname is refused, never resolved."""
    value = text.strip()
    prefix, separator, rest = value.partition(":")
    try:
        if separator and prefix.casefold() in _PREFIXES:
            return scope.make_target(TargetKind(prefix.casefold()), rest.strip())
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return scope.make_target(TargetKind.CIDR, value)
        return scope.make_target(TargetKind.IP, value)
    except ValueError as exc:
        bare = "" if separator and prefix.casefold() in _PREFIXES else (
            f" Other kinds take a prefix: {', '.join(sorted(item + ':' for item in _PREFIXES))}.")
        raise ScopeRefused(f"{value or 'An empty entry'} is not a scope entry: {exc}{bare}") from exc


def entry_text(target: Target) -> str:
    """The stored form: bare IPs and networks, every other kind with its prefix."""
    return target.value if target.kind in {TargetKind.IP, TargetKind.CIDR} else f"{target.kind.value}:{target.value}"


def _same(item: str, target: Target) -> bool:
    # parse_entry reads a bare IP as its /32, so "198.51.100.5" and "198.51.100.5/32" are one entry.
    return scope.parse_entry(item) == scope.parse_entry(entry_text(target))


def add_target(engagement: Engagement, target: Target, *, working: bool) -> str:
    """Grant scope for one entry; an IP also joins the inventory and, when `working`, becomes the working target."""
    text = entry_text(target)
    if scope.is_blocked(target, engagement.agent_controls.blocklist):
        raise ScopeRefused(f"{text} is blocklisted; remove the block before authorizing it.")
    allowed = engagement.rules_of_engagement.allowed_assets
    present = any(_same(item, target) for item in allowed)
    if not present:
        allowed.append(text)
    if target.kind is TargetKind.IP:
        if not any(asset.address == target.value for asset in engagement.attack_surface.assets):
            engagement.attack_surface.assets.append(Asset(
                engagement.attack_surface.next_asset_id(), f"Target {target.value}", AssetType.HOST, target.value,
            ))
        if working:
            engagement.guided_workflow.selected_target = target.value
    return f"{text} {'was already' if present else 'is now'} in the authorized scope."


def apply_scope_command(engagement: Engagement, command: str) -> str:
    """Apply one of SCOPE_COMMANDS to the engagement; returns the message, raises ScopeRefused for a refused entry."""
    name, _, raw = command.strip().partition(" ")
    if name not in SCOPE_COMMANDS:
        raise ValueError(f"Unknown scope command; use one of {', '.join(SCOPE_COMMANDS)}.")
    target = scope_entry(raw)
    text = entry_text(target)
    allowed = engagement.rules_of_engagement.allowed_assets
    blocklist = engagement.agent_controls.blocklist
    if name in {"/add-target", "/allow"}:
        return add_target(engagement, target, working=name == "/add-target")
    if name == "/block":
        if any(_same(item, target) for item in blocklist):
            return f"{text} was already blocklisted."
        blocklist.append(text)
        return f"{text} is now blocklisted; runs against it are refused."
    current = blocklist if name == "/remove-block" else allowed
    kept = [item for item in current if not _same(item, target)]
    if len(kept) == len(current):
        where = "blocklist" if name == "/remove-block" else "authorized scope"
        raise ScopeRefused(f"{text} is not in the {where}.")
    current[:] = kept
    if name == "/remove-block":
        return f"{text} is no longer blocklisted."
    if engagement.guided_workflow.selected_target and _same(engagement.guided_workflow.selected_target, target):
        engagement.guided_workflow.selected_target = ""
    return f"{text} is no longer in the authorized scope."


def assert_authorization_writable(engagement: Engagement, operation: str, actor: str | None = None) -> None:
    """Who may change what the engagement authorizes: the admin, and only while it is neither frozen nor stopped."""
    assert_admin(engagement.admin_authority, actor or engagement.operator, operation)
    if engagement.agent_controls.frozen or engagement.agent_controls.stopped:
        raise PermissionError(f"Freeze/Stop prevents {operation}.")


@locked_workspace
def mutate_authorization(workspace: Path, operation: str, apply: Callable[[Engagement], tuple[T, AuditRow]], *,
                         actor: str | None = None) -> T:
    """The one way to change what the engagement authorizes: under the workspace lock, load, check, apply, audit, save.

    `apply` returns its result and the audit row; a refusal raised by the check or by `apply` saves nothing.
    """
    engagement = load_engagement(workspace)
    who = actor or engagement.operator
    assert_authorization_writable(engagement, operation, who)
    result, row = apply(engagement)
    if row is not None:
        action, details = row
        # The row names the actor the check validated, not whoever the engagement lists as its operator.
        engagement.audit_log.append(AuditEvent.create(action, who, **details).to_json())
        save_engagement(workspace, engagement)
    return result


def run_controls_command(workspace: Path, list_name: str, item: str, *, add: bool) -> dict:
    """Add or remove one agent allowlist or blocklist item: {changed, message}.

    The lists mix tool names, techniques and scope entries, so the check is on who writes, not on the item's shape.
    """
    if list_name not in {"allowlist", "blocklist"}:
        raise ValueError("Use the agent allowlist or blocklist.")
    value = item.strip()
    if not value or len(value) > 2000 or "\x00" in value:
        raise ValueError("An agent list item is text of 1 to 2000 characters.")
    label = f"agent {list_name}"

    def apply(engagement: Engagement) -> tuple[dict, AuditRow]:
        items: list[str] = getattr(engagement.agent_controls, list_name)
        if (value in items) == add:
            return {"changed": False, "message": f"{value} {'was already' if add else 'is not'} in the {label}."}, None
        if add:
            items.append(value)
        else:
            items.remove(value)
        return ({"changed": True, "message": f"{value} {'is now' if add else 'is no longer'} in the {label}."},
                ("controls-command", {"list": list_name, "change": "add" if add else "remove", "item": value}))

    return mutate_authorization(workspace, "agent list changes", apply)


def run_scope_command(workspace: Path, command: str) -> dict:
    """A typed scope command from the console: {ok, message}; a refused entry changes nothing and is not an error."""
    def apply(engagement: Engagement) -> tuple[dict, AuditRow]:
        try:
            message = apply_scope_command(engagement, command)
        except ScopeRefused as exc:
            return {"ok": False, "message": str(exc)}, None
        return {"ok": True, "message": message}, ("scope-command", {"command": command.strip(),
                                                                   "target": current_target(engagement)})

    return mutate_authorization(workspace, "scope changes", apply)


def set_environment_profile(workspace: Path, profile: EnvironmentProfile, *, actor: str | None = None,
                            audit_action: str = "set-environment") -> EnvironmentProfile:
    def apply(engagement: Engagement) -> tuple[EnvironmentProfile, AuditRow]:
        engagement.rules_of_engagement.environment_profile = profile
        return profile, (audit_action, {"environment_profile": profile.value})

    return mutate_authorization(workspace, "environment profile changes", apply, actor=actor)


def set_operating_mode(workspace: Path, mode: OperatingMode, *, actor: str | None = None) -> OperatingMode:
    def apply(engagement: Engagement) -> tuple[OperatingMode, AuditRow]:
        previous = engagement.rules_of_engagement.operating_mode
        engagement.rules_of_engagement.operating_mode = mode
        return mode, ("set-operating-mode", {"operating_mode": mode.value, "previous": previous.value})

    return mutate_authorization(workspace, "operating mode changes", apply, actor=actor)


def set_roe_notes(workspace: Path, notes: str, *, actor: str | None = None) -> str:
    def apply(engagement: Engagement) -> tuple[str, AuditRow]:
        engagement.rules_of_engagement.notes = notes
        return notes, ("set-notes", {"notes": notes})

    return mutate_authorization(workspace, "rules-of-engagement notes changes", apply, actor=actor)


def set_autonomy_mode(workspace: Path, mode: AutonomyMode, *, audit_action: str = "set-autonomy-mode") -> AutonomyMode:
    def apply(engagement: Engagement) -> tuple[AutonomyMode, AuditRow]:
        entering = mode is AutonomyMode.AUTONOMOUS and engagement.agent_controls.autonomy_mode is not mode
        engagement.agent_controls.autonomy_mode = mode
        if entering:
            # Switching in is the admin act that grants a fresh budget.
            reset_budget(workspace)
        return mode, (audit_action, {"autonomy_mode": mode.value})

    return mutate_authorization(workspace, "autonomy mode changes", apply)


def _append_rule(workspace: Path, field: str, value: str, operation: str, audit_action: str, detail: str) -> bool:
    """Append one allowed technique or forbidden action; False when it was already recorded."""
    text = value.strip()
    if not text:
        raise ValueError("Value cannot be blank.")

    def apply(engagement: Engagement) -> tuple[bool, AuditRow]:
        items: list[str] = getattr(engagement.rules_of_engagement, field)
        if text in items:
            return False, None
        items.append(text)
        return True, (audit_action, {detail: text})

    return mutate_authorization(workspace, operation, apply)


def add_allowed_technique(workspace: Path, technique: str) -> bool:
    return _append_rule(workspace, "allowed_techniques", technique, "technique changes", "add-technique", "technique")


def add_forbidden_action(workspace: Path, action: str) -> bool:
    return _append_rule(workspace, "forbidden_actions", action, "forbidden action changes", "forbid-action",
                        "forbidden_action")


def apply_policy_pack_to(workspace: Path, pack: PolicyPack) -> PolicyPackApplication:
    def apply(engagement: Engagement) -> tuple[PolicyPackApplication, AuditRow]:
        application = apply_policy_pack(engagement, pack)
        return application, ("apply-policy-pack", application.to_json())

    return mutate_authorization(workspace, "policy pack application", apply)


def set_admin_authority(workspace: Path, authority: Callable[[Engagement], AdminAuthority], *, actor: str | None,
                        audit_action: str) -> Engagement:
    """Replace the admin authority with `authority(engagement)`, as `actor` (default: the engagement's operator)."""
    def apply(engagement: Engagement) -> tuple[Engagement, AuditRow]:
        engagement.admin_authority = authority(engagement)
        return engagement, (audit_action, {"admin_name": engagement.admin_authority.admin_name})

    return mutate_authorization(workspace, "admin authority update", apply, actor=actor)


def _text(fields: dict, key: str, *, required: bool = False, limit: int = 2000) -> str:
    value = fields.get(key, "")
    if not isinstance(value, str) or len(value) > limit or "\x00" in value:
        raise ValueError(f"{key} must be text of at most {limit} characters.")
    value = value.strip()
    if required and not value:
        raise ValueError(f"{key} is required.")
    return value


@locked_workspace
def save_workflow_card(workspace: Path, payload: dict) -> dict:
    engagement = load_engagement(workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "save workflow card")
    if engagement.agent_controls.frozen or engagement.agent_controls.stopped:
        raise PermissionError("Freeze/Stop prevents workflow changes.")
    kind = payload.get("kind")
    schemas = {
        "scope": {"objective", "target"}, "context": {"target"},
        "ollama": {"name", "url", "model"}, "logging": {"url"},
        "evidence": {"title", "source", "content", "tags", "target"},
        "finding": {"title", "severity", "evidence_ids"},
        "report-evidence": {"evidence_id", "included"},
        "report-options": {"redact_report_headers"},
    }
    fields = payload.get("fields", {})
    if kind not in schemas or not isinstance(fields, dict) or fields.keys() - schemas[kind]:
        raise ValueError("Unknown card type or fields.")
    state = engagement.guided_workflow
    saved_id = ""
    if kind == "scope":
        objective = _text(fields, "objective")
        target = _text(fields, "target")
        if not objective and not target:
            raise ValueError("Enter an objective or an authorized target.")
        if target:
            # Explicit Add target grants scope for any typed entry, but never overrides an existing block.
            add_target(engagement, scope_entry(target), working=True)
        if objective:
            state.objective = objective
        state.focus_phase = ""
        message = "Scope details saved. Review and confirm scope separately; nothing was executed."
    elif kind == "context":
        target = _text(fields, "target")
        if target and not target_is_authorized(engagement, target):
            raise ValueError("Choose one IP already inside the authorized scope and outside the blocklist.")
        state.selected_target = str(ipaddress.ip_address(target)) if target else ""
        message = "Target context updated. Existing runs, evidence, and scope were not changed."
    elif kind == "ollama":
        url = validate_ollama_url(_text(fields, "url", required=True))
        name = _text(fields, "name", limit=100) or "Ollama server"
        model = _text(fields, "model", required=True, limit=200)
        if any(item.base_url.rstrip("/") == url.rstrip("/") for item in engagement.ai_settings.ollama_instances):
            raise ValueError("This server is already registered. Manage it in AI connection settings.")
        saved_id = next_ollama_id(engagement.ai_settings)
        engagement.ai_settings.ollama_instances.append(OllamaInstance(saved_id, name, url, model))
        message = "Ollama server saved. Select and activate its provider in AI connection settings."
    elif kind == "logging":
        url = _text(fields, "url", required=True)
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Use an HTTP(S) logging URL without embedded credentials.")
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError("Invalid logging port.")
        engagement.log_server.url = url
        message = "Log URL saved. Logging enablement and TLS settings were not changed."
    elif kind == "evidence":
        title = _text(fields, "title", required=True)
        source = _text(fields, "source", required=True)
        content = _text(fields, "content", required=True, limit=16000)
        tags = _text(fields, "tags")
        target = _text(fields, "target")
        if target and not target_is_authorized(engagement, target):
            raise ValueError("Evidence target must be in the current authorized scope.")
        saved_id = engagement.next_evidence_id()
        engagement.evidence.append(Evidence(saved_id, title, source, content,
            AuditEvent.create("timestamp", engagement.operator).timestamp,
            [tag.strip() for tag in tags.split(",") if tag.strip()]))
        if target:
            state.evidence_targets[saved_id] = str(ipaddress.ip_address(target))
        message = f"Saved evidence {saved_id}. Review its observations before drafting a finding."
    elif kind == "finding":
        title = _text(fields, "title", required=True)
        severity = Severity(_text(fields, "severity", required=True))
        ids = fields.get("evidence_ids")
        known = {item.id for item in engagement.evidence}
        if not isinstance(ids, list) or not ids or any(not isinstance(item, str) or item not in known for item in ids):
            raise ValueError("Select at least one saved evidence record; every link must be valid.")
        finding = draft_finding(engagement, title, severity, list(dict.fromkeys(ids)))
        engagement.findings.append(finding)
        notify_finding(engagement, finding)
        saved_id = finding.id
        message = f"Saved draft finding {saved_id}; this does not confirm a vulnerability."
    elif kind == "report-options":
        redact = fields.get("redact_report_headers")
        if not isinstance(redact, bool):
            raise ValueError("redact_report_headers must be true or false.")
        state.redact_report_headers = redact
        message = "Report options saved."
    else:
        evidence_id = _text(fields, "evidence_id", required=True)
        if not any(item.id == evidence_id for item in engagement.evidence):
            raise ValueError("Evidence record not found.")
        included = fields.get("included")
        if not isinstance(included, bool):
            raise ValueError("included must be true or false.")
        state.report_evidence_ids = [item for item in state.report_evidence_ids if item != evidence_id]
        if included:
            state.report_evidence_ids.append(evidence_id)
        message = "Report evidence selection saved. Generate a fresh report to include the current selection."
    engagement.audit_log.append(AuditEvent.create("workflow-card-save", engagement.operator,
        kind=kind, saved_id=saved_id, target=current_target(engagement)).to_json())
    save_engagement(workspace, engagement)
    return {"message": message, "saved_id": saved_id}
