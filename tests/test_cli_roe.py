from pathlib import Path

import pytest

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.models import AutonomyMode, EnvironmentProfile
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.web import (
    handle_chat_message,
    set_freeze_state,
    stop_engagement_actions,
    update_admin_authority,
    update_agent_controls,
    update_environment_profile,
)
from redteam_ai_toolkit.workflow_actions import (
    ScopeRefused,
    run_scope_command,
    scope_entry,
    set_autonomy_mode,
    set_environment_profile,
)


def test_edits_rules_of_engagement(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    main(["add-asset", str(tmp_path), "203.0.113.5"])
    main(["add-technique", str(tmp_path), "service enumeration"])
    main(["forbid-action", str(tmp_path), "password spraying"])
    main(["set-environment", str(tmp_path), "lab"])
    main(["set-notes", str(tmp_path), "Testing window is 0900-1700 local time."])

    engagement = load_engagement(tmp_path)

    assert engagement.rules_of_engagement.allowed_assets == ["203.0.113.5"]
    assert engagement.rules_of_engagement.allowed_techniques == ["service enumeration"]
    assert "password spraying" in engagement.rules_of_engagement.forbidden_actions
    assert engagement.rules_of_engagement.environment_profile.value == "lab"
    assert engagement.rules_of_engagement.notes == "Testing window is 0900-1700 local time."


def test_add_asset_is_idempotent(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    main(["add-asset", str(tmp_path), "203.0.113.5"])
    main(["add-asset", str(tmp_path), "203.0.113.5"])

    engagement = load_engagement(tmp_path)

    assert engagement.rules_of_engagement.allowed_assets == ["203.0.113.5"]


def test_add_asset_goes_through_the_typed_scope_command(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    main(["add-asset", str(tmp_path), "domain:Lab.Example."])
    engagement = load_engagement(tmp_path)

    assert engagement.rules_of_engagement.allowed_assets == ["domain:lab.example"]
    assert engagement.audit_log[-1]["action"] == "scope-command"
    assert engagement.audit_log[-1]["details"]["command"] == "/allow domain:Lab.Example."


def test_add_asset_refuses_a_malformed_entry_with_the_parser_message(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    with pytest.raises(ScopeRefused) as parsed:
        scope_entry("lab.example")

    with pytest.raises(SystemExit) as refused:
        main(["add-asset", str(tmp_path), "lab.example"])

    assert str(refused.value) == str(parsed.value)
    assert load_engagement(tmp_path).rules_of_engagement.allowed_assets == []


def test_add_asset_refuses_a_blocked_ip_and_a_non_admin(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    assert run_scope_command(tmp_path, "/block 203.0.113.5")["ok"]

    with pytest.raises(SystemExit, match="blocklisted"):
        main(["add-asset", str(tmp_path), "203.0.113.5"])
    main(["set-admin", str(tmp_path), "--admin-name", "Morgan"])
    with pytest.raises(PermissionError, match="Admin authority required"):
        main(["add-asset", str(tmp_path), "203.0.113.6"])

    assert load_engagement(tmp_path).rules_of_engagement.allowed_assets == []


# Every entry point that changes what the engagement authorizes, with the audit action its success leaves.
AUTHORIZATION_WRITERS = {
    "add-technique": (lambda ws: main(["add-technique", str(ws), "service enumeration"]), "add-technique"),
    "forbid-action": (lambda ws: main(["forbid-action", str(ws), "password spraying"]), "forbid-action"),
    "apply-policy-pack": (lambda ws: main(["apply-policy-pack", str(ws), "active-directory"]), "apply-policy-pack"),
    "set-admin": (lambda ws: main(["set-admin", str(ws), "--admin-name", "Avery", "--notes", "Changed."]), "set-admin"),
    "chat /mode": (lambda ws: handle_chat_message(ws, "/mode plan"), "chat-set-autonomy-mode"),
    # The chat answers a frozen engagement before any command; this is the check inside the lock behind /mode.
    "set_autonomy_mode": (lambda ws: set_autonomy_mode(ws, AutonomyMode.PLAN), "set-autonomy-mode"),
    "/api/admin-authority": (lambda ws: update_admin_authority(ws, {"notes": "Changed."}), "update-admin-authority"),
    "/api/agent-controls": (lambda ws: update_agent_controls(ws, {"allow_tool_execution": True}),
                            "update-agent-controls"),
    "set-environment": (lambda ws: main(["set-environment", str(ws), "production"]), "set-environment"),
    "set-notes": (lambda ws: main(["set-notes", str(ws), "Changed."]), "set-notes"),
    "chat /env": (lambda ws: handle_chat_message(ws, "/env production"), "chat-set-environment-profile"),
    # As for /mode: the check inside the lock behind /env.
    "set_environment_profile": (lambda ws: set_environment_profile(ws, EnvironmentProfile.PRODUCTION),
                                "set-environment"),
    "/api/environment-profile": (lambda ws: update_environment_profile(ws, {"environment_profile": "production"}),
                                 "update-environment-profile"),
}


@pytest.mark.parametrize("writer", sorted(AUTHORIZATION_WRITERS))
def test_authorization_writers_take_the_admin_only_and_never_while_frozen(tmp_path: Path, writer: str) -> None:
    write, action = AUTHORIZATION_WRITERS[writer]
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(["set-admin", str(tmp_path), "--admin-name", "Morgan"])

    before = load_engagement(tmp_path).to_json()
    with pytest.raises(PermissionError, match="Admin authority required"):
        write(tmp_path)
    assert load_engagement(tmp_path).to_json() == before, "a non-admin changed the engagement or left an audit row"

    main(["set-admin", str(tmp_path), "--admin-name", "Avery", "--current-actor", "Morgan"])
    set_freeze_state(tmp_path, frozen=True)
    before = load_engagement(tmp_path).to_json()
    if writer.startswith("chat "):
        assert write(tmp_path).mode == "frozen"
    else:
        with pytest.raises(PermissionError, match="Freeze/Stop"):
            write(tmp_path)
    assert load_engagement(tmp_path).to_json() == before, "a frozen engagement was changed or audited"

    set_freeze_state(tmp_path, frozen=False)
    before = load_engagement(tmp_path).to_json()
    write(tmp_path)
    after = load_engagement(tmp_path).to_json()
    assert {key: value for key, value in after.items() if key != "audit_log"} != {
        key: value for key, value in before.items() if key != "audit_log"}
    assert [(row["action"], row["actor"]) for row in after["audit_log"][len(before["audit_log"]):]] == [
        (action, "Avery")]


@pytest.mark.parametrize("writer", sorted(AUTHORIZATION_WRITERS))
def test_authorization_writers_never_change_a_stopped_engagement(tmp_path: Path, writer: str) -> None:
    write, _ = AUTHORIZATION_WRITERS[writer]
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    stop_engagement_actions(tmp_path)

    before = load_engagement(tmp_path).to_json()
    if writer.startswith("chat "):
        assert write(tmp_path).mode == "stopped"
    else:
        with pytest.raises(PermissionError, match="Freeze/Stop"):
            write(tmp_path)
    assert load_engagement(tmp_path).to_json() == before, "a stopped engagement was changed or audited"


def test_an_authorization_change_is_audited_as_the_actor_the_check_validated(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(["set-admin", str(tmp_path), "--admin-name", "Morgan"])

    main(["set-admin", str(tmp_path), "--admin-name", "Avery", "--current-actor", "Morgan"])
    row = load_engagement(tmp_path).audit_log[-1]

    assert (row["action"], row["actor"], row["details"]["admin_name"]) == ("set-admin", "Morgan", "Avery")
