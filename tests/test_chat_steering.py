from pathlib import Path

import pytest

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.web import handle_chat_message
from redteam_ai_toolkit.workflow_actions import run_scope_command


def test_chat_can_show_steering_help(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    response = handle_chat_message(tmp_path, "/steer")

    assert response.mode == "steering-help"
    assert any("/mode" in step for step in response.next_steps)


def test_chat_can_set_autonomy_mode_and_environment(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    mode_response = handle_chat_message(tmp_path, "/mode plan")
    env_response = handle_chat_message(tmp_path, "/env production")
    engagement = load_engagement(tmp_path)

    assert mode_response.mode == "steering"
    assert env_response.mode == "steering"
    assert engagement.agent_controls.autonomy_mode.value == "plan"
    assert engagement.rules_of_engagement.environment_profile.value == "production"
    assert engagement.audit_log[-2]["action"] == "chat-set-autonomy-mode"
    assert engagement.audit_log[-1]["action"] == "chat-set-environment-profile"


def test_chat_can_manage_allowlist_and_blocklist(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    handle_chat_message(tmp_path, "/allow nmap")
    handle_chat_message(tmp_path, "/block sqlmap")
    engagement = load_engagement(tmp_path)

    assert "nmap" in engagement.agent_controls.allowlist
    assert "sqlmap" in engagement.agent_controls.blocklist
    assert [(event["action"], event["details"]["list"], event["details"]["item"]) for event in engagement.audit_log[-2:]] == [
        ("controls-command", "allowlist", "nmap"), ("controls-command", "blocklist", "sqlmap")]


def test_chat_agent_lists_refuse_a_non_admin(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(["set-admin", str(tmp_path), "--admin-name", "Morgan"])
    before = load_engagement(tmp_path)

    for command in ("/allow nmap", "/block sqlmap"):
        with pytest.raises(PermissionError, match="Admin authority required"):
            handle_chat_message(tmp_path, command)
    after = load_engagement(tmp_path)

    assert after.agent_controls.to_json() == before.agent_controls.to_json()
    assert after.audit_log == before.audit_log


def test_chat_env_is_refused_for_a_non_admin_and_attributed_when_allowed(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(["set-admin", str(tmp_path), "--admin-name", "Morgan"])
    before = load_engagement(tmp_path)

    with pytest.raises(PermissionError, match="Admin authority required"):
        handle_chat_message(tmp_path, "/env production")
    assert load_engagement(tmp_path).to_json() == before.to_json()

    main(["set-admin", str(tmp_path), "--admin-name", "Avery", "--current-actor", "Morgan"])
    assert handle_chat_message(tmp_path, "/env production").mode == "steering"
    engagement = load_engagement(tmp_path)

    assert engagement.rules_of_engagement.environment_profile.value == "production"
    assert (engagement.audit_log[-1]["action"], engagement.audit_log[-1]["actor"]) == (
        "chat-set-environment-profile", "Avery")


def test_chat_can_add_ip_target_to_scope_and_inventory(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    response = handle_chat_message(tmp_path, "/target 203.0.113.5")
    engagement = load_engagement(tmp_path)

    assert response.mode == "steering"
    assert "203.0.113.5" in engagement.rules_of_engagement.allowed_assets
    assert engagement.attack_surface.assets[0].address == "203.0.113.5"
    assert engagement.attack_surface.assets[0].asset_type.value == "host"
    assert engagement.guided_workflow.selected_target == "203.0.113.5"
    assert engagement.audit_log[-1]["action"] == "scope-command"
    assert engagement.audit_log[-1]["details"]["command"] == "/add-target 203.0.113.5"
    assert response.next_steps, "the lab profile follows a successful add"


def test_chat_target_is_refused_for_a_non_admin(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(["set-admin", str(tmp_path), "--admin-name", "Morgan"])

    with pytest.raises(PermissionError, match="Admin authority required"):
        handle_chat_message(tmp_path, "/target 203.0.113.5")
    engagement = load_engagement(tmp_path)

    assert engagement.rules_of_engagement.allowed_assets == []
    assert engagement.attack_surface.assets == []
    assert not any(event["action"] == "scope-command" for event in engagement.audit_log)


def test_chat_target_is_refused_for_a_blocked_ip_and_a_hostname(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    assert run_scope_command(tmp_path, "/block 203.0.113.0/24")["ok"]

    blocked = handle_chat_message(tmp_path, "/target 203.0.113.5")
    hostname = handle_chat_message(tmp_path, "/target lab.example")
    engagement = load_engagement(tmp_path)

    assert blocked.mode == "scope-refused" and "blocklisted" in blocked.summary
    assert hostname.mode == "scope-refused" and "not a scope entry" in hostname.summary
    assert not blocked.next_steps and not hostname.next_steps
    assert engagement.rules_of_engagement.allowed_assets == []
    assert engagement.attack_surface.assets == []
    assert engagement.guided_workflow.selected_target == ""
