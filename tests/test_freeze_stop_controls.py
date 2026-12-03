from pathlib import Path

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.web import (
    handle_chat_message,
    resume_from_freeze,
    set_freeze_state,
    stop_engagement_actions,
)


def test_freeze_blocks_action_chat_until_resume(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    freeze_response = set_freeze_state(tmp_path, frozen=True)
    blocked_response = handle_chat_message(tmp_path, "/target 203.0.113.5")
    resume_response = resume_from_freeze(tmp_path)
    allowed_response = handle_chat_message(tmp_path, "/target 203.0.113.5")
    engagement = load_engagement(tmp_path)

    assert freeze_response.mode == "frozen"
    assert blocked_response.mode == "frozen"
    assert resume_response.mode == "resumed"
    assert allowed_response.mode == "steering"
    assert "203.0.113.5" in engagement.rules_of_engagement.allowed_assets


def test_chat_freeze_and_resume_commands_are_audited(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    handle_chat_message(tmp_path, "/freeze")
    handle_chat_message(tmp_path, "/resume")
    engagement = load_engagement(tmp_path)

    assert engagement.agent_controls.frozen is False
    assert engagement.audit_log[-2]["action"] == "freeze-agent"
    assert engagement.audit_log[-1]["action"] == "resume-agent"


def test_stop_blocks_further_action_and_cannot_resume(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    stop_response = stop_engagement_actions(tmp_path)
    blocked_response = handle_chat_message(tmp_path, "/target 203.0.113.5")
    resume_response = handle_chat_message(tmp_path, "/resume")
    engagement = load_engagement(tmp_path)

    assert stop_response.mode == "stopped"
    assert blocked_response.mode == "stopped"
    assert resume_response.mode == "stopped"
    assert engagement.agent_controls.stopped is True
    assert "203.0.113.5" not in engagement.rules_of_engagement.allowed_assets
