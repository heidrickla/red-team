from pathlib import Path

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.web import handle_chat_message


def test_chat_recommends_next_steps_and_audits(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    response = handle_chat_message(tmp_path, "Validate exposed web services")
    engagement = load_engagement(tmp_path)

    assert response.mode == "recommendation"
    assert response.next_steps
    assert engagement.audit_log[-1]["action"] == "chat-recommend-next-steps"


def test_chat_reviews_commands_without_execution(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    response = handle_chat_message(tmp_path, "/review mimikatz sekurlsa::logonpasswords")

    assert response.mode == "command-review"
    assert "block" in response.summary
    assert response.candidate_commands == ["mimikatz sekurlsa::logonpasswords"]


def test_chat_plans_tool_use(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    response = handle_chat_message(tmp_path, "/plan nmap Enumerate exposed services")

    assert response.mode == "tool-plan"
    assert response.candidate_commands == ["nmap -sV <target>"]
    assert any("Lab profile" in warning for warning in response.warnings)
