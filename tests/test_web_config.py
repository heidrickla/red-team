from pathlib import Path

import pytest

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.web import update_agent_controls, update_environment_profile, update_log_server


def test_updates_agent_controls(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    result = update_agent_controls(
        tmp_path,
        {
            "autonomy_mode": "plan",
            "require_approval_for_commands": True,
            "allow_tool_execution": False,
            "allow_network_actions": False,
            "max_actions_per_run": 5,
            "notes": "Plan freely, execute nothing.",
        },
    )
    engagement = load_engagement(tmp_path)

    assert result["agent_controls"]["autonomy_mode"] == "plan"
    assert engagement.agent_controls.max_actions_per_run == 5
    assert engagement.agent_controls.notes == "Plan freely, execute nothing."
    assert engagement.audit_log[-1]["action"] == "update-agent-controls"


def test_updates_environment_profile(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    result = update_environment_profile(tmp_path, {"environment_profile": "production"})
    engagement = load_engagement(tmp_path)

    assert result["rules_of_engagement"]["environment_profile"] == "production"
    assert engagement.rules_of_engagement.environment_profile.value == "production"
    assert engagement.audit_log[-1]["action"] == "update-environment-profile"


def test_updates_log_server_config(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    result = update_log_server(
        tmp_path,
        {
            "enabled": True,
            "url": "https://logs.example.test/ingest",
            "api_key_reference": "vault:redteam/log-api-key",
            "verify_tls": True,
            "event_types": "audit,finding,evidence,chat",
        },
    )

    assert result["log_server"]["enabled"] is True
    assert result["log_server"]["url"] == "https://logs.example.test/ingest"
    assert result["log_server"]["api_key_reference"] == "vault:redteam/log-api-key"
    assert result["log_server"]["event_types"] == ["audit", "finding", "evidence", "chat"]


def test_rejects_invalid_log_server_url(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    with pytest.raises(ValueError):
        update_log_server(tmp_path, {"enabled": True, "url": "not-a-url"})
