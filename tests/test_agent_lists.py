from pathlib import Path

import pytest

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.tools import ToolPlanner
from redteam_ai_toolkit.web import set_freeze_state, update_agent_controls


def test_cli_manages_agent_allowlist_and_blocklist(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    main(["allow-agent-item", str(tmp_path), "nmap"])
    main(["block-agent-item", str(tmp_path), "credential dumping"])
    main(["remove-allowed-agent-item", str(tmp_path), "nmap"])

    engagement = load_engagement(tmp_path)

    assert "nmap" not in engagement.agent_controls.allowlist
    assert "credential dumping" in engagement.agent_controls.blocklist


def test_ui_updates_agent_allowlist_and_blocklist(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    result = update_agent_controls(
        tmp_path,
        {
            "allowlist": "nmap\nnuclei\nnmap",
            "blocklist": "credential dumping\npersistence",
        },
    )

    assert result["agent_controls"]["allowlist"] == ["nmap", "nuclei"]
    assert result["agent_controls"]["blocklist"] == ["credential dumping", "persistence"]


def test_tool_planner_warns_when_tool_not_allowlisted() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.agent_controls.allowlist.append("nmap")

    plan = ToolPlanner().plan(engagement, "nuclei", "Check web exposure")

    assert any("not in the agent allowlist" in warning for warning in plan.warnings)


def test_tool_planner_warns_on_blocklisted_objective() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.agent_controls.blocklist.append("admin takeover")

    plan = ToolPlanner().plan(engagement, "nmap", "Validate admin takeover path")

    assert any("Objective references blocklisted item" in warning for warning in plan.warnings)


@pytest.mark.parametrize("command", ["allow-agent-item", "block-agent-item", "remove-allowed-agent-item",
                                     "remove-blocked-agent-item"])
def test_cli_agent_lists_refuse_a_non_admin_and_a_frozen_engagement(tmp_path: Path, command: str) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(["allow-agent-item", str(tmp_path), "nmap"])
    main(["block-agent-item", str(tmp_path), "nmap"])
    main(["set-admin", str(tmp_path), "--admin-name", "Morgan"])
    before = load_engagement(tmp_path)

    with pytest.raises(PermissionError, match="Admin authority required"):
        main([command, str(tmp_path), "nmap"])
    main(["set-admin", str(tmp_path), "--admin-name", "Avery", "--current-actor", "Morgan"])
    set_freeze_state(tmp_path, frozen=True)
    with pytest.raises(PermissionError, match="Freeze/Stop"):
        main([command, str(tmp_path), "nmap"])

    after = load_engagement(tmp_path).agent_controls
    assert (after.allowlist, after.blocklist) == (before.agent_controls.allowlist, before.agent_controls.blocklist)


def test_cli_agent_list_change_leaves_an_audit_row(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    main(["remove-blocked-agent-item", str(tmp_path), "absent"])
    main(["block-agent-item", str(tmp_path), "203.0.113.5"])
    events = [event for event in load_engagement(tmp_path).audit_log if event["action"] == "controls-command"]

    assert [(event["details"]["list"], event["details"]["change"], event["details"]["item"]) for event in events] == [
        ("blocklist", "add", "203.0.113.5")]
