import pytest

from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import DEFAULT_AGENT_BLOCKLIST, Engagement, OperatingMode
from redteam_ai_toolkit.policy import CommandSafetyPolicy, ReviewDecision
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.workflow_actions import set_operating_mode


@pytest.fixture
def ws(tmp_path):
    engagement = Engagement("Mode test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32"]
    save_engagement(tmp_path, engagement)
    return tmp_path


def test_blue_is_the_default_and_enforces_the_seeded_guardrails(ws):
    engagement = load_engagement(ws)
    assert engagement.rules_of_engagement.operating_mode is OperatingMode.BLUE
    assert {item.casefold() for item in DEFAULT_AGENT_BLOCKLIST} <= engagement.active_denials()


def test_red_drops_the_seeded_guardrails_and_keeps_what_the_operator_added(ws):
    engagement = load_engagement(ws)
    engagement.agent_controls.blocklist.append("kerberoast-prod")
    save_engagement(ws, engagement)
    set_operating_mode(ws, OperatingMode.RED)
    denied = load_engagement(ws).active_denials()
    assert denied == {"kerberoast-prod"}


def test_red_does_not_lift_scope_or_the_operator_blocklist(ws):
    engagement = load_engagement(ws)
    engagement.agent_controls.blocklist.append("tcp-connect")
    save_engagement(ws, engagement)
    set_operating_mode(ws, OperatingMode.RED)
    tools = LiveTools(ws)
    with pytest.raises(PermissionError, match="blocklisted"):
        tools.prepare("tcp-connect", target="127.0.0.1")
    engagement = load_engagement(ws)
    engagement.agent_controls.blocklist.remove("tcp-connect")
    save_engagement(ws, engagement)
    with pytest.raises(PermissionError, match="outside"):
        tools.prepare("tcp-connect", target="10.9.9.9")
    tools.prepare("tcp-connect", target="127.0.0.1")


def test_the_command_policy_blocks_in_blue_and_warns_in_red():
    policy = CommandSafetyPolicy()
    assert policy.review("mimikatz sekurlsa::logonpasswords").decision is ReviewDecision.BLOCK
    red = policy.review("mimikatz sekurlsa::logonpasswords", OperatingMode.RED)
    assert red.decision is ReviewDecision.CAUTION
    assert all(reason.startswith("Red mode:") for reason in red.reasons)
    assert policy.review("ls", OperatingMode.RED).decision is ReviewDecision.ALLOW


def test_the_switch_is_admin_gated_and_audited(ws):
    assert main(["set-mode", str(ws), "red"]) == 0
    engagement = load_engagement(ws)
    assert engagement.rules_of_engagement.operating_mode is OperatingMode.RED
    event = engagement.audit_log[-1]
    assert event["action"] == "set-operating-mode"
    assert event["details"]["previous"] == "blue"
    with pytest.raises(PermissionError):
        set_operating_mode(ws, OperatingMode.BLUE, actor="Mallory")
    assert load_engagement(ws).rules_of_engagement.operating_mode is OperatingMode.RED
