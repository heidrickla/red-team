import json

import pytest

from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.autonomy import AutonomousController, Proposal, reset_budget, status
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.intercept import InterceptRule, JudgeConfig
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import AutonomyMode, Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import autonomy_control, update_agent_controls
from redteam_ai_toolkit.workflow_actions import set_autonomy_mode

VERDICT = (
    '{"decision":"%s","comment":"Actual operation: connect to a port; Consequence if successful: '
    'none; Matched rule: R1"}'
)


@pytest.fixture()
def lab(tmp_path):
    engagement = Engagement("Auto", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    controls = engagement.agent_controls
    controls.allow_tool_execution = True
    controls.allow_network_actions = True
    controls.autonomy_mode = AutonomyMode.AUTONOMOUS
    controls.max_actions_per_run = 3
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32"]
    save_engagement(tmp_path, engagement)
    reset_budget(tmp_path)
    return tmp_path


def set_rules(ws, *rules, judge=None):
    engagement = load_engagement(ws)
    engagement.intercept_rules = list(rules)
    if judge is not None:
        engagement.intercept_judge = judge
    save_engagement(ws, engagement)


def prepare(ws, port=None):
    options = {"target": "127.0.0.1"}
    if port:
        options["ports"] = str(port)
    return LiveTools(ws).prepare("tcp-connect", **options)["id"]


def status_of(ws, job_id):
    return LiveTools(ws).get(job_id)["status"]


ALLOW = InterceptRule("ok", "allow", pattern="tcp-connect", match_target="tool_name")


def test_refuses_outside_autonomous_mode(lab):
    engagement = load_engagement(lab)
    engagement.agent_controls.autonomy_mode = AutonomyMode.SUPERVISED
    save_engagement(lab, engagement)
    with pytest.raises(PermissionError, match="autonomous"):
        AutonomousController(lab).tick()


def test_allow_rule_approves_and_spends_budget(lab):
    set_rules(lab, ALLOW)
    job = prepare(lab)
    result = AutonomousController(lab).tick()
    assert result.approved == [job] and result.used == 1
    assert status_of(lab, job) != "pending"
    audit = [item["action"] for item in load_engagement(lab).audit_log]
    assert "autonomy-approved" in audit


def test_unmatched_run_is_held_unless_commands_need_no_approval(lab):
    job = prepare(lab)
    result = AutonomousController(lab).tick()
    assert result.approved == [] and result.held[0]["id"] == job and status_of(lab, job) == "pending"
    engagement = load_engagement(lab)
    engagement.agent_controls.require_approval_for_commands = False
    save_engagement(lab, engagement)
    assert AutonomousController(lab).tick().approved == [job]


def test_ask_rule_holds_even_when_commands_need_no_approval(lab):
    set_rules(lab, InterceptRule("hold", "ask", pattern="tcp-connect", match_target="tool_name", message="check first"))
    engagement = load_engagement(lab)
    engagement.agent_controls.require_approval_for_commands = False
    save_engagement(lab, engagement)
    job = prepare(lab)
    result = AutonomousController(lab).tick()
    assert result.approved == [] and result.held[0]["reason"] == "check first"
    assert status_of(lab, job) == "pending"


def test_deny_rule_added_later_stops_the_pending_run(lab):
    job = prepare(lab)
    set_rules(lab, InterceptRule("no", "deny", pattern="127.0.0.1", message="off limits"))
    result = AutonomousController(lab).tick()
    assert result.denied[0]["id"] == job and status_of(lab, job) == "cancelled"


def test_budget_caps_approvals_and_arm_refills(lab):
    set_rules(lab, ALLOW)
    engagement = load_engagement(lab)
    engagement.agent_controls.max_actions_per_run = 1
    save_engagement(lab, engagement)
    first, second = prepare(lab, 1), prepare(lab, 2)
    controller = AutonomousController(lab)
    result = controller.tick()
    assert len(result.approved) == 1 and result.state == "budget"
    assert any("budget" in item["reason"] for item in result.held)
    assert controller.tick().approved == []
    controller.arm()
    assert status(lab)["used"] == 0
    # The held run is still the same pending one; the approved one is no longer pending.
    assert {status_of(lab, first), status_of(lab, second)} & {"pending"}


def test_frozen_and_stopped_do_nothing(lab):
    set_rules(lab, ALLOW)
    job = prepare(lab)
    engagement = load_engagement(lab)
    engagement.agent_controls.frozen = True
    save_engagement(lab, engagement)
    assert AutonomousController(lab).tick().state == "frozen" and status_of(lab, job) == "pending"
    engagement.agent_controls.frozen = False
    engagement.agent_controls.stopped = True
    save_engagement(lab, engagement)
    assert AutonomousController(lab).tick().state == "stopped" and status_of(lab, job) == "pending"


def test_judge_allow_approves_and_failure_holds(lab):
    set_rules(lab, judge=JudgeConfig(enabled=True, retries=0))
    job = prepare(lab)
    assert AutonomousController(lab, reviewer=lambda *_: VERDICT % "allow").tick().approved == [job]
    second = prepare(lab, 2)

    def broken(*_):
        raise RuntimeError("model down")

    result = AutonomousController(lab, reviewer=broken).tick()
    assert result.approved == [] and result.held[0]["id"] == second


def test_judge_verdict_is_cached_for_held_runs(lab):
    set_rules(lab, judge=JudgeConfig(enabled=True, retries=0))
    prepare(lab)
    calls = []

    def reviewer(*_):
        calls.append(1)
        return VERDICT % "ask"

    controller = AutonomousController(lab, reviewer=reviewer)
    controller.tick()
    controller.tick()
    assert len(calls) == 1


def test_planner_proposals_are_prepared_within_the_gates(lab):
    set_rules(lab, ALLOW)

    def planner(_engagement, _runs):
        return [Proposal("tcp-connect", options={"target": "127.0.0.1"}),
                Proposal("tcp-connect", options={"target": "192.0.2.9"})]

    result = AutonomousController(lab, planner=planner).tick()
    assert len(result.approved) == 1
    assert len(result.refused) == 1 and "outside" in result.refused[0]["reason"]


def test_corrupt_budget_file_counts_as_spent(lab):
    set_rules(lab, ALLOW)
    job = prepare(lab)
    (lab / "autonomy" / "state.json").write_text("{not json", encoding="utf-8")
    result = AutonomousController(lab).tick()
    assert result.approved == [] and status_of(lab, job) == "pending"


def test_switching_into_the_mode_refills_the_budget(lab):
    set_rules(lab, ALLOW)
    prepare(lab)
    AutonomousController(lab).tick()
    assert status(lab)["used"] == 1
    set_autonomy_mode(lab, AutonomyMode.SUPERVISED)
    assert status(lab)["used"] == 1  # leaving the mode refills nothing
    update_agent_controls(lab, {"autonomy_mode": "autonomous"})
    assert status(lab)["used"] == 0


def test_run_stops_when_idle(lab):
    set_rules(lab, ALLOW)
    prepare(lab)
    results = AutonomousController(lab).run(max_ticks=5, interval=0, sleep=lambda _s: None)
    assert results and results[0].approved


def test_cli_and_web_surfaces(lab, capsys):
    set_rules(lab, ALLOW)
    prepare(lab)
    main(["autonomy-status", str(lab)])
    assert "mode autonomous (active); budget 0/3; 1 run(s) pending" in capsys.readouterr().out
    assert main(["autonomy-run", str(lab), "--once"]) == 0
    assert "approved 1" in capsys.readouterr().out
    assert main(["autonomy-arm", str(lab)]) == 0
    out = autonomy_control(lab, {"action": "tick"})
    assert out["status"]["mode"] == "autonomous" and out["result"]["state"] in {"idle", "working", "budget"}
    with pytest.raises(ValueError):
        autonomy_control(lab, {"action": "bogus"})
    assert json.dumps(out)


def test_non_admin_cannot_tick_or_arm(lab):
    engagement = load_engagement(lab)
    engagement.operator = "Intruder"
    save_engagement(lab, engagement)
    with pytest.raises(PermissionError):
        AutonomousController(lab).tick()
    with pytest.raises(PermissionError):
        AutonomousController(lab).arm()
