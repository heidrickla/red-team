import json

import pytest

from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.intercept import (
    Decision,
    InterceptRule,
    JudgeConfig,
    check_rules,
    decide,
    evaluate,
    judge,
    parse_verdict,
)
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import update_intercept_rules

GOOD = (
    '{"decision":"%s","comment":"Actual operation: read a file; Consequence if successful: '
    'nothing changes; Matched rule: R1"}'
)


def rule(name="r", action="deny", pattern="rm -rf", **kw):
    return InterceptRule(name=name, action=action, pattern=pattern, **kw)


def test_no_rule_matches_gives_none():
    assert evaluate([rule()], "tcp-connect", "run", {"target": "127.0.0.1"}).action == "none"


def test_string_rule_matches_option_value_and_joined_argv():
    assert evaluate([rule(pattern="evil.sh")], "x", "run", {"path": "/tmp/evil.sh"}).action == "deny"
    assert evaluate([rule()], "x", "run", {}, [["sh", "-c", "rm", "-rf", "/"]]).action == "deny"


def test_tool_name_target_ignores_inputs():
    by_name = rule(pattern="nmap", match_target="tool_name")
    assert evaluate([by_name], "nmap", "scan", {}).action == "deny"
    assert evaluate([by_name], "curl", "run", {"note": "nmap"}).action == "none"


def test_regex_rule_and_disabled_rule():
    pattern = rule(pattern=r"\brm\s+-rf\b", match_type="regex")
    assert evaluate([pattern], "x", "run", {"c": "cd /tmp\nrm -rf /var"}).action == "deny"
    pattern.enabled = False
    assert evaluate([pattern], "x", "run", {"c": "rm -rf /"}).action == "none"


def test_strictest_match_wins_regardless_of_order():
    rules = [rule("broad", "allow", "scan"), rule("narrow", "deny", "scan --exploit"), rule("mid", "ask", "scan")]
    decision = evaluate(rules, "x", "run", {"args": "scan --exploit"})
    assert (decision.action, decision.rule) == ("deny", "narrow")
    assert evaluate(rules, "x", "run", {"args": "scan"}).action == "ask"


def test_rule_validation():
    for bad in (rule(name=""), rule(action="maybe"), rule(pattern=""), rule(pattern="(", match_type="regex"),
                rule(pattern="x" * 501)):
        with pytest.raises(ValueError):
            bad.validate()
    with pytest.raises(ValueError, match="named"):
        check_rules([rule("a"), rule("a", pattern="y")])


def test_parse_verdict_accepts_only_the_exact_shape():
    assert parse_verdict(GOOD % "allow")[0] == "allow"
    assert parse_verdict("```json\n" + GOOD % "deny" + "\n```")[0] == "deny"
    for bad in ("allow", 'decision: "allow"', "", '{"decision":"allow"}',
                '{"decision":"allow","comment":"fine"}',
                '{"decision":"maybe","comment":"Actual operation: a; Consequence if successful: b; Matched rule: c"}',
                '{"decision":"allow","decision":"deny","comment":"x"}',
                GOOD % "allow" + " extra"):
        assert parse_verdict(bad) is None


def test_judge_failure_never_allows():
    config = JudgeConfig(enabled=True, fail_action="deny", retries=1)
    calls = []

    def broken(_prompt, _run):
        calls.append(1)
        raise RuntimeError("down")

    out = judge(config, broken, "t", "run", {})
    assert (out.action, out.source) == ("deny", "judge-failed") and len(calls) == 2
    prose = judge(config, lambda *_: "Sure, allow it", "t", "run", {})
    assert prose.action == "deny"
    with pytest.raises(ValueError):
        JudgeConfig(fail_action="allow").validate()


def test_judge_retries_until_a_valid_reply():
    replies = iter(["garbage", GOOD % "ask"])
    out = judge(JudgeConfig(enabled=True, retries=2), lambda *_: next(replies), "t", "run", {})
    assert out.action == "ask" and out.source == "judge"


def test_rules_outrank_the_judge_and_judge_only_runs_unmatched():
    seen = []

    def reviewer(_p, _r):
        seen.append(1)
        return GOOD % "allow"

    config = JudgeConfig(enabled=True)
    assert decide([rule()], config, reviewer, "x", "run", {"c": "rm -rf /"}).action == "deny" and not seen
    assert decide([rule()], config, reviewer, "x", "run", {"c": "ls"}).action == "allow" and seen
    assert decide([rule()], JudgeConfig(), reviewer, "x", "run", {"c": "ls"}).action == "none"
    assert decide([], config, None, "x", "run", {}).action == "none"


@pytest.fixture()
def lab(tmp_path):
    engagement = Engagement("Rules", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32"]
    save_engagement(tmp_path, engagement)
    return LiveTools(tmp_path)


def test_deny_rule_blocks_prepare_and_start(lab):
    job = lab.prepare("tcp-connect", target="127.0.0.1")
    engagement = load_engagement(lab.workspace)
    engagement.intercept_rules = [rule("no-loopback", "deny", "127.0.0.1", message="loopback is off limits")]
    save_engagement(lab.workspace, engagement)
    with pytest.raises(PermissionError, match="loopback is off limits"):
        lab.prepare("tcp-connect", target="127.0.0.1")
    with pytest.raises(PermissionError, match="loopback is off limits"):
        lab.start(job["id"], background=False)


def test_allow_and_ask_rules_do_not_block_the_gate(lab):
    engagement = load_engagement(lab.workspace)
    engagement.intercept_rules = [rule("a", "allow", "127.0.0.1"), rule("b", "ask", "tcp-connect", match_target="tool_name")]
    save_engagement(lab.workspace, engagement)
    assert lab.prepare("tcp-connect", target="127.0.0.1")["id"]


def test_allow_rule_never_widens_scope(lab):
    engagement = load_engagement(lab.workspace)
    engagement.intercept_rules = [rule("open", "allow", "192.0.2.1")]
    save_engagement(lab.workspace, engagement)
    with pytest.raises(PermissionError, match="outside"):
        lab.prepare("tcp-connect", target="192.0.2.1")


def test_rules_round_trip_through_storage(lab):
    engagement = load_engagement(lab.workspace)
    engagement.intercept_rules = [rule("x", "ask", "q", match_type="regex")]
    engagement.intercept_judge = JudgeConfig(enabled=True, fail_action="deny", retries=1)
    save_engagement(lab.workspace, engagement)
    again = load_engagement(lab.workspace)
    assert again.intercept_rules[0].match_type == "regex" and again.intercept_judge.fail_action == "deny"
    assert again.to_json()["intercept_rules"][0]["name"] == "x"


def test_cli_rule_lifecycle_and_test(tmp_path, capsys):
    ws = tmp_path / "e"
    assert main(["init-engagement", str(ws), "--name", "D", "--operator", "a"]) == 0
    assert main(["intercept-add-rule", str(ws), "--name", "no-rm", "--action", "deny",
                 "--pattern", "rm -rf", "--message", "no deletes"]) == 0
    main(["intercept-list", str(ws)])
    assert "no-rm" in capsys.readouterr().out
    main(["intercept-test", str(ws), "--tool", "shell", "--argv", "rm -rf /tmp/x"])
    assert capsys.readouterr().out.startswith("deny (no-rm)")
    main(["intercept-test", str(ws), "--tool", "shell", "--argv", "ls"])
    assert capsys.readouterr().out.startswith("none")
    with pytest.raises(ValueError):
        main(["intercept-add-rule", str(ws), "--name", "bad", "--action", "deny", "--pattern", "(", "--regex"])
    assert main(["intercept-remove-rule", str(ws), "no-rm"]) == 0
    assert load_engagement(ws).intercept_rules == []


def test_web_route_saves_tests_and_requires_admin(tmp_path):
    ws = tmp_path / "e"
    assert main(["init-engagement", str(ws), "--name", "D", "--operator", "a"]) == 0
    payload = {"action": "save", "rule": {"name": "r", "action": "deny", "pattern": "x"}}
    out = update_intercept_rules(ws, payload)
    assert out["engagement"]["intercept_rules"][0]["name"] == "r"
    tested = update_intercept_rules(ws, {"action": "test", "tool": "t", "options": {"k": "has x in it"}})
    assert tested["decision"]["action"] == "deny"
    update_intercept_rules(ws, {"action": "judge", "judge": {"enabled": True, "fail_action": "deny"}})
    assert load_engagement(ws).intercept_judge.enabled
    with pytest.raises(ValueError):
        update_intercept_rules(ws, {"action": "judge", "judge": {"fail_action": "allow"}})
    live = load_engagement(ws)
    live.operator = "intruder"
    save_engagement(ws, live)
    with pytest.raises(PermissionError):
        update_intercept_rules(ws, {"action": "remove", "name": "r"})
    assert json.dumps(Decision("none").to_json())
