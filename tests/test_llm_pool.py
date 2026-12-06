import json

import pytest

from redteam_ai_toolkit.ai import AiMessage, AiProviderType, AiSettings, HostedProviderConfig, OllamaInstance
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.intercept import JudgeConfig, judge
from redteam_ai_toolkit.llm_pool import (
    Breaker,
    LlmPlanner,
    PoolExhausted,
    PoolMember,
    ProviderPool,
    controller_for,
    parse_proposals,
    planner_catalog,
    pool_from_settings,
    reviewer_from_pool,
    shared_pool,
)

MSG = [AiMessage("user", "hi")]


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class Fake:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = 0

    def complete(self, _messages):
        self.calls += 1
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        return reply


def member(name, provider, clock, threshold=2, cooldown=10.0):
    return PoolMember(name, provider, Breaker(threshold, cooldown, clock=clock))


def test_first_member_answers_and_later_ones_are_untouched():
    a, b = Fake("A"), Fake("B")
    pool = ProviderPool([PoolMember("a", a), PoolMember("b", b)])
    assert pool.complete(MSG) == "A" and b.calls == 0


def test_falls_over_to_the_next_member_on_error_or_empty_reply():
    pool = ProviderPool([
        PoolMember("a", Fake(RuntimeError("down"))),
        PoolMember("b", Fake("Ollama returned an empty response.")),
        PoolMember("c", Fake("C")),
    ])
    assert pool.complete(MSG) == "C"


def test_all_failing_raises_with_a_reason_per_member_and_no_secret_leak():
    pool = ProviderPool([PoolMember("a", Fake(RuntimeError("HTTP 500: token sk-secret\n body"))), PoolMember("b", Fake(""))])
    with pytest.raises(PoolExhausted) as caught:
        pool.complete(MSG)
    assert set(caught.value.errors) == {"a", "b"}
    assert caught.value.errors["b"] == "empty reply"
    assert "\n" not in caught.value.errors["a"] and len(caught.value.errors["a"]) < 200


def test_breaker_opens_after_consecutive_failures_and_skips_the_member():
    clock = Clock()
    bad, good = Fake(RuntimeError("x")), Fake("ok")
    pool = ProviderPool([member("bad", bad, clock), member("good", good, clock)])
    pool.complete(MSG)
    pool.complete(MSG)
    assert pool.members[0].breaker.state() == "open"
    pool.complete(MSG)
    assert bad.calls == 2  # the third call skipped it


def test_half_open_probe_closes_on_success_and_reopens_on_failure():
    clock = Clock()
    flaky = Fake(RuntimeError("x"), RuntimeError("x"), "back", RuntimeError("x"))
    pool = ProviderPool([member("flaky", flaky, clock), member("spare", Fake("S"), clock)])
    pool.complete(MSG)
    pool.complete(MSG)
    assert pool.members[0].breaker.state() == "open"
    clock.now = 11
    assert pool.members[0].breaker.state() == "half-open"
    assert pool.complete(MSG) == "back" and pool.members[0].breaker.state() == "closed"
    # A failed probe re-opens with a doubled cooldown.
    breaker = Breaker(1, 10.0, clock=clock)
    breaker.failure()
    clock.now += 11
    assert breaker.allow() and not breaker.allow()  # exactly one probe
    breaker.failure()
    assert breaker.state() == "open" and breaker.retry_in() > 15


def test_pool_from_settings_orders_primary_first_and_skips_offline():
    settings = AiSettings(
        provider_type=AiProviderType.OLLAMA, default_ollama_instance_id="OLL-0002",
        ollama_instances=[OllamaInstance("OLL-0001", "one", "http://a:11434"),
                          OllamaInstance("OLL-0002", "two", "http://b:11434"),
                          OllamaInstance("OLL-0003", "off", "http://c:11434", enabled=False)],
        hosted_provider=HostedProviderConfig("https://api.example/v1", "m", "REDTEAM_KEY"),
    )
    names = [item.name for item in pool_from_settings(settings).members]
    assert names == ["ollama:two", "ollama:one", "hosted:m"]
    assert pool_from_settings(AiSettings()).members == []


def test_reviewer_feeds_the_judge_and_a_dead_pool_fails_closed():
    verdict = ('{"decision":"allow","comment":"Actual operation: a; Consequence if successful: b; '
               'Matched rule: c"}')
    config = JudgeConfig(enabled=True, retries=0, fail_action="deny")
    assert judge(config, reviewer_from_pool(ProviderPool([PoolMember("a", Fake(verdict))])), "t", "run", {}).action == "allow"
    dead = ProviderPool([PoolMember("a", Fake(RuntimeError("down")))])
    assert judge(config, reviewer_from_pool(dead), "t", "run", {}).action == "deny"


CATALOG = [{"tool": "tcp-connect", "action": "run", "network": True,
            "options": [{"name": "target", "kind": "ip", "required": True}, {"name": "ports", "kind": "ports", "required": False}]}]


def test_planner_catalog_hides_file_and_import_adapters():
    catalog = planner_catalog()
    assert any(item["tool"] == "tcp-connect" for item in catalog)
    assert all(item["action"] != "import" for item in catalog)
    kinds = {field["kind"] for item in catalog for field in item["options"]}
    assert not kinds & {"local-file", "node-path", "run-ref", "image", "aws-profile"}


def test_parse_proposals_accepts_only_the_exact_shape():
    good = json.dumps({"proposals": [{"tool": "tcp-connect", "action": "run", "options": {"target": "127.0.0.1", "ports": "22"}}]})
    assert parse_proposals(good, CATALOG)[0].options["target"] == "127.0.0.1"
    assert parse_proposals("```json\n" + good + "\n```", CATALOG)
    for bad in ("run it", "[]", '{"proposals":"x"}', '{"proposals":[],"extra":1}',
                json.dumps({"proposals": [{"tool": "nmap", "options": {}}]}),
                json.dumps({"proposals": [{"tool": "tcp-connect", "options": {"evil": "1"}}]}),
                json.dumps({"proposals": [{"tool": "tcp-connect", "options": {"target": ["x"]}}]}),
                json.dumps({"proposals": [{"tool": "tcp-connect", "options": {}, "node_id": "n"}]})):
        assert parse_proposals(bad, CATALOG) == []
    many = json.dumps({"proposals": [{"tool": "tcp-connect", "options": {"target": "127.0.0.1"}}] * 9})
    assert len(parse_proposals(many, CATALOG, limit=3)) == 3


class Engagementish:
    class rules_of_engagement:
        allowed_assets = ["127.0.0.1/32"]


def test_planner_sends_only_scope_catalog_and_run_outcomes_and_survives_a_dead_pool():
    seen = []

    class Spy:
        def complete(self, messages):
            seen.append(messages)
            return '{"proposals":[]}'

    planner = LlmPlanner(ProviderPool([PoolMember("a", Spy())]))
    assert planner(Engagementish, [{"tool": "t", "action": "run", "status": "succeeded", "options": {"target": "127.0.0.1"}}]) == []
    body = json.loads(seen[0][1].content)
    assert set(body) == {"allowed_assets", "tools", "recent_runs"}
    dead = LlmPlanner(ProviderPool([PoolMember("a", Fake(RuntimeError("down")))]))
    assert dead(Engagementish, []) == []


def test_shared_pool_keeps_breaker_state_until_settings_change():
    settings = AiSettings(provider_type=AiProviderType.OLLAMA, default_ollama_instance_id="OLL-0001",
                          ollama_instances=[OllamaInstance("OLL-0001", "one", "http://a:11434")])
    first = shared_pool("/ws-a", settings)
    assert shared_pool("/ws-a", settings) is first
    settings.ollama_instances.append(OllamaInstance("OLL-0002", "two", "http://b:11434"))
    assert shared_pool("/ws-a", settings) is not first


def test_controller_for_wires_reviewer_and_planner_only_when_models_exist(tmp_path):
    ws = tmp_path / "e"
    assert main(["init-engagement", str(ws), "--name", "D", "--operator", "a"]) == 0
    bare = controller_for(ws, plan=True)
    assert bare.reviewer is None and bare.planner is None


def test_model_status_command(tmp_path, capsys):
    ws = tmp_path / "e"
    assert main(["init-engagement", str(ws), "--name", "D", "--operator", "a"]) == 0
    main(["model-status", str(ws)])
    assert "No model is configured" in capsys.readouterr().out
