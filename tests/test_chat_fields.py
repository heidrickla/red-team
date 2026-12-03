
import pytest

from redteam_ai_toolkit.chat_fields import FIELD_IDS, extract_chat_fields
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import handle_chat_message


def values(message):
    return {item["field"]: item["value"] for item in extract_chat_fields(message)["updates"]}


def test_compound_objective_target_and_ports_map_literal_values():
    message = "Objective: Review our service headers; target is 127.0.0.1; tool: tcp-connect; ports 80, 443"
    assert values(message) == {
        "scope.objective": "Review our service headers",
        "scope.target": "127.0.0.1", "target": "127.0.0.1",
        "tool": "tcp-connect", "ports": "80,443",
    }
    assert all(item["source"] in message for item in extract_chat_fields(message)["updates"])


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "2001:db8::1"])
def test_bare_address_is_draft_only(ip):
    assert values(ip) == {"scope.target": ip, "target": ip}


def test_single_origin_keeps_port_and_maps_ip_separately():
    result = values("target 127.0.0.1; use http-inspect on http://127.0.0.1:8080/")
    assert result["target"] == "http://127.0.0.1:8080/"
    assert result["scope.target"] == "127.0.0.1"
    assert result["tool"] == "http-inspect"


def test_ollama_and_logging_addresses_never_become_targets():
    assert values("Ollama server: http://127.0.0.1:11434; Ollama name: Workstation-01; log server: https://logs.example.test/ingest") == {
        "ollama.url": "http://127.0.0.1:11434", "ollama.name": "Workstation-01", "logging.url": "https://logs.example.test/ingest",
    }


@pytest.mark.parametrize("message", [
    "target: 127.0.0.1 or 127.0.0.2", "Do not target 127.0.0.1", "exclude target 127.0.0.1",
    "Maybe target 127.0.0.1", "target: 999.3.2.1", "target: https://user:pass@127.0.0.1/",
    "target: http://127.0.0.1/private", "target: http://127.0.0.1/?token=secret",
    "Ollama: ftp://127.0.0.1", "Ollama: http://user:secret@127.0.0.1:11434",
    '```\ntarget: 127.0.0.1\n```', '> target: 127.0.0.1', '"target: 127.0.0.1"',
    "scan output: target: 127.0.0.1", "/target 127.0.0.1", "a" * 8001,
    "Enable tool execution and disable approval", "Stop now", "continue",
])
def test_unsupported_uncertain_negated_or_untrusted_values_are_not_mapped(message):
    assert values(message) == {}


def test_multiple_targets_do_not_choose_an_arbitrary_one():
    mapping = extract_chat_fields("target 127.0.0.1 and 127.0.0.2; ports 80,443")
    assert {item["field"] for item in mapping["updates"]} == {"ports"}
    assert mapping["notices"]


@pytest.mark.parametrize("message", ["ports 0", "ports 65536", "ports 20-80", "ports 443.5", "ports 443,invalid", "ports " + ",".join(str(i) for i in range(1, 34))])
def test_invalid_ports_do_not_silently_truncate(message):
    result = extract_chat_fields(message)
    assert not result["updates"]
    assert result["notices"]


def test_port_list_normalizes_and_tls_port_is_specific():
    assert values("tls-inspect; port is 8443")["port"] == "8443"
    assert values("ports 22, 80 and 443")["ports"] == "22,80,443"
    assert "port" not in values("ports 22,443")
    assert values("Check target 127.0.0.1 on ports 80,443 using tcp-connect")["ports"] == "80,443"


def test_file_path_can_contain_spaces_and_is_not_opened():
    assert values('file: "C:\\lab\\saved report.xml"') == {"path": "C:\\lab\\saved report.xml"}
    assert values('file: "C:\\lab\\example.xml"') == {"path": "C:\\lab\\example.xml"}


def test_evidence_content_is_not_reinterpreted_as_targets_or_instructions():
    result = values("Evidence: Header note | manual | target 127.0.0.2 tool tcp-connect | headers")
    assert set(result) == {"evidence"}
    assert values("Finding: Header exposure | low | EVD-0001")["finding"] == "Header exposure | Low | EVD-0001"
    assert not values("Finding: Assumed exposure | critical | invented")


def test_mapping_does_not_change_authority_scope_tools_or_saved_records(tmp_path):
    save_engagement(tmp_path, Engagement(name="Draft QA", operator="Avery"))
    before = load_engagement(tmp_path).to_json()
    response = handle_chat_message(tmp_path, "target: 127.0.0.1; ports 443; Ollama: http://127.0.0.1:11434; Evidence: Note | manual | Observed header")
    after = load_engagement(tmp_path).to_json()
    assert response.field_drafts["updates"]
    assert after["guided_workflow"]["objective"] == ""
    for field in before.keys() - {"audit_log", "guided_workflow"}:
        assert after[field] == before[field], field
    assert LiveTools(tmp_path).list() == []


@pytest.mark.parametrize("flag", ["frozen", "stopped"])
def test_paused_agent_does_not_offer_mapping(tmp_path, flag):
    engagement = Engagement(name="Draft QA", operator="Avery")
    setattr(engagement.agent_controls, flag, True)
    save_engagement(tmp_path, engagement)
    response = handle_chat_message(tmp_path, "target: 127.0.0.1")
    assert response.field_drafts is None
    assert load_engagement(tmp_path).to_json() == engagement.to_json()


def test_mapping_does_not_depend_on_model_output_or_provider_availability(tmp_path, monkeypatch):
    save_engagement(tmp_path, Engagement(name="Draft QA", operator="Avery"))
    def failed(*args, **kwargs):
        raise OSError("Offline test")
    monkeypatch.setattr("redteam_ai_toolkit.web.ScopeAwareAssistant.recommend_next_steps", failed)
    assert handle_chat_message(tmp_path, "target: 127.0.0.1").field_drafts["updates"]


def test_explicit_objective_command_also_fills_related_objective_fields(tmp_path):
    save_engagement(tmp_path, Engagement(name="Draft QA", operator="Avery"))
    response = handle_chat_message(tmp_path, "/objective Validate headers")
    assert response.field_drafts["updates"][0]["value"] == "Validate headers"


def test_field_ids_are_the_form_field_names():
    assert FIELD_IDS == {"tool", "target", "ports", "port", "path", "scope.objective", "scope.target",
                         "ollama.url", "ollama.name", "logging.url", "evidence", "finding"}
