import json
from copy import deepcopy

import pytest

from redteam_ai_toolkit.ai import AiProviderType
from redteam_ai_toolkit.assistant import ScopeAwareAssistant
from redteam_ai_toolkit.guided_workflow import apply_workflow_command, remember_conversation, workflow_snapshot
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import engagement_from_json, load_engagement, save_engagement
from redteam_ai_toolkit.web import engagement_payload, handle_chat_message


@pytest.fixture
def workspace(tmp_path):
    save_engagement(tmp_path, Engagement(name="Guided lab", operator="Avery"))
    return tmp_path


def chat(workspace, message):
    return handle_chat_message(workspace, message)


def scoped(workspace):
    chat(workspace, "/objective Validate a read-only lab web service")
    chat(workspace, "/target 127.0.0.1")
    return chat(workspace, "/confirm-scope")


def evidence_reviewed(workspace):
    scoped(workspace)
    chat(workspace, "/add-evidence Service observation | manual review | Service responded to an authorized check")
    return chat(workspace, "/review-evidence")


def finish_cycle(workspace):
    evidence_reviewed(workspace)
    chat(workspace, "/no-findings")
    chat(workspace, "/generate-report")
    return chat(workspace, "/review-report")


def test_legacy_engagement_loads_with_no_claimed_progress():
    raw = Engagement(name="Legacy", operator="Avery").to_json()
    raw.pop("guided_workflow")
    engagement = engagement_from_json(raw)
    guide = workflow_snapshot(engagement)
    assert guide["phase"] == "scope"
    assert not guide["objective"]
    assert "What do you want" in guide["question"]


def test_objective_and_recent_conversation_persist(workspace):
    response = chat(workspace, "Validate our lab web service")
    reloaded = load_engagement(workspace)
    assert reloaded.guided_workflow.objective == "Validate our lab web service"
    assert reloaded.guided_workflow.conversation[-2]["content"] == "Validate our lab web service"
    assert len(response.next_steps) == 1
    assert "authorized IP" in response.workflow["question"]


@pytest.mark.parametrize("message", ["next", "continue", "What's next?", "yes", "done", "Ok, proceed", "approved", "/next"])
def test_next_and_vague_acknowledgement_never_confirm_or_execute(workspace, message):
    before = load_engagement(workspace).to_json()
    response = chat(workspace, message)
    assert response.workflow["phase"] == "scope"
    assert load_engagement(workspace).to_json() == before
    assert LiveTools(workspace).list() == []


def test_scope_needs_goal_targets_and_explicit_confirmation(workspace):
    chat(workspace, "/confirm-scope")
    assert not load_engagement(workspace).guided_workflow.checkpoints
    chat(workspace, "/objective Validate service")
    chat(workspace, "/confirm-scope")
    assert not load_engagement(workspace).guided_workflow.checkpoints
    chat(workspace, "/target 127.0.0.1")
    assert chat(workspace, "next").workflow["phase"] == "scope"
    assert chat(workspace, "scope confirmed").workflow["phase"] == "tools"


def test_full_cycle_advances_only_after_recorded_results_and_reviews(workspace):
    assert scoped(workspace).workflow["phase"] == "tools"
    assert chat(workspace, "continue").workflow["phase"] == "tools"
    assert chat(workspace, "/add-evidence Header check | manual | Observed service response").workflow["phase"] == "evidence"
    assert chat(workspace, "next").workflow["phase"] == "evidence"
    assert chat(workspace, "/review-evidence").workflow["phase"] == "findings"
    assert chat(workspace, "next").workflow["phase"] == "findings"
    assert chat(workspace, "/no-findings").workflow["phase"] == "report"
    assert not chat(workspace, "/review-report").workflow["complete"]
    report = chat(workspace, "/generate-report")
    assert report.mode == "report" and report.next_steps[0].startswith("#")
    assert not report.workflow["complete"]
    assert chat(workspace, "/review-report").workflow["complete"]
    assert engagement_payload(workspace)["workflow"]["complete"]
    assert engagement_payload(workspace)["report_preview"].startswith("# Guided lab")
    assert "review cycle is complete" in load_engagement(workspace).guided_workflow.conversation[-1]["content"]


def test_findings_need_valid_evidence_and_no_findings_is_not_inferred(workspace):
    evidence_reviewed(workspace)
    chat(workspace, "/draft-finding Observed exposure | Low | EVD-0001")
    assert chat(workspace, "/no-findings").workflow["phase"] == "findings"
    engagement = load_engagement(workspace)
    engagement.findings[0].evidence_ids = ["EVD-missing"]
    save_engagement(workspace, engagement)
    response = chat(workspace, "/review-findings")
    assert response.workflow["phase"] == "findings"
    assert "valid evidence links" in response.workflow["question"]
    engagement.findings[0].evidence_ids = ["EVD-0001"]
    save_engagement(workspace, engagement)
    assert chat(workspace, "/review-findings").workflow["phase"] == "report"


def test_new_evidence_reopens_review_and_invalidates_report(workspace):
    assert finish_cycle(workspace).workflow["complete"]
    response = chat(workspace, "/add-evidence Second observation | manual | Additional data")
    assert response.workflow["phase"] == "evidence"
    assert engagement_payload(workspace)["report_preview"] == ""
    chat(workspace, "/review-evidence")
    chat(workspace, "/no-findings")
    assert "Generate a fresh report" in chat(workspace, "/workflow").workflow["question"]
    assert not chat(workspace, "/review-report").workflow["complete"]


@pytest.mark.parametrize("change", ["scope", "objective", "blocklist"])
def test_scope_basis_changes_reopen_scope(workspace, change):
    finish_cycle(workspace)
    engagement = load_engagement(workspace)
    if change == "scope":
        engagement.rules_of_engagement.allowed_assets.append("127.0.0.2")
    elif change == "objective":
        engagement.guided_workflow.objective = "A different question"
    else:
        engagement.agent_controls.blocklist.append("extra restriction")
    save_engagement(workspace, engagement)
    assert chat(workspace, "next").workflow["phase"] == "scope"


def test_back_revisits_without_erasing_data_or_checkpoints(workspace):
    finish_cycle(workspace)
    before = load_engagement(workspace).guided_workflow.checkpoints.copy()
    assert chat(workspace, "back").workflow["phase"] == "report"
    assert load_engagement(workspace).guided_workflow.checkpoints == before
    assert chat(workspace, "next").workflow["complete"]


@pytest.mark.parametrize("control", ["frozen", "stopped"])
def test_guidance_cannot_advance_while_frozen_or_stopped(workspace, control):
    scoped(workspace)
    engagement = load_engagement(workspace)
    setattr(engagement.agent_controls, control, True)
    save_engagement(workspace, engagement)
    before = load_engagement(workspace).to_json()
    for command in ("/next", "/objective new goal", "/confirm-scope", "/back"):
        assert chat(workspace, command).workflow["paused"]
    assert load_engagement(workspace).to_json() == before
    with pytest.raises(PermissionError):
        apply_workflow_command(engagement, "/next")


def test_review_confirmation_requires_admin(workspace):
    chat(workspace, "/objective Validate service")
    chat(workspace, "/target 127.0.0.1")
    engagement = load_engagement(workspace)
    engagement.operator = "Not the configured admin"
    save_engagement(workspace, engagement)
    with pytest.raises(PermissionError):
        chat(workspace, "/confirm-scope")


def test_prepared_tool_is_not_started_by_next(workspace):
    scoped(workspace)
    engagement = load_engagement(workspace)
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allowlist = ["report-builder"]
    save_engagement(workspace, engagement)
    chat(workspace, "/confirm-scope")
    job = LiveTools(workspace).prepare("report-builder", "run")
    response = chat(workspace, "next")
    assert response.workflow["phase"] == "tools"
    assert "pending" in response.workflow["question"]
    assert LiveTools(workspace).get(job["id"])["status"] == "pending"


def test_model_gets_phase_objective_and_history_but_cannot_advance_checkpoints():
    engagement = Engagement(name="Context", operator="Avery")
    engagement.guided_workflow.objective = "Validate a service"
    remember_conversation(engagement, "We only need headers", "Understood")
    before = deepcopy(engagement.guided_workflow.to_json())

    class FakeModel:
        def complete(self, messages):
            assert any(item.content == "We only need headers" for item in messages)
            assert "Authoritative workflow checkpoint" in messages[-1].content
            assert "Validate a service" in messages[-1].content
            return "I claim all phases are finished"

    recommendation = ScopeAwareAssistant(ai_provider=FakeModel()).recommend_next_steps(engagement, "Explain", workflow_snapshot(engagement))
    assert len(recommendation.next_steps) == 1
    assert engagement.guided_workflow.to_json() == before
    assert workflow_snapshot(engagement)["phase"] == "scope"


def test_provider_failure_keeps_deterministic_guidance_available(workspace, monkeypatch):
    engagement = load_engagement(workspace)
    engagement.ai_settings.provider_type = AiProviderType.OLLAMA
    save_engagement(workspace, engagement)
    monkeypatch.setattr(ScopeAwareAssistant, "recommend_next_steps", lambda *args, **kwargs: (_ for _ in ()).throw(OSError("Unavailable")))
    response = chat(workspace, "Validate a service")
    assert "recorded-state guidance" in response.summary
    assert response.workflow["phase"] == "scope"


def test_conversation_is_bounded_and_json_serializable():
    engagement = Engagement(name="Bounds", operator="Avery")
    for _ in range(20):
        remember_conversation(engagement, "x" * 2000, "y" * 2000)
    assert len(engagement.guided_workflow.conversation) == 12
    assert all(len(turn["content"]) <= 1500 for turn in engagement.guided_workflow.conversation)
    json.dumps(engagement.to_json())


def test_freeze_during_inference_is_not_overwritten_by_late_response(workspace, monkeypatch):
    from redteam_ai_toolkit.assistant import AssistantRecommendation
    from redteam_ai_toolkit.web import set_freeze_state

    def finish_after_freeze(*args, **kwargs):
        set_freeze_state(workspace, frozen=True)
        return AssistantRecommendation("Late model response", [], [])

    monkeypatch.setattr(ScopeAwareAssistant, "recommend_next_steps", finish_after_freeze)
    response = chat(workspace, "Validate the lab service")
    assert response.workflow["paused"]
    engagement = load_engagement(workspace)
    assert engagement.agent_controls.frozen
    assert not engagement.guided_workflow.conversation
