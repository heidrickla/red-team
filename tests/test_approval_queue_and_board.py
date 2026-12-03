import json
import time
from pathlib import Path

import pytest

from redteam_ai_toolkit.approval_workflow import ApprovalWorkflow
from redteam_ai_toolkit.approvals import ApprovalRequest, ApprovalStatus
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.inventory import Asset, AssetType, Endpoint
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.test_cases import TestCaseStatus
from redteam_ai_toolkit.web import handle_chat_message


def _engagement() -> Engagement:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.admin_authority.admin_name = "Avery"
    engagement.agent_controls.allow_tool_execution = True
    return engagement


def _source(tmp_path: Path) -> Path:
    source = tmp_path / "evidence.txt"
    source.write_text("evidence", encoding="utf-8")
    return source


def _legacy(status: ApprovalStatus) -> ApprovalRequest:
    return ApprovalRequest(id="APR-0001", node_id="EXN-0001", command="whoami", requested_by="Avery",
                           policy_decision="caution", risk_summary="", status=status)


def test_pending_node_command_approval_reads_as_superseded_and_never_executes(tmp_path) -> None:
    engagement = _engagement()
    engagement.approval_requests.append(_legacy(ApprovalStatus.PENDING))
    save_engagement(tmp_path, engagement)

    loaded = load_engagement(tmp_path).approval_requests[0]
    assert loaded.status is ApprovalStatus.SUPERSEDED and loaded.superseded_from == "pending"
    assert load_engagement(tmp_path).to_json()["approval_requests"][0]["status"] == "superseded in 0.7.0"
    with pytest.raises(ValueError, match="superseded in 0.7.0"):
        ApprovalWorkflow(tmp_path).approve("APR-0001")
    with pytest.raises(ValueError, match="superseded in 0.7.0"):
        ApprovalWorkflow(tmp_path).deny("APR-0001")
    assert not load_engagement(tmp_path).execution_runs and not LiveTools(tmp_path).list()


def test_finished_node_command_approvals_stay_readable_as_recorded() -> None:
    for status in (ApprovalStatus.EXECUTED, ApprovalStatus.DENIED):
        record = _legacy(status)
        assert record.status is status and record.superseded_from == ""


def test_approval_workflow_denies_request(tmp_path) -> None:
    save_engagement(tmp_path, _engagement())
    workflow = ApprovalWorkflow(tmp_path)
    run_id = workflow.runs.prepare("file-hash", path=str(_source(tmp_path)))["id"]

    assert [job["id"] for job in workflow.pending()] == [run_id]
    assert workflow.deny(run_id)["status"] == "cancelled"
    assert workflow.pending() == []
    with pytest.raises(ValueError, match="pending"):
        workflow.approve(run_id, background=False)


def test_cli_approval_queue_round_trip(tmp_path, capsys) -> None:
    workspace = tmp_path / "engagement"
    save_engagement(workspace, _engagement())
    assert main(["prepare", str(workspace), "file-hash", "--option", f"path={_source(tmp_path)}"]) == 0
    run_id = json.loads(capsys.readouterr().out)["id"]

    main(["list-approvals", str(workspace)])
    assert f"{run_id}\tpending managed run\tconsole\tfile-hash run" in capsys.readouterr().out
    main(["plan-execution", str(workspace)])
    plan = capsys.readouterr().out
    assert f"Run {run_id}: file-hash run" in plan and f"approve {workspace} {run_id}" in plan
    assert LiveTools(workspace).get(run_id)["status"] == "pending"

    assert main(["approve", str(workspace), run_id]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "completed"
    assert load_engagement(workspace).audit_log[-1]["action"] == "tool-completed"
    main(["plan-execution", str(workspace)])
    assert "No prepared managed runs await approval" in capsys.readouterr().out


def test_persistent_test_board_from_generator(tmp_path) -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.attack_surface.assets.append(
        Asset(
            id="AST-0001",
            name="Project Portal",
            asset_type=AssetType.WEB_APP,
            endpoints=[Endpoint(path="/api/projects/{id}", method="GET")],
        )
    )
    save_engagement(tmp_path, engagement)

    main(["generate-tests", str(tmp_path), "--objective", "authorization", "--save-board"])
    main(["set-test-status", str(tmp_path), "TST-0001", "queued"])
    loaded = load_engagement(tmp_path)

    assert loaded.test_cases[0].status is TestCaseStatus.QUEUED
    assert loaded.audit_log[-1]["action"] == "set-test-status"


def test_chat_approval_and_test_board(tmp_path) -> None:
    engagement = _engagement()
    engagement.attack_surface.assets.append(
        Asset(
            id="AST-0001",
            name="Project Portal",
            asset_type=AssetType.WEB_APP,
            endpoints=[Endpoint(path="/api/projects/{id}", method="GET")],
        )
    )
    save_engagement(tmp_path, engagement)

    request = handle_chat_message(tmp_path, "/prepare-tool file-hash " + json.dumps({"path": str(_source(tmp_path))}))
    run_id = LiveTools(tmp_path).list()[0]["id"]
    approve = handle_chat_message(tmp_path, f"/approve {run_id}")
    deadline = time.monotonic() + 10
    while LiveTools(tmp_path).get(run_id)["status"] != "completed" and time.monotonic() < deadline:
        time.sleep(0.05)
    retired = handle_chat_message(tmp_path, "/execute-approved APR-0001")
    generate = handle_chat_message(tmp_path, "/generate-tests --save-board authorization")
    update = handle_chat_message(tmp_path, "/set-test TST-0001 queued")
    loaded = load_engagement(tmp_path)

    assert request.mode == "tool-prepared"
    assert approve.mode == "tool-started"
    assert LiveTools(tmp_path).get(run_id)["status"] == "completed"
    assert retired.mode == "retired" and "/prepare-tool" in retired.summary
    assert generate.mode == "test-generation"
    assert update.mode == "test-board"
    assert not loaded.execution_runs
    assert loaded.test_cases[0].status is TestCaseStatus.QUEUED
