import pytest

from redteam_ai_toolkit.approval_workflow import ApprovalWorkflow
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.execution_nodes import ExecutionNode, NodeStatus, RunnerType
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import update_admin_authority


def _engagement_with_node() -> Engagement:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.admin_authority.admin_name = "Avery"
    engagement.execution_nodes.append(
        ExecutionNode(
            id="EXN-0001",
            name="local-test",
            runner_type=RunnerType.LOCAL,
            allowed_tools=["whoami"],
            status=NodeStatus.READY,
        )
    )
    return engagement


def test_default_admin_is_operator_after_init(tmp_path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    engagement = load_engagement(tmp_path)

    assert engagement.admin_authority.admin_name == "Avery"


def _prepared_hash_run(tmp_path, operator: str) -> tuple[ApprovalWorkflow, str]:
    engagement = _engagement_with_node()
    engagement.operator = operator
    engagement.agent_controls.allow_tool_execution = True
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    source = tmp_path / "evidence.txt"
    source.write_text("evidence", encoding="utf-8")
    workflow = ApprovalWorkflow(workspace)
    return workflow, workflow.runs.prepare("file-hash", "run", path=str(source))["id"]


def test_non_admin_cannot_approve_request(tmp_path) -> None:
    workflow, run_id = _prepared_hash_run(tmp_path, operator="Mallory")

    with pytest.raises(PermissionError):
        workflow.approve(run_id, background=False)
    assert workflow.runs.get(run_id)["status"] == "pending"


def test_admin_can_approve_and_execute_request(tmp_path) -> None:
    workflow, run_id = _prepared_hash_run(tmp_path, operator="Avery")

    job = workflow.approve(run_id, background=False)

    assert job["status"] == "completed" and job["approved_by"] == "Avery"


def test_ui_admin_authority_update_requires_current_admin(tmp_path) -> None:
    save_engagement(tmp_path, _engagement_with_node())

    # the actor comes from the server session, never from the request body
    with pytest.raises(PermissionError):
        update_admin_authority(
            tmp_path,
            {
                "current_actor": "Avery",
                "admin_name": "Mallory",
            },
            actor="Mallory",
        )
    assert load_engagement(tmp_path).admin_authority.admin_name == "Avery"

    result = update_admin_authority(
        tmp_path,
        {
            "current_actor": "Mallory",
            "admin_name": "Avery",
            "require_admin_for_approvals": True,
            "require_admin_for_freeze_resume_stop": True,
            "require_admin_for_execution": True,
            "notes": "UI admin is final authority.",
        },
    )

    assert result["admin_authority"]["admin_name"] == "Avery"
    assert result["admin_authority"]["notes"] == "UI admin is final authority."


def test_cli_set_admin(tmp_path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    main(
        [
            "set-admin",
            str(tmp_path),
            "--admin-name",
            "Avery",
            "--current-actor",
            "Avery",
            "--notes",
            "Ultimate UI authority.",
        ]
    )
    engagement = load_engagement(tmp_path)

    assert engagement.admin_authority.admin_name == "Avery"
    assert engagement.admin_authority.notes == "Ultimate UI authority."
