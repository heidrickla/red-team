from pathlib import Path

import pytest

from redteam_ai_toolkit.approval_workflow import ApprovalWorkflow
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.execution_nodes import ExecutionNode, NodeStatus, RunnerType
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import handle_chat_message


def _write_nmap_xml(path: Path) -> None:
    path.write_text(
        """<?xml version="1.0"?><nmaprun><host><address addr="203.0.113.5"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx"/></port></ports></host></nmaprun>""",
        encoding="utf-8",
    )


def _engagement_with_local_node(tmp_path: Path) -> Engagement:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.execution_nodes.append(
        ExecutionNode(
            id="EXN-0001",
            name="local-test",
            runner_type=RunnerType.LOCAL,
            allowed_tools=["whoami"],
            status=NodeStatus.READY,
            working_directory=str(tmp_path),
        )
    )
    return engagement


def test_managed_import_replaces_execute_and_import(tmp_path: Path) -> None:
    engagement = _engagement_with_local_node(tmp_path)
    engagement.admin_authority.admin_name = "Avery"
    engagement.agent_controls.allow_tool_execution = True
    # An import is held to the typed scope; the fixture's host is inside it.
    engagement.rules_of_engagement.allowed_assets = ["203.0.113.5"]
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    output = tmp_path / "nmap.xml"
    _write_nmap_xml(output)

    workflow = ApprovalWorkflow(workspace)
    run_id = workflow.runs.prepare("nmap", "import", path=str(output))["id"]
    job = workflow.approve(run_id, background=False)
    loaded = load_engagement(workspace)

    assert job["status"] == "completed"
    assert loaded.attack_surface.assets[0].address == "203.0.113.5"
    assert loaded.evidence_artifacts and loaded.test_cases
    assert not loaded.execution_runs


@pytest.mark.parametrize("command", ["execute-approved-import", "execute-approved", "run-command", "request-approval"])
def test_cli_free_form_execution_commands_are_gone(tmp_path: Path, command: str) -> None:
    save_engagement(tmp_path, _engagement_with_local_node(tmp_path))
    with pytest.raises(SystemExit):
        main([command, str(tmp_path), "APR-0001"])
    assert not load_engagement(tmp_path).execution_runs


@pytest.mark.parametrize("message", [
    "/request-approval-import EXN-0001 nmap-xml C:\\lab\\nmap.xml | whoami",
    "/request-approval EXN-0001 whoami",
    "/execute-approved-import APR-0001",
    "/execute-approved APR-0001",
    "/run-command EXN-0001 whoami",
    "/plan-exec EXN-0001 nmap -sV 203.0.113.5",
    "/plan-exec",
])
def test_chat_free_form_execution_commands_answer_with_the_managed_run_path(tmp_path: Path, message: str) -> None:
    save_engagement(tmp_path, _engagement_with_local_node(tmp_path))
    before = load_engagement(tmp_path).to_json()

    response = handle_chat_message(tmp_path, message)

    assert response.mode == "retired"
    assert response.summary.startswith(message.split()[0] + " was retired in 0.7.0") and "/prepare-tool" in response.summary
    assert response.next_steps == [] and response.candidate_commands == []
    assert load_engagement(tmp_path).to_json() == before
