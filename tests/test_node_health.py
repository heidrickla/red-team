from pathlib import Path

import pytest
from ssh_fakes import FakeNode, load_node_tools, manifest_fixture, ssh_node

from redteam_ai_toolkit import execution_nodes
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.execution_nodes import (
    ExecutionNode,
    NodeHealthChecker,
    NodeStatus,
    RunnerType,
)
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import handle_chat_message


@pytest.fixture
def node_workspace(tmp_path, monkeypatch):
    fake = FakeNode(tmp_path / "fake", monkeypatch)
    manifest, probe = manifest_fixture(tmp_path)
    fake.configure(probe)
    monkeypatch.setattr(execution_nodes, "MANIFEST", manifest)
    workspace = tmp_path / "engagement"
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.execution_nodes.append(ssh_node(workspace, status=NodeStatus.PLANNED, binaries={}, run_user=""))
    save_engagement(workspace, engagement)
    return workspace, fake


def test_node_health_tools_come_from_the_pinned_tool_files() -> None:
    pins = {pin.name for pin in load_node_tools().load_pins(execution_nodes.MANIFEST.parent / "tools", "/opt/redteam")}
    assert {"httpx", "naabu", "owasp-zap", "trivy", "testssl", "sslyze"} <= pins
    assert not hasattr(NodeHealthChecker, "default_tool_checks")


def test_the_shipped_manifest_was_written_from_the_shipped_pins() -> None:
    """A pin the manifest does not know leaves every newly provisioned node a mismatch."""
    node_tools = load_node_tools()
    pins = {pin.name: pin for pin in node_tools.load_pins(execution_nodes.NODE_FILES / "tools", "/opt/redteam")}
    tools = {tool["name"]: tool for tool in execution_nodes.load_manifest(execution_nodes.MANIFEST)["tool"]}
    assert set(tools) == {*pins, "docker"}
    for name, pin in pins.items():
        assert (tools[name]["version"], tools[name]["install"], tools[name]["signature"], tools[name]["version_args"]) == (
            pin.version, pin.install, pin.signature, list(pin.version_args)), name
        if pin.install in ("github-release", "script"):
            assert tools[name]["source_sha256"] == pin.sha256, name


def test_node_health_checker_updates_node_capabilities(node_workspace) -> None:
    workspace, fake = node_workspace
    node = load_engagement(workspace).execution_nodes[0]
    result = NodeHealthChecker().check(node)
    assert result.ok is True, result.warnings
    assert result.identity == "redteam"
    assert result.hostname == "lab-node-01"
    assert result.working_directory_ok is True
    assert node.status is NodeStatus.READY
    assert node.available_tools["fakescan"] == "fakescan 1.0"
    assert node.missing_tools == []
    assert len(fake.calls()) == 1


def test_local_node_is_not_an_execution_node(tmp_path: Path) -> None:
    node = ExecutionNode(id="EXN-0001", name="local-test", runner_type=RunnerType.LOCAL, working_directory=str(tmp_path))
    result = NodeHealthChecker().check(node)
    assert result.ok is False and node.status is NodeStatus.DISABLED
    assert "console-host runs need no node" in result.warnings[0]


def test_cli_check_node_persists_health(node_workspace) -> None:
    workspace, _ = node_workspace
    main(["check-node", str(workspace), "EXN-0001"])
    loaded = load_engagement(workspace)
    assert loaded.execution_nodes[0].status is NodeStatus.READY
    assert loaded.execution_nodes[0].available_tools["fakescan"] == "fakescan 1.0"
    assert loaded.execution_nodes[0].binaries["fakescan"] == "fakescan 1.0"
    assert loaded.audit_log[-1]["action"] == "check-node"


def test_chat_check_node_persists_health(node_workspace) -> None:
    workspace, _ = node_workspace
    response = handle_chat_message(workspace, "/check-node EXN-0001")
    loaded = load_engagement(workspace)
    assert response.mode == "node-health"
    assert loaded.execution_nodes[0].status is NodeStatus.READY
    assert loaded.execution_nodes[0].available_tools["docker"].startswith("Docker version 27.5.1")
    assert loaded.audit_log[-1]["action"] == "chat-check-node"


def test_node_without_a_systemd_user_scope_is_not_ready(node_workspace, tmp_path) -> None:
    workspace, fake = node_workspace
    node = load_engagement(workspace).execution_nodes[0]
    assert NodeHealthChecker().check(node).systemd_scope_ok is True
    assert "systemd-run --user --scope" in fake.calls()[-1]["script"]
    (tmp_path / "again").mkdir()
    _, probe = manifest_fixture(tmp_path / "again")
    fake.configure(probe | {"scope": "Failed to connect to bus: No medium found"})
    result = NodeHealthChecker().check(node)
    assert result.ok is False and result.systemd_scope_ok is False and node.status is NodeStatus.MISMATCH
    assert any(warning.startswith("systemd-run --user cannot start a scope for redteam") and "No medium found" in warning
               for warning in result.warnings)
    assert node.binaries == {}
