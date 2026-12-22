"""The engagement's execution node records: register, edit, check and remove a node.

Setting the machine itself up is node_setup's job; nothing here changes a machine.
"""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from redteam_ai_toolkit import executors
from redteam_ai_toolkit.admin import assert_admin
from redteam_ai_toolkit.audit import AuditEvent
from redteam_ai_toolkit.execution_nodes import (
    HEALTH_HISTORY,
    MANIFEST,
    ExecutionNode,
    NodeHealthChecker,
    NodeStatus,
    RunnerType,
    is_ssh_node,
    load_manifest,
    next_node_id,
    pin_host_key,
)
from redteam_ai_toolkit.live_tools import ACTIVE, LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, locked_workspace, save_engagement

NODE_FIELDS = {"name", "address", "username", "port", "identity_file", "known_hosts_file", "host_key",
               "working_directory", "data_root", "os_label", "notes"}
# Changing any of these means the node must pass its health check again before it runs anything.
NODE_CONNECTION = ("address", "port", "username", "identity_file", "known_hosts_file", "working_directory", "data_root")


def actions_gate(engagement: Engagement) -> None:
    """The chat path's gate for action commands: nothing acts while the engagement is stopped or frozen."""
    if engagement.agent_controls.stopped:
        raise PermissionError("Agent actions are stopped for this engagement.")
    if engagement.agent_controls.frozen:
        raise PermissionError("Agent actions are frozen. Resume to continue.")


def _assert_node_admin(engagement: Engagement, operation: str) -> None:
    if engagement.admin_authority.require_admin_for_execution:
        assert_admin(engagement.admin_authority, engagement.operator, operation)


def assert_node_change(workspace: Path) -> None:
    """Refuse early what save_node would refuse, before a machine is contacted."""
    engagement = load_engagement(workspace)
    actions_gate(engagement)
    _assert_node_admin(engagement, "execution node changes")


def find_node(engagement: Engagement, node_id: str) -> ExecutionNode:
    node = next((item for item in engagement.execution_nodes if item.id == node_id), None)
    if node is None:
        raise ValueError(f"No execution node {node_id}.")
    return node


def _needs_check(node: ExecutionNode) -> None:
    """Nothing runs on the node until its next health check passes."""
    node.status = NodeStatus.PLANNED
    node.available_tools, node.missing_tools, node.binaries, node.images, node.run_user = {}, [], {}, [], ""


def _refuse_while_running(workspace: Path, node: ExecutionNode, operation: str) -> None:
    if any(job.get("node_id") == node.id and job["status"] in (*ACTIVE, "approved") for job in LiveTools(workspace).list()):
        raise ValueError(f"A run is using {node.name}. Wait for it or stop it, then {operation} the node.")


def keys_dir(workspace: Path) -> Path:
    """The SSH keys the console made for its nodes; a key file a person named is kept wherever they keep it."""
    return Path(workspace).resolve() / "execution-nodes" / "keys"


def _node_value(payload: dict[str, Any], key: str, current: Any) -> Any:
    value = payload.get(key)
    return current if value is None or value == "" else value


@locked_workspace
def save_node(workspace: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Add an SSH execution node, or edit one when `id` is given; a changed connection needs a new health check."""
    engagement = load_engagement(workspace)
    actions_gate(engagement)
    _assert_node_admin(engagement, "execution node changes")
    unknown = set(payload) - NODE_FIELDS - {"id"}
    if unknown:
        raise ValueError(f"Unknown node fields: {', '.join(sorted(unknown))}.")
    node_id = str(payload.get("id") or "").strip()
    if node_id:
        node = find_node(engagement, node_id)
    else:
        node = ExecutionNode(id=next_node_id(engagement), name="", runner_type=RunnerType.SSH, os_label="Ubuntu 24.04")
    before = {key: getattr(node, key) for key in NODE_CONNECTION}
    name = str(_node_value(payload, "name", node.name)).strip()
    if not name or len(name) > 120:
        raise ValueError("The node needs a name of at most 120 characters.")
    username = str(_node_value(payload, "username", node.username)).strip()
    if not executors.USER_RE.fullmatch(username):
        raise ValueError("The node user must be a POSIX account name.")
    port = int(_node_value(payload, "port", node.port))
    if not 1 <= port <= 65535:
        raise ValueError("The node SSH port must be between 1 and 65535.")
    identity = Path(executors.config_path(str(_node_value(payload, "identity_file", node.identity_file)),
                                          "The node SSH key file")).expanduser().resolve()
    if not identity.is_file():
        raise ValueError(f"The SSH key file {identity} does not exist on the console host.")
    root = executors.node_root(str(_node_value(payload, "working_directory", node.working_directory)))
    data_root = executors.node_root(str(_node_value(payload, "data_root", node.data_root if node_id else f"{root}/data")))
    address = executors.ip_literal(str(_node_value(payload, "address", node.address)))
    host_key, known_hosts = str(payload.get("host_key") or "").strip(), str(payload.get("known_hosts_file") or "").strip()
    if host_key and known_hosts:
        raise ValueError("Give the node's host key or a known_hosts file, not both.")
    if not (host_key or known_hosts) and (not node_id or (address, port) != (node.address, node.port)):
        raise ValueError("Give the node's host key (or a known_hosts file) for its address and port.")
    if known_hosts:
        known_hosts_path = Path(executors.config_path(known_hosts, "The known_hosts file")).expanduser().resolve()
        if not known_hosts_path.is_file():
            raise ValueError(f"The known_hosts file {known_hosts_path} does not exist on the console host.")
        node.known_hosts_file = str(known_hosts_path)
    node.name, node.username, node.port, node.address = name, username, port, address
    node.identity_file, node.working_directory, node.data_root = str(identity), root, data_root
    node.os_label = str(_node_value(payload, "os_label", node.os_label)).strip()[:80]
    node.notes = str(payload.get("notes", node.notes)).strip()[:2000]
    if host_key:
        pin_host_key(workspace, node, host_key)
    if {key: getattr(node, key) for key in NODE_CONNECTION} != before or host_key:
        _needs_check(node)
    if not node_id:
        engagement.execution_nodes.append(node)
    engagement.audit_log.append(AuditEvent.create(
        "edit-node" if node_id else "add-node", engagement.operator, node_id=node.id, name=node.name,
        address=node.address, port=node.port,
    ).to_json())
    save_engagement(workspace, engagement)
    return node.to_json()


def check_node(workspace: Path, node_id: str, *, audit_action: str = "check-node") -> dict[str, Any]:
    """Run a node's health check without holding the workspace lock, then record it on the node as it is now."""
    engagement = load_engagement(workspace)
    actions_gate(engagement)
    _assert_node_admin(engagement, "execution node checks")
    node = find_node(engagement, node_id)
    result = NodeHealthChecker().check(node)
    return {"node": record_node_check(workspace, node, result, audit_action), "result": result.to_json()}


@locked_workspace
def record_node_check(workspace: Path, node: ExecutionNode, result: Any, audit_action: str) -> dict[str, Any]:
    """Record a health check made without the lock on the node as it is now; a node changed meanwhile is refused."""
    engagement = load_engagement(workspace)
    current = next((item for item in engagement.execution_nodes if item.id == node.id), None)
    if current is None or any(getattr(current, key) != getattr(node, key) for key in NODE_CONNECTION):
        raise ValueError(f"Node {node.id} changed during its health check; check it again.")
    for key in ("status", "available_tools", "missing_tools", "last_health_check", "binaries", "images",
                "run_user", "allowed_tools"):
        setattr(current, key, getattr(node, key))
    current.health_history = [*current.health_history, node.health_history[-1]][-HEALTH_HISTORY:]
    engagement.audit_log.append(AuditEvent.create(
        audit_action, engagement.operator, node_id=current.id, ok=result.ok,
        available_tools=sorted(result.available_tools), missing_tools=result.missing_tools,
    ).to_json())
    save_engagement(workspace, engagement)
    return current.to_json()


@locked_workspace
def begin_update(workspace: Path, node_id: str) -> ExecutionNode:
    """Take a node out of use while its tools are installed; its health check afterwards puts it back."""
    engagement = load_engagement(workspace)
    actions_gate(engagement)
    _assert_node_admin(engagement, "execution node changes")
    node = find_node(engagement, node_id)
    if not is_ssh_node(node):
        raise ValueError(f"{node.name} is not an SSH node, so there is nothing to install on it.")
    _refuse_while_running(workspace, node, "update")
    _needs_check(node)
    engagement.audit_log.append(AuditEvent.create(
        "provision-node", engagement.operator, node_id=node.id, name=node.name, address=node.address, port=node.port,
    ).to_json())
    save_engagement(workspace, engagement)
    return node


@locked_workspace
def remove_node(workspace: Path, node_id: str) -> dict[str, Any]:
    """Forget a node and delete its pinned host key and the SSH key the console made; the machine is not contacted."""
    engagement = load_engagement(workspace)
    actions_gate(engagement)
    _assert_node_admin(engagement, "execution node changes")
    node = find_node(engagement, node_id)
    _refuse_while_running(workspace, node, "remove")
    left = left_on_machine(workspace, node)
    engagement.execution_nodes.remove(node)
    engagement.audit_log.append(AuditEvent.create(
        "remove-node", engagement.operator, node_id=node.id, name=node.name, address=node.address, port=node.port,
    ).to_json())
    save_engagement(workspace, engagement)
    shutil.rmtree(Path(workspace).resolve() / "execution-nodes" / node.id, ignore_errors=True)
    identity = Path(node.identity_file)
    if identity.parent == keys_dir(workspace):
        identity.unlink(missing_ok=True)
        identity.with_name(identity.name + ".pub").unlink(missing_ok=True)
    return {"node": node.to_json(), "left": left}


def left_on_machine(workspace: Path, node: ExecutionNode) -> list[dict[str, str]]:
    """What a removed node still has, each with the command that clears it when run on that machine."""
    root = executors.node_root(node.working_directory)
    left = [{"what": f"The tools, and any runs or sweeps kept under {root}", "clear": f"sudo rm -rf {root}"}]
    public = Path(node.identity_file + ".pub")
    if public.parent == keys_dir(workspace) and public.is_file():
        comment = public.read_text(encoding="utf-8").split()[-1]
        left.append({"what": f"This console's public key in {node.username}'s authorized_keys",
                     "clear": f"sed -i '/ {comment}$/d' ~/.ssh/authorized_keys"})
    images = " ".join(tool["image"] for tool in load_manifest(MANIFEST)["tool"] if tool.get("image"))
    left += [
        {"what": "The vulnerability databases of trivy and grype, several gigabytes", "clear": "rm -rf ~/.cache/trivy ~/.cache/grype"},
        {"what": "The downloaded container images", "clear": f"sudo docker image rm {images}"},
        {"what": f"{node.username}'s membership of the docker group", "clear": f"sudo gpasswd -d {node.username} docker"},
        {"what": "Docker with every container and volume on that machine, nmap and Java; skip this if you use them for other things",
         "clear": "sudo apt-get purge docker.io nmap openjdk-25-jdk-headless && sudo apt-get autoremove --purge"},
    ]
    return left
