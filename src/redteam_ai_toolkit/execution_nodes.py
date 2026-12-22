from __future__ import annotations

import base64
import re
import secrets
import shlex
import subprocess
import tomllib
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any

from redteam_ai_toolkit import executors
from redteam_ai_toolkit.audit import utc_now
from redteam_ai_toolkit.models import Engagement


def _node_files() -> Path:
    """The provisioner, its pins and the manifest: the copy installed with the package, else the checkout's packaging/node."""
    installed = Path(__file__).resolve().parent / "node"
    return installed if (installed / "node_manifest.toml").is_file() else Path(__file__).resolve().parents[2] / "packaging" / "node"


NODE_FILES = _node_files()
# The provisioner writes the node's copy, and a node is ready only when it matches this one.
MANIFEST = NODE_FILES / "node_manifest.toml"
DEFAULT_ROOT = "/opt/redteam"
PROBE_TIMEOUT = 300
HEALTH_HISTORY = 30
HOST_KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
MANIFEST_KEYS = ("name", "binary", "version", "install", "path", "link", "sha256", "link_sha256",
                 "source_sha256", "signature", "version_args", "image", "digest")


class RunnerType(str, Enum):
    LOCAL = "local"
    SSH = "ssh"
    VMWARE_SSH = "vmware-ssh"
    CONTAINER = "container"
    WSL = "wsl"


class NodeStatus(str, Enum):
    PLANNED = "planned"
    READY = "ready"
    DISABLED = "disabled"
    UNREACHABLE = "unreachable"
    MISMATCH = "mismatch"


@dataclass
class ExecutionNode:
    id: str
    name: str
    runner_type: RunnerType
    address: str = ""
    username: str = ""
    os_label: str = "Kali Linux"
    working_directory: str = DEFAULT_ROOT
    allowed_tools: list[str] = field(default_factory=list)
    available_tools: dict[str, str] = field(default_factory=dict)
    missing_tools: list[str] = field(default_factory=list)
    last_health_check: dict[str, Any] = field(default_factory=dict)
    health_check: str = "whoami && hostname"
    max_runtime_seconds: int = 300
    status: NodeStatus = NodeStatus.PLANNED
    notes: str = ""
    port: int = 22
    identity_file: str = ""
    known_hosts_file: str = ""
    data_root: str = f"{DEFAULT_ROOT}/data"
    # Filled by the health check: verified version output per binary, verified image references, and uid:gid.
    binaries: dict[str, str] = field(default_factory=dict)
    images: list[str] = field(default_factory=list)
    run_user: str = ""
    # The last HEALTH_HISTORY checks, oldest first, without their raw output.
    health_history: list[dict[str, Any]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["runner_type"] = self.runner_type.value
        data["status"] = self.status.value
        return data


@dataclass
class NodeHealthResult:
    node_id: str
    ok: bool
    checked_at: str
    runner_type: RunnerType
    identity: str = ""
    hostname: str = ""
    working_directory_ok: bool = False
    # Whether systemd-run --user can start a scope for the run user; every step runs inside one.
    systemd_scope_ok: bool = False
    available_tools: dict[str, str] = field(default_factory=dict)
    missing_tools: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    raw_output: str = ""

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["runner_type"] = self.runner_type.value
        return data


def next_node_id(engagement: Engagement) -> str:
    """One more than any ID ever given out, so a run recorded on a removed node never points at a later one."""
    used = [node.id for node in engagement.execution_nodes]
    used += [str(event.get("details", {}).get("node_id", "")) for event in engagement.audit_log if event.get("action") == "add-node"]
    return f"EXN-{max((int(match[1]) for item in used if (match := re.fullmatch(r'EXN-([0-9]+)', item))), default=0) + 1:04d}"


def is_ssh_node(node: ExecutionNode) -> bool:
    return node.runner_type.value in executors.SSH_RUNNERS


def host_key_line(address: str, port: int, key: str) -> str:
    """The known_hosts line that pins one host key to one address and port."""
    key = " ".join(key.split()[:2])
    if not _host_key_valid(key):
        raise ValueError("Give the node's public host key as '<type> <base64>', for example from ssh-keyscan.")
    address = executors.ip_literal(address)
    return f"{address if port == 22 else f'[{address}]:{port}'} {key}\n"


def pin_host_key(workspace: Path, node: ExecutionNode, key: str) -> Path:
    """Write the node's one trusted host key under the engagement and point the node at it."""
    line = host_key_line(node.address, node.port, key)
    path = Path(workspace).resolve() / "execution-nodes" / node.id / "known_hosts"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(line, encoding="utf-8")
    node.known_hosts_file = str(path)
    return path


def _host_key_valid(key: str) -> bool:
    """The base64 blob must decode and name the same key type it is declared as."""
    kind, _, blob = key.partition(" ")
    if kind not in HOST_KEY_TYPES:
        return False
    try:
        data = base64.b64decode(blob, validate=True)
    except ValueError:
        return False
    length = int.from_bytes(data[:4], "big")
    return len(data) > 4 + length and data[4:4 + length] == kind.encode()


def node_path_allowed(node: ExecutionNode, value: str, subfolder: str = "") -> bool:
    """A node-side path field must name something under the node's data root, or the field's subfolder of it."""
    path, root = PurePosixPath(value), PurePosixPath(node.data_root or f"{DEFAULT_ROOT}/data")
    if subfolder:
        root = root / subfolder
    return path.is_absolute() and ".." not in path.parts and (path == root or root in path.parents)


def load_manifest(path: Path) -> dict[str, Any]:
    """The expected node manifest; every binary tool must carry the sha256 the provisioner recorded."""
    if not path.is_file():
        raise ValueError(f"The expected node manifest is missing: {path}.")
    manifest = tomllib.loads(path.read_text(encoding="utf-8"))
    tools = manifest.get("tool", [])
    if not tools:
        raise ValueError("The expected node manifest lists no tools; copy in the manifest the provisioner printed.")
    for tool in tools:
        if tool.get("binary") and not re.fullmatch(r"[0-9a-f]{64}", tool.get("sha256", "")):
            raise ValueError(f"The expected node manifest has no sha256 for {tool.get('name')}; "
                             "copy in the manifest the provisioner printed.")
        if tool.get("image") and not re.fullmatch(r"sha256:[0-9a-f]{64}", tool.get("digest", "")):
            raise ValueError(f"The expected node manifest has no image digest for {tool.get('name')}.")
    return manifest


def _mark(nonce: str, kind: str, name: str = "") -> str:
    return f"printf '\\n%s\\n' {shlex.quote(f'@@{nonce} {kind} {name}'.rstrip())}"


def probe_script(manifest: dict[str, Any], root: str, nonce: str) -> str:
    """One remote script: identity, the node's manifest, and each pinned program's hash and version output."""
    env = f'env -i "HOME=$HOME" {shlex.join(["PATH=" + executors.node_path(root), "LANG=C.UTF-8"])}'
    lines = [
        _mark(nonce, "id"), "id -un; id -u; id -g",
        _mark(nonce, "host"), "hostname",
        _mark(nonce, "runs"), f"[ -d {shlex.quote(root + '/runs')} ] && [ -w {shlex.quote(root + '/runs')} ] && echo ok",
        _mark(nonce, "manifest"), f"cat {shlex.quote(root + '/node_manifest.toml')}",
        _mark(nonce, "scope"), f"systemd-run --user --scope --collect --quiet --unit=rt-probe-{nonce}.scope -- true 2>&1 && echo ok",
    ]
    for tool in manifest.get("tool", []):
        name = tool["name"]
        if tool.get("binary"):
            lines += [_mark(nonce, "sha", name), f"sha256sum -- {shlex.quote(tool['path'])} {shlex.quote(tool['link'])}",
                      _mark(nonce, "ver", name),
                      f"{env} timeout 20 {shlex.join([tool['link'], *tool.get('version_args', [])])} </dev/null 2>&1 | head -c 4096"]
        if tool.get("image"):
            lines += [_mark(nonce, "img", name),
                      f"docker image inspect --format '{{{{json .RepoDigests}}}}' {shlex.quote(tool['image'])} 2>&1"]
    for item in manifest.get("data", []):
        lines += [_mark(nonce, "data", item["name"]), f"[ -d {shlex.quote(item['path'])} ] && echo present"]
    return "\n".join([*lines, _mark(nonce, "end"), "true"])


def parse_sections(output: str, nonce: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: list[str] | None = None
    prefix = f"@@{nonce} "
    for line in output.splitlines():
        if line.startswith(prefix):
            current = sections.setdefault(line[len(prefix):].strip(), [])
        elif current is not None:
            current.append(line)
    return {key: "\n".join(value).strip("\n") for key, value in sections.items()}


def image_repository(image: str) -> str:
    reference = image.split("@", 1)[0]
    slash, colon = reference.rfind("/"), reference.rfind(":")
    return reference[:colon] if colon > slash else reference


class NodeHealthChecker:
    """One SSH call per check; READY only when the node's manifest and every pinned program match."""

    def __init__(self, manifest: Path | None = None) -> None:
        self.manifest = manifest or MANIFEST

    def check(self, node: ExecutionNode) -> NodeHealthResult:
        result = NodeHealthResult(node_id=node.id, ok=False, checked_at=utc_now(), runner_type=node.runner_type)
        if not is_ssh_node(node):
            result.warnings.append("Only SSH execution nodes run managed tools; console-host runs need no node.")
            return self._finish(node, result, NodeStatus.DISABLED)
        try:
            target = executors.SshTarget.from_node(node)
            expected = load_manifest(self.manifest)
        except ValueError as exc:
            result.warnings.append(str(exc))
            return self._finish(node, result, NodeStatus.PLANNED)
        nonce = secrets.token_hex(8)
        try:
            completed = target.call(probe_script(expected, target.root, nonce), timeout=PROBE_TIMEOUT)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            result.warnings.append(f"Health check could not run: {exc}")
            return self._finish(node, result, NodeStatus.UNREACHABLE)
        sections = parse_sections(completed.stdout, nonce)
        if completed.returncode != 0 or "end" not in sections:
            result.warnings.append(f"Node did not answer the health check (ssh exit {completed.returncode}): "
                                   f"{completed.stderr.strip()[:300]}")
            return self._finish(node, result, NodeStatus.UNREACHABLE)
        result.raw_output = completed.stdout[:4096]
        problems = self._compare(node, result, expected, sections)
        result.warnings.extend(problems)
        result.ok = not problems
        return self._finish(node, result, NodeStatus.READY if result.ok else NodeStatus.MISMATCH)

    def _compare(self, node: ExecutionNode, result: NodeHealthResult, expected: dict[str, Any],
                 sections: dict[str, str]) -> list[str]:
        problems: list[str] = []
        identity = sections.get("id", "").split()
        result.identity, result.hostname = (identity[0] if identity else ""), sections.get("host", "").strip()
        node.run_user = f"{identity[1]}:{identity[2]}" if len(identity) == 3 and all(
            item.isdigit() for item in identity[1:]) else ""
        if not node.run_user:
            problems.append("The node did not report its user and group IDs.")
        result.working_directory_ok = sections.get("runs", "").strip() == "ok"
        if not result.working_directory_ok:
            problems.append(f"{node.working_directory}/runs is missing or not writable by {node.username}.")
        scope = sections.get("scope", "").strip().splitlines()
        result.systemd_scope_ok = scope[-1:] == ["ok"]
        if not result.systemd_scope_ok:
            problems.append(f"systemd-run --user cannot start a scope for {node.username}, and every step runs inside one "
                            f"so that no process it starts outlives it: {' '.join(scope)[:200] or 'no output'}.")
        if executors.node_root(node.working_directory) != expected.get("root"):
            problems.append(f"The node working directory {node.working_directory} is not the manifest root {expected.get('root')}.")
        try:
            actual = tomllib.loads(sections.get("manifest", ""))
        except tomllib.TOMLDecodeError:
            actual = {}
            problems.append("The node manifest is missing or unreadable.")
        actual_tools = {item.get("name"): item for item in actual.get("tool", [])}
        expected_tools = {item["name"]: item for item in expected.get("tool", [])}
        extra = sorted(set(actual_tools) - set(expected_tools))
        if extra:
            problems.append(f"The node manifest lists unexpected tools: {', '.join(extra)}.")
        if [actual.get(key) for key in ("format", "root", "data")] != [expected.get(key) for key in ("format", "root", "data")]:
            problems.append("The node manifest header or data entries differ from the expected manifest.")
        binaries: dict[str, str] = {}
        images: list[str] = []
        for name, tool in sorted(expected_tools.items()):
            reasons = []
            if {key: actual_tools.get(name, {}).get(key) for key in MANIFEST_KEYS} != {key: tool.get(key) for key in MANIFEST_KEYS}:
                reasons.append("node manifest entry differs")
            if tool.get("binary"):
                hashes = [line.split()[0] for line in sections.get(f"sha {name}", "").splitlines() if line.strip()]
                if hashes != [tool["sha256"], tool.get("link_sha256") or tool["sha256"]]:
                    reasons.append("installed file hash differs")
                version = sections.get(f"ver {name}", "")
                if not re.search(tool["signature"], version):
                    reasons.append("version output does not match its signature")
                if not reasons:
                    binaries[tool["binary"]] = version[:2048]
                    result.available_tools[name] = next((line.strip() for line in version.splitlines() if line.strip()), "")[:160]
            if tool.get("image"):
                pinned = f"{image_repository(tool['image'])}@{tool['digest']}"
                if pinned not in sections.get(f"img {name}", ""):
                    reasons.append("image is not present at its pinned digest")
                if not reasons:
                    images += [tool["image"], f"{tool['image']}@{tool['digest']}"]
                    result.available_tools[name] = f"{tool['image']}@{tool['digest']}"
            if reasons:
                result.missing_tools.append(name)
                problems.append(f"{name}: {'; '.join(reasons)}.")
        for item in expected.get("data", []):
            if sections.get(f"data {item['name']}", "").strip() != "present":
                problems.append(f"Data {item['name']} is missing at {item['path']}.")
        node.binaries, node.images = binaries, images
        return problems

    @staticmethod
    def _finish(node: ExecutionNode, result: NodeHealthResult, status: NodeStatus) -> NodeHealthResult:
        node.available_tools = dict(result.available_tools)
        node.missing_tools = list(result.missing_tools)
        node.last_health_check = result.to_json()
        node.status = status
        node.health_history = [*node.health_history, health_entry(result, status)][-HEALTH_HISTORY:]
        if status is not NodeStatus.READY:
            node.binaries, node.images = {}, []
        if result.available_tools and not node.allowed_tools:
            node.allowed_tools = sorted(result.available_tools)
        return result


def health_entry(result: NodeHealthResult, status: NodeStatus) -> dict[str, Any]:
    return {"at": result.checked_at, "ok": result.ok, "status": status.value,
            "available_tools": sorted(result.available_tools), "missing_tools": list(result.missing_tools),
            "warnings": list(result.warnings)[:10]}


def _history_entry(entry: dict[str, Any]) -> dict[str, Any]:
    # Entries saved before 0.7.0's console UI named the time checked_at.
    data = dict(entry)
    if "checked_at" in data:
        data["at"] = data.pop("checked_at")
    return data


def execution_node_from_json(item: dict[str, Any]) -> ExecutionNode:
    return ExecutionNode(
        id=item["id"],
        name=item["name"],
        runner_type=RunnerType(item.get("runner_type", RunnerType.VMWARE_SSH.value)),
        address=item.get("address", ""),
        username=item.get("username", ""),
        os_label=item.get("os_label", "Kali Linux"),
        working_directory=item.get("working_directory", "/home/kali/redteam-ai"),
        allowed_tools=list(item.get("allowed_tools", [])),
        available_tools=dict(item.get("available_tools", {})),
        missing_tools=list(item.get("missing_tools", [])),
        last_health_check=dict(item.get("last_health_check", {})),
        health_check=item.get("health_check", "whoami && hostname"),
        max_runtime_seconds=int(item.get("max_runtime_seconds", 300)),
        status=NodeStatus(item.get("status", NodeStatus.PLANNED.value)),
        notes=item.get("notes", ""),
        port=int(item.get("port", 22)),
        identity_file=item.get("identity_file", ""),
        known_hosts_file=item.get("known_hosts_file", ""),
        data_root=item.get("data_root", f"{DEFAULT_ROOT}/data"),
        binaries=dict(item.get("binaries", {})),
        images=list(item.get("images", [])),
        run_user=item.get("run_user", ""),
        health_history=[_history_entry(entry) for entry in item.get("health_history", [])][-HEALTH_HISTORY:],
    )


def execution_run_from_json(item: dict[str, Any]) -> dict[str, Any]:
    """A run of the free-form runner removed in 0.7.0, kept as its plain record so older engagements load intact."""
    return dict(item)
