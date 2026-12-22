from pathlib import Path

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.execution_nodes import (
    ExecutionNode,
    NodeStatus,
    RunnerType,
)
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.web import handle_chat_message


def test_cli_adds_node_pins_its_host_key_and_lists_it(tmp_path: Path, capsys) -> None:
    workspace = tmp_path / "engagement"
    main(["init-engagement", str(workspace), "--name", "Demo Lab", "--operator", "Avery"])
    key = tmp_path / "id_ed25519"
    key.write_text("placeholder key file", encoding="utf-8")
    scan = tmp_path / "keyscan.txt"
    scan.write_text(f"# 192.0.2.10:2201 SSH-2.0-OpenSSH_9.6\n192.0.2.10 {HOST_KEY}\n", encoding="utf-8")
    base = {"--name": "lab-node-01", "--address": "192.0.2.10", "--user": "redteam", "--port": "2201",
            "--identity-file": str(key), "--host-key-file": str(scan)}

    def add(**changes: str) -> int:
        options = {**base, **{f"--{name.replace('_', '-')}": value for name, value in changes.items()}}
        return main(["add-node", str(workspace), *[part for pair in options.items() for part in pair]])

    assert add() == 0
    node = load_engagement(workspace).execution_nodes[0]
    assert node.runner_type is RunnerType.SSH and node.status is NodeStatus.PLANNED and node.port == 2201
    assert Path(node.known_hosts_file).read_text(encoding="utf-8") == f"[192.0.2.10]:2201 {HOST_KEY}\n"
    assert node.identity_file == str(key.resolve())
    assert (node.working_directory, node.data_root) == ("/opt/redteam", "/opt/redteam/data")
    assert load_engagement(workspace).audit_log[-1]["action"] == "add-node"
    capsys.readouterr()
    main(["list-nodes", str(workspace)])
    assert "EXN-0001\tlab-node-01\tredteam@192.0.2.10:2201\tplanned\thost key pinned" in capsys.readouterr().out

    for bad in ({"address": "node.lab"}, {"user": "Root!"}, {"port": "0"}, {"root": "relative/path"},
                {"identity_file": str(tmp_path / "missing")}, {"host_key_file": str(key)}):
        assert add(**bad) == 1, bad
        assert "error" in capsys.readouterr().out
    assert len(load_engagement(workspace).execution_nodes) == 1


def test_chat_add_kali_and_plan_exec_are_retired(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    add_response = handle_chat_message(tmp_path, "/add-kali 203.0.113.20 kali-lab-01")
    plan_response = handle_chat_message(tmp_path, "/plan-exec EXN-0001 nmap -sV 203.0.113.5")
    engagement = load_engagement(tmp_path)

    # A node without a pinned host key could never run; nodes are added with one.
    assert add_response.mode == "retired" and "redteam-ai setup" in add_response.summary
    assert plan_response.mode == "retired" and "/prepare-tool" in plan_response.summary
    assert engagement.execution_nodes == []


# --- Execution-node model (0.7.0) -------------------------------------------------------------

import hashlib  # noqa: E402
import io  # noqa: E402
import tarfile  # noqa: E402
import tomllib  # noqa: E402
import zipfile  # noqa: E402
from dataclasses import replace  # noqa: E402

import pytest  # noqa: E402
from ssh_fakes import HOST_KEY, NODE_DIR, load_node_tools  # noqa: E402

from redteam_ai_toolkit.execution_nodes import (  # noqa: E402
    execution_node_from_json,
    execution_run_from_json,
    node_path_allowed,
    pin_host_key,
)

FIXTURES = Path(__file__).parent / "fixtures" / "node_tools"


def test_older_records_load_without_the_removed_runner() -> None:
    legacy = {"id": "RUN-0001", "node_id": "EXN-0001", "command": "whoami", "decision": "caution", "status": "completed"}
    assert execution_run_from_json(legacy) == legacy
    node = execution_node_from_json({"id": "EXN-0001", "name": "n", "runner_type": "ssh",
                                     "health_history": [{"checked_at": "2026-11-01T00:00:00Z", "ok": True, "status": "ready"}]})
    assert node.health_history == [{"at": "2026-11-01T00:00:00Z", "ok": True, "status": "ready"}]


def test_ssh_node_fields_survive_json_and_host_key_is_pinned_under_engagement(tmp_path: Path) -> None:
    node = ExecutionNode(id="EXN-0002", name="lab-node-01", runner_type=RunnerType.SSH, address="192.0.2.10",
                         username="redteam", identity_file="C:/keys/id_ed25519")
    path = pin_host_key(tmp_path, node, f"{HOST_KEY} redteam@seed")
    assert path == tmp_path.resolve() / "execution-nodes" / "EXN-0002" / "known_hosts"
    assert path.read_text(encoding="utf-8") == f"192.0.2.10 {HOST_KEY}\n"
    node.binaries, node.images, node.run_user = {"nuclei": "Nuclei Engine Version: v3.11.1"}, ["img:1"], "1000:1000"
    loaded = execution_node_from_json(node.to_json())
    assert loaded == node
    assert loaded.working_directory == "/opt/redteam" and loaded.data_root == "/opt/redteam/data"
    for bad in ("ssh-ed25519 not base64!", "ssh-ed25519 AAAA", HOST_KEY.replace("ssh-ed25519", "ssh-rsa"), "ssh-dss AAAA"):
        with pytest.raises(ValueError, match="public host key"):
            pin_host_key(tmp_path, node, bad)
    with pytest.raises(ValueError, match="IP literal"):
        pin_host_key(tmp_path, replace(node, address="node.lab"), HOST_KEY)


def test_node_path_allowed_only_under_data_root() -> None:
    node = ExecutionNode(id="EXN-0001", name="n", runner_type=RunnerType.SSH)
    assert node_path_allowed(node, "/opt/redteam/data/nuclei-templates/http")
    assert node_path_allowed(node, "/opt/redteam/data")
    for value in ("/opt/redteam/database", "/opt/redteam/data/../runs", "relative/data", "/etc/passwd"):
        assert not node_path_allowed(node, value), value


def test_provisioner_reader_parses_fixture_pins() -> None:
    node_tools = load_node_tools()
    pins = {pin.name: pin for pin in node_tools.load_pins(FIXTURES, "/opt/redteam")}
    assert sorted(pins) == ["fakeimage", "fakepip", "fakescan"]
    scan = pins["fakescan"]
    assert scan.downloads == (node_tools.Data("fake-templates", "v2.0.0", "/opt/redteam/data/fake-templates",
                                              "https://example.invalid/fake-templates/v2.0.0.tar.gz", "d" * 64),)
    assert scan.commands == (("fakescan", "db", "update"), ("fakescan", "db", "verify"))
    assert scan.notes == ("profiles are configured by the node operator; the provisioner never writes them",)
    assert pins["fakepip"].package == "FakePip"
    assert pins["fakeimage"].digest.startswith("sha256:") and pins["fakeimage"].binary == ""


def test_provisioner_reader_accepts_every_shipped_pin() -> None:
    node_tools = load_node_tools()
    pins = node_tools.load_pins(NODE_DIR / "tools", "/opt/redteam")
    assert {"naabu", "httpx", "nuclei", "ffuf", "owasp-zap", "trivy", "testssl", "sslyze"} <= {pin.name for pin in pins}


@pytest.mark.parametrize("change, message", [
    ('install = "github-release"', 'install = "curl-pipe"'),
    ('url = "https://example.invalid/fakescan_1.0.0_linux_amd64.tar.gz"', 'url = "http://example.invalid/f.tar.gz"'),
    (f'sha256 = "{"c" * 64}"', 'sha256 = "abc"'),
    ('signature = "fakescan 1\\\\.0\\\\.0"', 'signature = ""'),
    ('binary = "fakescan"', 'binary = "../fakescan"'),
    ("/opt/redteam/data/fake-templates", "/etc/fake-templates"),
    ("fakescan db verify", "rm -rf /"),
])
def test_provisioner_reader_refuses_bad_pins(tmp_path: Path, change: str, message: str) -> None:
    node_tools = load_node_tools()
    text = (FIXTURES / "fakescan.toml").read_text(encoding="utf-8")
    assert change in text
    (tmp_path / "fakescan.toml").write_text(text.replace(change, message), encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid tool pins"):
        node_tools.load_pins(tmp_path, "/opt/redteam")


def _release(tmp_path: Path) -> Path:
    archive = tmp_path / "release" / "fakescan_1.0.0_linux_amd64.tar.gz"
    archive.parent.mkdir(parents=True)
    with tarfile.open(archive, "w:gz") as bundle:
        for name, data in (("fakescan_1.0.0/README.md", b"readme"), ("fakescan_1.0.0/fakescan", b"#!/bin/sh\necho fakescan 1.0.0\n")):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o755
            bundle.addfile(info, io.BytesIO(data))
    return archive


def test_provisioner_installs_release_verifies_and_records_hashes(tmp_path: Path, monkeypatch) -> None:
    node_tools = load_node_tools()
    archive = _release(tmp_path)
    pin = replace(node_tools.load_pin(FIXTURES / "fakescan.toml", "/opt/redteam"), url=archive.as_uri(), downloads=(),
                  commands=(), sha256=hashlib.sha256(archive.read_bytes()).hexdigest())
    monkeypatch.setattr(node_tools, "place", lambda link, target, wrapper: link.write_bytes(target.read_bytes()))
    monkeypatch.setattr(node_tools.Installer, "verify", lambda self, pin, link: None)
    monkeypatch.setattr(node_tools.Installer, "capture_help", lambda self, pin: None)
    root = tmp_path / "root"
    installer = node_tools.Installer(root, "", schemes=("file",))
    result = installer.install([pin], with_docker=False)
    assert result.failures == []
    (entry,) = result.entries
    binary = root / "tools" / "fakescan" / "1.0.0" / "fakescan_1.0.0" / "fakescan"
    assert entry["path"] == str(binary) and entry["link"] == str(root / "bin" / "fakescan")
    assert entry["sha256"] == hashlib.sha256(binary.read_bytes()).hexdigest() == entry["link_sha256"]
    assert entry["source_sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = tomllib.loads(node_tools.write_manifest(root, result).read_text(encoding="utf-8"))
    assert manifest["format"] == 1 and manifest["root"] == str(root)
    assert manifest["tool"] == [entry]

    # Idempotent: the cached download and unpacked tree are reused; the manifest is byte-identical.
    first = (root / "node_manifest.toml").read_bytes()
    archive.unlink()
    again = installer.install([pin], with_docker=False)
    assert again.failures == [] and again.entries == [entry]
    assert node_tools.write_manifest(root, again).read_bytes() == first

    pinned = replace(pin, sha256="0" * 64, version="1.0.1")
    archive = _release(tmp_path / "second")
    failed = installer.install([replace(pinned, url=archive.as_uri())], with_docker=False)
    assert failed.entries == [] and "is not the pinned" in failed.failures[0]
    assert not (root / "cache" / "fakescan" / "1.0.1" / archive.name).exists()


def test_provisioner_refuses_unsafe_archives(tmp_path: Path) -> None:
    node_tools = load_node_tools()
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("../escape", b"x")
    with pytest.raises(ValueError, match="unsafe member"):
        node_tools.unpack(archive, tmp_path / "out", "x")
    assert not (tmp_path / "escape").exists()
    with pytest.raises(ValueError, match="only https"):
        node_tools.download("http://example.invalid/x", tmp_path / "x", "0" * 64)
