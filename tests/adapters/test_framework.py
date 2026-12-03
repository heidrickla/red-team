import json
import os
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.adapters.base import Field, FieldKind, normalize_field
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.inventory import Asset, AssetType, Service
from redteam_ai_toolkit.live_tools import LiveTools, tool_capability
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.tools import default_tools
from redteam_ai_toolkit.web import stop_engagement_actions

PYTHON = Binary(sys.executable, ("--version",), r"Python \d")
# Stands in for nmap: answers --version, records its cwd and environment, writes XML naming an extra host.
FAKE_NMAP = r'''
import json, os, sys
from pathlib import Path
here = Path(__file__).parent
mode = "version" if "--version" in sys.argv else "run"
(here / f"env-{mode}.json").write_text(json.dumps(sorted(os.environ)), encoding="utf-8")
if mode == "version":
    print(os.environ.get("FAKE_BANNER") or (here / "banner.txt").read_text(encoding="utf-8"))
    sys.exit(0)
target = sys.argv[-1]
output = sys.argv[sys.argv.index("-oX") + 1]
Path("cwd.txt").write_text(os.getcwd(), encoding="utf-8")
hosts = [target, "192.0.2.9"]
body = "".join(f'<host><address addr="{h}"/><ports><port portid="443" protocol="tcp"><state state="open"/>'
               f'<service name="https"/></port></ports></host>' for h in hosts)
Path(output).write_text(f"<nmaprun>{body}</nmaprun>", encoding="utf-8")
'''


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("Framework test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32", "192.0.2.0/24"]
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    return LiveTools(workspace)


def install_fake_nmap(directory: Path, monkeypatch, banner: str) -> Path:
    directory.mkdir()
    script = directory / "fake_nmap.py"
    script.write_text(FAKE_NMAP, encoding="utf-8")
    (directory / "banner.txt").write_text(banner, encoding="utf-8")
    if sys.platform == "win32":
        program = directory / "nmap.cmd"
        program.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        program = directory / "nmap"
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        program.chmod(0o755)
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
    return directory


@pytest.fixture
def fake_nmap(tmp_path, monkeypatch):
    return install_fake_nmap(tmp_path / "bin", monkeypatch, "Nmap version 7.95 ( https://nmap.org )")


def use_process(monkeypatch, spec: ProcessSpec) -> None:
    """Swap the nmap run adapter's process for a test program; validation, scope and lifecycle stay real."""
    monkeypatch.setitem(adapters.registry(), ("nmap", "run"),
                        replace(adapters.adapter("nmap", "run"), processes=lambda job: (spec,)))


def wait_status(lab, job_id, statuses, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = lab.get(job_id)
        if job["status"] in statuses:
            return job
        time.sleep(0.05)
    pytest.fail(f"Expected {statuses}; last state: {lab.get(job_id)['status']}")


def test_nmap_argv_relative_output_runs_in_run_dir(lab, fake_nmap):
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    (argv,) = job["argv"]
    assert Path(argv[0]).parent == fake_nmap
    assert argv[argv.index("-oX") + 1] == "nmap.xml"
    assert not any(str(lab.workspace) in item for item in argv[1:])
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    run_dir = lab._path(job["id"]).parent
    assert Path((run_dir / "cwd.txt").read_text(encoding="utf-8")).resolve() == run_dir.resolve()
    assert result["files"] == ["result.json", "nmap.xml"]
    assert result["outputs"]["nmap.xml"]["bytes"] == (run_dir / "nmap.xml").stat().st_size
    assert result["result"]["steps"][0]["exit_code"] == 0


def test_parsed_results_outside_targets_dropped(lab, fake_nmap):
    engagement = load_engagement(lab.workspace)
    engagement.attack_surface.assets.append(Asset("AST-0001", "Other host", AssetType.HOST, "192.0.2.50",
                                                  services=[Service("ssh", "tcp", 22)]))
    save_engagement(lab.workspace, engagement)
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    assets = {asset.address: asset for asset in load_engagement(lab.workspace).attack_surface.assets}
    # The tool reported 192.0.2.9 too; it is in scope but not this run's target, so it is not recorded.
    assert set(assets) == {"192.0.2.50", "127.0.0.1"}
    assert [service.port for service in assets["192.0.2.50"].services] == [22]
    assert [service.port for service in assets["127.0.0.1"].services] == [443]
    assert result["result"]["dropped_outside_targets"] == 2


def test_capability_requires_binary_signature(tmp_path, monkeypatch, lab):
    # A different program answering to the tool's name, as Python's httpx CLI does for ProjectDiscovery's.
    install_fake_nmap(tmp_path / "impostor", monkeypatch, "httpx 0.27.0 (Python HTTP client)")
    assert tool_capability("nmap")["run_ready"] is False
    with pytest.raises(ValueError, match="not the expected program"):
        lab.prepare("nmap", target="127.0.0.1", ports="443")
    genuine = install_fake_nmap(tmp_path / "genuine", monkeypatch, "Nmap version 7.95 ( https://nmap.org )")
    capability = tool_capability("nmap")
    assert capability["run_ready"] is True and Path(capability["executable"]).parent == genuine


def test_subprocess_env_is_allowlisted(lab, fake_nmap, monkeypatch):
    monkeypatch.setenv("REDTEAM_HOSTED_API_KEY", "not-for-tools")
    monkeypatch.setenv("OPENAI_API_KEY", "not-for-tools")
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    assert lab.start(job["id"], background=False)["status"] == "completed"
    for mode in ("version", "run"):
        seen = {name.upper() for name in json.loads((fake_nmap / f"env-{mode}.json").read_text(encoding="utf-8"))}
        assert "PATH" in seen
        assert not {"REDTEAM_HOSTED_API_KEY", "OPENAI_API_KEY"} & seen, mode


# The parent starts a child that writes a heartbeat; a tree kill must stop both.
TREE = r'''
import subprocess, sys, time
child = "import time\nfor _ in range(300):\n    open('heartbeat.txt', 'a').write('.')\n    time.sleep(0.05)"
subprocess.Popen([sys.executable, "-c", child])
time.sleep(15)
'''


def test_stop_kills_process_tree(lab, monkeypatch):
    use_process(monkeypatch, ProcessSpec(("-c", TREE), binary=PYTHON, timeout=60))
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    lab.start(job["id"])
    heartbeat = lab._path(job["id"]).parent / "heartbeat.txt"
    deadline = time.monotonic() + 10
    while not heartbeat.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert heartbeat.exists()
    stop_engagement_actions(lab.workspace)
    assert wait_status(lab, job["id"], {"cancelled", "failed"})["status"] == "cancelled"
    time.sleep(0.5)
    size = heartbeat.stat().st_size
    time.sleep(1.0)
    assert heartbeat.stat().st_size == size, "the child process outlived Stop"
    assert not load_engagement(lab.workspace).evidence


WRITER = r'''
import time
open("nmap.xml", "w").write("x" * 65536)
time.sleep(12)
'''


def test_output_cap_covers_every_declared_output(lab, monkeypatch):
    use_process(monkeypatch, ProcessSpec(("-c", WRITER), binary=PYTHON, outputs=(Output("nmap.xml", cap=4096),), timeout=30))
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    started = time.monotonic()
    lab.start(job["id"])
    result = wait_status(lab, job["id"], {"failed", "completed", "cancelled"}, timeout=8)
    assert result["status"] == "failed"
    assert "nmap.xml" in result["error"] and "size limit" in result["error"]
    assert time.monotonic() - started < 8
    assert not load_engagement(lab.workspace).evidence


def test_every_catalog_entry_declares_an_action_and_adapters_match_it():
    tools = {tool.name: tool for tool in default_tools()}
    assert len(tools) == 34
    assert all(tool.actions and set(tool.actions) <= {"run", "import"} for tool in tools.values())
    for (tool, action), adapter in adapters.registry().items():
        assert action in tools[tool].actions and adapter.tool == tool and adapter.action == action
    assert {tool for tool, _ in adapters.registry()} >= {"tcp-connect", "http-inspect", "tls-inspect", "file-hash", "nmap"}


def test_every_catalog_entry_declares_exactly_its_adapters():
    implemented: dict[str, set[str]] = {}
    for tool, action in adapters.registry():
        implemented.setdefault(tool, set()).add(action)
    mismatched = {tool.name: (sorted(tool.actions), sorted(implemented.get(tool.name, set())))
                  for tool in default_tools() if set(tool.actions) != implemented.get(tool.name, set())}
    assert mismatched == {}, "catalog (declared, implemented) actions differ"
    assert len(default_tools()) == len({tool.name for tool in default_tools()}) == len(implemented)


@pytest.mark.parametrize("value", ["auditor", "svc_backup.01", "WS01$", "a", "x" * 64, "x" * 63 + "$"])
def test_account_field_accepts_plain_account_names(value):
    field = Field("username", FieldKind.ACCOUNT, "Account")
    assert normalize_field(field, value, Engagement("t", "Avery"), None) == (value, [])


@pytest.mark.parametrize("value", ["", "auditor@corp.example", "auditor:Winter2026!", "corp\\auditor", "two words",
                                   "-p", "x" * 65, "x" * 64 + "$", "$", "WS01$$", "auditor%secret", "naïve"])
def test_account_field_refuses_credential_forms_and_oversized_names(value):
    field = Field("username", FieldKind.ACCOUNT, "Account")
    with pytest.raises(ValueError):
        normalize_field(field, value, Engagement("t", "Avery"), None)


def test_native_runs_refuse_execution_nodes(lab):
    with pytest.raises(ValueError, match="registered execution node"):
        lab.prepare("tcp-connect", node_id="EXN-0001", target="127.0.0.1")
