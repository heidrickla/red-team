import json
import sys
import time
from dataclasses import replace

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.executors import Binary, ProcessSpec
from redteam_ai_toolkit.live_tools import STOP_MARKER, LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

PYTHON = Binary(sys.executable, ("--version",), r"Python \d")
SLEEPER = r'''
import time
for _ in range(600):
    with open("heartbeat.txt", "a") as handle:
        handle.write(".")
    time.sleep(0.05)
'''


@pytest.fixture
def workspace(tmp_path):
    engagement = Engagement("CLI test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32"]
    path = tmp_path / "engagement"
    save_engagement(path, engagement)
    return path


def run(capsys, *argv: str) -> tuple[int, str]:
    capsys.readouterr()
    code = main(list(argv))
    return code, capsys.readouterr().out


def test_prepare_fields_lists_the_adapter_fields_and_prepares_nothing(workspace, capsys):
    code, out = run(capsys, "prepare", str(workspace), "nmap", "--fields")
    assert code == 0
    assert out.startswith("nmap run: runs on the console host or an execution node, and sends network traffic.")
    for item in adapters.adapter("nmap", "run").fields:
        assert f"--option {item.name}=...\t{item.label} ({item.kind.value}" in out
    code, out = run(capsys, "prepare", str(workspace), "nmap", "import", "--fields")
    assert code == 0 and "imports a saved file on the console host" in out and "--option path=" in out
    assert LiveTools(workspace).list() == []


@pytest.mark.parametrize("options, message", [
    (["--option", "target"], "key=value"),
    (["--option", "extra_args=--script x"], "has no field 'extra_args'"),
    (["--option", "ports=80", "--option", "ports=443"], "given twice"),
    (["--option", "target=192.0.2.1", "--option", "ports=80"], "outside the authorized"),
])
def test_prepare_refuses_untyped_or_out_of_scope_options(workspace, capsys, options, message):
    code, out = run(capsys, "prepare", str(workspace), "nmap", *options)
    assert code == 1 and message in json.loads(out)["error"]
    assert LiveTools(workspace).list() == []


def test_prepare_start_list_and_show_a_run(workspace, tmp_path, capsys):
    source = tmp_path / "evidence.txt"
    source.write_text("evidence", encoding="utf-8")
    code, out = run(capsys, "prepare", str(workspace), "file-hash", "--option", f"path={source}")
    job = json.loads(out)
    assert code == 0 and job["status"] == "pending" and job["node_id"] == ""
    code, out = run(capsys, "list-runs", str(workspace), "--status", "pending")
    assert out.startswith(f"{job['id']}\tpending\tfile-hash run\tconsole\t")
    code, out = run(capsys, "start", str(workspace), job["id"])
    assert code == 0 and json.loads(out)["status"] == "completed"
    code, out = run(capsys, "show-run", str(workspace), job["id"])
    assert json.loads(out)["evidence_id"]
    code, out = run(capsys, "list-runs", str(workspace), "--status", "pending")
    assert out.strip() == "No managed runs."
    code, out = run(capsys, "show-run", str(workspace), "0" * 32)
    assert code == 1 and "not found" in json.loads(out)["error"]


def test_prepare_on_an_unknown_node_is_refused(workspace, capsys):
    code, out = run(capsys, "prepare", str(workspace), "nmap", "--node", "EXN-0009",
                    "--option", "target=127.0.0.1", "--option", "ports=443")
    assert code == 1 and "execution node" in json.loads(out)["error"]


def test_stop_cancels_a_pending_run_so_it_never_starts(workspace, tmp_path, capsys):
    source = tmp_path / "evidence.txt"
    source.write_text("evidence", encoding="utf-8")
    job = LiveTools(workspace).prepare("file-hash", path=str(source))
    code, out = run(capsys, "stop", str(workspace), job["id"])
    assert code == 0 and json.loads(out)["status"] == "cancelled"
    code, out = run(capsys, "start", str(workspace), job["id"])
    assert code == 1 and "pending" in json.loads(out)["error"]
    code, out = run(capsys, "stop", str(workspace), job["id"])
    assert code == 1 and "already cancelled" in json.loads(out)["error"]
    assert load_engagement(workspace).audit_log[-1]["action"] == "tool-cancelled"
    assert not load_engagement(workspace).evidence


def test_stop_kills_a_running_run_at_its_next_checkpoint(workspace, capsys, monkeypatch):
    spec = ProcessSpec(("-c", SLEEPER), binary=PYTHON, timeout=60)
    monkeypatch.setitem(adapters.registry(), ("nmap", "run"),
                        replace(adapters.adapter("nmap", "run"), processes=lambda job: (spec,)))
    runtime = LiveTools(workspace)
    job = runtime.prepare("nmap", target="127.0.0.1", ports="443")
    runtime.start(job["id"])
    heartbeat = runtime._path(job["id"]).parent / "heartbeat.txt"
    deadline = time.monotonic() + 10
    while not heartbeat.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert heartbeat.exists()

    code, out = run(capsys, "stop", str(workspace), job["id"])
    assert code == 0 and json.loads(out)["stop_requested"] is True
    deadline = time.monotonic() + 10
    while runtime.get(job["id"])["status"] == "running" and time.monotonic() < deadline:
        time.sleep(0.05)
    stopped = runtime.get(job["id"])
    assert stopped["status"] == "cancelled" and stopped["error"] == "Stopped by the operator."
    assert (runtime._path(job["id"]).parent / STOP_MARKER).exists()
    time.sleep(0.3)
    size = heartbeat.stat().st_size
    time.sleep(0.5)
    assert heartbeat.stat().st_size == size, "the process outlived stop"
    assert not load_engagement(workspace).evidence
