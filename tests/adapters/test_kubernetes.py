import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from redteam_ai_toolkit import live_tools
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.execution_nodes import ExecutionNode, NodeStatus, RunnerType
from redteam_ai_toolkit.adapters.kubernetes import import_kube_bench_json
from redteam_ai_toolkit.executors import LocalExecutor
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

FIXTURE = Path(__file__).parent / "fixtures" / "kube-bench" / "kube-bench.json"
NODE_NAME = "k8s-worker-1"
# Stands in for kube-bench: answers `version`, records argv and cwd, writes the fixture to --outputfile.
FAKE_KUBE_BENCH = r'''
import json, os, shutil, sys
from pathlib import Path
here = Path(__file__).parent
if sys.argv[1:2] == ["version"]:
    print("0.16.0")
    sys.exit(0)
Path("argv.json").write_text(json.dumps(sys.argv[1:]), encoding="utf-8")
Path("cwd.txt").write_text(os.getcwd(), encoding="utf-8")
if (here / "no-kubelet").exists():
    sys.stderr.write("W1107 12:26:21.964910   50271 util.go:350] \nUnable to find the programs kubectl or kubelet in the PATH.\n")
shutil.copy(here / "kube-bench.json", sys.argv[sys.argv.index("--outputfile") + 1])
'''


class NodeExecutor(LocalExecutor):
    """Runs locally but reports the host name an execution node would."""

    host = NODE_NAME


@pytest.fixture
def lab(tmp_path, monkeypatch):
    engagement = Engagement("Kube test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.rules_of_engagement.allowed_assets = [f"k8s-node:{NODE_NAME}"]
    engagement.execution_nodes.append(ExecutionNode("EXN-0001", NODE_NAME, RunnerType.SSH, status=NodeStatus.READY))
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    monkeypatch.setattr(live_tools, "executor_for", lambda node: NodeExecutor())
    return LiveTools(workspace)


@pytest.fixture
def fake_kube_bench(tmp_path, monkeypatch):
    directory = tmp_path / "bin"
    directory.mkdir()
    script = directory / "fake_kube_bench.py"
    script.write_text(FAKE_KUBE_BENCH, encoding="utf-8")
    shutil.copy(FIXTURE, directory / "kube-bench.json")
    if sys.platform == "win32":
        (directory / "kube-bench.cmd").write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        program = directory / "kube-bench"
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        program.chmod(0o755)
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
    return directory


def expected_summary() -> dict:
    return {"benchmark": "cis-1.9", "detected_version": "1.29", "controls": 1, "tests": 2, "checks": 6,
            "pass": 2, "fail": 2, "warn": 1, "info": 1}


def check_summary(summary: dict) -> None:
    assert {key: summary[key] for key in expected_summary()} == expected_summary()
    assert summary["failed_checks"] == [
        {"id": "4.1.5", "text": "Ensure that the --kubeconfig kubelet.conf file permissions are set to 600 or more restrictive (Automated)"},
        {"id": "4.2.2", "text": "Ensure that the --authorization-mode argument is not set to AlwaysAllow (Automated)"},
    ]
    assert summary["control_summaries"] == [{"id": "4", "text": "Worker Node Security Configuration", "node_type": "node",
                                             "pass": 2, "fail": 2, "warn": 1, "info": 1}]


def run_and_get(lab, **options) -> dict:
    job = lab.prepare("kube-bench", node_id="EXN-0001", node=NODE_NAME, **options)
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    return result


def test_run_on_the_executing_node_publishes_the_summary(lab, fake_kube_bench):
    job = lab.prepare("kube-bench", node_id="EXN-0001", node=NODE_NAME, targets="master", benchmark="cis-1.9")
    (argv,) = job["argv"]
    assert Path(argv[0]).parent == fake_kube_bench
    assert argv[1:] == ["run", "--targets", "master", "--benchmark", "cis-1.9", "--json", "--outputfile", "kube-bench.json",
                        "--noremediations", "--nosummary"]
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    run_dir = lab._path(job["id"]).parent
    assert Path((run_dir / "cwd.txt").read_text(encoding="utf-8")).resolve() == run_dir.resolve()
    assert result["files"] == ["result.json", "kube-bench.json"]
    summary = result["result"]["import_summary"]
    check_summary(summary)
    assert result["result"]["node"] == NODE_NAME
    evidence = load_engagement(lab.workspace).evidence[-1]
    assert "4.2.2" in evidence.content and "AlwaysAllow" in evidence.content
    engagement = load_engagement(lab.workspace)
    assert not engagement.findings and not engagement.attack_surface.assets


def test_defaults_detect_the_benchmark_and_target_the_node(lab, fake_kube_bench):
    (argv,) = lab.prepare("kube-bench", node_id="EXN-0001", node=NODE_NAME)["argv"]
    assert "--benchmark" not in argv and argv[argv.index("--targets") + 1] == "node"


def test_argv_carries_no_config_path(lab, fake_kube_bench):
    (argv,) = lab.prepare("kube-bench", node_id="EXN-0001", node=NODE_NAME)["argv"]
    assert not {"--config", "--config-dir", "-D"} & set(argv)
    assert not any("/" in item or "\\" in item or ".yaml" in item for item in argv[1:])


def test_unscoped_node_is_refused(lab, fake_kube_bench):
    with pytest.raises(Exception, match="scope"):
        lab.prepare("kube-bench", node_id="EXN-0001", node="k8s-worker-2")


def test_node_that_is_not_the_executing_node_is_refused(lab, fake_kube_bench):
    engagement = load_engagement(lab.workspace)
    engagement.rules_of_engagement.allowed_assets.append("k8s-node:k8s-worker-2")
    save_engagement(lab.workspace, engagement)
    with pytest.raises(ValueError, match="node it runs on"):
        lab.prepare("kube-bench", node_id="EXN-0001", node="k8s-worker-2")


def test_run_without_an_execution_node_is_refused(lab, fake_kube_bench, monkeypatch):
    monkeypatch.setattr(live_tools, "executor_for", lambda node: LocalExecutor())
    with pytest.raises(ValueError, match="node it runs on"):
        lab.prepare("kube-bench", node=NODE_NAME)


@pytest.mark.parametrize("options", [{"targets": "kubelet"}, {"benchmark": "cis-9.9"}, {"benchmark": "../cfg"}])
def test_choices_are_bounded(lab, fake_kube_bench, options):
    with pytest.raises(ValueError, match="one of"):
        lab.prepare("kube-bench", node_id="EXN-0001", node=NODE_NAME, **options)


def test_undeclared_options_are_refused(lab, fake_kube_bench):
    for name in ("config_dir", "config"):
        with pytest.raises(ValueError, match="Unknown tool options"):
            lab.prepare("kube-bench", node_id="EXN-0001", node=NODE_NAME, **{name: "/etc"})


def test_import_of_the_fixture_gives_the_same_evidence(lab, fake_kube_bench):
    ran = run_and_get(lab)["result"]["import_summary"]
    job = lab.prepare("kube-bench", "import", path=str(FIXTURE))
    imported = lab.start(job["id"], background=False)
    assert imported["status"] == "completed", imported["error"]
    assert imported["result"]["import_summary"] == ran
    check_summary(imported["result"]["import_summary"])


def test_import_refuses_a_file_that_is_not_a_report(lab, tmp_path):
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"results": []}), encoding="utf-8")
    job = lab.prepare("kube-bench", "import", path=str(other))
    assert lab.start(job["id"], background=False)["status"] == "failed"


def test_older_reports_without_totals_are_read(tmp_path):
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps(json.loads(FIXTURE.read_text(encoding="utf-8"))["Controls"]), encoding="utf-8")
    check_summary(import_kube_bench_json(None, legacy))


def test_a_host_without_kubelet_fails_with_the_reason(lab, fake_kube_bench):
    # Measured on a plain Ubuntu node: kube-bench exits 0, assumes 1.18 and reports FAILs for files that do not exist.
    (fake_kube_bench / "no-kubelet").touch()
    job = lab.prepare("kube-bench", node_id="EXN-0001", node=NODE_NAME)
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed" and "not a Kubernetes node" in result["error"]
    engagement = load_engagement(lab.workspace)
    assert not engagement.evidence and not engagement.findings
