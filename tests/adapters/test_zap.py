import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.adapters import zap
from redteam_ai_toolkit.live_tools import LiveTools, tool_capability
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import save_engagement

FIXTURE = Path(__file__).parent / "fixtures" / "zap" / "zap.json"
# Stands in for docker: answers --version; on `run` records argv and writes the fixture into the /zap/wrk mount.
FAKE_DOCKER = r'''
import json, shutil, sys
from pathlib import Path
here = Path(__file__).parent
if "--version" in sys.argv:
    print("Docker version 27.3.1, build ce12230")
    sys.exit(0)
argv = sys.argv[1:]
(here / "argv.json").write_text(json.dumps(argv), encoding="utf-8")
mount = argv[argv.index("-v") + 1].rsplit(":/zap/wrk", 1)[0]
shutil.copy(here / "zap.json", Path(mount) / "zap.json")
(Path(mount) / "zap.html").write_text("<html></html>", encoding="utf-8")
'''


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("ZAP test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32"]
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    return LiveTools(workspace)


@pytest.fixture
def fake_docker(tmp_path, monkeypatch):
    directory = tmp_path / "bin"
    directory.mkdir()
    (directory / "fake_docker.py").write_text(FAKE_DOCKER, encoding="utf-8")
    shutil.copy(FIXTURE, directory / "zap.json")
    if sys.platform == "win32":
        (directory / "docker.cmd").write_text(f'@"{sys.executable}" "{directory / "fake_docker.py"}" %*\r\n', encoding="utf-8")
    else:
        program = directory / "docker"
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{directory / "fake_docker.py"}" "$@"\n', encoding="utf-8")
        program.chmod(0o755)
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
    return directory


def test_baseline_argv_is_bounded_and_passive(lab, fake_docker):
    job = lab.prepare("owasp-zap", origin="http://127.0.0.1:8080", minutes="3")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    argv = json.loads((fake_docker / "argv.json").read_text(encoding="utf-8"))
    assert argv[argv.index("--pull") + 1] == "never"
    assert zap.IMAGE in argv and "@sha256:" in zap.IMAGE
    script = argv.index("zap-baseline.py")
    assert argv[script - 1] == zap.IMAGE
    tail = argv[script:]
    assert tail[tail.index("-t") + 1] == "http://127.0.0.1:8080"
    assert tail[tail.index("-m") + 1] == "3"
    assert {"-I", "-s"} <= set(tail)
    # Relative report names land in the image's /zap/wrk, which is the mounted run directory.
    assert tail[tail.index("-J") + 1] == "zap.json" and tail[tail.index("-r") + 1] == "zap.html"
    assert argv[argv.index("-w") + 1] == "/zap/wrk" and argv[argv.index("-v") + 1].endswith(":/zap/wrk")
    assert tail[tail.index("-T") + 1] == str(zap.WAIT_MINUTES)
    assert not {"-a", "-j", "-z", "-c", "-u", "-n", "-U", "--auto", "--hook", "--ajax-spider"} & set(tail)
    assert "zap-full-scan.py" not in argv and "zap-api-scan.py" not in argv
    assert "--cap-drop" in argv and "--memory" in argv


def test_report_parsed_into_summary_without_findings(lab, fake_docker):
    job = lab.prepare("owasp-zap", origin="http://127.0.0.1:8080")
    assert job["steps"][0]["timeout"] == 2 * 60 + zap.STARTUP_SECONDS
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    assert result["files"] == ["result.json", "zap.json", "zap.html"]
    baseline = result["result"]["baseline"]
    assert baseline["alert_count"] == 4 and baseline["zap_version"] == "2.17.0"
    assert baseline["by_risk"] == {"High": 1, "Medium": 1, "Low": 1, "Informational": 1}
    assert [(a["plugin_id"], a["risk"], a["instances"]) for a in baseline["alerts"]] == [
        ("40012", "High", 1), ("10020", "Medium", 3), ("10021", "Low", 5), ("10027", "Informational", 1)]
    from redteam_ai_toolkit.storage import load_engagement
    assert load_engagement(lab.workspace).findings == []


def test_out_of_scope_origin_and_bad_minutes_refused(lab, fake_docker):
    with pytest.raises(PermissionError, match="outside the authorized IP scope"):
        lab.prepare("owasp-zap", origin="http://192.0.2.7:8080")
    with pytest.raises(ValueError, match="between 1 and 10"):
        lab.prepare("owasp-zap", origin="http://127.0.0.1:8080", minutes="11")
    with pytest.raises(ValueError, match="Unknown tool options"):
        lab.prepare("owasp-zap", origin="http://127.0.0.1:8080", options="-a")
    with pytest.raises(ValueError):
        lab.prepare("owasp-zap", origin="http://127.0.0.1:8080/admin")


def test_capability_depends_on_docker(monkeypatch, fake_docker):
    assert tool_capability("owasp-zap")["run_ready"] is True
    monkeypatch.setenv("PATH", str(fake_docker.parent / "empty"))
    status = tool_capability("owasp-zap")
    assert status["run_ready"] is False and "docker" in status["status"]


def test_import_summarizes_saved_report(lab):
    job = lab.prepare("owasp-zap", "import", path=str(FIXTURE))
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    assert result["result"]["import_summary"]["alert_count"] == 4


def test_catalog_declares_both_actions():
    assert adapters.actions_for("owasp-zap") == ["run", "import"]
