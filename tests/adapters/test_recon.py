import json
import os
import socket
import sys
from pathlib import Path

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.live_tools import LiveTools, tool_capability
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

FIXTURE = Path(__file__).parent / "fixtures" / "subfinder" / "subfinder.json"
# Stands in for subfinder: answers -version, records its argv, copies the fixture to the -o path.
FAKE = r'''
import json, shutil, sys
from pathlib import Path
here = Path(__file__).parent
if "-version" in sys.argv:
    print("[INF] Current Version: v2.17.0", file=sys.stderr)
    sys.exit(0)
(here / "argv.json").write_text(json.dumps(sys.argv[1:]), encoding="utf-8")
shutil.copy(FIXTURE_PATH, sys.argv[sys.argv.index("-o") + 1])
'''


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("Recon test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["domain:lab.example"]
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    return LiveTools(workspace)


@pytest.fixture
def fake_subfinder(tmp_path, monkeypatch):
    directory = tmp_path / "bin"
    directory.mkdir()
    script = directory / "fake_subfinder.py"
    script.write_text(FAKE.replace("FIXTURE_PATH", repr(str(FIXTURE))), encoding="utf-8")
    if sys.platform == "win32":
        program = directory / "subfinder.cmd"
        program.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        program = directory / "subfinder"
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        program.chmod(0o755)
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
    return directory


def test_run_records_hostnames_and_sources(lab, fake_subfinder, monkeypatch):
    def no_dns(*args, **kwargs):
        raise AssertionError("the console resolved a name")

    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr"):
        monkeypatch.setattr(socket, name, no_dns)
    job = lab.prepare("subfinder", domain="LAB.example")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    assets = {asset.address: asset for asset in load_engagement(lab.workspace).attack_surface.assets}
    assert set(assets) == {"www.lab.example", "api.lab.example", "lab.example", "legacy.lab.example"}
    assert all(isinstance(address, str) for address in assets)
    assert assets["www.lab.example"].tags == ["subfinder", "alienvault", "crtsh", "hackertarget"]
    assert assets["legacy.lab.example"].tags == ["subfinder", "urlscan"]
    summary = result["result"]
    assert summary["hostnames"] == 4 and summary["assets_added"] == 4 and summary["lines_set_aside"] == 3
    assert summary["by_source"]["crtsh"] == 2 and summary["truncated"] is False
    assert result["outputs"]["subfinder.json"]["bytes"] == FIXTURE.stat().st_size
    assert load_engagement(lab.workspace).attack_surface.discovery_notes[0].source == "subfinder"


def test_argv_is_passive_and_bounded(lab, fake_subfinder):
    job = lab.prepare("subfinder", domain="lab.example", sources="crtsh")
    (argv,) = job["argv"]
    flags = argv[1:]
    assert Path(argv[0]).parent == fake_subfinder
    assert flags[flags.index("-d") + 1] == "lab.example" and flags[flags.index("-o") + 1] == "subfinder.json"
    assert flags[flags.index("-s") + 1] == "crtsh"
    for bounded in ("-timeout", "-max-time", "-rate-limit"):
        assert bounded in flags
    forbidden = {"-active", "-nW", "-pc", "-provider-config", "-config", "-r", "-rL", "-all", "-dL", "-proxy"}
    assert not forbidden & set(flags)
    assert not any(str(lab.workspace) in item for item in flags)
    lab.start(job["id"], background=False)
    assert "-s" in json.loads((fake_subfinder / "argv.json").read_text(encoding="utf-8"))


def test_default_run_names_no_sources(lab, fake_subfinder):
    (argv,) = lab.prepare("subfinder", domain="lab.example")["argv"]
    assert "-s" not in argv


def test_unscoped_domain_refused(lab, fake_subfinder):
    with pytest.raises(PermissionError, match="outside the authorized domain scope"):
        lab.prepare("subfinder", domain="other.example")
    with pytest.raises(PermissionError):
        lab.prepare("subfinder", domain="notlab.example")
    assert lab.prepare("subfinder", domain="corp.lab.example")["options"]["domain"] == "corp.lab.example"


def test_inputs_are_typed(lab, fake_subfinder):
    with pytest.raises(ValueError, match="one of"):
        lab.prepare("subfinder", domain="lab.example", sources="shodan; rm")
    with pytest.raises(ValueError, match="Unknown tool options"):
        lab.prepare("subfinder", domain="lab.example", active="1")
    with pytest.raises(ValueError):
        lab.prepare("subfinder", domain="-silent")


def test_hosts_outside_the_domain_are_not_recorded(lab, fake_subfinder):
    job = lab.prepare("subfinder", domain="api.lab.example")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    assert {a.address for a in load_engagement(lab.workspace).attack_surface.assets} == {"api.lab.example"}


def test_capability_needs_the_signature(tmp_path, monkeypatch):
    other = tmp_path / "other"
    other.mkdir()
    program = other / ("subfinder.cmd" if sys.platform == "win32" else "subfinder")
    program.write_text("@echo off\r\necho something else\r\n" if sys.platform == "win32" else "#!/bin/sh\necho something else\n",
                       encoding="utf-8")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", str(other) + os.pathsep + os.environ["PATH"])
    assert tool_capability("subfinder")["run_ready"] is False


def test_catalog_declares_run_only():
    assert adapters.adapter("subfinder", "run").remote
    assert ("subfinder", "import") not in adapters.registry()
