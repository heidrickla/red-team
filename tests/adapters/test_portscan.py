import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.live_tools import LiveTools, tool_capability
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

FIXTURE = Path(__file__).parent / "fixtures" / "naabu" / "naabu.json"
# Stands in for naabu: answers -version, records cwd, environment and argv, copies the fixture to the -o file.
FAKE_NAABU = r'''
import json, os, shutil, sys
from pathlib import Path
here = Path(__file__).parent
mode = "version" if "-version" in sys.argv else "run"
(here / f"env-{mode}.json").write_text(json.dumps(sorted(os.environ)), encoding="utf-8")
if mode == "version":
    print(os.environ.get("FAKE_BANNER") or (here / "banner.txt").read_text(encoding="utf-8"), file=sys.stderr)
    sys.exit(0)
Path("cwd.txt").write_text(os.getcwd(), encoding="utf-8")
Path("argv.json").write_text(json.dumps(sys.argv[1:]), encoding="utf-8")
shutil.copy(here / "naabu.json", sys.argv[sys.argv.index("-o") + 1])
'''
BANNER = "[INF] Current Version: 2.7.0"


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("Portscan test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32", "192.0.2.0/24"]
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    return LiveTools(workspace)


def install_fake_naabu(directory: Path, monkeypatch, banner: str = BANNER) -> Path:
    directory.mkdir()
    script = directory / "fake_naabu.py"
    script.write_text(FAKE_NAABU, encoding="utf-8")
    (directory / "banner.txt").write_text(banner, encoding="utf-8")
    shutil.copy(FIXTURE, directory / "naabu.json")
    if sys.platform == "win32":
        program = directory / "naabu.cmd"
        program.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        program = directory / "naabu"
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        program.chmod(0o755)
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
    return directory


@pytest.fixture
def fake_naabu(tmp_path, monkeypatch):
    return install_fake_naabu(tmp_path / "bin", monkeypatch)


def test_argv_is_bounded_relative_and_resolves_no_names(lab, fake_naabu):
    job = lab.prepare("naabu", target="127.0.0.1", ports="443,22")
    (argv,) = job["argv"]
    assert Path(argv[0]).parent == fake_naabu
    args = argv[1:]
    assert args[args.index("-o") + 1] == "naabu.json" and "-json" in args
    assert args[args.index("-scan-type") + 1] == "c"
    assert args[args.index("-rate") + 1] == "100" and args[args.index("-retries") + 1] == "1"
    assert args[args.index("-port") + 1] == "22,443"
    assert not any(str(lab.workspace) in item for item in args)
    forbidden = {"-exclude-cdn", "-ec", "-sn", "-host-discovery", "-wn", "-rev-ptr", "-r", "-sa", "-scan-all-ips",
                 "-nmap-cli", "-list", "-l", "-top-ports"}
    assert not forbidden & set(args)
    assert {"-silent", "-no-color", "-no-stdin"} <= set(args)
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    run_dir = lab._path(job["id"]).parent
    assert Path((run_dir / "cwd.txt").read_text(encoding="utf-8")).resolve() == run_dir.resolve()
    assert "naabu.json" in result["files"]


def test_top_ports_replaces_the_port_list(lab, fake_naabu):
    job = lab.prepare("naabu", target="127.0.0.1", top_ports="100")
    args = job["argv"][0]
    assert args[args.index("-top-ports") + 1] == "100" and "-port" not in args
    with pytest.raises(ValueError, match="must be one of"):
        lab.prepare("naabu", target="127.0.0.1", top_ports="65535")


def test_target_outside_scope_is_refused(lab, fake_naabu):
    with pytest.raises(PermissionError, match="outside the authorized"):
        lab.prepare("naabu", target="198.51.100.7")
    with pytest.raises(PermissionError, match="outside the authorized"):
        lab.prepare("naabu", target="192.0.0.0/26")


def test_ranges_and_ports_above_the_maximum_are_refused(lab, fake_naabu):
    with pytest.raises(ValueError, match="at most 64"):
        lab.prepare("naabu", target="192.0.2.0/24")
    assert lab.prepare("naabu", target="192.0.2.0/26")["status"] == "pending"
    with pytest.raises(ValueError, match="1 to 64"):
        lab.prepare("naabu", target="127.0.0.1", ports=",".join(map(str, range(1, 66))))
    with pytest.raises(ValueError, match="Unknown tool options"):
        lab.prepare("naabu", target="127.0.0.1", rate="10000")


def test_parser_records_pairs_and_drops_addresses_outside_targets(lab, fake_naabu):
    job = lab.prepare("naabu", target="127.0.0.1", ports="22,80,443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    summary = result["result"]
    assert summary["open_ports"] == 3 and summary["hosts"] == 1 and summary["ignored_outside_targets"] == 1
    assets = {asset.address: asset for asset in load_engagement(lab.workspace).attack_surface.assets}
    # 192.0.2.9 is in scope but not this run's target.
    assert set(assets) == {"127.0.0.1"}
    assert [service.port for service in assets["127.0.0.1"].services] == [22, 80, 443]


def test_capability_requires_the_naabu_version_banner(tmp_path, monkeypatch, lab):
    install_fake_naabu(tmp_path / "impostor", monkeypatch, "httpx 0.27.0 (Python HTTP client)")
    assert tool_capability("naabu")["run_ready"] is False
    with pytest.raises(ValueError, match="not the expected program"):
        lab.prepare("naabu", target="127.0.0.1")
    install_fake_naabu(tmp_path / "genuine", monkeypatch)
    assert tool_capability("naabu")["run_ready"] is True


def test_subprocess_env_is_allowlisted(lab, fake_naabu, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "not-for-tools")
    job = lab.prepare("naabu", target="127.0.0.1")
    assert lab.start(job["id"], background=False)["status"] == "completed"
    for mode in ("version", "run"):
        seen = {name.upper() for name in json.loads((fake_naabu / f"env-{mode}.json").read_text(encoding="utf-8"))}
        assert "OPENAI_API_KEY" not in seen
