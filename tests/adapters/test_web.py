import os
import re
import shutil
import sys
import tomllib
from pathlib import Path

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.live_tools import LiveTools, tool_capability
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures"
DATA = "/opt/redteam/data"
# Answers the version probe, records its argv, and writes the fixture to the file named by -o.
FAKE = r'''
import json, os, shutil, sys
from pathlib import Path
here = Path(__file__).parent
args = sys.argv[1:]
if "-o" not in args:
    print((here / "banner.txt").read_text(encoding="utf-8"))
    sys.exit(0)
(here / "argv.json").write_text(json.dumps(args), encoding="utf-8")
Path("cwd.txt").write_text(os.getcwd(), encoding="utf-8")
shutil.copy(here / "fixture.out", args[args.index("-o") + 1])
'''
BANNERS = {"httpx": "[INF] Current Version: v1.12.0", "nuclei": "[INF] Nuclei Engine Version: v3.11.1",
           "ffuf": "ffuf version: 2.3.0"}
FIXTURE_FILES = {"httpx": "httpx.json", "nuclei": "nuclei.jsonl", "ffuf": "ffuf.json"}


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("Web test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32", f"path:{DATA}", "path:/srv"]
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    return LiveTools(workspace)


def install(directory: Path, monkeypatch, tool: str, banner: str | None = None) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "fake.py"
    script.write_text(FAKE, encoding="utf-8")
    (directory / "banner.txt").write_text(banner or BANNERS[tool], encoding="utf-8")
    shutil.copy(FIXTURES / tool / FIXTURE_FILES[tool], directory / "fixture.out")
    if sys.platform == "win32":
        (directory / f"{tool}.cmd").write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        program = directory / tool
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        program.chmod(0o755)
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
    return directory


def complete(lab, job):
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    return result


def check_argv(job, output: str) -> list[str]:
    (argv,) = job["argv"]
    assert argv[argv.index("-o") + 1] == output
    assert not any(str(Path(item).anchor) == item[:1] and item.startswith("C:") for item in argv[1:])
    forbidden = {"-code", "-headless", "-dast", "-update-templates", "-ut", "-recursion", "-input-cmd", "-probe-all-ips",
                 "-follow-redirects", "-fr"}
    assert not forbidden & set(argv)
    return argv


def test_httpx_run_records_inventory_and_summary(lab, tmp_path, monkeypatch):
    install(tmp_path / "bin", monkeypatch, "httpx")
    job = lab.prepare("httpx", origin="http://127.0.0.1:8080")
    argv = check_argv(job, "httpx.json")
    assert {"-silent", "-no-color", "-json", "-status-code", "-title", "-tech-detect", "-content-length"} <= set(argv)
    # A node's ssh session leaves stdin open, and httpx probes https first unless told to keep the origin's scheme.
    assert {"-no-stdin", "-no-fallback-scheme"} <= set(argv)
    assert argv[argv.index("-rate-limit") + 1] == "10" and argv[argv.index("-timeout") + 1] == "10"
    assert argv[argv.index("-u") + 1] == "http://127.0.0.1:8080"
    result = complete(lab, job)
    summary = result["result"]
    assert summary["results"][0]["status_code"] == 200 and summary["results"][0]["title"] == "Lab Portal"
    assert summary["results"][0]["technologies"] == ["Nginx", "jQuery"]
    engagement = load_engagement(lab.workspace)
    (asset,) = engagement.attack_surface.assets
    assert asset.address == "127.0.0.1" and asset.services[0].port == 8080
    assert "Lab Portal" in asset.services[0].notes and "1234" in asset.services[0].notes
    assert not engagement.findings and engagement.evidence
    run_dir = lab._path(job["id"]).parent
    assert Path((run_dir / "cwd.txt").read_text(encoding="utf-8")).resolve() == run_dir.resolve()


def test_httpx_path_choice_is_bounded(lab, tmp_path, monkeypatch):
    install(tmp_path / "bin", monkeypatch, "httpx")
    job = lab.prepare("httpx", origin="http://127.0.0.1:8080", path="/robots.txt")
    assert job["argv"][0][job["argv"][0].index("-path") + 1] == "/robots.txt"
    with pytest.raises(ValueError, match="must be one of"):
        lab.prepare("httpx", origin="http://127.0.0.1:8080", path="/../../etc/passwd")


def test_nuclei_run_reuses_importer_and_writes_no_findings(lab, tmp_path, monkeypatch):
    install(tmp_path / "bin", monkeypatch, "nuclei")
    job = lab.prepare("nuclei", origin="http://127.0.0.1:8080", severity="medium")
    argv = check_argv(job, "nuclei.jsonl")
    for flag, value in (("-rate-limit", "20"), ("-c", "5"), ("-timeout", "10"), ("-retries", "1"),
                        ("-severity", "medium,high,critical")):
        assert argv[argv.index(flag) + 1] == value
    assert {"-jsonl", "-silent", "-no-color", "-disable-update-check", "-no-interactsh", "-no-stdin"} <= set(argv)
    templates = [argv[i + 1] for i, item in enumerate(argv) if item == "-t"]
    assert templates == [f"{DATA}/nuclei-templates/http/technologies", f"{DATA}/nuclei-templates/http/misconfiguration"]
    summary = complete(lab, job)["result"]
    assert summary["matches"] == 2 and summary["by_severity"] == {"info": 1, "medium": 1}
    assert {item["template"] for item in summary["matched_templates"]} == {"tech-detect", "exposed-git"}
    assert summary["import_summary"] == {"discovery_notes_added": 2}
    engagement = load_engagement(lab.workspace)
    assert not engagement.findings and len(engagement.attack_surface.discovery_notes) == 2


def test_nuclei_templates_must_sit_under_the_node_data_dir(lab, tmp_path, monkeypatch):
    install(tmp_path / "bin", monkeypatch, "nuclei")
    inside = f"{DATA}/nuclei-templates/http/cves"
    assert lab.prepare("nuclei", origin="http://127.0.0.1:8080", templates=inside)["argv"][0].count(inside) == 1
    with pytest.raises(PermissionError, match="outside the authorized"):
        lab.prepare("nuclei", origin="http://127.0.0.1:8080", templates="/etc/nuclei")
    with pytest.raises(ValueError, match="must be under"):
        lab.prepare("nuclei", origin="http://127.0.0.1:8080", templates="/srv/templates")
    with pytest.raises(ValueError, match="must be under"):
        lab.prepare("nuclei", origin="http://127.0.0.1:8080", templates=f"{DATA}/other")
    with pytest.raises(ValueError, match="without '..'"):
        lab.prepare("nuclei", origin="http://127.0.0.1:8080", templates=f"{DATA}/nuclei-templates/../../../etc")
    with pytest.raises(ValueError, match="must be one of"):
        lab.prepare("nuclei", origin="http://127.0.0.1:8080", severity="all")


def test_ffuf_run_reuses_importer_and_adds_endpoints(lab, tmp_path, monkeypatch):
    install(tmp_path / "bin", monkeypatch, "ffuf")
    job = lab.prepare("ffuf", origin="http://127.0.0.1:8080/", extensions=".php,.html,.txt")
    argv = check_argv(job, "ffuf.json")
    assert argv[argv.index("-u") + 1] == "http://127.0.0.1:8080/FUZZ"
    assert argv[argv.index("-w") + 1] == f"{DATA}/seclists/Discovery/Web-Content/common.txt"
    for flag, value in (("-of", "json"), ("-rate", "50"), ("-t", "5"), ("-timeout", "10"), ("-maxtime", "300"),
                        ("-maxtime-job", "300"), ("-e", ".php,.html,.txt")):
        assert argv[argv.index(flag) + 1] == value
    assert {"-s", "-noninteractive"} <= set(argv)
    summary = complete(lab, job)["result"]
    assert summary["discovered"] == 2 and summary["by_status"] == {"301": 1, "200": 1}
    assert summary["import_summary"] == {"endpoints_added": 2}
    engagement = load_engagement(lab.workspace)
    (asset,) = engagement.attack_surface.assets
    assert [item.path for item in asset.endpoints] == ["/admin", "/login"] and not engagement.findings


def test_ffuf_wordlist_must_sit_under_the_node_data_dir(lab, tmp_path, monkeypatch):
    install(tmp_path / "bin", monkeypatch, "ffuf")
    inside = f"{DATA}/seclists/Discovery/Web-Content/raft-small-words.txt"
    assert inside in lab.prepare("ffuf", origin="http://127.0.0.1:8080", wordlist=inside)["argv"][0]
    with pytest.raises(PermissionError, match="outside the authorized"):
        lab.prepare("ffuf", origin="http://127.0.0.1:8080", wordlist="/etc/passwd")
    with pytest.raises(ValueError, match="must be under"):
        lab.prepare("ffuf", origin="http://127.0.0.1:8080", wordlist="/srv/words.txt")
    with pytest.raises(ValueError, match="must be one of"):
        lab.prepare("ffuf", origin="http://127.0.0.1:8080", extensions=".exe")


@pytest.mark.parametrize("tool", ["httpx", "nuclei", "ffuf"])
def test_out_of_scope_origin_is_refused(lab, tmp_path, monkeypatch, tool):
    install(tmp_path / "bin", monkeypatch, tool)
    with pytest.raises(PermissionError, match="outside the authorized"):
        lab.prepare(tool, origin="http://192.0.2.7")
    with pytest.raises(ValueError, match="literal IPv4 or IPv6"):
        lab.prepare(tool, origin="http://example.com")
    with pytest.raises(ValueError, match="Unknown tool options"):
        lab.prepare(tool, origin="http://127.0.0.1", command="id")


def test_python_httpx_is_not_projectdiscovery_httpx(lab, tmp_path, monkeypatch):
    install(tmp_path / "impostor", monkeypatch, "httpx", banner="httpx, version 0.28.1")
    assert tool_capability("httpx")["run_ready"] is False
    with pytest.raises(ValueError, match="not the expected program"):
        lab.prepare("httpx", origin="http://127.0.0.1:8080")
    install(tmp_path / "genuine", monkeypatch, "httpx")
    assert tool_capability("httpx")["run_ready"] is True


def test_catalog_declares_run_and_import_and_registers_each_once():
    registry = adapters.registry()
    # httpx has no importer, so it declares run only.
    expected = {"httpx": ("run",), "nuclei": ("run", "import"), "ffuf": ("run", "import")}
    for tool, actions in expected.items():
        definition = next(item for item in adapters.catalog() if item.name == tool)
        assert definition.actions == actions and all((tool, action) in registry for action in actions)
    assert ("httpx", "import") not in registry


@pytest.mark.parametrize("tool", ["httpx", "nuclei", "ffuf"])
def test_pin_file_matches_the_adapter(tool):
    pin = tomllib.loads((ROOT / "packaging/node/tools" / f"{tool}.toml").read_text(encoding="utf-8"))["tool"]
    (binary,) = adapters.adapter(tool, "run").binaries
    assert pin["name"] == tool and pin["binary"] == binary.name
    assert tuple(pin["version_args"]) == binary.version_args and pin["signature"] == binary.signature
    assert re.search(pin["signature"], BANNERS[tool]) and pin["version"] in pin["url"]
    assert len(pin["sha256"]) == 64 and pin["install"] == "github-release"
    assert bool(pin["data"]) == (tool != "httpx")


def test_nuclei_server_name_is_sni_and_host_to_the_origin_ip(lab, tmp_path, monkeypatch):
    install(tmp_path / "bin", monkeypatch, "nuclei")
    job = lab.prepare("nuclei", origin="https://127.0.0.1:8443", server_name="device.lab.example")
    (argv,) = job["argv"]
    assert argv[argv.index("-sni") + 1] == "device.lab.example"
    assert argv[argv.index("-H") + 1] == "Host: device.lab.example:8443"
    assert argv[argv.index("-u") + 1] == "https://127.0.0.1:8443"
    assert job["targets"] == [{"kind": "ip", "value": "127.0.0.1"}]
    (argv,) = lab.prepare("nuclei", origin="https://127.0.0.1", server_name="device.lab.example")["argv"]
    assert argv[argv.index("-H") + 1] == "Host: device.lab.example"
    (argv,) = lab.prepare("nuclei", origin="https://127.0.0.1")["argv"]
    assert "-sni" not in argv and "-H" not in argv


def test_nuclei_time_limit_is_the_run_cap_within_bounds(lab, tmp_path, monkeypatch):
    install(tmp_path / "bin", monkeypatch, "nuclei")
    assert lab.prepare("nuclei", origin="http://127.0.0.1:8080")["steps"][0]["timeout"] == 900
    assert lab.prepare("nuclei", origin="http://127.0.0.1:8080", max_seconds="2700")["steps"][0]["timeout"] == 2700
    for bad in ("59", "3601", "ten"):
        with pytest.raises(ValueError):
            lab.prepare("nuclei", origin="http://127.0.0.1:8080", max_seconds=bad)
