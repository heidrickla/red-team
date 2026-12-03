import json
import os
import sys
from pathlib import Path

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.adapters import supply_chain
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

FIXTURES = Path(__file__).parent / "fixtures"
BANNERS = {"trivy": "Version: 0.76.2", "syft": "Application: syft\nVersion:    1.57.0",
           "grype": "Application: grype\nVersion:    0.121.2", "gitleaks": "8.30.1"}
OUTPUT_FLAGS = {"trivy": "--output", "syft": "-o", "grype": "--file", "gitleaks": "--report-path"}
OUTPUT_NAMES = {"trivy": "trivy.json", "syft": "syft.json", "grype": "grype.json", "gitleaks": "gitleaks.json"}
SECRETS = ("AKIAIOSFODNN7EXAMPLE", "s3cr3tvalueFAKE0987654321")

# Stands in for each scanner: answers the version probe, records argv and environment, copies a fixture to the output.
FAKE = r'''
import json, os, sys
from pathlib import Path
here = Path(__file__).parent
tool = (here / "tool.txt").read_text()
if sys.argv[1:] in (["--version"], ["version"]):
    print((here / "banner.txt").read_text())
    sys.exit(0)
flag = (here / "flag.txt").read_text()
index = sys.argv.index(flag) + 1
output = sys.argv[index].split("=", 1)[-1]
(here / "argv.json").write_text(json.dumps(sys.argv[1:]))
(here / "cwd.txt").write_text(os.getcwd())
(here / "env.json").write_text(json.dumps({k: v for k, v in os.environ.items() if k.startswith(("GRYPE", "SYFT"))}))
Path(output).write_text((here / "fixture.json").read_text())
if tool == "gitleaks":
    sys.stderr.write("leaks found: " + json.loads((here / "fixture.json").read_text())[0]["Secret"] + "\n")
'''


def install(tool: str, directory: Path, monkeypatch) -> Path:
    directory.mkdir()
    script = directory / "fake.py"
    script.write_text(FAKE, encoding="utf-8")
    (directory / "tool.txt").write_text(tool)
    (directory / "banner.txt").write_text(BANNERS[tool])
    (directory / "flag.txt").write_text(OUTPUT_FLAGS[tool])
    (directory / "fixture.json").write_text((FIXTURES / tool / OUTPUT_NAMES[tool]).read_text(encoding="utf-8"), encoding="utf-8")
    if sys.platform == "win32":
        (directory / f"{tool}.cmd").write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        program = directory / tool
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        program.chmod(0o755)
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
    return directory


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("Supply chain", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.rules_of_engagement.allowed_assets = ["image:registry.lab/app", "path:/opt/redteam/data/src"]
    save_engagement(tmp_path / "engagement", engagement)
    return LiveTools(tmp_path / "engagement")


def run(lab, tool, **options):
    job = lab.prepare(tool, **options)
    done = lab.start(job["id"], background=False)
    assert done["status"] == "completed", done["error"]
    return job, done, lab._path(job["id"]).parent


def test_every_tool_declares_run_and_registers_it():
    assert {tool.name: tool.actions for tool in supply_chain.TOOLS} == {name: ("run",) for name in BANNERS}
    for name in BANNERS:
        assert adapters.adapter(name, "run").remote


def test_trivy_image_summarises_vulnerabilities_and_drops_secret_context(lab, tmp_path, monkeypatch):
    install("trivy", tmp_path / "bin", monkeypatch)
    job, done, run_dir = run(lab, "trivy", image="registry.lab/app:1.0")
    argv = job["argv"][0][1:]
    assert argv[:3] == ["image", "--image-src", "docker"] and argv[-1] == "registry.lab/app:1.0"
    assert argv[argv.index("--output") + 1] == "trivy.json" and "--skip-db-update" in argv
    assert argv[argv.index("--scanners") + 1] == "vuln,misconfig,secret"
    result = done["result"]
    assert result["summary"]["vulnerabilities"] == {"HIGH": 1, "CRITICAL": 1, "LOW": 1}
    assert [row["cve"] for row in result["vulnerabilities"]] == ["CVE-2024-0002", "CVE-2024-0001", "CVE-2024-0003"]
    assert result["misconfigurations"][0]["id"] == "DS002"
    assert result["secrets"] == [{"rule": "aws-access-key-id", "severity": "CRITICAL", "target": "app/.env", "line": 2}]
    assert "AKIAIOSFODNN7EXAMPLE" not in (run_dir / "trivy.json").read_text(encoding="utf-8")
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(load_engagement(lab.workspace).evidence[0].content)


def test_trivy_path_and_sbom_snapshot(lab, tmp_path, monkeypatch):
    install("trivy", tmp_path / "bin", monkeypatch)
    job, _, _ = run(lab, "trivy", path="/opt/redteam/data/src/app")
    assert job["argv"][0][1] == "fs" and job["argv"][0][-1] == "/opt/redteam/data/src/app"
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}", encoding="utf-8")
    job, _, run_dir = run(lab, "trivy", file=str(sbom))
    argv = job["argv"][0][1:]
    assert argv[0] == "sbom" and argv[-1] == "input.json" and "--offline-scan" in argv
    assert (run_dir / "input.json").is_file()


def test_syft_inventory(lab, tmp_path, monkeypatch):
    install("syft", tmp_path / "bin", monkeypatch)
    job, done, _ = run(lab, "syft", image="registry.lab/app:1.0")
    assert job["argv"][0][1:] == ["docker:registry.lab/app:1.0", "-o", "json=syft.json"]
    assert done["result"]["inventory"]["package_count"] == 4
    assert done["result"]["inventory"]["ecosystems"] == {"deb": 2, "npm": 1, "python": 1}
    job, _, _ = run(lab, "syft", path="/opt/redteam/data/src")
    assert job["argv"][0][1] == "dir:/opt/redteam/data/src"


def test_grype_matches_and_database_stays_pinned(lab, tmp_path, monkeypatch):
    install("grype", tmp_path / "bin", monkeypatch)
    job, done, _ = run(lab, "grype", image="registry.lab/app@sha256:" + "a" * 64)
    assert job["steps"][0]["env"]["GRYPE_DB_AUTO_UPDATE"] == "false"
    assert job["argv"][0][1:] == ["docker:registry.lab/app@sha256:" + "a" * 64, "-o", "json", "--file", "grype.json"]
    assert done["result"]["summary"] == {"matches": 3, "by_severity": {"HIGH": 1, "CRITICAL": 1, "NEGLIGIBLE": 1}}
    assert done["result"]["matches"][0]["cve"] == "CVE-2024-0002"
    assert json.loads((tmp_path / "bin" / "env.json").read_text())["GRYPE_DB_AUTO_UPDATE"] == "false"
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}", encoding="utf-8")
    job, _, _ = run(lab, "grype", file=str(sbom))
    assert job["argv"][0][1] == "sbom:input.json"


@pytest.mark.parametrize("mode", ["path", "file"])
def test_gitleaks_no_secret_reaches_any_output(lab, tmp_path, monkeypatch, mode):
    install("gitleaks", tmp_path / "bin", monkeypatch)
    sample = tmp_path / "sample.env"
    sample.write_text("AWS_KEY=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    options = {"path": "/opt/redteam/data/src"} if mode == "path" else {"file": str(sample)}
    job, done, run_dir = run(lab, "gitleaks", **options)
    argv = job["argv"][0][1:]
    assert argv[0] == "dir" and "--config" not in argv and "-c" not in argv and "--redact" in argv
    assert argv[argv.index("--report-path") + 1] == "gitleaks.json"
    assert argv[-1] == ("input.dat" if mode == "file" else "/opt/redteam/data/src")
    result = done["result"]
    assert result["summary"] == {"findings": 2, "rules": {"aws-access-token": 1, "generic-api-key": 1}}
    assert result["findings"][0] == {"rule": "aws-access-token", "file": "config/.env", "line": 2,
                                     "fingerprint": "config/.env:aws-access-token:2"}
    stored = {path.name: path.read_text(encoding="utf-8", errors="replace") for path in run_dir.iterdir()
              if path.is_file() and path.name != "input.dat"}
    evidence = json.dumps([item.content for item in load_engagement(lab.workspace).evidence])
    for secret in SECRETS:
        assert secret not in evidence
        assert not [name for name, text in stored.items() if secret in text], secret
    report = json.loads(stored["gitleaks.json"])
    assert [item["Secret"] for item in report] == ["REDACTED"] * 2 and report[1]["StartLine"] == 7
    assert "Line" not in report[0]


def test_gitleaks_scrub_directly_and_refuses_unreadable_report(tmp_path):
    (tmp_path / "gitleaks.json").write_text((FIXTURES / "gitleaks" / "gitleaks.json").read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "stdout.txt").write_text("hit " + SECRETS[1], encoding="utf-8")
    supply_chain._gitleaks_scrub(tmp_path)
    assert SECRETS[1] not in (tmp_path / "stdout.txt").read_text(encoding="utf-8")
    assert not any(secret in (tmp_path / "gitleaks.json").read_text(encoding="utf-8") for secret in SECRETS)
    (tmp_path / "gitleaks.json").write_text("not json " + SECRETS[0], encoding="utf-8")
    with pytest.raises(ValueError):
        supply_chain._gitleaks_scrub(tmp_path)


@pytest.mark.parametrize("tool", sorted(BANNERS))
def test_out_of_scope_targets_are_refused(lab, tmp_path, monkeypatch, tool):
    install(tool, tmp_path / "bin", monkeypatch)
    images = [] if tool == "gitleaks" else [{"image": "registry.lab/other:1"}]
    for options in (*images, {"path": "/etc"}, {"path": "/opt/redteam/data/other"}):
        with pytest.raises(PermissionError, match="outside the authorized"):
            lab.prepare(tool, **options)
    assert not list(lab.directory.glob("*/run.json"))


@pytest.mark.parametrize("tool", sorted(BANNERS))
def test_exactly_one_input_is_required(lab, tmp_path, monkeypatch, tool):
    install(tool, tmp_path / "bin", monkeypatch)
    with pytest.raises(ValueError, match="exactly one"):
        lab.prepare(tool)
    extra = {"image": "registry.lab/app:1"} if tool != "gitleaks" else {"file": str(Path(__file__))}
    with pytest.raises(ValueError, match="exactly one"):
        lab.prepare(tool, path="/opt/redteam/data/src", **extra)
    with pytest.raises(ValueError, match="Unknown tool options"):
        lab.prepare(tool, path="/opt/redteam/data/src", config="rules.toml")


@pytest.mark.parametrize("tool", sorted(BANNERS))
def test_argv_has_relative_outputs_and_no_update_or_remote_flags(lab, tmp_path, monkeypatch, tool):
    install(tool, tmp_path / "bin", monkeypatch)
    job = lab.prepare(tool, path="/opt/redteam/data/src")
    argv = job["argv"][0][1:]
    assert OUTPUT_NAMES[tool] in " ".join(argv) and str(lab.workspace) not in " ".join(argv)
    assert not {"--server", "--remote", "--update", "--config", "-c", "--db-update"} & set(argv)
    if tool != "gitleaks":
        # Image reports outgrow the 8 MiB default: 18 MB from trivy, 26 MB from syft, 21 MB from grype on the ZAP image.
        assert job["steps"][0]["outputs"][0]["cap"] == supply_chain.REPORT_CAP
    if tool == "trivy":
        assert "--skip-db-update" in argv and "--timeout" in argv
