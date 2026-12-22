"""testssl and sslyze run adapters.

Fixtures are real output of testssl.sh 3.2.5 and sslyze 7.0.1 run against self-signed servers, trimmed:
testssl drops the PEM row and most per-cipher rows; sslyze keeps two accepted suites per version and no PEM.
"""
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.adapters.tls import parse_sslyze
from redteam_ai_toolkit.live_tools import LiveTools, tool_capability
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

FIXTURES = Path(__file__).parent / "fixtures"
# Answers the version probe, then copies the fixture named by the FAKE_FIXTURE file next to it into the output path.
FAKE = r'''
import os, shutil, sys
from pathlib import Path
here = Path(__file__).parent
if "--version" in sys.argv or "--help" in sys.argv:
    print((here / "banner.txt").read_text(encoding="utf-8"))
    sys.exit(0)
(here / "argv.txt").write_text("\n".join(sys.argv[1:]), encoding="utf-8")
Path("cwd.txt").write_text(os.getcwd(), encoding="utf-8")
flag = "--jsonfile-pretty" if "--jsonfile-pretty" in sys.argv else "--json_out"
shutil.copyfile(here / "fixture.json", sys.argv[sys.argv.index(flag) + 1])
sys.exit(int((here / "exit-code.txt").read_text() if (here / "exit-code.txt").exists() else "0"))
'''
BANNERS = {"testssl.sh": "  testssl.sh       3.2.5 from https://testssl.sh/",
           "sslyze": "usage: sslyze [options]\nSSLyze version 7.0.1"}
FIXTURE_FILES = {"testssl.sh": FIXTURES / "testssl" / "testssl.json", "sslyze": FIXTURES / "sslyze" / "sslyze.json"}


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("TLS test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["192.0.2.0/24"]
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    return LiveTools(workspace)


def install(tmp_path, monkeypatch, name: str, banner: str | None = None) -> Path:
    directory = tmp_path / f"bin-{name}"
    directory.mkdir(exist_ok=True)
    script = directory / "fake.py"
    script.write_text(FAKE, encoding="utf-8")
    (directory / "banner.txt").write_text(banner or BANNERS[name], encoding="utf-8")
    shutil.copyfile(FIXTURE_FILES[name], directory / "fixture.json")
    if sys.platform == "win32":
        (directory / f"{name}.cmd").write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        program = directory / name
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        program.chmod(0o755)
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
    return directory


@pytest.fixture
def fake_testssl(tmp_path, monkeypatch):
    return install(tmp_path, monkeypatch, "testssl.sh")


@pytest.fixture
def fake_sslyze(tmp_path, monkeypatch):
    return install(tmp_path, monkeypatch, "sslyze")


def test_catalog_declares_run_and_adapters_registered():
    tools = {tool.name: tool for tool in adapters.catalog()}
    for name in ("testssl", "sslyze"):
        assert tools[name].actions == ("run",)
        assert adapters.adapter(name, "run").remote


@pytest.mark.parametrize("tool", ["testssl", "sslyze"])
def test_out_of_scope_target_refused(lab, tool, fake_testssl, fake_sslyze):
    with pytest.raises(PermissionError, match="outside the authorized"):
        lab.prepare(tool, target="198.51.100.7", port="443")


@pytest.mark.parametrize("tool", ["testssl", "sslyze"])
@pytest.mark.parametrize("port", ["0", "65536", "-1", "abc"])
def test_bad_port_refused(lab, tool, port, fake_testssl, fake_sslyze):
    with pytest.raises(ValueError):
        lab.prepare(tool, target="192.0.2.10", port=port)


def test_testssl_rejects_undeclared_starttls(lab, fake_testssl):
    with pytest.raises(ValueError, match="one of"):
        lab.prepare("testssl", target="192.0.2.10", port="25", starttls="smtp; id")


def test_testssl_argv_run_and_parse(lab, fake_testssl):
    job = lab.prepare("testssl", target="192.0.2.10", starttls="smtp")
    (argv,) = job["argv"]
    assert argv[argv.index("--jsonfile-pretty") + 1] == "testssl.json"
    assert argv[-1] == "192.0.2.10:443" and argv[argv.index("--starttls") + 1] == "smtp"
    assert not {"--file", "-iL", "--mode", "--parallel"} & set(argv)
    assert argv[argv.index("--nodns") + 1] == "none" and "--server-defaults" in argv
    assert not any(str(lab.workspace) in item for item in argv[1:])
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    run_dir = lab._path(job["id"]).parent
    assert Path((run_dir / "cwd.txt").read_text(encoding="utf-8")).resolve() == run_dir.resolve()
    parsed = result["result"]
    summary = parsed["summary"]
    assert summary["protocols_offered"] == ["TLS 1.2", "TLS 1.3"]
    assert summary["certificate"] == {"subject": "target.example.com", "issuer": "target.example.com",
                                      "expires": "2026-12-07 11:12",
                                      "sha256": "17BD7D6C71EDFEE68AE2D9E412B2061CCFDD8A74C5204AD913197F2C35260B4D"}
    assert summary["grade"] == "" and summary["findings"] == 10
    assert any("not a server name" in item for item in summary["scanner_warnings"])
    severities = {item["id"]: item["severity"] for item in parsed["evidence"]}
    assert severities["cert_chain_of_trust"] == "CRITICAL" and severities["BREACH"] == "MEDIUM"
    assert severities["LUCKY13"] == "LOW" and "TLS1" not in severities and "heartbleed" not in severities
    assert not load_engagement(lab.workspace).findings


def test_testssl_retains_complete_report_when_scanner_exits_eight(lab, fake_testssl):
    (fake_testssl / "exit-code.txt").write_text("8", encoding="utf-8")
    job = lab.prepare("testssl", target="192.0.2.10")

    result = lab.start(job["id"], background=False)

    assert result["status"] == "completed", result["error"]
    summary = result["result"]["summary"]
    assert summary["scanner_exit_code"] == 8
    assert summary["findings"] == 10
    assert any("review scanner coverage" in warning for warning in summary["scanner_warnings"])


def test_testssl_rejects_incomplete_report_when_scanner_exits_eight(lab, fake_testssl):
    (fake_testssl / "exit-code.txt").write_text("8", encoding="utf-8")
    fixture = fake_testssl / "fixture.json"
    raw = json.loads(fixture.read_text(encoding="utf-8"))
    raw["scanResult"][0]["protocols"] = []
    fixture.write_text(json.dumps(raw), encoding="utf-8")
    job = lab.prepare("testssl", target="192.0.2.10")

    result = lab.start(job["id"], background=False)

    assert result["status"] == "failed"
    assert "without a usable TLS report" in result["error"]


def test_sslyze_argv_run_and_parse(lab, fake_sslyze):
    job = lab.prepare("sslyze", target="192.0.2.10", port="8443")
    (argv,) = job["argv"]
    assert argv[argv.index("--json_out") + 1] == "sslyze.json" and "--quiet" in argv
    assert argv[-1] == "192.0.2.10:8443" and "--targets_in" not in argv
    # sslyze 7 refuses the old --mozilla_config name. With the TLS configuration check disabled it schedules nothing unless each scan command is named.
    assert {"--tls_config=disable", "--certinfo", "--tlsv1", "--tlsv1_3", "--heartbleed", "--robot", "--compression"} <= set(argv)
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    parsed = result["result"]
    assert parsed["summary"]["tls_versions_accepted"] == ["TLS 1.2", "TLS 1.3"]
    assert [item["subject"] for item in parsed["summary"]["certificate_chain"]] == ["CN=target.example.com"]
    (untrusted,) = parsed["evidence"]
    assert untrusted["id"] == "certificate_untrusted" and "Mozilla" in untrusted["finding"]
    assert "subjectAltName" in untrusted["finding"]


def test_sslyze_weaknesses_from_the_real_structure():
    raw = json.loads(FIXTURE_FILES["sslyze"].read_text(encoding="utf-8"))
    results = raw["server_scan_results"][0]["scan_result"]
    results["tls_1_0_cipher_suites"]["result"]["accepted_cipher_suites"] = (
        results["tls_1_2_cipher_suites"]["result"]["accepted_cipher_suites"])
    results["tls_compression"]["result"]["supports_compression"] = True
    results["heartbleed"]["result"]["is_vulnerable_to_heartbleed"] = True
    results["robot"]["result"]["robot_result"] = "VULNERABLE_STRONG_ORACLE"
    parsed = parse_sslyze(raw)
    assert parsed["summary"]["tls_versions_accepted"] == ["TLS 1.0", "TLS 1.2", "TLS 1.3"]
    assert {(item["id"], item["severity"]) for item in parsed["evidence"]} == {
        ("tls_1_0_accepted", "MEDIUM"), ("tls_compression", "MEDIUM"), ("heartbleed", "CRITICAL"), ("robot", "HIGH"),
        ("certificate_untrusted", "MEDIUM")}


def test_binary_signature_required(tmp_path, monkeypatch, lab):
    install(tmp_path, monkeypatch, "testssl.sh", "some other tool 1.0")
    assert tool_capability("testssl")["run_ready"] is False
    with pytest.raises(ValueError, match="not the expected program"):
        lab.prepare("testssl", target="192.0.2.10")


def test_ipv6_target_is_bracketed():
    job = {"options": {"target": "2001:db8::1", "port": 443}}
    args = adapters.adapter("sslyze", "run").processes(job)[0].args
    assert args[-1] == "[2001:db8::1]:443"
    assert json.loads((FIXTURE_FILES["sslyze"]).read_text(encoding="utf-8"))["sslyze_version"] == "7.0.1"


def test_testssl_server_name_is_sni_to_the_target_ip_and_never_a_target(lab, fake_testssl):
    job = lab.prepare("testssl", target="192.0.2.10", port="8443", server_name="Device.Lab.Example.")
    (argv,) = job["argv"]
    # The URI carries the name, --ip pins the connection to the in-scope address, and nothing is resolved.
    assert argv[-3:] == ["--ip", "192.0.2.10", "device.lab.example:8443"]
    assert argv[argv.index("--nodns") + 1] == "none"
    assert job["targets"] == [{"kind": "ip", "value": "192.0.2.10"}]
    for bad in ("localhost", "198.51.100.5", "a_b.example", "-x.example", "lab.example --file /etc/passwd"):
        with pytest.raises(ValueError, match="DNS domain name"):
            lab.prepare("testssl", target="192.0.2.10", server_name=bad)


def test_testssl_extra_ca_bundle_is_a_node_file_in_scope(lab, fake_testssl):
    bundle = "/opt/redteam/data/ca/internal-root.pem"
    with pytest.raises(PermissionError, match="outside the authorized"):
        lab.prepare("testssl", target="192.0.2.10", ca_bundle=bundle)
    engagement = load_engagement(lab.workspace)
    engagement.rules_of_engagement.allowed_assets.append(f"path:{bundle}")
    save_engagement(lab.workspace, engagement)
    (argv,) = lab.prepare("testssl", target="192.0.2.10", ca_bundle=bundle)["argv"]
    assert argv[argv.index("--add-ca") + 1] == bundle and argv[-1] == "192.0.2.10:443"
