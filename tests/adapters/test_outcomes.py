"""Each process adapter rates its run: parse returns outcome {level, headline} for the report (built-in tools and imports: test_builtin_ratings)."""
import json
import shutil
import zipfile
from pathlib import Path
from typing import Any

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.adapters.base import OUTCOME_LEVELS, PublishContext, StepRecord, counted, outcome, severity_level
from redteam_ai_toolkit.adapters.supply_chain import IMAGE_SCRATCH
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.scope import Target, TargetKind

FIXTURES = Path(__file__).parent / "fixtures"
ACCOUNT = "123456789012"
IDENTITY = json.dumps({"UserId": "AIDAEXAMPLE", "Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/audit"})
CLOUD = {"profile": "audit", "account": ACCOUNT, "regions": ["us-east-1"]}
# What the console records of a cloud run's identity step: the check's answer and the counted stdout length.
VERIFIED = [StepRecord(json.loads(IDENTITY), {"stdout.txt": len(IDENTITY) + 1, "stderr.txt": 0})]
CLOUD_TOOLS = {"aws-cli", "prowler", "scoutsuite"}
NMAP_XML = """<?xml version="1.0"?>
<nmaprun>{hosts}</nmaprun>"""
NMAP_HOST = """<host><address addr="127.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="{ssh}"/><service name="ssh"/></port>
<port protocol="tcp" portid="80"><state state="closed"/></port></ports></host>"""


def parse(tmp_path: Path, tool: str, options: dict[str, Any], files: dict[str, str | Path],
          targets: list[Target] = (), **job: Any) -> dict[str, Any]:
    """Stage the files in a run directory and run the tool's parse (and scrub, as publication does) on them."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    for name, content in files.items():
        path = run_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, Path):
            shutil.copy(content, path)
        else:
            path.write_text(content, encoding="utf-8")
    adapter = adapters.adapter(tool, "run")
    if adapter.scrub is not None:
        adapter.scrub(run_dir)
    engagement = Engagement("Outcome test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    context = PublishContext(engagement, {"options": options, "inputs": {}, **job}, run_dir, {}, list(targets),
                             steps=list(VERIFIED) if tool in CLOUD_TOOLS else [])
    result = adapter.parse(context)
    rating = result["outcome"]
    assert set(rating) == {"level", "headline"} and rating["level"] in OUTCOME_LEVELS
    assert rating["headline"].endswith(".") and "\n" not in rating["headline"]
    return rating


def fixture(tool: str, name: str) -> Path:
    return FIXTURES / tool / name


ORIGIN = {"origin": "http://127.0.0.1:8080"}
ENDPOINT = {"target": "127.0.0.1", "port": 443}
IMAGE = {"image": "lab/app:1.0"}

# tool, options, files, expected level, a word the headline carries
CASES = [
    ("naabu", {"target": "127.0.0.1/32", "ports": [22, 443]}, {"naabu.json": fixture("naabu", "naabu.json")},
     "amber", "open TCP ports"),
    ("httpx", ORIGIN, {"httpx.json": fixture("httpx", "httpx.json")}, "amber", "status 200"),
    ("nuclei", ORIGIN, {"nuclei.jsonl": fixture("nuclei", "nuclei.jsonl")}, "amber", "highest medium"),
    ("ffuf", ORIGIN, {"ffuf.json": fixture("ffuf", "ffuf.json")}, "amber", "2 paths"),
    ("owasp-zap", {**ORIGIN, "minutes": 2}, {"zap.json": fixture("zap", "zap.json")}, "red", "highest high"),
    ("testssl", ENDPOINT, {"testssl.json": fixture("testssl", "testssl.json")}, "red", "highest critical"),
    ("sslyze", ENDPOINT, {"sslyze.json": fixture("sslyze", "sslyze.json")}, "amber", "1 TLS weakness"),
    ("trivy", IMAGE, {"trivy.json": fixture("trivy", "trivy.json")}, "red", "secret"),
    ("syft", IMAGE, {"syft.json": fixture("syft", "syft.json")}, "grey", "inventoried"),
    ("grype", IMAGE, {"grype.json": fixture("grype", "grype.json")}, "red", "highest critical"),
    ("gitleaks", {"path": "/srv/app"}, {"gitleaks.json": fixture("gitleaks", "gitleaks.json")}, "red", "2 leaked secrets"),
    ("subfinder", {"domain": "lab.example"}, {"subfinder.json": fixture("subfinder", "subfinder.json")}, "amber",
     "4 hostnames"),
    ("kube-bench", {"node": "worker-1", "targets": "node"},
     {"kube-bench.json": fixture("kube-bench", "kube-bench.json")}, "red", "2 failed CIS checks"),
    ("aws-cli", {**CLOUD, "call": "ec2 describe-instances"},
     {"stdout.txt": IDENTITY + "\n" + fixture("aws-cli", "ec2-describe-instances.json").read_text(encoding="utf-8")},
     "grey", "not rated"),
    ("prowler", CLOUD, {"stdout.txt": IDENTITY, "prowler.ocsf.json": fixture("prowler", "prowler.ocsf.json")},
     "amber", "2 failing Prowler checks"),
    ("scoutsuite", CLOUD, {"stdout.txt": IDENTITY, "scoutsuite/scoutsuite-results/scoutsuite_results_scout.js":
                           fixture("scoutsuite", "scoutsuite_results_aws-audit.js")}, "red", "highest danger"),
]


@pytest.mark.parametrize(("tool", "options", "files", "level", "words"), CASES, ids=[case[0] for case in CASES])
def test_each_adapter_rates_its_fixture(tmp_path, tool, options, files, level, words):
    targets = [Target(TargetKind.CIDR, "127.0.0.1/32")] if tool == "naabu" else []
    rating = parse(tmp_path, tool, options, files, targets)
    assert rating["level"] == level and words in rating["headline"], rating


def test_every_process_adapter_has_a_rating_case():
    rated = {case[0] for case in CASES} | {"nmap", "nmap-services", "bloodhound", "ad-smb-posture"}
    process = {tool for (tool, action), adapter in adapters.registry().items() if action == "run" and adapter.remote}
    assert process == rated


@pytest.mark.parametrize(("hosts", "level", "words"), [
    (NMAP_HOST.format(ssh="open"), "amber", "1 open TCP port of 2 scanned"),
    (NMAP_HOST.format(ssh="filtered"), "green", "No open TCP port among the 2 scanned"),
    ("", "grey", "no host"),
])
def test_nmap_rates_open_ports(tmp_path, hosts, level, words):
    rating = parse(tmp_path, "nmap", {"target": "127.0.0.1", "ports": [22, 80]},
                   {"nmap.xml": NMAP_XML.format(hosts=hosts)})
    assert rating["level"] == level and words in rating["headline"], rating


AD_HOST = (
    '<host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="445"><state state="open"/>'
    '<service name="microsoft-ds"/><script id="smb2-security-mode" output="{signing}"/></port></ports></host>')


@pytest.mark.parametrize(("signing", "level", "words"), [
    ("Message signing enabled but not required", "red", "SMB signing is not required"),
    ("Message signing enabled and required", "amber", "1 open AD port on 127.0.0.1"),
])
def test_ad_smb_posture_rates_smb_signing(tmp_path, signing, level, words):
    rating = parse(tmp_path, "ad-smb-posture", {"target": "127.0.0.1"},
                   {"nmap.xml": NMAP_XML.format(hosts=AD_HOST.format(signing=signing))})
    assert rating["level"] == level and words in rating["headline"], rating


def test_ad_smb_posture_with_no_host_is_grey(tmp_path):
    rating = parse(tmp_path, "ad-smb-posture", {"target": "127.0.0.1"}, {"nmap.xml": NMAP_XML.format(hosts="")})
    assert rating["level"] == "grey"


@pytest.mark.parametrize(("hosts", "level", "words"), [
    (NMAP_HOST.format(ssh="open"), "amber", "1 open TCP port on 1 host in 127.0.0.0/30"),
    (NMAP_HOST.format(ssh="filtered"), "green", "1 host up in 127.0.0.0/30, no open TCP port"),
    ("", "green", "No host in 127.0.0.0/30 answered discovery"),
])
def test_nmap_services_rates_open_ports_across_the_range(tmp_path, hosts, level, words):
    rating = parse(tmp_path, "nmap-services", {"target": "127.0.0.0/30", "ports": [22, 80], "intensity": 2,
                                               "timing": "3"},
                   {"nmap.xml": NMAP_XML.format(hosts=hosts)}, [Target(TargetKind.CIDR, "127.0.0.0/30")])
    assert rating["level"] == level and words in rating["headline"], rating


def test_bloodhound_collection_is_not_rated(tmp_path):
    # Staged as the collector names its files; the adapter's scrub renames them and nulls password attributes.
    archive_path = tmp_path / "bloodhound.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        for source in sorted((FIXTURES / "bloodhound").glob("*.json")):
            archive.write(source, f"rt_20261107100000_{source.name}")
    rating = parse(tmp_path, "bloodhound", {"domain": "lab.example", "dc": "127.0.0.1", "username": "audit",
                                            "auth": "kerberos-ccache"}, {"bloodhound.zip": archive_path})
    assert rating["level"] == "grey" and "3 users" in rating["headline"], rating


@pytest.mark.parametrize(("tool", "options", "files", "level"), [
    ("naabu", {"target": "127.0.0.1/32"}, {"naabu.json": ""}, "green"),
    ("httpx", ORIGIN, {}, "green"),
    ("nuclei", ORIGIN, {"nuclei.jsonl": ""}, "green"),
    ("ffuf", ORIGIN, {"ffuf.json": json.dumps({"results": [{"url": "http://127.0.0.1:8080/x", "status": 404}]})},
     "green"),
    ("gitleaks", {"path": "/srv/app"}, {"gitleaks.json": "[]"}, "green"),
    ("grype", IMAGE, {"grype.json": json.dumps({"matches": [{"vulnerability": {"severity": "Negligible"}}]})}, "green"),
    ("trivy", IMAGE, {"trivy.json": json.dumps({"Results": []})}, "grey"),
    ("trivy", IMAGE, {"trivy.json": json.dumps({"Results": [{"Target": "app", "Vulnerabilities": []}]})}, "green"),
    ("subfinder", {"domain": "lab.example"}, {"subfinder.json": ""}, "green"),
    ("sslyze", ENDPOINT, {"sslyze.json": json.dumps({"server_scan_results": []})}, "grey"),
], ids=["naabu", "httpx", "nuclei", "ffuf-404", "gitleaks", "grype-negligible", "trivy-empty", "trivy-clean",
        "subfinder", "sslyze-nothing"])
def test_quiet_runs_rate_green_or_grey(tmp_path, tool, options, files, level):
    targets = [Target(TargetKind.CIDR, "127.0.0.1/32")] if tool == "naabu" else []
    assert parse(tmp_path, tool, options, files, targets)["level"] == level


def test_outcome_helpers():
    assert outcome("amber", "x.") == {"level": "amber", "headline": "x."}
    with pytest.raises(ValueError, match="Outcome level"):
        outcome("ok", "x.")
    assert severity_level(["info", "High"]) == "red" and severity_level(["Low"]) == "amber"
    assert severity_level(["Negligible", "informational"]) == "green" and severity_level([]) == "green"
    assert counted(1, "match") == "1 match" and counted(2, "match") == "2 matches" and counted(3, "port") == "3 ports"


@pytest.mark.parametrize("tool", ["trivy", "syft", "grype"])
def test_image_scans_raise_the_scratch_limit(tool):
    adapter = adapters.adapter(tool, "run")
    (image,) = adapter.processes({"options": {"image": "lab/app:1.0"}})
    (path,) = adapter.processes({"options": {"path": "/srv/app"}})
    assert image.scratch_limit == IMAGE_SCRATCH == 16 * 1024 ** 3 and path.scratch_limit == 0
