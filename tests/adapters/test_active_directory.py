import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.live_tools import LiveTools, tool_capability
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

FIXTURES = Path(__file__).parent / "fixtures" / "bloodhound"
# Values the fixture users.json carries in AD password attributes; none may survive into any output.
FIXTURE_SECRETS = ("fixture-userpassword-value", "fixture-unixpassword-value")
LEAKED = "fixture-logged-secret"
CE_BANNER = ("usage: bloodhound-ce-python [-h] [-c COLLECTIONMETHOD] [-d DOMAIN]\n\n"
             "Python based ingestor for BloodHound Community Edition\n"
             "For help or reporting issues, visit https://github.com/dirkjanm/BloodHound.py\n")
LEGACY_BANNER = ("usage: bloodhound-python [-h] [-c COLLECTIONMETHOD]\n\nPython based ingestor for BloodHound\n"
                 "For help or reporting issues, visit https://github.com/Fox-IT/BloodHound.py\n")

# Stands in for bloodhound-ce-python 1.9.1: answers -h, records argv, environment and cwd, then writes the
# fixture JSON under the collector's timestamped names and zips them (stored), deleting the JSON as it does.
FAKE_COLLECTOR = r'''
import json, os, sys, zipfile
from pathlib import Path
here = Path(__file__).parent
fixtures = Path(r"@FIXTURES@")
args = sys.argv[1:]
if args == ["-h"]:
    print((here / "banner.txt").read_text(encoding="utf-8"))
    sys.exit(0)
with (here / "calls.jsonl").open("a", encoding="utf-8") as log:
    log.write(json.dumps({"argv": args, "env": {k: os.environ[k] for k in os.environ if k.upper() == "KRB5CCNAME"},
                          "names": sorted(os.environ), "cwd": os.getcwd()}) + "\n")
prefix = args[args.index("-op") + 1] + "_20261107120000_"
written = []
for source in sorted(fixtures.glob("*.json")):
    name = prefix + source.name
    Path(name).write_bytes(source.read_bytes())
    written.append(name)
with zipfile.ZipFile(prefix + "bloodhound.zip", "w") as archive:
    for name in written:
        archive.write(name)
        os.remove(name)
print("INFO: Done in 00M 01S")
if (here / "leak.txt").exists():
    print("ERROR: bind failed password=@LEAKED@ ticket " + "QUJD" * 40, file=sys.stderr)
'''
# Stands in for GNU find: answers --version and carries out "-name <pattern> -exec mv -f -- {} <name> ;".
FAKE_FIND = r'''
import fnmatch, json, os, sys
from pathlib import Path
here = Path(__file__).parent
args = sys.argv[1:]
if args == ["--version"]:
    print("find (GNU findutils) 4.9.0")
    sys.exit(0)
with (here / "calls.jsonl").open("a", encoding="utf-8") as log:
    log.write(json.dumps({"argv": args, "env": {}, "names": [], "cwd": os.getcwd()}) + "\n")
pattern = args[args.index("-name") + 1]
target = args[args.index("--") + 2]
for name in os.listdir("."):
    if os.path.isfile(name) and fnmatch.fnmatchcase(name, pattern):
        os.replace(name, target)
'''


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("AD test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["ad:corp.example", "192.0.2.10/32"]
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    return LiveTools(workspace)


def _install(directory: Path, name: str, script: str) -> None:
    source = directory / f"fake_{name}.py"
    source.write_text(script.replace("@FIXTURES@", str(FIXTURES)).replace("@LEAKED@", LEAKED), encoding="utf-8")
    if sys.platform == "win32":
        (directory / f"{name}.cmd").write_text(f'@"{sys.executable}" "{source}" %*\r\n', encoding="utf-8")
    else:
        program = directory / name
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{source}" "$@"\n', encoding="utf-8")
        program.chmod(0o755)


@pytest.fixture
def bin_dir(tmp_path, monkeypatch):
    directory = tmp_path / "bin"
    directory.mkdir()
    _install(directory, "bloodhound-ce-python", FAKE_COLLECTOR)
    _install(directory, "find", FAKE_FIND)
    (directory / "banner.txt").write_text(CE_BANNER, encoding="utf-8")
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
    return directory


def calls(directory: Path) -> list[dict]:
    return [json.loads(line) for line in (directory / "calls.jsonl").read_text(encoding="utf-8").splitlines()]


def options(**extra):
    return {"domain": "corp.example", "dc": "192.0.2.10", "username": "auditor", **extra}


def test_bloodhound_has_run_here_and_import_from_imports():
    assert adapters.actions_for("bloodhound") == ["run", "import"]
    assert adapters.adapter("bloodhound", "import").fields[0].snapshot == "input.json"


def test_argv_uses_only_the_node_ticket_cache_and_the_scoped_dc(lab, bin_dir):
    job = lab.prepare("bloodhound", **options())
    collect, rename = job["steps"]
    assert collect["argv"][1:] == ["-c", "DCOnly", "-d", "corp.example", "-u", "auditor", "-k", "-no-pass",
                                   "--auth-method", "kerberos", "-ns", "192.0.2.10", "--dns-tcp", "--dns-timeout", "3",
                                   "-w", "5", "--zip", "-op", "rt"]
    assert collect["env"] == {"KRB5CCNAME": "/opt/redteam/creds/corp.example.ccache"}
    assert collect["timeout"] == 1800 and collect["outputs"] == []
    assert rename["argv"][1:] == [".", "-maxdepth", "1", "-type", "f", "-name", "rt_*_bloodhound.zip",
                                  "-exec", "mv", "-f", "--", "{}", "bloodhound.zip", ";"]
    assert rename["outputs"] == [{"name": "bloodhound.zip", "cap": 32 * 1024 * 1024, "required": True}]
    flat = [item for argv in job["argv"] for item in argv]
    assert not {"-p", "--password", "--hashes", "-aesKey", "-dc"} & set(flat)
    assert {target["kind"] for target in job["targets"]} == {"ad", "ip"}


def test_run_counts_objects_and_publishes_no_credential_material(lab, bin_dir):
    (bin_dir / "leak.txt").write_text("", encoding="utf-8")
    before = load_engagement(lab.workspace)
    job = lab.prepare("bloodhound", **options())
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    run_dir = lab._path(job["id"]).parent
    collector_call = calls(bin_dir)[0]
    assert Path(collector_call["cwd"]).resolve() == run_dir.resolve()
    assert collector_call["env"] == {"KRB5CCNAME": "/opt/redteam/creds/corp.example.ccache"}
    assert not {"OPENAI_API_KEY", "REDTEAM_HOSTED_API_KEY"} & {name.upper() for name in collector_call["names"]}
    summary = result["result"]
    assert summary["counts"] == {"users": 3, "groups": 4, "computers": 2, "domains": 1, "sessions": 2}
    assert summary["summary"].endswith("3 users, 2 computers, 4 groups, 1 domains, 2 sessions")
    assert summary["import_summary"] == {"relationships_added": 0}
    assert result["files"] == ["result.json", "bloodhound.zip", "bloodhound-users.json", "bloodhound-groups.json",
                               "bloodhound-computers.json", "bloodhound-domains.json"]
    with zipfile.ZipFile(run_dir / "bloodhound.zip") as archive:
        assert sorted(archive.namelist()) == ["computers.json", "domains.json", "groups.json", "users.json"]
        packed = b"".join(archive.read(name) for name in archive.namelist())
    published = [packed, *((run_dir / name).read_bytes() for name in [*result["files"], "stdout.txt", "stderr.txt"])]
    after = load_engagement(lab.workspace)
    published += [item.content.encode() for item in after.evidence]
    for secret in (*FIXTURE_SECRETS, LEAKED, "QUJD" * 40):
        assert not any(secret.encode() in blob for blob in published), secret
    assert b"[redacted]" in (run_dir / "stderr.txt").read_bytes()
    users = json.loads((run_dir / "bloodhound-users.json").read_text(encoding="utf-8"))
    legacy = next(item for item in users["data"] if item["Properties"]["samaccountname"] == "legacyapp")
    assert legacy["Properties"]["userpassword"] is None and legacy["Properties"]["passwordnotreqd"] is True
    assert len(after.findings) == len(before.findings)
    assert after.rules_of_engagement.allowed_assets == before.rules_of_engagement.allowed_assets
    assert after.attack_surface.assets == before.attack_surface.assets


def test_unscoped_domain_is_refused(lab, bin_dir):
    with pytest.raises(PermissionError, match="outside the authorized ad scope"):
        lab.prepare("bloodhound", **options(domain="other.example"))


def test_unscoped_dc_is_refused(lab, bin_dir):
    with pytest.raises(PermissionError, match="outside the authorized IP scope"):
        lab.prepare("bloodhound", **options(dc="192.0.2.11"))


@pytest.mark.parametrize("bad", [{"password": "Winter2026!"}, {"hashes": "aad3b435:31d6cfe0"},
                                 {"username": "auditor:Winter2026!"}, {"username": "auditor%Winter2026"},
                                 {"username": "auditor@corp.example"}, {"username": "-p"},
                                 {"username": "a-very-long-account-name-x"}, {"auth": "password"},
                                 {"collection": "All"}, {"collection": "Session"}, {"collection": "DCOnly,LocalAdmin"}, {"dc": "dc01.corp.example"}])
def test_secrets_and_unbounded_inputs_are_refused(lab, bin_dir, bad):
    with pytest.raises(ValueError):
        lab.prepare("bloodhound", **(options() | bad))


def test_capability_requires_the_ce_collector(lab, bin_dir, tmp_path, monkeypatch):
    assert tool_capability("bloodhound")["run_ready"] is True
    # The legacy collector answers -h too, from an earlier PATH entry.
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    _install(legacy, "bloodhound-ce-python", FAKE_COLLECTOR)
    (legacy / "banner.txt").write_text(LEGACY_BANNER, encoding="utf-8")
    monkeypatch.setenv("PATH", str(legacy) + os.pathsep + os.environ["PATH"])
    assert tool_capability("bloodhound")["run_ready"] is False
    with pytest.raises(ValueError, match="not the expected program"):
        lab.prepare("bloodhound", **options())


def test_run_fails_without_a_collection_zip(lab, bin_dir):
    (bin_dir / "fake_find.py").write_text("import sys\nif sys.argv[1:] == ['--version']:\n"
                                          "    print('find (GNU findutils) 4.9.0')\n", encoding="utf-8")
    job = lab.prepare("bloodhound", **options())
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed" and "bloodhound.zip" in result["error"]
    assert not load_engagement(lab.workspace).evidence
