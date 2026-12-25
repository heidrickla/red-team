import dataclasses
import hashlib
import ipaddress
import json
import os
import sys
import time
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from redteam_ai_toolkit import adapters, live_tools, sweep
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.storage import load_engagement

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "contrib" / "sweep" / "example.toml"
EXCLUDED = ("192.0.2.5", "192.0.2.6")

# One stand-in for nmap, testssl.sh and nuclei: answers each version probe, appends its argv to argv.jsonl, and
# writes the output file the adapter asks for from hosts.json, cert.txt and nuclei.json in its own folder.
FAKE = r'''
import json, sys
from pathlib import Path
here = Path(__file__).parent
program, args = sys.argv[1], sys.argv[2:]
if args in (["--version"], ["-version"]):
    print({"nmap": "Nmap version 7.94SVN", "testssl.sh": "testssl.sh 3.2.5 from https://testssl.sh",
           "nuclei": "[INF] Nuclei Engine Version: v3.11.1"}[program], file=sys.stderr)
    sys.exit(0)
with (here / "argv.jsonl").open("a", encoding="utf-8") as log:
    log.write(json.dumps([program, *args]) + "\n")
if program == "nmap":
    hosts = json.loads((here / "hosts.json").read_text(encoding="utf-8"))
    body = []
    for address, ports in hosts.items():
        rows = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="{n}" product="{pr}" '
                       f'version="{v}"' + (f' tunnel="{t}"' if t else "") + "/></port>" for p, n, pr, v, t in ports)
        body.append(f'<host><status state="up"/><address addr="{address}" addrtype="ipv4"/><ports>{rows}</ports></host>')
    Path(args[args.index("-oX") + 1]).write_text("<nmaprun>" + "".join(body) + "</nmaprun>", encoding="utf-8")
elif program == "testssl.sh":
    cert = (here / "cert.txt").read_text(encoding="utf-8").strip()
    report = {"scanResult": [{"protocols": [{"id": "TLS1_2", "severity": "OK", "finding": "offered"}],
                              "serverDefaults": [{"id": "cert_fingerprintSHA256", "severity": "INFO", "finding": cert},
                                                 {"id": "cert_commonName", "severity": "OK", "finding": "device.test"}],
                              "vulnerabilities": [{"id": "SWEET32", "severity": "MEDIUM", "finding": "3DES offered"}]}]}
    Path(args[args.index("--jsonfile-pretty") + 1]).write_text(json.dumps(report), encoding="utf-8")
elif program == "nuclei":
    if (here / "nuclei-seconds.txt").is_file():  # a nuclei that keeps working, for the time-limit test
        import time
        time.sleep(float((here / "nuclei-seconds.txt").read_text(encoding="utf-8")))
    rows = json.loads((here / "nuclei.json").read_text(encoding="utf-8"))
    Path(args[args.index("-o") + 1]).write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
'''


def definition_text(cidr="192.0.2.0/29", exclusions=EXCLUDED, intensity=2, timing="3", checks="light",
                    profile="light", extra=""):
    excluded = "".join(f'[[exclusions]]\naddress = "{item}"\nreason = "must not be touched"\n\n' for item in exclusions)
    return (f'[engagement]\nname = "estate-test"\noperator = "Avery"\n\n[[ranges]]\nname = "Test"\ncidr = "{cidr}"\n\n'
            f'{excluded}[nmap]\nports = [22, 80, 443]\nintensity = {intensity}\ntiming = "{timing}"\n\n'
            f'[testssl]\nchecks = "{checks}"\n\n[nuclei]\nprofile = "{profile}"\n\n{extra}')


def definition(tmp_path, **options) -> sweep.Definition:
    path = tmp_path / "definition.toml"
    path.write_text(definition_text(**options), encoding="utf-8")
    return sweep.load_definition(path)


class Fakes:
    def __init__(self, directory: Path, monkeypatch) -> None:
        directory.mkdir()
        self.directory = directory
        script = directory / "fake.py"
        script.write_text(FAKE, encoding="utf-8")
        for program in ("nmap", "testssl.sh", "nuclei"):
            if sys.platform == "win32":
                (directory / f"{program}.cmd").write_text(f'@"{sys.executable}" "{script}" {program} %*\r\n',
                                                          encoding="utf-8")
            else:
                path = directory / program
                path.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" {program} "$@"\n', encoding="utf-8")
                path.chmod(0o755)
        monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
        self.answer({}, cert="AA" * 32, nuclei=[])

    def answer(self, hosts: dict, *, cert: str, nuclei: list) -> None:
        (self.directory / "hosts.json").write_text(json.dumps(hosts), encoding="utf-8")
        (self.directory / "cert.txt").write_text(cert, encoding="utf-8")
        (self.directory / "nuclei.json").write_text(json.dumps(nuclei), encoding="utf-8")

    def argv(self) -> list[list[str]]:
        log = self.directory / "argv.jsonl"
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.is_file() else []


@pytest.fixture
def fakes(tmp_path, monkeypatch):
    return Fakes(tmp_path / "bin", monkeypatch)


# A web server inside the first block, and the excluded panel answering as though a scanner had reached it.
HOSTS = {"192.0.2.2": [[22, "ssh", "OpenSSH", "9.6", ""], [443, "http", "nginx", "1.24", "ssl"]],
         "192.0.2.5": [[80, "http", "panel", "", ""]]}
MEDIUM = [{"template-id": "git-config", "matched-at": "https://192.0.2.2:443/.git/config",
           "info": {"name": "Git config exposed", "severity": "medium"}}]


def covers_excluded(token: str) -> bool:
    for piece in token.replace("[", " ").replace("]", " ").replace("/", " /").split():
        candidate = piece.split("://")[-1].rsplit(":", 1)[0] if "://" in piece else piece
        try:
            network = ipaddress.ip_network(candidate.strip(), strict=False)
        except ValueError:
            continue
        if any(ipaddress.ip_address(item) in network for item in EXCLUDED):
            return True
    return False


def test_blocks_cover_each_range_except_the_excluded_addresses(tmp_path):
    planned = sweep.blocks(definition(tmp_path, cidr="192.0.2.0/24"))
    covered = {address for _, block in planned for address in block}
    expected = set(ipaddress.ip_network("192.0.2.0/24")) - {ipaddress.ip_address(item) for item in EXCLUDED}
    assert covered == expected
    assert sum(block.num_addresses for _, block in planned) == len(expected)
    assert all(block.num_addresses <= sweep.MAX_BLOCK for _, block in planned)


def test_ranges_wider_than_a_block_are_split(tmp_path):
    planned = sweep.blocks(definition(tmp_path, cidr="198.51.100.0/23", exclusions=()))
    assert [str(block) for _, block in planned] == ["198.51.100.0/24", "198.51.101.0/24"]


def test_definition_refuses_anything_beyond_a_light_scan(tmp_path):
    for options, message in (({"intensity": 4}, "intensity"), ({"timing": "4"}, "timing"),
                             ({"checks": "full"}, "light profile"), ({"profile": "default"}, "light profile")):
        with pytest.raises(ValueError, match=message):
            definition(tmp_path, **options)


def test_the_example_definition_never_scans_its_exclusions():
    example = sweep.load_definition(EXAMPLE)
    excluded = {"192.0.2.5", "198.51.100.250"}
    assert {str(item.network.network_address) for item in example.exclusions} == excluded
    assert all(ipaddress.ip_address(address) not in block for _, block in sweep.blocks(example) for address in excluded)
    assert len(example.ranges) == 2 and example.intensity <= 3 and example.timing in {"2", "3"}


def test_web_endpoints_skip_excluded_and_outside_addresses(tmp_path):
    hosts = {"192.0.2.2": {"443/tcp": {"service": "http", "product": "", "version": "", "tunnel": "ssl"},
                           "22/tcp": {"service": "ssh", "product": "", "version": "", "tunnel": ""}},
             "192.0.2.5": {"80/tcp": {"service": "http", "product": "", "version": "", "tunnel": ""}},
             "192.0.2.9": {"80/tcp": {"service": "http", "product": "", "version": "", "tunnel": ""}}}
    found = sweep.web_endpoints(hosts, ipaddress.ip_network("192.0.2.0/28"), definition(tmp_path))
    assert found == [("192.0.2.2", 443, True), ("192.0.2.9", 80, False)]
    assert sweep.web_endpoints(hosts, ipaddress.ip_network("192.0.2.0/30"), definition(tmp_path)) == [
        ("192.0.2.2", 443, True)]


FINGERPRINTED = """<nmaprun><host><status state="up"/><address addr="192.0.2.2" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="3000"><state state="open"/><service name="ppp" method="table" conf="3"
 servicefp="SF-Port3000-TCP:V=7.94SVN%r(GetRequest,3614,&quot;HTTP/1\\.0\\x20200\\x20OK\\r\\n&quot;)"/></port>
<port protocol="tcp" portid="9100"><state state="open"/><service name="jetdirect" method="table" conf="3"/></port>
<port protocol="tcp" portid="1883"><state state="closed"/><service name="mqtt" method="table" conf="3"/></port>
</ports></host><host><status state="down"/><address addr="192.0.2.3" addrtype="ipv4"/></host></nmaprun>"""


def test_an_unnamed_service_answering_http_is_a_web_endpoint(tmp_path):
    path = tmp_path / "nmap.xml"
    path.write_text(FINGERPRINTED, encoding="utf-8")
    hosts = sweep.nmap_ports(path)
    assert set(hosts) == {"192.0.2.2"} and set(hosts["192.0.2.2"]) == {"3000/tcp", "9100/tcp"}
    assert hosts["192.0.2.2"]["3000/tcp"]["service"] == "http"
    assert hosts["192.0.2.2"]["9100/tcp"]["service"] == "jetdirect"
    found = sweep.web_endpoints(hosts, ipaddress.ip_network("192.0.2.0/30"), definition(tmp_path))
    assert found == [("192.0.2.2", 3000, False)]


def test_a_range_holding_an_excluded_address_is_refused_by_the_engagement(tmp_path, fakes):
    workspace = tmp_path / "engagement"
    sweep.prepare_workspace(workspace, definition(tmp_path))
    runs = LiveTools(workspace)
    with pytest.raises(PermissionError, match="blocklisted"):
        runs.prepare("nmap-services", target="192.0.2.0/29", ports="80")
    with pytest.raises(PermissionError, match="blocklisted"):
        runs.prepare("nuclei", origin="http://192.0.2.5:80")
    assert fakes.argv() == []


def test_a_sweep_never_hands_an_excluded_address_to_a_tool(tmp_path, fakes):
    fakes.answer(HOSTS, cert="AA" * 32, nuclei=MEDIUM)
    workspace = tmp_path / "engagement"
    record = sweep.Sweep(workspace, definition(tmp_path), say=lambda text: None).execute()
    calls = fakes.argv()
    assert record["status"] == "completed" and record["failed"] == 0
    assert [call[0] for call in calls].count("nmap") == len(sweep.blocks(definition(tmp_path)))
    assert [call[-1] for call in calls if call[0] != "nmap"] == ["192.0.2.2:443", "https://192.0.2.2:443"]
    assert not [token for call in calls for token in call if covers_excluded(token)]
    jobs = LiveTools(workspace).list(limit=None)
    assert not [target for job in jobs for target in job["targets"] if covers_excluded(target["value"])]
    assets = {asset.address for asset in load_engagement(workspace).attack_surface.assets}
    assert assets == {"192.0.2.2"}


def test_sweep_keeps_host_check_evidence_for_rerender(tmp_path, fakes):
    workspace = tmp_path / "engagement"
    manifest = tmp_path / "checks.toml"
    manifest.write_text('[[check]]\nasset = "node"\ntool = "conftest"\nreport = "policy.json"\n', encoding="utf-8")
    report = tmp_path / "policy.json"
    moment = datetime(2026, 12, 3, tzinfo=timezone.utc)
    report.write_text(json.dumps({"captured_at": moment.isoformat(),
                                  "data": [{"successes": 1, "warnings": [{"msg": "Review gateway policy"}]}]}),
                      encoding="utf-8")
    record = sweep.Sweep(workspace, definition(tmp_path), say=lambda text: None, check_manifest=manifest).execute(moment)
    report.unlink()
    assert "Review gateway policy" in sweep.rerender(workspace, record["id"], sweep.KnownList())


def test_the_sweep_runs_each_tool_with_its_light_options(tmp_path, fakes):
    fakes.answer(HOSTS, cert="AA" * 32, nuclei=[])
    sweep.Sweep(tmp_path / "engagement", definition(tmp_path), say=lambda text: None).execute()
    calls = {call[0]: call[1:] for call in fakes.argv()}
    nmap, testssl, nuclei = calls["nmap"], calls["testssl.sh"], calls["nuclei"]
    assert {"-sT", "-sV", "-T3", "-n"} <= set(nmap) and nmap[nmap.index("--version-intensity") + 1] == "2"
    assert not {"-sC", "-A", "-O", "-sS", "-sU", "--script", "-T4", "-T5", "--version-all"} & set(nmap)
    assert not {"--vulnerable", "--heartbleed", "--ccs-injection", "--ticketbleed", "--robot", "--renegotiation",
                "--winshock", "--cipher-per-proto"} & set(testssl)
    assert {"--protocols", "--server-defaults"} <= set(testssl)
    excluded_tags = set(nuclei[nuclei.index("-etags") + 1].split(","))
    assert {"cve", "exploit", "dos", "fuzz", "intrusive", "brute-force", "default-login"} <= excluded_tags
    templates = [nuclei[index + 1].rsplit("/", 1)[-1] for index, item in enumerate(nuclei) if item == "-t"]
    assert templates == ["technologies", "misconfiguration", "exposures"]


def test_first_sweep_is_the_baseline_and_the_next_reports_changes(tmp_path, fakes):
    workspace = tmp_path / "engagement"
    plan = definition(tmp_path)
    fakes.answer(HOSTS, cert="AA" * 32, nuclei=MEDIUM)
    first = sweep.Sweep(workspace, plan, say=lambda text: None).execute(datetime(2026, 11, 27, tzinfo=timezone.utc))
    baseline = json.loads((workspace / "sweeps" / first["id"] / "diff.json").read_text(encoding="utf-8"))
    assert baseline["baseline"] is True
    assert first["counts"] == {"hosts": 1, "open_ports": 2, "web_endpoints": 1, "tls_endpoints": 1,
                               "findings_medium_or_above": 2}
    later = {"192.0.2.2": [[443, "http", "nginx", "1.26", "ssl"], [8080, "http", "lighttpd", "", ""]]}
    fakes.answer(later, cert="BB" * 32, nuclei=[])
    second = sweep.Sweep(workspace, plan, say=lambda text: None).execute(datetime(2026, 12, 6, 11, tzinfo=timezone.utc))
    folder = workspace / "sweeps" / second["id"]
    difference = json.loads((folder / "diff.json").read_text(encoding="utf-8"))
    assert difference["previous"] == first["id"]
    assert [(item["address"], item["port"]) for item in difference["opened"]] == [("192.0.2.2", "8080/tcp")]
    assert [(item["address"], item["port"]) for item in difference["closed"]] == [("192.0.2.2", "22/tcp")]
    assert [item["after"]["version"] for item in difference["service_changed"]] == ["1.26"]
    assert [item["endpoint"] for item in difference["certificate_changed"]] == ["192.0.2.2:443"]
    report = (folder / "report.md").read_text(encoding="utf-8")
    assert "## Opened (1)" in report and "192.0.2.2 8080/tcp: http lighttpd" in report
    assert "## Closed (1)" in report and "## Certificate changed (1)" in report


def snapshot(scanned, hosts, certificates=None, sweep_id="b"):
    return {"id": sweep_id, "scanned": scanned, "hosts": hosts, "certificates": certificates or {}}


SSH = {"service": "ssh", "product": "OpenSSH", "version": "9.6", "tunnel": ""}


def test_a_port_is_closed_only_where_both_sweeps_scanned():
    before = snapshot(["192.0.2.0/30", "192.0.2.8/29"], {"192.0.2.2": {"22/tcp": SSH}, "192.0.2.9": {"22/tcp": SSH}},
                      sweep_id="a")
    # The second block's scan failed this time, so its host's silence says nothing.
    after = snapshot(["192.0.2.0/30"], {})
    difference = sweep.compare(before, after)
    assert [(item["address"], item["port"]) for item in difference["closed"]] == [("192.0.2.2", "22/tcp")]
    assert difference["opened"] == [] and difference["previous"] == "a"


def test_certificate_change_needs_a_fingerprint_on_both_sides():
    before = snapshot(["192.0.2.0/30"], {}, {"192.0.2.2:443": {"sha256": "AA"}, "192.0.2.3:443": {"sha256": ""}})
    after = snapshot(["192.0.2.0/30"], {}, {"192.0.2.2:443": {"sha256": "BB"}, "192.0.2.3:443": {"sha256": "CC"}})
    assert [item["endpoint"] for item in sweep.compare(before, after)["certificate_changed"]] == ["192.0.2.2:443"]
    assert sweep.compare(None, after)["baseline"] is True


def test_the_comparison_skips_a_sweep_that_did_not_finish(tmp_path):
    root = tmp_path / "sweeps"
    for sweep_id, status in (("2026-10-04T10-00-00Z", "completed"), ("2026-11-01T10-00-00Z", "running"),
                             ("2026-12-06T11-00-00Z", "completed")):
        (root / sweep_id).mkdir(parents=True)
        (root / sweep_id / "sweep.json").write_text(json.dumps({"status": status}), encoding="utf-8")
        (root / sweep_id / "snapshot.json").write_text(json.dumps({"id": sweep_id}), encoding="utf-8")
    assert sweep.previous_snapshot(tmp_path, "2026-12-06T11-00-00Z")["id"] == "2026-10-04T10-00-00Z"
    assert sweep.previous_snapshot(tmp_path, "2026-10-04T10-00-00Z") is None


def test_the_catalog_lists_the_service_scan_with_its_limits():
    adapter = adapters.adapter("nmap-services", "run")
    fields = {item.name: item for item in adapter.fields}
    assert fields["target"].maximum == 256 and fields["intensity"].maximum == 3
    assert fields["timing"].choices == ("2", "3")


def test_a_second_sweep_of_the_engagement_is_refused(tmp_path, fakes):
    workspace = tmp_path / "engagement"
    with sweep.sweep_lock(workspace):
        with pytest.raises(ValueError, match="Another sweep"):
            sweep.Sweep(workspace, definition(tmp_path), say=lambda text: None).execute()
    assert fakes.argv() == []


def test_what_a_dead_sweep_left_live_is_closed_before_the_next(tmp_path, fakes):
    workspace = tmp_path / "engagement"
    plan = definition(tmp_path)
    sweep.prepare_workspace(workspace, plan)
    runs = LiveTools(workspace)
    left = runs.prepare("nmap-services", target="192.0.2.0/30", ports="22")
    runs._save({**left, "status": "running"})
    stale = workspace / "sweeps" / "2026-11-01T11-00-00Z"
    stale.mkdir(parents=True)
    (stale / "sweep.json").write_text(json.dumps({"id": stale.name, "status": "running"}), encoding="utf-8")
    record = sweep.Sweep(workspace, plan, say=lambda text: None).execute()
    assert record["status"] == "completed" and record["failed"] == 0
    assert runs.get(left["id"])["status"] == "interrupted"
    assert json.loads((stale / "sweep.json").read_text(encoding="utf-8"))["status"] == "interrupted"


def test_recovery_ends_the_scopes_a_console_host_run_left(monkeypatch):
    from redteam_ai_toolkit import executors

    calls = []
    monkeypatch.setattr(executors, "scope_available", lambda: True)
    monkeypatch.setattr(executors.subprocess, "run",
                        lambda argv, **kwargs: calls.append(argv) or executors.subprocess.CompletedProcess(argv, 0, "", ""))
    run_id = "a" * 32
    executors.LocalExecutor().stop(run_id, [{"boundary": executors.SESSION}])
    assert calls == []
    executors.LocalExecutor().stop(run_id, [{"boundary": executors.SYSTEMD_SCOPE}])
    assert len(calls) == 1 and calls[0][:2] == ["sh", "-c"] and f"rt-{run_id}-*.scope" in calls[0][2]


# --- Known states, hostnames and time limits -----------------------------------------------------------------

KNOWN = '''
[[known]]
reason = "Lab devices keep their vendor certificates"
record = "svc-lab.md"
expires = 2026-12-28
[known.match]
tool = "testssl"
checks = ["cert_*"]
hosts = ["192.0.2.10-192.0.2.12", "198.51.100.0/30"]
ports = [443]

[[known]]
reason = "An old waiver"
expires = 2026-11-01
[known.match]
tool = "testssl"
checks = ["SWEET32"]
hosts = ["any"]
'''


def finding(endpoint, check="cert_trust", tool="testssl", severity="high"):
    return {"tool": tool, "endpoint": endpoint, "id": check, "severity": severity, "finding": f"{check} at {endpoint}"}


def known_list(tmp_path, text=KNOWN) -> sweep.KnownList:
    path = tmp_path / "known.toml"
    path.write_text(text, encoding="utf-8")
    return sweep.load_known(path)


def test_known_findings_are_suppressed_until_their_entry_expires(tmp_path):
    known = known_list(tmp_path)
    findings = [finding("192.0.2.10:443"), finding("192.0.2.11:443", "cert_chain_of_trust", severity="critical"),
                finding("192.0.2.30:443"), finding("192.0.2.10:443", "SWEET32", severity="medium")]
    snapshot = {"id": "s", "definition": "d" * 64, "scanned": [], "excluded": [], "hosts": {}, "web": [],
                "findings": findings, "failed": []}
    before = sweep.triage(findings, known, date(2026, 12, 28))
    assert before["known_count"] == 2 and before["new"] == [findings[2], findings[3]]
    report = sweep.render_report(snapshot, {"baseline": True}, known, date(2026, 12, 28))
    assert "(4: 2 known, 2 new)" in report and "### New (2)" in report
    new_section = report.split("### New")[1].split("<details>")[0]
    assert "192.0.2.30:443" in new_section and "192.0.2.10:443: cert_trust" not in new_section
    details = report.split("<details>")[1]
    assert "Lab devices keep their vendor certificates (svc-lab.md, expires 2026-12-28): 2 findings" in details
    assert "Expired 2026-11-01, no longer suppressing: An old waiver" in report
    # The day after an entry's expiry date it suppresses nothing, and the report says so.
    after = sweep.render_report(snapshot, {"baseline": True}, known, date(2026, 12, 29))
    assert "(4: 0 known, 4 new)" in after and "<details>" not in after
    assert "Expired 2026-12-28, no longer suppressing: Lab devices keep their vendor certificates (svc-lab.md)" in after


BASE = int(ipaddress.ip_address("192.0.2.0"))


@settings(max_examples=300, deadline=None)
# Offsets near the entry's range edges are drawn as often as the rest of the /24, so every term is exercised.
@given(offset=st.one_of(st.integers(min_value=8, max_value=14), st.integers(min_value=0, max_value=255)),
       port=st.sampled_from([443, 8443, 80]), check=st.sampled_from(["cert_trust", "cert_x", "SWEET32", "BREACH"]),
       tool=st.sampled_from(["testssl", "nuclei"]))
@example(offset=11, port=8443, check="cert_trust", tool="testssl")
@example(offset=13, port=443, check="cert_trust", tool="testssl")
@example(offset=9, port=443, check="cert_trust", tool="testssl")
@example(offset=10, port=443, check="SWEET32", tool="testssl")
@example(offset=12, port=443, check="cert_trust", tool="nuclei")
def test_a_known_entry_never_hides_a_finding_outside_its_match(offset, port, check, tool):
    entry = sweep.Known("r", "", date(2026, 12, 28), "testssl", ("cert_*",),
                        sweep.Addresses.parse(["192.0.2.10-192.0.2.12"], "hosts"), (443,))
    ip = str(ipaddress.ip_address(BASE + offset))
    inside = 10 <= offset <= 12
    expected = tool == "testssl" and inside and port == 443 and check.startswith("cert_")
    assert entry.matches(finding(f"{ip}:{port}", check, tool)) is expected
    split = sweep.triage([finding(f"{ip}:{port}", check, tool)], sweep.KnownList((entry,), "x"), date(2026, 12, 1))
    assert split["known_count"] == int(expected) and len(split["new"]) == int(not expected)


def test_the_known_list_refuses_entries_that_could_match_wider_than_written(tmp_path):
    base = '[[known]]\nreason = "r"\nexpires = 2026-12-28\n[known.match]\ntool = "testssl"\nchecks = ["cert_*"]\n'
    for text, message in ((base, "match.hosts"), (base + 'hosts = []\n', "match.hosts"),
                          (base + 'host = ["192.0.2.1"]\nhosts = ["192.0.2.1"]\n', "unknown key host"),
                          (base + 'hosts = ["192.0.2.9-192.0.2.1"]\n', "backwards"),
                          (base + 'hosts = ["any", "192.0.2.1"]\n', "stands alone"),
                          (base + 'hosts = ["192.0.2.1"]\nports = [0]\n', "match.ports"),
                          (base.replace('expires = 2026-12-28', 'expires = "soon"') + 'hosts = ["any"]\n', "expires"),
                          (base.replace('reason = "r"', 'reason = " "') + 'hosts = ["any"]\n', "reason"),
                          (base.replace('expires', 'record = "../x.md"\nexpires') + 'hosts = ["any"]\n', "record")):
        with pytest.raises(ValueError, match=message):
            known_list(tmp_path, text)


def test_the_known_list_does_not_change_the_definition_identity(tmp_path):
    path = tmp_path / "definition.toml"
    path.write_text(definition_text(), encoding="utf-8")
    alone = sweep.load_definition(path)
    (tmp_path / "known.toml").write_text(KNOWN, encoding="utf-8")
    beside = sweep.load_definition(path)
    assert alone.known.entries == () and len(beside.known.entries) == 2
    assert beside.digest == alone.digest == hashlib.sha256(path.read_bytes()).hexdigest()
    example = sweep.load_definition(EXAMPLE)
    assert example.digest == hashlib.sha256(EXAMPLE.read_bytes()).hexdigest() and example.known.entries


HOSTNAMED = '''max_seconds = 120

[[nuclei.time_limits]]
hosts = ["192.0.2.3"]
ports = [8000]
max_seconds = 3600

[[hostnames]]
address = "192.0.2.2"
name = "Device.Lab.Example"
record = "svc-lab.md"
'''


def test_a_hostname_reaches_each_tool_as_sni_while_the_address_is_scanned(tmp_path, fakes):
    hosts = {**HOSTS, "192.0.2.3": [[8000, "http", "esx", "", ""]]}
    fakes.answer(hosts, cert="AA" * 32, nuclei=[])
    plan = definition(tmp_path, extra=HOSTNAMED)
    assert plan.server_name("192.0.2.2") == "device.lab.example" and plan.server_name("192.0.2.3") == ""
    record = sweep.Sweep(tmp_path / "engagement", plan, say=lambda text: None).execute()
    assert record["status"] == "completed", record
    calls = [call for call in fakes.argv() if call[0] != "nmap"]
    testssl = next(call for call in calls if call[0] == "testssl.sh")
    assert testssl[-3:] == ["--ip", "192.0.2.2", "device.lab.example:443"]
    named = next(call for call in calls if call[0] == "nuclei" and call[-1] == "https://192.0.2.2:443")
    assert named[named.index("-sni") + 1] == "device.lab.example"
    assert named[named.index("-H") + 1] == "Host: device.lab.example"
    plain = next(call for call in calls if call[0] == "nuclei" and call[-1] == "http://192.0.2.3:8000")
    assert "-sni" not in plain and "-H" not in plain
    # The name is never a target: the runs' targets are the addresses alone.
    targets = {target["value"] for job in LiveTools(tmp_path / "engagement").list(limit=None) for target in job["targets"]}
    assert "device.lab.example" not in targets and {"192.0.2.2", "192.0.2.3"} <= targets


def test_hostnames_name_only_addresses_the_sweep_scans(tmp_path):
    for address, message in (("192.0.2.5", "not an address the sweep scans"),
                             ("198.51.100.1", "not an address the sweep scans")):
        extra = f'[[hostnames]]\naddress = "{address}"\nname = "x.lab.example"\n'
        with pytest.raises(ValueError, match=message):
            definition(tmp_path, extra=extra)
    with pytest.raises(ValueError, match="named twice"):
        definition(tmp_path, extra='[[hostnames]]\naddress = "192.0.2.2"\nname = "a.lab.example"\n'
                                   '[[hostnames]]\naddress = "192.0.2.2"\nname = "b.lab.example"\n')


class FastClock:
    """time for live_tools: each monotonic() reading is 30 seconds after the last, so a run's limit arrives in a few
    polls; sleep is real."""

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        self.now += 30
        return self.now

    sleep = staticmethod(__import__("time").sleep)


def test_each_endpoint_gets_its_nuclei_time_limit_and_the_run_is_stopped_at_it(tmp_path, fakes, monkeypatch):
    hosts = {"192.0.2.2": [[80, "http", "nginx", "", ""]], "192.0.2.3": [[8000, "http", "esx", "", ""]]}
    fakes.answer(hosts, cert="AA" * 32, nuclei=[])
    (fakes.directory / "nuclei-seconds.txt").write_text("1.5", encoding="utf-8")
    plan = definition(tmp_path, extra=HOSTNAMED)
    assert (plan.nuclei_limit("192.0.2.2", 80), plan.nuclei_limit("192.0.2.3", 8000),
            plan.nuclei_limit("192.0.2.3", 80)) == (120, 3600, 120)
    monkeypatch.setattr(live_tools, "time", FastClock())
    record = sweep.Sweep(tmp_path / "engagement", plan, say=lambda text: None).execute()
    jobs = {job["options"]["origin"]: job for job in LiveTools(tmp_path / "engagement").list(limit=None)
            if job["tool"] == "nuclei"}
    assert jobs["http://192.0.2.2:80"]["steps"][0]["timeout"] == 120
    assert jobs["http://192.0.2.3:8000"]["steps"][0]["timeout"] == 3600
    # 30 s per poll: the 120 s run is stopped at its limit, and the 3600 s one finishes inside its own.
    assert jobs["http://192.0.2.2:80"]["status"] == "failed"
    assert "exceeded its 120-second runtime limit" in jobs["http://192.0.2.2:80"]["error"]
    assert jobs["http://192.0.2.3:8000"]["status"] == "completed"
    assert record["failed"] == 1


def test_time_limits_stay_within_the_light_bounds(tmp_path):
    for extra in ("max_seconds = 59\n", "max_seconds = 3601\n",
                  '[[nuclei.time_limits]]\nhosts = ["192.0.2.3"]\nmax_seconds = 7200\n'):
        with pytest.raises(ValueError, match="seconds"):
            definition(tmp_path, extra=extra)


def test_the_example_definition_raises_the_limit_only_for_the_named_port():
    example = sweep.load_definition(EXAMPLE)
    assert example.nuclei_seconds == 900 and not example.ca_bundle
    assert [example.nuclei_limit(f"192.0.2.{host}", 8000) for host in range(20, 25)] == [3600] * 5
    assert example.nuclei_limit("192.0.2.20", 443) == 900 and example.nuclei_limit("192.0.2.25", 8000) == 900
    assert dict(example.hostnames) == {"192.0.2.10": "nas.example.com", "192.0.2.20": "hypervisor-1.example.com"}


def test_a_ca_bundle_reaches_testssl_and_the_scope(tmp_path, fakes):
    fakes.answer(HOSTS, cert="AA" * 32, nuclei=[])
    workspace = tmp_path / "engagement"
    bundle = "/opt/redteam/data/ca/root.pem"
    plan = dataclasses.replace(definition(tmp_path), ca_bundle=bundle)
    sweep.Sweep(workspace, plan, say=lambda text: None).execute()
    testssl = next(call for call in fakes.argv() if call[0] == "testssl.sh")
    assert testssl[testssl.index("--add-ca") + 1] == bundle
    assert f"path:{bundle}" in load_engagement(workspace).rules_of_engagement.allowed_assets


def test_a_sweep_with_names_limits_and_known_states_still_never_touches_an_excluded_address(tmp_path, fakes):
    fakes.answer(HOSTS, cert="AA" * 32, nuclei=MEDIUM)
    (tmp_path / "known.toml").write_text(KNOWN, encoding="utf-8")
    workspace = tmp_path / "engagement"
    plan = definition(tmp_path, extra=HOSTNAMED)
    record = sweep.Sweep(workspace, plan, say=lambda text: None).execute()
    assert record["status"] == "completed" and plan.known.entries
    calls = fakes.argv()
    assert calls and not [token for call in calls for token in call if covers_excluded(token)]
    jobs = LiveTools(workspace).list(limit=None)
    assert not [target for job in jobs for target in job["targets"] if covers_excluded(target["value"])]


# --- Devices checked at once ----------------------------------------------------------------------------------

DEVICES = """
[[devices]]
name = "Gateway"
addresses = ["192.0.2.1", "192.0.2.3"]
"""
THREE_WEB_HOSTS = {address: [[443, "http", "nginx", "", "ssl"], [8080, "http", "nginx", "", ""]]
                   for address in ("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")}


def parallel_definition(tmp_path, parallel=3, more=DEVICES) -> sweep.Definition:
    path = tmp_path / "estate.toml"
    path.write_text(definition_text().replace("[engagement]", f"[engagement]\nparallel = {parallel}", 1) + more, encoding="utf-8")
    return sweep.load_definition(path)


def test_devices_are_checked_at_once_but_never_two_endpoints_of_one(tmp_path, fakes):
    fakes.answer(THREE_WEB_HOSTS, cert="AA" * 32, nuclei=[])
    (fakes.directory / "nuclei-seconds.txt").write_text("0.6", encoding="utf-8")
    plan = parallel_definition(tmp_path)
    workspace = tmp_path / "engagement"
    record = sweep.Sweep(workspace, plan, say=lambda text: None).execute()
    assert (record["status"], record["failed"]) == ("completed", 0)
    checks = [(plan.device(job["targets"][0]["value"]), job["started_at"], job["finished_at"])
              for job in LiveTools(workspace).list(limit=None) if job["tool"] in ("testssl", "nuclei")]
    overlapping = {tuple(sorted((a, c))) for i, (a, start, end) in enumerate(checks) for c, begin, stop in checks[i + 1:]
                   if start < stop and begin < end}
    assert any(a != b for a, b in overlapping)
    assert not [pair for pair in overlapping if pair[0] == pair[1]]


def test_a_device_with_several_addresses_has_each_web_service_checked_once(tmp_path, fakes):
    hosts = {**THREE_WEB_HOSTS, "192.0.2.3": [*THREE_WEB_HOSTS["192.0.2.3"], [9443, "http", "nginx", "", "ssl"]]}
    fakes.answer(hosts, cert="AA" * 32, nuclei=[])
    workspace = tmp_path / "engagement"
    record = sweep.Sweep(workspace, parallel_definition(tmp_path), say=lambda text: None).execute()
    folder = workspace / "sweeps" / record["id"]
    snapshot = json.loads((folder / "snapshot.json").read_text(encoding="utf-8"))
    nuclei = sorted(item["target"] for item in record["runs"] if item["tool"] == "nuclei")
    assert nuclei == ["192.0.2.1:443", "192.0.2.1:8080", "192.0.2.2:443", "192.0.2.2:8080", "192.0.2.3:9443",
                      "192.0.2.4:443", "192.0.2.4:8080"]
    assert set(snapshot["hosts"]) == set(hosts)  # nmap still reads every address
    assert [(item["endpoint"], item["checked"]) for item in snapshot["repeated"]] == [
        ("192.0.2.3:443", "192.0.2.1:443"), ("192.0.2.3:8080", "192.0.2.1:8080")]
    assert "- Gateway: 2 web endpoints at its other addresses not checked again" in (folder / "report.md").read_text(encoding="utf-8")


def test_the_order_devices_finish_in_does_not_change_the_snapshot(tmp_path, fakes):
    fakes.answer(THREE_WEB_HOSTS, cert="AA" * 32, nuclei=MEDIUM)
    found = []
    for parallel in (1, 3):
        workspace = tmp_path / f"engagement-{parallel}"
        record = sweep.Sweep(workspace, parallel_definition(tmp_path, parallel), say=lambda text: None).execute()
        snapshot = json.loads((workspace / "sweeps" / record["id"] / "snapshot.json").read_text(encoding="utf-8"))
        found.append({key: value for key, value in snapshot.items() if key not in ("id", "definition")})
    assert found[0] == found[1] and found[0]["findings"]


def test_an_interrupted_sweep_stops_every_run_it_started(tmp_path, fakes, monkeypatch):
    fakes.answer(THREE_WEB_HOSTS, cert="AA" * 32, nuclei=[])
    (fakes.directory / "nuclei-seconds.txt").write_text("60", encoding="utf-8")
    workspace = tmp_path / "engagement"
    running = sweep.Sweep(workspace, parallel_definition(tmp_path), say=lambda text: None)

    def interrupted(future, timeout=None):
        live = lambda: [job for job in running.runs.list(limit=None) if job["tool"] == "nuclei" and job["status"] == "running"]  # noqa: E731
        while len(live()) < 3:
            time.sleep(0.05)
        raise KeyboardInterrupt

    monkeypatch.setattr(sweep.Future, "result", interrupted)
    with pytest.raises(KeyboardInterrupt):
        running.execute()
    jobs = [job for job in LiveTools(workspace).list(limit=None) if job["tool"] == "nuclei"]
    assert len(jobs) == 3 and {job["status"] for job in jobs} == {"cancelled"}


@pytest.mark.parametrize(("parallel", "more", "message"), [
    ("0", "", "engagement.parallel"), ("9", "", "engagement.parallel"), ("true", "", "engagement.parallel"),
    ("2", '[[devices]]\nname = "Gateway"\naddresses = ["192.0.2.1"]\n', "two or more"),
    ("2", '[[devices]]\naddresses = ["192.0.2.1", "192.0.2.2"]\n', "a name of its own"),
    ("2", '[[devices]]\nname = "Gateway"\naddresses = ["192.0.2.1", "192.0.2.5"]\n', "not an address the sweep scans"),
    ("2", DEVICES + DEVICES.replace("Gateway", "Other"), "named twice"),
])
def test_a_definition_refuses_devices_it_cannot_tell_apart(tmp_path, parallel, more, message):
    with pytest.raises(ValueError, match=message):
        parallel_definition(tmp_path, parallel, more)


def test_the_example_definition_names_a_device_and_checks_several_at_once():
    example = sweep.load_definition(EXAMPLE)
    assert example.parallel == 4 and example.device("198.51.100.1") == example.device("192.0.2.1") == "Router"
