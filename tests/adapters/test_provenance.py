"""Every parser names the host each object came from: in-scope fixtures publish whole, outside hosts are refused."""
import copy
import json
import shutil
from pathlib import Path

import pytest

from redteam_ai_toolkit import adapters, scope
from redteam_ai_toolkit.adapters.base import PublishContext
from redteam_ai_toolkit.adapters.cloud import account_note
from redteam_ai_toolkit.adapters.imports import publish_bloodhound
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.inventory import Asset, AssetType, DiscoveryNote, Relationship, Service
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.scope import Target, TargetKind

FIXTURES = Path(__file__).parent / "fixtures"
LOCAL = [Target(TargetKind.CIDR, "127.0.0.1/32")]
ORIGIN = {"origin": "http://127.0.0.1:8080"}
NMAP = ('<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><address addr="02:00:00:00:00:01" addrtype="mac"/>'
        '<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>'
        '</ports></host></nmaprun>')
IMPORTS = {
    "burp-suite": ("input.xml", '<issues><issue><name>XSS</name><host ip="127.0.0.1">http://127.0.0.1</host>'
                                "<location>/search.php</location><severity>High</severity></issue></issues>"),
    "nessus-importer": ("input.xml", '<NessusClientData_v2><Report><ReportHost name="127.0.0.1">'
                                     '<ReportItem pluginID="1" pluginName="SSH" severity="2"><description>Weak.'
                                     "</description></ReportItem></ReportHost></Report></NessusClientData_v2>"),
    "openvas-importer": ("input.xml", "<report><results><result><name>TLS</name><host>127.0.0.1</host>"
                                      "<threat>Medium</threat></result></results></report>"),
    "zeek-importer": ("input.log", "#separator \\x09\n#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\n"
                                   "1700000000\t127.0.0.1\t50000\t127.0.0.1\t443\n"),
    "suricata-importer": ("input.jsonl", json.dumps({"event_type": "alert", "src_ip": "127.0.0.1",
                                                     "dest_ip": "127.0.0.1", "alert": {"signature": "Probe"}})),
    "nuclei": ("input.jsonl", (FIXTURES / "nuclei" / "nuclei.jsonl").read_text(encoding="utf-8")),
    "nmap": ("input.xml", NMAP),
}


def context_for(tmp_path, options, files, targets, action="run"):
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True)
    for name, content in files.items():
        if isinstance(content, Path):
            shutil.copy(content, run_dir / name)
        else:
            (run_dir / name).write_text(content, encoding="utf-8")
    engagement = Engagement("Provenance test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.attack_surface.assets.append(Asset("AST-0001", "Lab web", AssetType.HOST, "127.0.0.1"))
    job = {"options": options, "inputs": {name: "" for name in files}, "action": action, "id": "0" * 32}
    return PublishContext(engagement, job, run_dir, {"ports": [{"port": 22, "state": "open"}]}, targets)


def publish(context, tool, action="run", *, redactions=None):
    """(created, dropped) for one parse and its confinement; the redaction count goes into `redactions` if given."""
    before = copy.deepcopy(context.engagement.attack_surface)
    adapters.adapter(tool, action).parse(context)
    dropped, redacted = LiveTools._confine(context.engagement, before, context.bounds, context.provenance)
    if redactions is not None:
        redactions.append(redacted)
    surface = context.engagement.attack_surface
    created = (len(surface.assets) - len(before.assets) + len(surface.discovery_notes) - len(before.discovery_notes)
               + sum(len(asset.services) + len(asset.endpoints) for asset in surface.assets))
    return created, context.refused + dropped


def published_text(engagement):
    """Every text field of the attack surface, for asserting what a run published names."""
    return json.dumps(engagement.attack_surface.to_json())


@pytest.mark.parametrize(("tool", "options", "files", "targets"), [
    ("naabu", {"target": "127.0.0.1/32"}, {"naabu.json": FIXTURES / "naabu" / "naabu.json"}, LOCAL),
    ("httpx", {**ORIGIN, "path": "/robots.txt"}, {"httpx.json": FIXTURES / "httpx" / "httpx.json"}, LOCAL),
    ("nuclei", ORIGIN, {"nuclei.jsonl": FIXTURES / "nuclei" / "nuclei.jsonl"}, LOCAL),
    ("ffuf", ORIGIN, {"ffuf.json": FIXTURES / "ffuf" / "ffuf.json"}, LOCAL),
    ("nmap", {"target": "127.0.0.1", "ports": [22]}, {"nmap.xml": NMAP}, LOCAL),
    ("tcp-connect", {"target": "127.0.0.1", "ports": [22]}, {}, [Target(TargetKind.IP, "127.0.0.1")]),
], ids=["naabu", "httpx", "nuclei", "ffuf", "nmap", "tcp-connect"])
def test_each_run_parser_publishes_its_in_scope_fixture_whole(tmp_path, tool, options, files, targets):
    created, dropped = publish(context_for(tmp_path, options, files, targets), tool)
    assert created and dropped == 0


def test_subfinder_publishes_its_domain_and_refuses_the_outside_name(tmp_path):
    context = context_for(tmp_path, {"domain": "lab.example"}, {"subfinder.json": FIXTURES / "subfinder" / "subfinder.json"},
                          [Target(TargetKind.DOMAIN, "lab.example")])
    created, dropped = publish(context, "subfinder")
    surface = context.engagement.attack_surface
    assert {asset.address for asset in surface.assets} == {"127.0.0.1", "www.lab.example", "api.lab.example", "lab.example",
                                                         "legacy.lab.example"}
    (note,) = surface.discovery_notes
    assert note.tags == ["subfinder"] and context.provenance.anchors_of(note) == (Target(TargetKind.DOMAIN, "lab.example"),)
    # mail.other.example is set aside by the reader before publication; nothing reached confinement to drop.
    assert dropped == 0


@pytest.mark.parametrize("tool", sorted(IMPORTS))
def test_each_import_parser_anchors_its_in_scope_records(tmp_path, tool):
    name, content = IMPORTS[tool]
    context = context_for(tmp_path, {}, {name: content}, [], action="import")
    context.scope_targets = LOCAL
    created, dropped = publish(context, tool, "import")
    assert created and dropped == 0
    for note in context.engagement.attack_surface.discovery_notes:
        assert context.provenance.anchors_of(note) == (Target(TargetKind.IP, "127.0.0.1"),)
        assert not any(tag.startswith("anchor:") for tag in note.tags)


@pytest.mark.parametrize("tool", sorted(IMPORTS))
def test_each_import_parser_refuses_records_outside_the_scope(tmp_path, tool):
    name, content = IMPORTS[tool]
    context = context_for(tmp_path, {}, {name: content}, [], action="import")
    context.scope_targets = [Target(TargetKind.CIDR, "192.0.2.0/24")]
    created, dropped = publish(context, tool, "import")
    assert created == 0 and dropped >= 1
    assert context.engagement.attack_surface.discovery_notes == []


def test_prowler_import_anchors_each_note_at_its_account(tmp_path):
    files = {"input.json": FIXTURES / "prowler" / "prowler.ocsf.json"}
    context = context_for(tmp_path, {}, files, [], action="import")
    context.scope_targets = [Target(TargetKind.AWS, "123456789012")]
    created, dropped = publish(context, "prowler", "import")
    notes = context.engagement.attack_surface.discovery_notes
    assert len(notes) == 2 and dropped == 0
    assert all(context.provenance.anchors_of(note) == (Target(TargetKind.AWS, "123456789012"),) for note in notes)
    other = context_for(tmp_path / "other", {}, files, [], action="import")
    other.scope_targets = [Target(TargetKind.AWS, "210987654321")]
    assert publish(other, "prowler", "import") == (0, 2)


def test_sigma_rule_names_no_host_so_it_stays_out_of_the_inventory(tmp_path):
    context = context_for(tmp_path, {}, {"input.yml": "title: Suspicious logon\n"}, [], action="import")
    context.scope_targets = LOCAL
    adapters.adapter("sigma-mapper", "import").parse(context)
    assert context.engagement.attack_surface.discovery_notes == [] and context.refused == 0


def test_note_helper_refuses_a_note_without_a_host(tmp_path):
    context = context_for(tmp_path, {}, {}, LOCAL)
    assert context.note("t", "d", host="", source="x") is None
    assert context.note("t", "d", host="not a host", source="x") is None
    assert context.note("t", "d", host=["127.0.0.1", "192.0.2.9"], source="x") is None
    assert context.note("t", "d", host=scope.host_of("http://127.0.0.1:8080/x"), source="x") is not None
    assert context.refused == 3


def test_hosts_in_counts_host_port_and_every_dotted_name():
    assert scope.hosts_in("Answered at outside.md:443 and saw report.json") == {"outside.md", "report.json"}
    # A dotted word counts when its last label is two or more letters, so versions and "e.g." do not.
    assert scope.hosts_in("Next.js 14, ASP.NET, e.g. file.txt, Apache 2.4.41, v1.2a") == {"next.js", "asp.net",
                                                                                           "file.txt"}
    # The valid trailing labels of a word with an underscore label still name a host.
    assert scope.hosts_in("_ldap._tcp.dc.outside.example") == {"dc.outside.example"}
    # A URL that does not parse is read as text, so the name in it still counts.
    assert scope.hosts_in("http://[outside.example/x") == {"outside.example"}
    assert scope.hosts_in("GET /login.php from http://127.0.0.1/a.php", names=False) == {"127.0.0.1"}
    assert scope.host_of("outside.md:443") == "outside.md" and scope.host_of("http://[::1]:8080/") == "::1"
    assert scope.host_of("/relative/path") == ""


def test_rt05_probe_through_the_parsers_publishes_nothing_outside(tmp_path):
    probe = [Target(TargetKind.IP, "192.0.2.5")]
    nuclei = "\n".join(json.dumps(row) for row in (
        {"template-id": "a", "matched-at": "outside.md:443", "host": "192.0.2.5"},
        {"template-id": "outside.example", "matched-at": "http://192.0.2.5/x"},
        {"template-id": "kept", "matched-at": "http://192.0.2.5/y"}))
    context = context_for(tmp_path / "nuclei", {"origin": "http://192.0.2.5"}, {"nuclei.jsonl": nuclei}, probe)
    redactions: list[int] = []
    assert publish(context, "nuclei", redactions=redactions) == (2, 1)
    assert [note.title for note in context.engagement.attack_surface.discovery_notes] == [
        f"Nuclei {scope.OUTSIDE}", "Nuclei kept"]
    # The outside name is both the note's title and its detail.
    assert redactions == [2] and "outside." not in published_text(context.engagement)

    xml = ('<nmaprun><host><address addr="192.0.2.5"/><ports>'
           '<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="outside.example"/></port>'
           '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>'
           "</ports></host></nmaprun>")
    context = context_for(tmp_path / "nmap", {"target": "192.0.2.5", "ports": [22, 443]}, {"nmap.xml": xml}, probe)
    redactions = []
    created, dropped = publish(context, "nmap", redactions=redactions)
    asset = context.engagement.attack_surface.assets[-1]
    assert asset.address == "192.0.2.5" and dropped == 0 and redactions == [1]
    assert [(item.port, item.product) for item in asset.services] == [(443, scope.OUTSIDE), (22, "OpenSSH")]
    assert "outside." not in published_text(context.engagement)

    ffuf = json.dumps({"results": [{"url": "http://192.0.2.5/admin", "status": 200},
                                   {"url": "http://outside.example/admin", "status": 200},
                                   {"url": "https://outside.md:443/admin", "status": 200}]})
    context = context_for(tmp_path / "ffuf", {"origin": "http://192.0.2.5"}, {"ffuf.json": ffuf}, probe)
    created, dropped = publish(context, "ffuf")
    asset = context.engagement.attack_surface.assets[-1]
    assert [item.path for item in asset.endpoints] == ["/admin"] and dropped == 2
    assert "outside." not in published_text(context.engagement)


def test_bloodhound_relationships_anchor_at_the_collected_domain(tmp_path):
    data = tmp_path / "bloodhound-users.json"
    data.write_text(json.dumps({"relationships": [
        {"source": "S-1-5-21-1-1104", "target": "S-1-5-21-1-512", "type": "MemberOf"},
        {"source": "ALICE@LAB.EXAMPLE", "target": "DC01.LAB.EXAMPLE", "type": "AdminTo"},
        {"source": "BOB@OTHER.EXAMPLE", "target": "S-1-5-21-1-512", "type": "MemberOf"},
    ]}), encoding="utf-8")
    domain = Target(TargetKind.AD, "lab.example")
    run = context_for(tmp_path / "run", {}, {}, [domain])
    before = copy.deepcopy(run.engagement.attack_surface)
    assert publish_bloodhound(run, data, domain) == {"relationships_added": 3}
    # Collected from the scoped domain, every relationship is kept; the outside name it carries is redacted.
    assert LiveTools._confine(run.engagement, before, run.bounds, run.provenance) == (0, 1)
    assert [item.source for item in run.engagement.attack_surface.relationships] == [
        "S-1-5-21-1-1104", "ALICE@LAB.EXAMPLE", f"BOB@{scope.OUTSIDE}"]
    # An import names no domain: a relationship must name hosts, all in scope.
    imported = context_for(tmp_path / "import", {}, {}, [], action="import")
    imported.scope_targets = [domain]
    before = copy.deepcopy(imported.engagement.attack_surface)
    publish_bloodhound(imported, data)
    assert LiveTools._confine(imported.engagement, before, imported.bounds, imported.provenance) == (2, 0)
    assert [item.source for item in imported.engagement.attack_surface.relationships] == ["ALICE@LAB.EXAMPLE"]
    outside = context_for(tmp_path / "outside", {}, {}, [Target(TargetKind.AD, "other.example")])
    assert publish_bloodhound(outside, data, domain) == {"relationships_added": 0} and outside.refused == 3


def test_cloud_notes_anchor_at_the_scoped_account(tmp_path):
    context = context_for(tmp_path, {"account": "123456789012"}, {}, [Target(TargetKind.AWS, "123456789012")])
    account_note(context, "AWS call in account 123456789012", "Counts.", ["aws-cli", "cloud"])
    account_note(context, "Bucket logs.outside.example", "Counts.", ["aws-cli", "cloud"])
    before = copy.deepcopy(context.engagement.attack_surface)
    before.discovery_notes.clear()
    # Anchored at the scoped account, the second note is kept with the outside name redacted.
    assert LiveTools._confine(context.engagement, before, context.bounds, context.provenance) == (0, 1)
    first, second = context.engagement.attack_surface.discovery_notes
    assert first.tags == ["aws-cli", "cloud"] and first.source == "aws-cli-run"
    assert context.provenance.anchors_of(first) == (Target(TargetKind.AWS, "123456789012"),)
    assert second.title == f"Bucket {scope.OUTSIDE}"
    other = context_for(tmp_path / "other", {"account": "123456789012"}, {}, [Target(TargetKind.AWS, "210987654321")])
    account_note(other, "AWS call", "Counts.", ["aws-cli", "cloud"])
    assert other.engagement.attack_surface.discovery_notes == [] and other.refused == 1


def test_a_parser_supplied_tag_shaped_like_an_anchor_is_redacted_text(tmp_path):
    # Review finding RT-05, reproduction: subfinder copies a source name from tool output into an in-scope asset's tags.
    line = json.dumps({"host": "www.lab.example", "sources": ["anchor:domain:outside.example"]})
    context = context_for(tmp_path, {"domain": "lab.example"}, {"subfinder.json": line},
                          [Target(TargetKind.DOMAIN, "lab.example")])
    redactions: list[int] = []
    created, dropped = publish(context, "subfinder", redactions=redactions)
    (asset,) = [item for item in context.engagement.attack_surface.assets if item.address == "www.lab.example"]
    assert asset.tags == ["subfinder", f"anchor:domain:{scope.OUTSIDE}"]
    assert asset.notes == f"Reported by anchor:domain:{scope.OUTSIDE}; not resolved."
    assert dropped == 0 and redactions == [2] and "outside." not in published_text(context.engagement)


def test_httpx_appends_to_an_operator_note_and_only_its_addition_is_redacted(tmp_path):
    # Review finding RT-05, reproduction: httpx extends a service note that already names a host outside this run's targets.
    row = {"url": "http://192.0.2.5", "status_code": 200, "title": "Mirror of outside.example", "tech": ["nginx"],
           "content_length": 10}
    context = context_for(tmp_path, {"origin": "http://192.0.2.5"}, {"httpx.json": json.dumps(row)},
                          [Target(TargetKind.IP, "192.0.2.5")])
    context.engagement.attack_surface.assets.append(Asset(
        "AST-0002", "Operator host", AssetType.HOST, "192.0.2.5",
        services=[Service("http", "tcp", 80, notes="Operator note: outside.example")]))
    redactions: list[int] = []
    created, dropped = publish(context, "httpx", redactions=redactions)
    (service,) = context.engagement.attack_surface.assets[1].services
    assert service.notes == (f"Operator note: outside.example httpx: status 200, title 'Mirror of {scope.OUTSIDE}', "
                             "10 bytes, technologies nginx.")
    assert dropped == 0 and redactions == [1]


def test_a_field_changed_other_than_through_append_is_restored_and_counted(tmp_path):
    context = context_for(tmp_path, {}, {}, [Target(TargetKind.IP, "192.0.2.5")])
    surface = context.engagement.attack_surface
    surface.assets.append(Asset("AST-0002", "Operator host", AssetType.HOST, "192.0.2.5", tags=["operator"],
                                notes="Owner: ops", services=[Service("ssh", "tcp", 22, notes="Operator text")]))
    surface.discovery_notes.append(DiscoveryNote("DSC-0001", "Operator note", "Checked by hand.", tags=["manual"]))
    surface.relationships.append(Relationship("ALICE", "DC01", "AdminTo"))
    before = copy.deepcopy(surface)
    asset, note, relationship = surface.assets[1], surface.discovery_notes[0], surface.relationships[0]
    # Through the helper: kept, with only the additions redacted.
    context.append(asset, "notes", "seen at outside.example")
    context.append(asset, "tags", ["anchor:domain:outside.example"])
    # Not through the helper: each field is put back as it was and counted.
    asset.name = "Renamed outside.example"
    asset.services[0].notes = "Rewritten"
    asset.services[0].port = 2222
    note.detail = "Rewritten by outside.example"
    note.tags.append("anchor:ip:192.0.2.5")
    relationship.notes = "Rewritten"
    # A field the helper extended and something else then changed is put back too.
    context.append(asset.services[0], "product", "OpenSSH")
    asset.services[0].product += " outside.example"
    # Seven fields restored; each of the two additions had one outside name redacted.
    assert LiveTools._confine(context.engagement, before, context.bounds, context.provenance) == (7, 2)
    assert (asset.name, asset.notes, asset.tags) == ("Operator host", f"Owner: ops seen at {scope.OUTSIDE}",
                                                     ["operator", f"anchor:domain:{scope.OUTSIDE}"])
    assert asset.services == before.assets[1].services
    assert surface.discovery_notes == before.discovery_notes and surface.relationships == before.relationships


def test_append_records_its_addition_and_refuses_the_wrong_shape(tmp_path):
    context = context_for(tmp_path, {}, {}, LOCAL)
    service = Service("http", "tcp", 80)
    context.append(service, "notes", "first")
    context.append(service, "notes", "second")
    assert service.notes == "first second" and context.provenance.added(service, "notes") == ["first", " second"]
    with pytest.raises(TypeError):
        context.append(service, "notes", ["a list"])
    with pytest.raises(TypeError):
        context.append(context.engagement.attack_surface.assets[0], "tags", "a string")
