"""The CLI's import-<kind> commands and the chat's /import-file publish only through a managed import run."""
import json

import pytest

from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.inventory import Asset, AssetType
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.scope import OUTSIDE
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import handle_chat_message

OUT_IP, OUT_NAME = "203.0.113.9", "outside.example"


def _lines(*rows):
    return "\n".join(json.dumps(row) for row in rows)


# Each saved file holds an in-scope record and one anchored outside the scope (or, for an asset import, a path on
# another host); nuclei also carries an outside name on an in-scope record, which is redacted.
FILES = {
    "nmap": ("scan.xml", '<nmaprun>'
             '<host><address addr="127.0.0.1"/><ports><port portid="22" protocol="tcp"><state state="open"/></port>'
             '</ports></host>'
             f'<host><address addr="{OUT_IP}"/><ports><port portid="80" protocol="tcp"><state state="open"/></port>'
             '</ports></host></nmaprun>'),
    "nuclei": ("nuclei.jsonl", _lines({"template-id": "kept", "matched-at": "http://127.0.0.1/a"},
                                      {"template-id": "gone", "matched-at": f"http://{OUT_NAME}/b"},
                                      {"template-id": OUT_NAME, "matched-at": "http://127.0.0.1/c"})),
    "ffuf": ("ffuf.json", json.dumps({"results": [{"url": "http://127.0.0.1/a", "status": 200},
                                                  {"url": f"http://{OUT_NAME}/b", "status": 200}]})),
    "openapi": ("openapi.json", json.dumps({"paths": {"/health": {"get": {}}, f"http://{OUT_NAME}/x": {"get": {}}}})),
    "graphql": ("schema.graphql", "type Query { health: String }\n"),
    "nessus": ("scan.nessus", '<NessusClientData_v2><Report>'
               '<ReportHost name="127.0.0.1"><ReportItem pluginID="1" pluginName="SSH" severity="2"/></ReportHost>'
               f'<ReportHost name="{OUT_IP}"><ReportItem pluginID="2" pluginName="TLS" severity="2"/></ReportHost>'
               '</Report></NessusClientData_v2>'),
    "openvas": ("report.xml", "<report><results>"
                "<result><name>TLS</name><host>127.0.0.1</host><threat>Medium</threat></result>"
                f"<result><name>SSH</name><host>{OUT_IP}</host><threat>Medium</threat></result>"
                "</results></report>"),
    "zeek": ("conn.log", "#separator \\x09\n#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\n"
             "1700000000\t127.0.0.1\t50000\t127.0.0.1\t443\n"
             f"1700000001\t127.0.0.1\t50001\t{OUT_IP}\t443\n"),
    "suricata": ("eve.jsonl", _lines({"event_type": "alert", "dest_ip": "127.0.0.1", "alert": {"signature": "Probe"}},
                                     {"event_type": "alert", "dest_ip": OUT_IP, "alert": {"signature": "Probe"}})),
    "bloodhound": ("bloodhound.json", json.dumps({"relationships": [
        {"source": "127.0.0.1", "target": "S-1-5-21-1-512", "type": "AdminTo"},
        {"source": OUT_NAME, "target": "S-1-5-21-1-512", "type": "AdminTo"}]})),
    "sigma": ("rule.yml", f"title: Logon from {OUT_NAME}\n"),
    "burp": ("burp.xml", '<issues>'
             '<issue><name>XSS</name><host>http://127.0.0.1</host><location>/a</location></issue>'
             f'<issue><name>XSS</name><host>http://{OUT_NAME}</host><location>/b</location></issue></issues>'),
    "prowler": ("prowler.json", json.dumps([
        {"AccountId": "123456789012", "Status": "FAIL", "CheckTitle": "Public bucket", "Severity": "high"},
        {"AccountId": "210987654321", "Status": "FAIL", "CheckTitle": "Public bucket", "Severity": "high"}])),
}
ASSET_KINDS = {"ffuf", "openapi", "graphql"}
# kind: (dropped, redacted); graphql's file names no host, so its outside case is an asset outside the scope below.
COUNTS = {"nmap": (1, 0), "nuclei": (1, 2), "ffuf": (1, 0), "openapi": (1, 0), "graphql": (0, 0), "nessus": (1, 0),
          "openvas": (1, 0), "zeek": (1, 0), "suricata": (1, 0), "bloodhound": (1, 0), "sigma": (0, 0),
          "burp": (1, 0), "prowler": (1, 0)}


@pytest.fixture
def workspace(tmp_path):
    engagement = Engagement("Managed imports", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32", "aws:123456789012"]
    engagement.attack_surface.assets += [Asset("AST-0001", "Lab web", AssetType.HOST, "127.0.0.1"),
                                         Asset("AST-0002", "Operator note", AssetType.HOST, OUT_IP)]
    save_engagement(tmp_path / "ws", engagement)
    return tmp_path / "ws"


def _saved(tmp_path, kind):
    name, content = FILES[kind]
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def _published(workspace):
    return json.dumps(load_engagement(workspace).attack_surface.to_json())


def _assert_managed(workspace, run_id):
    job = LiveTools(workspace).get(run_id)
    assert job["status"] == "completed" and job["action"] == "import" and job["evidence_id"]
    evidence = load_engagement(workspace).evidence
    assert any(item.id == job["evidence_id"] and item.source == f"tool-run:{run_id}" for item in evidence)
    return job


@pytest.mark.parametrize("kind", sorted(FILES))
def test_each_cli_import_is_a_completed_managed_run_with_confined_inventory(workspace, tmp_path, kind, capsys):
    asset = ["AST-0001"] if kind in ASSET_KINDS else []
    assert main([f"import-{kind}", str(workspace), *asset, str(_saved(tmp_path, kind))]) == 0
    outcome = json.loads(capsys.readouterr().out.splitlines()[-1])
    _assert_managed(workspace, outcome["run_id"])
    assert outcome["status"] == "completed" and outcome["import_summary"]
    assert (outcome["dropped_outside_targets"], outcome["redacted_outside_targets"]) == COUNTS[kind]
    published = _published(workspace)
    assert OUT_NAME not in published and published.count(OUT_IP) == 1  # only the operator's own AST-0002


def test_cli_import_onto_an_asset_outside_the_scope_drops_and_counts(workspace, tmp_path, capsys):
    assert main(["import-graphql", str(workspace), "AST-0002", str(_saved(tmp_path, "graphql"))]) == 0
    outcome = json.loads(capsys.readouterr().out.splitlines()[-1])
    # One operation path and the schema note, both refused at the outside asset.
    assert outcome["dropped_outside_targets"] == 2 and outcome["import_summary"]["endpoints_added"] == 0
    assert load_engagement(workspace).attack_surface.assets[1].endpoints == []


@pytest.mark.parametrize(("argv", "message"), [
    (["import-nmap", "{ws}", "{missing}"], "Select a regular local file no larger than 8 MiB."),
    (["import-ffuf", "{ws}", "AST-0099", "{file}"], "Select an existing inventory asset."),
])
def test_cli_import_refusals_answer_with_the_adapter_message(workspace, tmp_path, argv, message, capsys):
    values = {"ws": str(workspace), "missing": str(tmp_path / "missing.xml"), "file": str(_saved(tmp_path, "ffuf"))}
    assert main([item.format(**values) for item in argv]) == 1
    assert json.loads(capsys.readouterr().out.splitlines()[-1]) == {"error": message}
    assert LiveTools(workspace).list() == [] and load_engagement(workspace).attack_surface.assets[0].endpoints == []


def test_cli_import_needs_tool_execution_like_any_managed_run(workspace, tmp_path, capsys):
    engagement = load_engagement(workspace)
    engagement.agent_controls.allow_tool_execution = False
    save_engagement(workspace, engagement)
    assert main(["import-nmap", str(workspace), str(_saved(tmp_path, "nmap"))]) == 1
    assert "Enable tool execution" in capsys.readouterr().out
    assert len(load_engagement(workspace).attack_surface.assets) == 2


def test_chat_import_file_is_a_managed_run_and_shows_its_counts(workspace, tmp_path):
    response = handle_chat_message(workspace, f"/import-file nuclei | {_saved(tmp_path, 'nuclei')}")
    run_id = response.summary.removeprefix("Imported nuclei artifact as run ").removesuffix(".")
    _assert_managed(workspace, run_id)
    assert "dropped_outside_targets: 1" in response.next_steps and "redacted_outside_targets: 2" in response.next_steps
    notes = load_engagement(workspace).attack_surface.discovery_notes
    assert [note.title for note in notes] == ["Nuclei kept", f"Nuclei {OUTSIDE}"]
    assert OUT_NAME not in _published(workspace)


def test_chat_import_file_refuses_a_missing_file_or_asset_with_the_adapter_message(workspace, tmp_path):
    response = handle_chat_message(workspace, f"/import-file nmap | {tmp_path / 'missing.xml'}")
    assert response.warnings == ["Select a regular local file no larger than 8 MiB."]
    response = handle_chat_message(workspace, f"/import-file ffuf | {_saved(tmp_path, 'ffuf')}")
    assert response.warnings == ["Inventory asset ID is required."]
    assert LiveTools(workspace).list() == []
