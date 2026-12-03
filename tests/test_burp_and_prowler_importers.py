import json
from pathlib import Path

from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.importers import import_burp_xml, import_prowler_json
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement


BURP_XML = """<?xml version="1.0"?>
<issues>
  <issue>
    <name>SQL injection</name>
    <host ip="198.51.100.5">http://lab.example.com</host>
    <path>/search</path>
    <location>/search [q parameter]</location>
    <severity>High</severity>
    <confidence>Certain</confidence>
    <issueDetail>The q parameter appears to be vulnerable to SQL injection.</issueDetail>
  </issue>
  <issue>
    <name>Cookie without HttpOnly flag set</name>
    <host ip="198.51.100.5">http://lab.example.com</host>
    <path>/login</path>
    <severity>Low</severity>
    <confidence>Firm</confidence>
    <issueBackground>The cookie does not have the HttpOnly flag.</issueBackground>
  </issue>
</issues>
"""


PROWLER_NATIVE = """[
  {"Status": "FAIL", "CheckTitle": "S3 bucket is public", "Severity": "high",
   "ServiceName": "s3", "Region": "us-east-1", "ResourceId": "my-bucket",
   "StatusExtended": "Bucket my-bucket allows public read."},
  {"Status": "PASS", "CheckTitle": "Root MFA enabled", "Severity": "medium",
   "ServiceName": "iam", "Region": "us-east-1", "ResourceId": "root"}
]
"""


PROWLER_OCSF = """[
  {"status_code": "FAIL", "severity": "Critical",
   "finding_info": {"title": "Security group allows 0.0.0.0/0 on 22"},
   "resources": [{"uid": "sg-123", "region": "eu-west-1", "group": {"name": "ec2"}}]}
]
"""


def test_import_burp_xml_adds_notes_for_each_issue(tmp_path: Path) -> None:
    engagement = Engagement(name="Demo", operator="Avery")
    burp_file = tmp_path / "burp.xml"
    burp_file.write_text(BURP_XML, encoding="utf-8")

    result = import_burp_xml(engagement, burp_file)

    assert result == {"discovery_notes_added": 2}
    titles = [note.title for note in engagement.attack_surface.discovery_notes]
    assert "Burp SQL injection" in titles
    sqli = next(note for note in engagement.attack_surface.discovery_notes if "SQL injection" in note.title)
    assert "high" in sqli.tags
    assert "198.51.100.5" in sqli.detail or "lab.example.com" in sqli.detail


def test_import_prowler_native_imports_only_failing_by_default(tmp_path: Path) -> None:
    engagement = Engagement(name="Demo", operator="Avery")
    prowler_file = tmp_path / "prowler.json"
    prowler_file.write_text(PROWLER_NATIVE, encoding="utf-8")

    result = import_prowler_json(engagement, prowler_file)

    assert result["discovery_notes_added"] == 1
    assert result["skipped_passing"] == 1
    note = engagement.attack_surface.discovery_notes[0]
    assert "S3 bucket is public" in note.title
    assert "my-bucket" in note.detail


def test_import_prowler_include_passing(tmp_path: Path) -> None:
    engagement = Engagement(name="Demo", operator="Avery")
    prowler_file = tmp_path / "prowler.json"
    prowler_file.write_text(PROWLER_NATIVE, encoding="utf-8")

    result = import_prowler_json(engagement, prowler_file, include_passing=True)

    assert result["discovery_notes_added"] == 2


def test_import_prowler_ocsf_shape(tmp_path: Path) -> None:
    engagement = Engagement(name="Demo", operator="Avery")
    prowler_file = tmp_path / "prowler_ocsf.json"
    prowler_file.write_text(PROWLER_OCSF, encoding="utf-8")

    result = import_prowler_json(engagement, prowler_file)

    assert result["discovery_notes_added"] == 1
    note = engagement.attack_surface.discovery_notes[0]
    assert "Security group allows" in note.title
    assert "sg-123" in note.detail


def test_cli_import_burp_and_prowler(tmp_path: Path, capsys) -> None:
    workspace = tmp_path / "demo"
    engagement = Engagement(name="Demo", operator="Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.rules_of_engagement.allowed_assets = ["domain:lab.example.com", "aws:123456789012"]
    save_engagement(workspace, engagement)
    burp_file = tmp_path / "burp.xml"
    burp_file.write_text(BURP_XML, encoding="utf-8")
    prowler_file = tmp_path / "prowler.json"
    prowler_file.write_text(PROWLER_NATIVE.replace('"Status"', '"AccountId": "123456789012", "Status"'),
                            encoding="utf-8")

    assert main(["import-burp", str(workspace), str(burp_file)]) == 0
    assert main(["import-prowler", str(workspace), str(prowler_file)]) == 0
    assert main(["import-prowler", str(workspace), str(prowler_file), "--include-passing"]) == 0

    runs = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [run["import_summary"]["discovery_notes_added"] for run in runs] == [2, 1, 2]
    engagement = load_engagement(workspace)
    sources = {note.source for note in engagement.attack_surface.discovery_notes}
    assert {"burp-importer", "prowler-importer"} <= sources
    completed = [event for event in engagement.audit_log if event["action"] == "tool-completed"]
    assert [event["details"]["tool"] for event in completed] == ["burp-suite", "prowler", "prowler"]
