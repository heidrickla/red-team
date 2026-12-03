from pathlib import Path

from redteam_ai_toolkit.artifacts import next_artifact_id, sha256_file
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.importers import import_ffuf_json, import_nmap_xml, import_nuclei_jsonl
from redteam_ai_toolkit.inventory import Asset, AssetType
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.report_generator import generate_markdown_report
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.web import handle_chat_message


def test_importers_feed_attack_surface(tmp_path: Path) -> None:
    nmap_path = tmp_path / "nmap.xml"
    nmap_path.write_text(
        """<?xml version="1.0"?><nmaprun><host><address addr="203.0.113.5"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx"/></port></ports></host></nmaprun>""",
        encoding="utf-8",
    )
    nuclei_path = tmp_path / "nuclei.jsonl"
    nuclei_path.write_text(
        '{"template-id":"exposed-panel","matched-at":"https://203.0.113.5","info":{"severity":"low"}}\n',
        encoding="utf-8",
    )
    ffuf_path = tmp_path / "ffuf.json"
    ffuf_path.write_text(
        '{"results":[{"url":"https://203.0.113.5/admin","status":200}]}',
        encoding="utf-8",
    )
    engagement = Engagement(name="Demo Lab", operator="Avery")

    assert import_nmap_xml(engagement, nmap_path) == {"assets_added": 1, "services_added": 1}
    assert import_nuclei_jsonl(engagement, nuclei_path) == {"discovery_notes_added": 1}
    assert import_ffuf_json(engagement, ffuf_path, "AST-0001") == {"endpoints_added": 1}

    assert engagement.attack_surface.assets[0].services[0].name == "https"
    assert engagement.attack_surface.discovery_notes[0].source == "nuclei"
    assert engagement.attack_surface.assets[0].endpoints[0].path == "/admin"


def test_artifact_hash_and_storage_round_trip(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    artifact_file = tmp_path / "evidence.txt"
    artifact_file.write_text("service output", encoding="utf-8")

    main(
        [
            "add-artifact",
            str(tmp_path),
            "--title",
            "Service output",
            "--type",
            "text",
            "--path",
            str(artifact_file),
        ]
    )
    engagement = load_engagement(tmp_path)

    assert engagement.evidence_artifacts[0].id == "ART-0001"
    assert engagement.evidence_artifacts[0].sha256 == sha256_file(artifact_file)
    assert next_artifact_id(1) == "ART-0002"


def test_finding_lifecycle_and_report(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(
        [
            "add-evidence",
            str(tmp_path),
            "--title",
            "Observation",
            "--source",
            "manual",
            "--content",
            "Viewer saw another project.",
        ]
    )
    main(
        [
            "draft-finding",
            str(tmp_path),
            "--title",
            "Project metadata exposure",
            "--severity",
            "Low",
            "--evidence-id",
            "EVD-0001",
        ]
    )
    main(["set-finding-status", str(tmp_path), "FND-0001", "Reproduced"])
    engagement = load_engagement(tmp_path)
    report = generate_markdown_report(engagement)

    assert engagement.findings[0].status.value == "Reproduced"
    assert "Project metadata exposure" in report
    assert "Attack Surface" in report


def test_cli_lab_safety_and_import_audit(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(
        [
            "set-lab-safety",
            str(tmp_path),
            "--snapshot-reference",
            "vmware-snap-123",
            "--rollback-owner",
            "Avery",
        ]
    )
    engagement = load_engagement(tmp_path)

    assert engagement.lab_safety.snapshot_reference == "vmware-snap-123"
    assert engagement.lab_safety.rollback_owner == "Avery"
    assert engagement.audit_log[-1]["action"] == "set-lab-safety"


def test_chat_report_and_lab_safety(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    engagement = load_engagement(tmp_path)
    engagement.attack_surface.assets.append(
        Asset(id="AST-0001", name="Lab Host", asset_type=AssetType.HOST, address="203.0.113.5")
    )
    from redteam_ai_toolkit.storage import save_engagement

    save_engagement(tmp_path, engagement)

    report_response = handle_chat_message(tmp_path, "/generate-report")
    safety_response = handle_chat_message(tmp_path, "/lab-safety")

    assert report_response.mode == "report"
    assert safety_response.mode == "lab-safety"
