import json
from pathlib import Path

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.importers import (
    import_bloodhound_json,
    import_graphql_schema,
    import_openapi_spec,
    import_sigma_rules,
    import_suricata_eve,
)
from redteam_ai_toolkit.inventory import Asset, AssetType
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import handle_chat_message


def engagement_with_asset() -> Engagement:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.attack_surface.assets.append(
        Asset(id="AST-0001", name="API", asset_type=AssetType.API, address="203.0.113.10")
    )
    return engagement


def test_openapi_and_graphql_importers_add_endpoints(tmp_path: Path) -> None:
    engagement = engagement_with_asset()
    openapi = tmp_path / "openapi.json"
    graphql = tmp_path / "schema.graphql"
    openapi.write_text(json.dumps({"paths": {"/api/projects": {"get": {"summary": "List projects"}}}}), encoding="utf-8")
    graphql.write_text("type Query { projects: [Project] }\ntype Mutation { updateProject: Project }", encoding="utf-8")

    openapi_result = import_openapi_spec(engagement, openapi, "AST-0001")
    graphql_result = import_graphql_schema(engagement, graphql, "AST-0001")

    assert openapi_result == {"endpoints_added": 1}
    assert graphql_result["endpoints_added"] == 2
    assert {endpoint.path for endpoint in engagement.attack_surface.assets[0].endpoints} >= {
        "/api/projects",
        "/graphql#query",
        "/graphql#mutation",
    }


def test_telemetry_detection_and_bloodhound_importers(tmp_path: Path) -> None:
    engagement = engagement_with_asset()
    eve = tmp_path / "eve.jsonl"
    bloodhound = tmp_path / "bloodhound.json"
    sigma = tmp_path / "rule.yml"
    eve.write_text(json.dumps({"event_type": "alert", "alert": {"signature": "Lab scan detected"}}), encoding="utf-8")
    bloodhound.write_text(json.dumps({"relationships": [{"source": "user", "target": "group", "type": "MemberOf"}]}), encoding="utf-8")
    sigma.write_text("title: Lab Suspicious Scan\nlogsource:\n  product: zeek\n", encoding="utf-8")

    suricata_result = import_suricata_eve(engagement, eve)
    bloodhound_result = import_bloodhound_json(engagement, bloodhound)
    sigma_result = import_sigma_rules(engagement, sigma)

    assert suricata_result == {"discovery_notes_added": 1}
    assert bloodhound_result == {"relationships_added": 1}
    assert sigma_result == {"discovery_notes_added": 1}
    assert engagement.attack_surface.relationships[0].relationship_type == "MemberOf"


def test_chat_wires_remaining_manual_console_functions(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(["add-inventory-asset", str(tmp_path), "--name", "API", "--type", "api", "--address", "203.0.113.10"])

    evidence = handle_chat_message(tmp_path, "/add-evidence Banner | nmap | Port 443 open | nmap")
    service = handle_chat_message(tmp_path, "/add-service AST-0001 | https | tcp | 443 | nginx")
    endpoint = handle_chat_message(tmp_path, "/add-endpoint AST-0001 | GET | /api/projects | false")
    persona = handle_chat_message(tmp_path, "/add-persona viewer | Viewer")
    discovery = handle_chat_message(tmp_path, "/add-discovery Metadata leak | Viewer can see metadata | medium")
    finding = handle_chat_message(tmp_path, "/draft-finding Exposed service | Low | EVD-0001")
    status = handle_chat_message(tmp_path, "/set-finding FND-0001 | Observed | Needs retest")
    safety = handle_chat_message(tmp_path, "/set-lab-safety true | snap-1 | Avery | C:\\lab | canary | true | notes")
    engagement = load_engagement(tmp_path)

    assert evidence.mode == "evidence"
    assert service.mode == "inventory"
    assert endpoint.mode == "inventory"
    assert persona.mode == "inventory"
    assert discovery.mode == "inventory"
    assert finding.mode == "finding"
    assert status.mode == "finding"
    assert safety.mode == "lab-safety"
    assert engagement.evidence[0].id == "EVD-0001"
    assert engagement.attack_surface.assets[0].services[0].port == 443
    assert engagement.attack_surface.assets[0].endpoints[0].path == "/api/projects"
    assert engagement.attack_surface.personas[0].name == "viewer"
    assert engagement.findings[0].status.value == "Observed"
    assert engagement.lab_safety.snapshot_reference == "snap-1"


def test_cli_exposes_extended_importers(tmp_path: Path, capsys) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(["add-inventory-asset", str(tmp_path), "--name", "API", "--type", "api", "--address", "203.0.113.10"])
    engagement = load_engagement(tmp_path)
    engagement.agent_controls.allow_tool_execution = True
    engagement.rules_of_engagement.allowed_assets = ["203.0.113.10"]
    save_engagement(tmp_path, engagement)
    openapi = tmp_path / "openapi.json"
    sigma = tmp_path / "rule.yml"
    openapi.write_text(json.dumps({"paths": {"/health": {"get": {"summary": "Health"}}}}), encoding="utf-8")
    sigma.write_text("title: Health Endpoint Access\n", encoding="utf-8")
    capsys.readouterr()

    assert main(["import-openapi", str(tmp_path), "AST-0001", str(openapi)]) == 0
    assert main(["import-sigma", str(tmp_path), str(sigma)]) == 0
    engagement = load_engagement(tmp_path)

    assert engagement.attack_surface.assets[0].endpoints[0].path == "/health"
    # A Sigma rule names no host: it is the run's result and evidence, not an inventory note.
    sigma_run = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert sigma_run["status"] == "completed" and engagement.attack_surface.discovery_notes == []
    assert LiveTools(tmp_path).get(sigma_run["run_id"])["result"]["import_summary"]["rule_title"] == "Health Endpoint Access"
