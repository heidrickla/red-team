from pathlib import Path

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.inventory import Asset, AssetType, DiscoveryNote, Endpoint, Persona, Service
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.test_cases import TestCaseGenerator
from redteam_ai_toolkit.web import handle_chat_message


def test_inventory_round_trips_with_attack_surface(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(
        [
            "add-inventory-asset",
            str(tmp_path),
            "--name",
            "Control Center",
            "--type",
            "web-app",
            "--address",
            "https://lab.example.com",
        ]
    )
    main(["add-service", str(tmp_path), "AST-0001", "--name", "https", "--protocol", "tcp", "--port", "443"])
    main(["add-endpoint", str(tmp_path), "AST-0001", "--path", "/api/projects/{id}", "--method", "GET"])
    main(["add-persona", str(tmp_path), "--name", "viewer", "--role", "Viewer"])
    main(
        [
            "add-discovery",
            str(tmp_path),
            "--title",
            "Project metadata leak",
            "--detail",
            "Viewer role can request project metadata by numeric ID.",
        ]
    )

    engagement = load_engagement(tmp_path)

    assert engagement.attack_surface.assets[0].name == "Control Center"
    assert engagement.attack_surface.assets[0].services[0].port == 443
    assert engagement.attack_surface.assets[0].endpoints[0].path == "/api/projects/{id}"
    assert engagement.attack_surface.personas[0].role == "Viewer"
    assert engagement.attack_surface.discovery_notes[0].id == "DSC-0001"


def test_test_case_generator_builds_on_inventory_and_discovery() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.attack_surface.assets.append(
        Asset(
            id="AST-0001",
            name="Control Center",
            asset_type=AssetType.WEB_APP,
            address="https://lab.example.com",
            services=[Service(name="https", protocol="tcp", port=443)],
            endpoints=[Endpoint(path="/api/projects/{id}", method="GET")],
        )
    )
    engagement.attack_surface.personas.append(Persona(name="viewer", role="Viewer"))
    engagement.attack_surface.discovery_notes.append(
        DiscoveryNote(
            id="DSC-0001",
            title="Project metadata leak",
            detail="Viewer role can request project metadata by numeric ID.",
        )
    )

    tests = TestCaseGenerator().generate(engagement, objective="Find authorization gaps")

    titles = {test.title for test in tests}
    assert "Compare role access across Control Center" in titles
    assert "Probe GET /api/projects/{id}" in titles
    assert "Follow up discovery: Project metadata leak" in titles
    assert all(test.id.startswith("TST-") for test in tests)


def test_chat_generates_tests_from_learned_inventory(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(
        [
            "add-inventory-asset",
            str(tmp_path),
            "--name",
            "Control Center",
            "--type",
            "web-app",
        ]
    )

    response = handle_chat_message(tmp_path, "/generate-tests authorization")
    engagement = load_engagement(tmp_path)

    assert response.mode == "test-generation"
    assert response.next_steps
    assert engagement.audit_log[-1]["action"] == "chat-generate-tests"
